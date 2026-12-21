//! codex-proxy: a minimal local proxy that exposes the Codex (ChatGPT
//! subscription) Responses API over an OpenAI-compatible endpoint, guarded by
//! client API keys.

mod admin;
mod affinity;
mod auth;
mod config;
mod embeddings;
mod error;
mod fallback;
mod lookahead;
mod metrics;
mod observe;
mod replay;
mod server;
#[cfg(test)]
mod test_support;
mod translate;
mod upstream;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tracing_subscriber::EnvFilter;

use crate::auth::AuthManager;
use crate::config::Config;
use crate::embeddings::EmbeddingsUpstream;
use crate::fallback::FallbackChain;
use crate::metrics::Metrics;
use crate::server::AppState;
use crate::upstream::Upstream;

fn admin_credentials() -> anyhow::Result<Option<(String, String)>> {
    let email = std::env::var_os("CODEXPROXY_ADMIN_EMAIL");
    let password = std::env::var_os("CODEXPROXY_ADMIN_PASSWORD");
    let file = std::env::var_os("CODEXPROXY_ADMIN_PASSWORD_FILE");
    if email.is_none() && password.is_none() && file.is_none()
        && std::env::var_os("CODEXPROXY_ADMIN_TOKEN").is_none()
    {
        return Ok(None);
    }
    let email = email
        .context("set CODEXPROXY_ADMIN_EMAIL to enable the admin UI")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("invalid admin email encoding"))?;
    let password = match (password, file) {
        (Some(value), None) => value.into_string()
            .map_err(|_| anyhow::anyhow!("invalid admin password encoding"))?,
        (None, Some(path)) => std::fs::read_to_string(path)
            .context("reading admin password file")?
            .trim_end_matches(['\r', '\n'])
            .to_owned(),
        _ => anyhow::bail!("set exactly one of CODEXPROXY_ADMIN_PASSWORD and CODEXPROXY_ADMIN_PASSWORD_FILE"),
    };
    Ok(Some((email, password)))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config_path = std::env::var("CODEXPROXY_CONFIG").unwrap_or_else(|_| "config.toml".into());
    let mut config = Config::load(&config_path)?;

    init_logging(&config.logging.level, &config.logging.format);
    let admin_credentials = admin_credentials()?;
    if admin_credentials.is_some() {
        prepare_dashboard_client_auth(&mut config)?;
    }

    // One shared HTTP client for both refresh and forwarding.
    //
    // We deliberately do NOT set a total `.timeout()`: every forward is a
    // long-lived SSE stream, and a total timeout would abort a slow-but-healthy
    // generation mid-stream. `read_timeout` instead bounds *idle* time between
    // chunks, which is the failure we actually want to catch. The OAuth refresh
    // sets its own short per-request timeout (see auth::manager).
    // `use_rustls_tls()` pins the TLS backend to rustls (matching the real Codex
    // client); the connection-pool/keepalive settings mirror it too. The actual
    // ClientHello fingerprint comes from the reqwest/rustls versions+features in
    // Cargo.toml, not from anything configured here.
    let mut http_builder = reqwest::Client::builder()
        .use_rustls_tls()
        .pool_max_idle_per_host(4)
        .tcp_keepalive(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(config.upstream.connect_timeout_secs))
        .read_timeout(Duration::from_secs(config.upstream.request_timeout_secs));

    // Optional outbound proxy for all upstream traffic (e.g. to reach OpenAI
    // from a blocked region/IP). Applies to both forwarding and token refresh.
    if let Some(proxy_url) = &config.upstream.proxy {
        let proxy = reqwest::Proxy::all(proxy_url)
            .context("invalid upstream.proxy URL (expected http://, https://, or socks5://)")?;
        http_builder = http_builder.proxy(proxy);
        // Never log the URL itself — it may carry credentials.
        tracing::info!("routing upstream traffic through configured proxy");
    }

    let http = http_builder.build().context("building HTTP client")?;

    // Cloud-deploy convenience: write auth.json from a secret if it's missing.
    // Only ever applies to `upstream.data_dir` itself — additional pool
    // accounts (subdirectories) are expected to arrive already provisioned
    // (their own mounted volume/secret), so seeding intentionally does not
    // fan out to them. Must run BEFORE `account_pool()`: discovery excludes
    // `data_dir` whenever a subdirectory account already exists and
    // `data_dir` itself has no `auth.json` yet, so seeding after discovery
    // (or seeding whatever `pool[0]` happened to be) can target the wrong
    // directory entirely in that layout.
    auth::store::seed_from_env_if_absent(&config.primary_data_dir())
        .context("seeding auth.json from CODEXPROXY_AUTH_JSON")?;

    let pool = admin::account_pool(&config)?;
    let mut accounts = Vec::with_capacity(pool.len());
    for (codex_home, label) in pool {
        if admin_credentials.is_some() && !auth::store::auth_file(&codex_home).exists() {
            continue;
        }
        anyhow::ensure!(!accounts.iter().any(|(_, existing)| existing == &label), "duplicate account label: {label}");
        tracing::info!(codex_home = %codex_home.display(), account = %label, "loading credentials");
        let auth =
            AuthManager::load(&config.upstream, codex_home, http.clone()).with_context(|| {
                format!("loading Codex credentials for account '{label}' (run `codex login` first)")
            })?;
        accounts.push((auth, label));
    }

    let upstream = Arc::new(Upstream::new(&config.upstream, http.clone(), accounts));
    let admin_addr = std::env::var("CODEXPROXY_ADMIN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9999".into());
    let share_admin_listener = admin_addr == "shared";
    let admin = if let Some((email, password)) = admin_credentials {
        let insecure_http = std::env::var("CODEXPROXY_ADMIN_ALLOW_HTTP").as_deref() == Ok("1");
        let admin = admin::Admin::load(&config, upstream.clone(), http.clone(), &email,
            &password, !insecure_http).await?;
        if !share_admin_listener {
            let listener = tokio::net::TcpListener::bind(&admin_addr)
                .await
                .with_context(|| format!("binding admin listener {admin_addr}"))?;
            tracing::info!("admin UI listening on http://{admin_addr}");
            let admin_router = admin::router(admin.clone());
            tokio::spawn(async {
                if let Err(e) = axum::serve(listener, admin_router)
                    .with_graceful_shutdown(shutdown_signal())
                    .await
                {
                    tracing::error!(error = %e, "admin server stopped");
                }
            });
        }
        Some(admin)
    } else { None };
    // Poll all accounts for quota telemetry and early/manual resets.
    // `quota_check_interval_secs = 0` turns the poller off.
    if config.upstream.quota_check_interval_secs > 0 {
        tracing::info!(
            interval_secs = config.upstream.quota_check_interval_secs,
            "quota usage polling enabled"
        );
        tokio::spawn(upstream.clone().quota_poll_loop());
    }
    tokio::spawn(upstream.clone().model_poll_loop());
    let fallback = Arc::new(
        FallbackChain::new(http.clone(), &config.fallback)
            .context("configuring fallback providers")?,
    );
    let embeddings = EmbeddingsUpstream::from_config(&config, http)
        .context("configuring [embeddings]")?
        .map(Arc::new);
    let metrics = Arc::new(match std::env::var_os("CODEXPROXY_METRICS_JOURNAL") {
        Some(path) => Metrics::persistent(std::path::Path::new(&path)).context("loading persistent Prometheus metrics")?,
        None => Metrics::new().context("registering Prometheus metrics")?,
    });
    {
        let upstream = upstream.clone();
        metrics
            .register_pool(move || upstream.account_statuses())
            .context("registering pool metrics")?;
    }

    // Guard against shipping an open door. The runtime image carries no
    // config.toml, so a cloud deploy that forgets CODEXPROXY_API_KEYS falls back
    // to the built-in default key while binding 0.0.0.0 — anyone who knows the
    // public placeholder could then spend the subscription. Refuse to start when
    // exposed (non-loopback) without real auth unless the dashboard can
    // provision the first key. Protected routes still require authentication.
    let uses_default_key = config
        .client_auth
        .keys
        .iter()
        .any(|k| server::key_secret_matches(&k.key, config::DEFAULT_CLIENT_KEY));
    if is_loopback_host(&config.server.host) {
        if config.client_auth.require && uses_default_key {
            tracing::warn!(
                "client_auth still uses the default key 'sk-local-changeme' — change it"
            );
        }
    } else if !config.client_auth.require {
        anyhow::bail!(
            "refusing to start: binding non-loopback host {} with client_auth.require=false — \
             set CODEXPROXY_API_KEYS and keep auth enabled",
            config.server.host
        );
    } else if uses_default_key {
        anyhow::bail!(
            "refusing to start: binding non-loopback host {} with the built-in default API key \
             'sk-local-changeme' — set CODEXPROXY_API_KEYS to strong secret(s)",
            config.server.host
        );
    } else if config.client_auth.keys.is_empty() && admin.is_none() {
        anyhow::bail!(
            "refusing to start: binding non-loopback host {} with an empty client key set — \
             set CODEXPROXY_API_KEYS",
            config.server.host
        );
    }

    let state = AppState {
        config: Arc::new(config.clone()),
        upstream,
        fallback,
        metrics: metrics.clone(),
        embeddings,
    };

    let addr = format!("{}:{}", config.server.host, config.server.port);
    let main_server = async {
        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .with_context(|| format!("binding {addr}"))?;
        tracing::info!("listening on http://{addr}");
        if share_admin_listener && admin.is_some() {
            tracing::info!("admin UI available at http://{addr}/ on the API listener");
        }
        axum::serve(listener, server::router_with_admin(state, admin, share_admin_listener))
            .with_graceful_shutdown(shutdown_signal())
            .await
            .context("server error")
    };

    // Metrics run on a SEPARATE port from the client-facing API (never
    // multiplexed onto the same router) so it can be network-isolated (Fly
    // private networking, k8s NetworkPolicy) independently of whether the
    // main API is publicly exposed. `metrics_port = 0` skips it entirely —
    // metrics are still recorded in memory, just never served.
    //
    // The metrics listener is bound *before* `try_join!` below, and a bind
    // failure here is deliberately NOT propagated: `try_join!` cancels every
    // other future the instant any one resolves to `Err`, so if this bind
    // failure instead surfaced from inside a future passed to `try_join!`,
    // a metrics-port collision (9090 is also Prometheus's own conventional
    // port — a real collision, not a hypothetical one) would tear down the
    // already-running main API too. An observability subsystem failing to
    // start must never take the actual proxy down with it.
    if config.server.metrics_port == 0 {
        main_server.await?;
    } else {
        let metrics_addr = format!(
            "{}:{}",
            config.server.metrics_host, config.server.metrics_port
        );
        match tokio::net::TcpListener::bind(&metrics_addr).await {
            Ok(listener) => {
                tracing::info!("metrics listening on http://{metrics_addr}");
                let metrics_server = async {
                    axum::serve(listener, server::metrics_router(metrics))
                        .with_graceful_shutdown(shutdown_signal())
                        .await
                        .context("metrics server error")
                };
                // Two independent `ctrl_c()` waits (one per
                // `with_graceful_shutdown` above) both resolve on the same
                // signal — tokio supports awaiting it concurrently from
                // multiple tasks.
                tokio::try_join!(main_server, metrics_server)?;
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "failed to bind metrics server on {metrics_addr}; \
                     continuing without a metrics endpoint (metrics are \
                     still recorded in memory)"
                );
                main_server.await?;
            }
        }
    }

    Ok(())
}

fn prepare_dashboard_client_auth(config: &mut Config) -> anyhow::Result<()> {
    anyhow::ensure!(
        config.client_auth.require,
        "refusing to start: the admin UI requires client_auth.require=true"
    );
    config.client_auth.keys.retain(|key| {
        !server::key_secret_matches(&key.key, config::DEFAULT_CLIENT_KEY)
    });
    Ok(())
}

/// Whether `host` binds only the local machine. Treats the IPv4/IPv6 loopback
/// literals and `localhost` as loopback; everything else (notably `0.0.0.0`,
/// `::`, or a public address) counts as exposed and triggers the auth guard.
fn is_loopback_host(host: &str) -> bool {
    match host.trim().parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        // Not an IP literal: only the well-known hostname resolves to loopback.
        Err(_) => host.eq_ignore_ascii_case("localhost"),
    }
}

fn init_logging(level: &str, format: &str) {
    // Keep the `access` target at info even if the operator lowers the app
    // level, so token-attribution lines are never silently dropped. RUST_LOG
    // still wins when set.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(format!("codex_proxy={level},access=info,tower_http=warn"))
    });
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if format.eq_ignore_ascii_case("json") {
        builder.json().init();
    } else {
        builder.init();
    }
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}

#[cfg(test)]
mod tests {
    use super::is_loopback_host;

    #[test]
    fn loopback_hosts_are_recognized() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LocalHost"));
        assert!(is_loopback_host(" 127.0.0.1 "));
    }

    #[test]
    fn exposed_hosts_are_not_loopback() {
        // The Fly bind address and any public/wildcard address must count as
        // exposed so the default-key guard fires.
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("::"));
        assert!(!is_loopback_host("10.0.0.5"));
        assert!(!is_loopback_host("example.com"));
    }
}
