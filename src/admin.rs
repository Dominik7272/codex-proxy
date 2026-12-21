mod accounts;
mod device;
mod login;
mod prices;
pub(crate) use prices::{usage_cost, Price};
pub(crate) use accounts::account_pool;

use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
    sync::Arc,
};

use axum::{
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, post, put},
    Json, Router,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::{
    auth::{jwt, store, AuthManager},
    config::{ClientKey, Config, UpstreamConfig},
    upstream::Upstream,
};

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
struct Settings {
    order: Vec<String>,
    names: BTreeMap<String, String>,
    keys: BTreeMap<String, ManagedKey>,
    removed_accounts: HashSet<String>,
    managed_accounts: HashSet<String>,
    model_prices: BTreeMap<String, prices::Price>,
}

#[derive(Clone, Deserialize, Serialize)]
struct ManagedKey {
    name: String,
    digest: String,
    pool_only: bool,
}

pub struct Admin {
    upstream: Arc<Upstream>,
    config: UpstreamConfig,
    model_aliases: std::collections::HashMap<String, String>,
    extra_models: Vec<String>,
    http: reqwest::Client,
    dir: PathBuf,
    legacy: Vec<ClientKey>,
    settings: Mutex<Settings>,
    login: login::Login,
    device: device::Device,
}

impl Admin {
    pub async fn load(
        config: &Config,
        upstream: Arc<Upstream>,
        http: reqwest::Client,
        email: &str,
        password: &str,
        secure_cookie: bool,
    ) -> anyhow::Result<Arc<Self>> {
        let login = login::Login::new(email, password, secure_cookie)?;
        let device = device::Device::new(&config.upstream, secure_cookie)?;
        let dir = config.primary_data_dir();
        let settings: Settings = match std::fs::read(dir.join("proxy-admin.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Settings::default(),
            Err(err) => return Err(err.into()),
        };
        upstream.set_order(&settings.order);
        Ok(Arc::new(Self {
            upstream,
            config: config.upstream.clone(),
            model_aliases: config.defaults.model_aliases.clone(),
            extra_models: config.models.extra.clone(),
            http,
            dir,
            legacy: config.client_auth.keys.clone(),
            settings: Mutex::new(settings),
            login,
            device,
        }))
    }

    pub async fn key_match(&self, presented: &str) -> Option<(String, bool)> {
        let digest = format!("{:x}", Sha256::digest(presented));
        let settings = self.settings.lock().await;
        let mut matched = None;
        for (id, key) in &settings.keys {
            if crate::server::constant_time_eq(digest.as_bytes(), key.digest.as_bytes()) {
                matched = Some((id.clone(), key.pool_only));
            }
        }
        matched
    }

    pub(crate) async fn model_price(&self, requested: &str, resolved: &str) -> Option<Price> {
        let settings = self.settings.lock().await;
        settings.model_prices.get(requested).or_else(|| settings.model_prices.get(resolved)).cloned()
    }

    fn save(&self, settings: &Settings) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join("proxy-admin.json.tmp");
        store::write_secret(&tmp, &serde_json::to_vec_pretty(settings)?)?;
        std::fs::rename(tmp, self.dir.join("proxy-admin.json"))?;
        Ok(())
    }
}

fn random_bytes<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("secure random generation failed"))?;
    Ok(bytes)
}

fn random_hex<const N: usize>() -> anyhow::Result<String> {
    Ok(random_bytes::<N>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub fn router(admin: Arc<Admin>) -> Router {
    let api = Router::new()
        .route("/api/state", get(state))
        .route("/api/model-prices", get(prices::list).put(prices::save))
        .route("/api/device-login", post(device::start))
        .route(
            "/api/device-login/:id",
            post(device::poll).delete(device::cancel),
        )
        .route(
            "/api/accounts",
            post(import)
                .put(accounts::save)
                .layer(DefaultBodyLimit::max(1024 * 1024)),
        )
        .route("/api/order", put(reorder))
        .route("/api/keys", post(create_key))
        .route("/api/keys/:id", delete(revoke_key))
        .route_layer(middleware::from_fn_with_state(
            admin.clone(),
            login::authenticate,
        ));
    Router::new()
        .route("/api/login", post(login::sign_in))
        .route("/api/logout", post(login::sign_out))
        .route(
            "/",
            get(|| async { axum::response::Html(include_str!("admin/index.html")) }),
        )
        .route(
            "/style.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css")],
                    include_str!("admin/style.css"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    include_str!("admin/app.js"),
                )
            }),
        )
        .merge(api)
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(admin)
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    for (name, value) in [
        ("cache-control", "no-store"), ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    ] { response.headers_mut().insert(name, value.parse().unwrap()); }
    response
}

type ApiError = (StatusCode, Json<Value>);
fn error(status: StatusCode, message: &str) -> ApiError {
    (status, Json(json!({"error": message})))
}
fn bad(message: &str) -> ApiError {
    error(StatusCode::BAD_REQUEST, message)
}
fn internal(err: anyhow::Error) -> ApiError {
    tracing::warn!(error = %err, "admin state operation failed");
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Could not save proxy state",
    )
}
fn label(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(bad("Name must be 1 to 64 characters"));
    }
    Ok(name.into())
}

async fn state(State(admin): State<Arc<Admin>>) -> Json<Value> {
    let settings = admin.settings.lock().await;
    let accounts: Vec<_> = admin.upstream.account_statuses().into_iter().map(|a| {
        let id = &*a.account;
        json!({"id": id, "name": settings.names.get(id).map(String::as_str).unwrap_or(id), "state": a.state, "quota": a.quota, "poll": a.poll})
    }).collect();
    let mut keys: Vec<_> = settings.keys.iter().map(|(id, key)| {
        json!({"id": id, "name": key.name, "managed": true, "pool_only": key.pool_only})
    }).collect();
    keys.extend(admin.legacy.iter().map(|key| json!({"name": key.name.as_deref().unwrap_or("Configured key"), "managed": false, "pool_only": key.pool_only})));
    let model_catalogs: Vec<_> = admin.upstream.model_details().into_iter().map(|(id, models)| {
        let account = settings.names.get(id.as_ref()).map(String::as_str).unwrap_or(&id);
        json!({"account": account, "models": models})
    }).collect();
    Json(
        json!({"accounts": accounts, "keys": keys, "poll_interval": admin.config.quota_check_interval_secs, "model_catalogs": model_catalogs}),
    )
}

#[derive(Deserialize)]
struct Import {
    name: String,
    auth: Value,
}

fn parse_import(input: Import) -> Result<(String, store::AuthDotJson, String), ApiError> {
    let name = label(&input.name)?;
    let mut auth: store::AuthDotJson =
        serde_json::from_value(input.auth).map_err(|_| bad("Invalid Codex auth.json"))?;
    // Only keep the fields used for subscription authentication.
    auth.openai_api_key = None;
    auth.extra.clear();
    let tokens = auth
        .tokens
        .as_ref()
        .filter(|t| {
            !t.access_token.is_empty() && !t.refresh_token.is_empty() && !t.id_token.is_empty()
        })
        .ok_or_else(|| bad("Use an auth.json from a Codex subscription login"))?;
    let identity = tokens
        .account_id
        .clone()
        .or_else(|| jwt::account_id(&tokens.id_token))
        .filter(|id| !id.trim().is_empty() && header::HeaderValue::from_str(id).is_ok())
        .ok_or_else(|| bad("Auth file is missing a valid Codex account ID"))?;
    Ok((name, auth, identity))
}

async fn import(
    State(admin): State<Arc<Admin>>,
    Json(input): Json<Import>,
) -> Result<StatusCode, ApiError> {
    let (name, auth, identity) = parse_import(input)?;
    let mut settings = admin.settings.lock().await;
    if admin.upstream.contains_identity(&identity).await {
        return Err(error(
            StatusCode::CONFLICT,
            "This Codex account already exists",
        ));
    }
    let id = format!("account-{}", random_hex::<12>().map_err(internal)?);
    let dir = admin.dir.join(&id);
    std::fs::create_dir_all(&admin.dir).map_err(|e| internal(e.into()))?;
    std::fs::create_dir(&dir).map_err(|e| internal(e.into()))?;
    let result = (|| {
        store::save(&dir, &auth)?;
        let manager = AuthManager::load(&admin.config, dir.clone(), admin.http.clone())?;
        let mut updated = settings.clone();
        updated.order = admin
            .upstream
            .account_statuses()
            .iter()
            .map(|a| a.account.to_string())
            .collect();
        updated.order.push(id.clone());
        updated.names.insert(id.clone(), name);
        admin.save(&updated)?;
        Ok((manager, updated))
    })();
    match result {
        Ok((manager, updated)) => {
            *settings = updated;
            admin.upstream.add_account(manager, id);
            Ok(StatusCode::CREATED)
        }
        Err(err) => {
            let _ = std::fs::remove_dir_all(dir);
            Err(internal(err))
        }
    }
}

async fn reorder(
    State(admin): State<Arc<Admin>>,
    Json(order): Json<Vec<String>>,
) -> Result<StatusCode, ApiError> {
    let mut settings = admin.settings.lock().await;
    let accounts = admin.upstream.account_statuses();
    let current: HashSet<_> = accounts.iter().map(|a| &*a.account).collect();
    if order.len() != accounts.len()
        || order.iter().map(String::as_str).collect::<HashSet<_>>() != current
    {
        return Err(error(
            StatusCode::CONFLICT,
            "Account list changed. Reload and try again.",
        ));
    }
    let mut updated = settings.clone();
    updated.order = order;
    admin.save(&updated).map_err(internal)?;
    admin.upstream.set_order(&updated.order);
    *settings = updated;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreateKey {
    name: String,
    #[serde(default)]
    pool_only: bool,
}

async fn create_key(
    State(admin): State<Arc<Admin>>,
    Json(input): Json<CreateKey>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let name = label(&input.name)?;
    let secret = format!("sk-cpx-{}", random_hex::<32>().map_err(internal)?);
    let id = format!("key-{}", random_hex::<12>().map_err(internal)?);
    let mut settings = admin.settings.lock().await;
    let mut updated = settings.clone();
    updated.keys.insert(
        id.clone(),
        ManagedKey {
            name,
            pool_only: input.pool_only,
            digest: format!("{:x}", Sha256::digest(&secret)),
        },
    );
    admin.save(&updated).map_err(internal)?;
    *settings = updated;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "secret": secret})),
    ))
}

async fn revoke_key(
    State(admin): State<Arc<Admin>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let mut settings = admin.settings.lock().await;
    let mut updated = settings.clone();
    if updated.keys.remove(&id).is_none() {
        return Err(error(StatusCode::NOT_FOUND, "Managed API key not found"));
    }
    admin.save(&updated).map_err(internal)?;
    *settings = updated;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use tower::ServiceExt;

    const EMAIL: &str = "admin@example.test";
    const PASSWORD: &str = "fixture-login-password";

    async fn signed_in(app: Router) -> String {
        let req = Request::post("/api/login")
            .header("content-type", "application/json")
            .header("x-codexproxy-admin", "1")
            .body(Body::from(
                json!({"email":EMAIL,"password":PASSWORD}).to_string(),
            ))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        let cookie = res.headers()["set-cookie"].to_str().unwrap();
        assert!(cookie.contains("; HttpOnly; SameSite=Strict; Secure"));
        cookie.split(';').next().unwrap().into()
    }

    async fn call(
        app: Router,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("x-codexproxy-admin", "1");
        if let Some(auth) = auth {
            req = req.header("cookie", auth);
        }
        let res = app
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = res.status();
        (
            status,
            serde_json::from_slice(&to_bytes(res.into_body(), 65536).await.unwrap())
                .unwrap_or_default(),
        )
    }

    #[tokio::test]
    async fn shared_listener_serves_dashboard_and_api_with_separate_auth() {
        use crate::{fallback::FallbackChain, metrics::Metrics, server};

        let dir = std::env::temp_dir().join(format!("codex-admin-test-{}", random_hex::<12>().unwrap()));
        let mut config = Config::default();
        crate::prepare_dashboard_client_auth(&mut config).unwrap();
        assert!(config.client_auth.keys.is_empty());
        config.upstream.data_dir = dir.to_string_lossy().into_owned();
        let http = reqwest::Client::new();
        let upstream = Arc::new(Upstream::new(&config.upstream, http.clone(), vec![]));
        let admin = Admin::load(&config, upstream.clone(), http.clone(), EMAIL, PASSWORD, true)
            .await
            .unwrap();
        let state = server::AppState {
            fallback: Arc::new(FallbackChain::new(http, &config.fallback).unwrap()),
            config: Arc::new(config),
            upstream,
            metrics: Arc::new(Metrics::new().unwrap()),
            embeddings: None,
        };
        let isolated = server::router_with_admin(state.clone(), Some(admin.clone()), false);
        let res = isolated.oneshot(Request::get("/").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let app = server::router_with_admin(state, Some(admin), true);
        for path in ["/", "/app.js", "/style.css", "/v1/models", "/health"] {
            let res = app.clone().oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            assert_eq!(res.headers().contains_key("content-security-policy"), !path.starts_with("/v1/") && path != "/health");
        }
        let token = signed_in(app.clone()).await;
        assert_eq!(call(app.clone(), "GET", "/api/state", None, Value::Null).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(app.clone(), "GET", "/api/state", Some(&token), Value::Null).await.0, StatusCode::OK);
        assert_eq!(call(app.clone(), "POST", "/v1/chat/completions", Some(&token), Value::Null).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(app.clone(), "GET", "/metrics", None, Value::Null).await.0, StatusCode::NOT_FOUND);

        let status = |key: &str| {
            let request = Request::post("/v1/chat/completions")
                .header("authorization", format!("Bearer {key}"))
                .header("content-type", "application/json")
                .body(Body::from("{"))
                .unwrap();
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap().status() }
        };
        assert_eq!(status(crate::config::DEFAULT_CLIENT_KEY).await, StatusCode::UNAUTHORIZED);
        let (created, key) = call(app.clone(), "POST", "/api/keys", Some(&token), json!({"name":"First key"})).await;
        assert_eq!(created, StatusCode::CREATED);
        let secret = key["secret"].as_str().unwrap();
        // A 400 from the invalid JSON shows the request passed authentication.
        assert_eq!(status(secret).await, StatusCode::BAD_REQUEST);
        let path = format!("/api/keys/{}", key["id"].as_str().unwrap());
        assert_eq!(call(app.clone(), "DELETE", &path, Some(&token), Value::Null).await.0, StatusCode::NO_CONTENT);
        assert_eq!(status(secret).await, StatusCode::UNAUTHORIZED);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn model_prices_require_login_and_survive_restart() {
        let dir = std::env::temp_dir().join(format!("codex-prices-{}", random_hex::<12>().unwrap()));
        let mut config = Config::default();
        config.upstream.data_dir = dir.to_string_lossy().into_owned();
        let http = reqwest::Client::new();
        let upstream = Arc::new(Upstream::new(&config.upstream, http.clone(), vec![]));
        let make_app = || async {
            router(Admin::load(&config, upstream.clone(), http.clone(), EMAIL, PASSWORD, true).await.unwrap())
        };
        let app = make_app().await;
        let token = signed_in(app.clone()).await;
        let path = "/api/model-prices";
        let (status, data) = call(app.clone(), "GET", path, Some(&token), Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        let model = data["models"][0]["id"].as_str().unwrap();
        let price = json!({"input":1.25,"cached_input":0.0,"output":null});
        let body = json!({"id":model,"price":price});
        assert_eq!(call(app.clone(), "PUT", path, None, body.clone()).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(app.clone(), "PUT", path, Some(&token), json!({"id":model,"price":{"input":-1}})).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(app, "PUT", path, Some(&token), body).await.0, StatusCode::NO_CONTENT);
        let app = make_app().await;
        let token = signed_in(app.clone()).await;
        let (_, data) = call(app.clone(), "GET", path, Some(&token), Value::Null).await;
        assert_eq!(data["models"][0]["price"], price);
        assert_eq!(call(app.clone(), "PUT", path, Some(&token), json!({"id":model,"price":null})).await.0, StatusCode::NO_CONTENT);
        let (_, data) = call(app, "GET", path, Some(&token), Value::Null).await;
        assert!(data["models"][0]["price"].is_null());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn admin_login_rejects_wrong_password() {
        let config = Config::default();
        let http = reqwest::Client::new();
        let upstream = Arc::new(Upstream::new(&config.upstream, http.clone(), vec![]));
        let admin = Admin::load(&config, upstream, http, EMAIL, PASSWORD, true)
            .await
            .unwrap();
        assert_eq!(
            call(
                router(admin),
                "POST",
                "/api/login",
                None,
                json!({"email":"admin@example.test", "password":"wrong password"})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn accounts_and_key_digests_survive_reloading_admin_state() {
        let dir =
            std::env::temp_dir().join(format!("codex-admin-test-{}", random_hex::<12>().unwrap()));
        let mut config = Config::default();
        config.upstream.data_dir = dir.to_string_lossy().into_owned();
        let http = reqwest::Client::new();
        let upstream = Arc::new(Upstream::new(&config.upstream, http.clone(), vec![]));
        let admin = Admin::load(
            &config,
            upstream.clone(),
            http.clone(),
            EMAIL,
            PASSWORD,
            true,
        )
        .await
        .unwrap();
        let app = router(admin);
        assert_eq!(
            call(app.clone(), "POST", "/api/device-login", None, Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let session = signed_in(app.clone()).await;
        assert_eq!(
            call(app.clone(), "GET", "/api/state", None, Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        for (name, id) in [("One", "account-one"), ("Two", "account-two")] {
            let body = json!({"name":name, "auth":{"tokens":{"id_token":"fixture", "access_token":"fixture", "refresh_token":"fixture", "account_id":id}}});
            assert_eq!(
                call(
                    app.clone(),
                    "POST",
                    "/api/accounts",
                    Some(&session),
                    body.clone()
                )
                .await
                .0,
                StatusCode::CREATED
            );
            assert_eq!(
                call(app.clone(), "POST", "/api/accounts", Some(&session), body)
                    .await
                    .0,
                StatusCode::CONFLICT
            );
        }
        let mut order: Vec<_> = upstream
            .account_statuses()
            .iter()
            .map(|a| a.account.to_string())
            .collect();
        order.reverse();
        assert_eq!(
            call(
                app.clone(),
                "PUT",
                "/api/order",
                Some(&session),
                json!(order)
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        let draft = json!({"base": order, "accounts": [order[0], {"name":"New account","auth":{"tokens":{"id_token":"fixture","access_token":"fixture","refresh_token":"fixture","account_id":"new-account"}}}]});
        assert_eq!(
            call(
                app.clone(),
                "PUT",
                "/api/accounts",
                Some(&session),
                draft.clone()
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(app.clone(), "PUT", "/api/accounts", Some(&session), draft)
                .await
                .0,
            StatusCode::CONFLICT
        );
        let edited: Vec<_> = upstream
            .account_statuses()
            .iter()
            .map(|a| a.account.to_string())
            .collect();
        assert_eq!(edited.len(), 2);
        assert_eq!(edited[0], order[0]);
        assert!(!edited.contains(&order[1]));
        let (status, key) = call(
            app.clone(),
            "POST",
            "/api/keys",
            Some(&session),
            json!({"name":"Integration", "pool_only":true}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let secret = key["secret"].as_str().unwrap();
        assert!(!std::fs::read_to_string(dir.join("proxy-admin.json"))
            .unwrap()
            .contains(secret));
        let accounts = account_pool(&config)
            .unwrap()
            .into_iter()
            .map(|(dir, label)| {
                (
                    AuthManager::load(&config.upstream, dir, http.clone()).unwrap(),
                    label,
                )
            })
            .collect();
        let upstream = Arc::new(Upstream::new(&config.upstream, http.clone(), accounts));
        let admin = Admin::load(&config, upstream.clone(), http, EMAIL, PASSWORD, true)
            .await
            .unwrap();
        assert_eq!(
            upstream
                .account_statuses()
                .iter()
                .map(|a| a.account.to_string())
                .collect::<Vec<_>>(),
            edited
        );
        assert!(admin.key_match(secret).await.unwrap().1);
        let path = format!("/api/keys/{}", key["id"].as_str().unwrap());
        let app = router(admin.clone());
        assert_eq!(
            call(
                app.clone(),
                "GET",
                "/api/state",
                Some(&session),
                Value::Null
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        let session = signed_in(app.clone()).await;
        let req = Request::delete(&path)
            .header("cookie", &session)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                router(admin.clone()),
                "DELETE",
                &path,
                Some(&session),
                Value::Null
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert!(admin.key_match(secret).await.is_none());
        assert_eq!(
            call(
                app.clone(),
                "POST",
                "/api/logout",
                Some(&session),
                Value::Null
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(app, "GET", "/api/state", Some(&session), Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
