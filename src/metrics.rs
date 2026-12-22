//! Prometheus metrics, recorded from the same single choke point the access
//! log uses (`observe::CompletionLog::emit`) so instrumentation doesn't get
//! scattered across the four request-completion paths (buffered/streaming ×
//! `/v1/chat/completions`/`/v1/responses`).

use std::sync::Mutex;
use std::io::{BufRead, Write};
use std::path::Path;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
enum Event {
    SeedCounter { name: String, labels: Vec<String>, value: u64 },
    SeedHistogram { labels: Vec<String>, count: u64, sum: f64, buckets: Vec<(f64, u64)> },
    Request { endpoint: String, client: String, account: String, model: String, status: u16, usage: Option<TokenUsage>, duration_secs: f64, #[serde(default)] cost: Option<f64> },
    Failover { client: String, model: String, reason: String, fallback: String },
    Downgrade { client: String, from: String, to: String, served: bool },
    Rejected { client: String, reason: String },
}

use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{
    CounterVec, Encoder, GaugeVec, HistogramOpts, HistogramVec, IntCounterVec, Opts, Registry, TextEncoder,
};

use crate::upstream::{AccountStatus, ACCOUNT_STATES};

/// Token counts for one request. `prompt` includes `cached` (OpenAI's
/// accounting: cached input is a subset of input, billed at a discount);
/// `cache_write` is input a provider wrote to its prompt cache — OpenRouter
/// bills it at a premium for GPT-5.6 and later, so a prompt that is written
/// every turn and never read back costs MORE than no caching at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TokenUsage {
    pub prompt: i64,
    pub completion: i64,
    pub cached: i64,
    pub cache_write: i64,
}

impl TokenUsage {
    pub fn new(prompt: i64, completion: i64) -> Self {
        Self {
            prompt,
            completion,
            ..Self::default()
        }
    }
}

/// One completed request, as `Metrics::record` needs it — bundled into a
/// struct rather than passed as separate arguments (clippy's
/// `too_many_arguments`), and it mirrors what `CompletionLog::emit` already
/// logs, so the two stay easy to compare at a glance.
pub struct RequestOutcome<'a> {
    pub endpoint: &'a str,
    pub client: &'a str,
    pub account: &'a str,
    pub model: &'a str,
    pub status: u16,
    pub usage: Option<TokenUsage>,
    pub duration_secs: f64,
    pub cost: Option<f64>,
}

pub struct Metrics {
    registry: Registry,
    requests_total: IntCounterVec,
    tokens_total: IntCounterVec,
    cost_usd_total: CounterVec,
    request_duration_seconds: HistogramVec,
    failovers_total: IntCounterVec,
    model_downgrades_total: IntCounterVec,
    rejected_requests_total: IntCounterVec,
    journal: Option<Mutex<std::fs::File>>,
    histogram_seed: Mutex<Vec<(Vec<String>, u64, f64, Vec<(f64, u64)>)>>,
}

impl Metrics {
    pub fn new() -> anyhow::Result<Self> {
        let registry = Registry::new();

        let requests_total = IntCounterVec::new(
            Opts::new(
                "codexproxy_requests_total",
                "Total requests handled, by outcome",
            ),
            &["endpoint", "client", "account", "model", "status"],
        )?;
        registry.register(Box::new(requests_total.clone()))?;

        let tokens_total = IntCounterVec::new(
            Opts::new(
                "codexproxy_tokens_total",
                "Total upstream tokens spent, by client key; kind is prompt|completion|cached|cache_write (cached is a subset of prompt)",
            ),
            &["client", "account", "model", "kind"],
        )?;
        registry.register(Box::new(tokens_total.clone()))?;

        let cost_usd_total = CounterVec::new(
            Opts::new(
                "codexproxy_cost_usd_total",
                "Estimated upstream cost in USD from the prices configured for each model, or the provider's reported cost",
            ),
            &["client", "account", "model"],
        )?;
        registry.register(Box::new(cost_usd_total.clone()))?;

        // LLM requests are frequently long-lived streams (many seconds to a
        // few minutes), not the sub-second REST calls Prometheus client
        // libraries' default histogram buckets are tuned for.
        let request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "codexproxy_request_duration_seconds",
                "Request duration in seconds, start to completion (or client disconnect)",
            )
            .buckets(vec![
                0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0,
            ]),
            &["endpoint", "client", "account", "model"],
        )?;
        registry.register(Box::new(request_duration_seconds.clone()))?;

        // The cost-alerting counters. `codexproxy_requests_total` only says
        // which account served a request; these say WHY the pool didn't —
        // quota vs throttle vs a model the pool refuses — which is what an
        // alert has to tell apart (a quota hit waits for a reset, a refused
        // model is a client to fix). Every label is a closed set: `model`
        // is clamped by the caller, `reason` is `FailureReason::as_str`.
        let failovers_total = IntCounterVec::new(
            Opts::new(
                "codexproxy_failovers_total",
                "Requests the subscription pool could not serve that a paid fallback provider served instead",
            ),
            &["client", "model", "reason", "fallback"],
        )?;
        registry.register(Box::new(failovers_total.clone()))?;

        let model_downgrades_total = IntCounterVec::new(
            Opts::new(
                "codexproxy_model_downgrades_total",
                "Pool retries with a lower model after the requested one was throttled, by outcome (served|failed)",
            ),
            &["client", "from", "to", "outcome"],
        )?;
        registry.register(Box::new(model_downgrades_total.clone()))?;

        let rejected_requests_total = IntCounterVec::new(
            Opts::new(
                "codexproxy_rejected_requests_total",
                "Requests refused instead of forwarded to a paid fallback: unknown_model (proxy-side) or pool_bad_request (the pool's own 4xx, relayed)",
            ),
            &["client", "reason"],
        )?;
        registry.register(Box::new(rejected_requests_total.clone()))?;

        Ok(Self {
            registry,
            requests_total,
            tokens_total,
            cost_usd_total,
            request_duration_seconds,
            failovers_total,
            model_downgrades_total,
            rejected_requests_total,
            journal: None,
            histogram_seed: Mutex::new(Vec::new()),
        })
    }

    pub fn persistent(path: &Path) -> anyhow::Result<Self> {
        let mut metrics = Self::new()?;
        if path.exists() {
            let mut reader = std::io::BufReader::new(std::fs::File::open(path)?);
            let mut offset = 0u64;
            let mut index = 0;
            loop {
                let mut line = Vec::new();
                let len = reader.read_until(b'\n', &mut line)?;
                if len == 0 { break; }
                if line.last() != Some(&b'\n') {
                    std::fs::OpenOptions::new().write(true).open(path)?.set_len(offset)?;
                    tracing::warn!("discarded incomplete final metrics journal entry");
                    break;
                }
                index += 1;
                let event: Event = serde_json::from_slice(&line).map_err(|e| anyhow::anyhow!("invalid metrics journal line {}: {}", index, e))?;
                metrics.apply(event);
                offset += len as u64;
            }
        }
        let file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        metrics.journal = Some(Mutex::new(file));
        Ok(metrics)
    }

    fn persist(&self, event: &Event) {
        if let Some(journal) = &self.journal {
            let result = (|| -> anyhow::Result<()> {
                let mut file = journal.lock().unwrap();
                let mut line = serde_json::to_vec(event)?;
                line.push(b'\n');
                file.write_all(&line)?;
                file.sync_data()?;
                Ok(())
            })();
            if let Err(e) = result { tracing::error!(error = %e, "failed to persist metrics event"); }
        }
    }

    fn apply(&self, event: Event) {
        match event {
            Event::SeedCounter { name, labels, value } => {
                let vec = match name.as_str() {
                    "codexproxy_requests_total" => &self.requests_total,
                    "codexproxy_tokens_total" => &self.tokens_total,
                    "codexproxy_failovers_total" => &self.failovers_total,
                    "codexproxy_model_downgrades_total" => &self.model_downgrades_total,
                    "codexproxy_rejected_requests_total" => &self.rejected_requests_total,
                    _ => { tracing::warn!(%name, "unknown seed counter"); return; }
                };
                let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
                vec.with_label_values(&refs).inc_by(value);
            }
            Event::SeedHistogram { labels, count, sum, buckets } => self.histogram_seed.lock().unwrap().push((labels, count, sum, buckets)),
            Event::Request { endpoint, client, account, model, status, usage, duration_secs, cost } => self.record(RequestOutcome { endpoint: &endpoint, client: &client, account: &account, model: &model, status, usage, duration_secs, cost }),
            Event::Failover { client, model, reason, fallback } => self.record_failover(&client, &model, &reason, &fallback),
            Event::Downgrade { client, from, to, served } => self.record_downgrade(&client, &from, &to, served),
            Event::Rejected { client, reason } => self.record_rejected(&client, &reason),
        }
    }

    /// Record one completed request. Called once from
    /// `CompletionLog::emit`, mirroring exactly what that call already logs.
    pub fn record(&self, outcome: RequestOutcome) {
        self.persist(&Event::Request { endpoint: outcome.endpoint.into(), client: outcome.client.into(), account: outcome.account.into(), model: outcome.model.into(), status: outcome.status, usage: outcome.usage, duration_secs: outcome.duration_secs, cost: outcome.cost });
        let status = outcome.status.to_string();
        self.requests_total
            .with_label_values(&[
                outcome.endpoint,
                outcome.client,
                outcome.account,
                outcome.model,
                &status,
            ])
            .inc();
        self.request_duration_seconds
            .with_label_values(&[
                outcome.endpoint,
                outcome.client,
                outcome.account,
                outcome.model,
            ])
            .observe(outcome.duration_secs);
        if let Some(cost) = outcome.cost.filter(|cost| *cost > 0.0) {
            self.cost_usd_total
                .with_label_values(&[outcome.client, outcome.account, outcome.model])
                .inc_by(cost);
        }
        if let Some(usage) = outcome.usage {
            self.tokens_total
                .with_label_values(&[outcome.client, outcome.account, outcome.model, "prompt"])
                .inc_by(usage.prompt.max(0) as u64);
            self.tokens_total
                .with_label_values(&[outcome.client, outcome.account, outcome.model, "completion"])
                .inc_by(usage.completion.max(0) as u64);
            // Only when reported: most responses carry no cache write, and a
            // zero sample would still mint a series per client/account/model.
            for (kind, count) in [("cached", usage.cached), ("cache_write", usage.cache_write)] {
                if count > 0 {
                    self.tokens_total
                        .with_label_values(&[outcome.client, outcome.account, outcome.model, kind])
                        .inc_by(count as u64);
                }
            }
        }
    }

    /// One pool -> paid-fallback switch. Called next to `log_failover`.
    pub fn record_failover(&self, client: &str, model: &str, reason: &str, fallback: &str) {
        self.persist(&Event::Failover { client: client.into(), model: model.into(), reason: reason.into(), fallback: fallback.into() });
        self.failovers_total
            .with_label_values(&[client, model, reason, fallback])
            .inc();
    }

    /// One in-pool model downgrade attempt; `served` = the lower model
    /// answered, so no paid fallback was needed for this request.
    pub fn record_downgrade(&self, client: &str, from: &str, to: &str, served: bool) {
        self.persist(&Event::Downgrade { client: client.into(), from: from.into(), to: to.into(), served });
        let outcome = if served { "served" } else { "failed" };
        self.model_downgrades_total
            .with_label_values(&[client, from, to, outcome])
            .inc();
    }

    /// One request refused rather than paid for; `reason` is
    /// `unknown_model` or `pool_bad_request`.
    pub fn record_rejected(&self, client: &str, reason: &str) {
        self.persist(&Event::Rejected { client: client.into(), reason: reason.into() });
        self.rejected_requests_total
            .with_label_values(&[client, reason])
            .inc();
    }

    /// Export the account pool's live state and quota (`codexproxy_account_*`),
    /// read from `source` on every scrape. Called once from `main`, after
    /// the pool exists.
    pub fn register_pool(
        &self,
        source: impl Fn() -> Vec<AccountStatus> + Send + Sync + 'static,
    ) -> anyhow::Result<()> {
        self.registry
            .register(Box::new(PoolCollector::new(Box::new(source))?))?;
        Ok(())
    }

    /// Prometheus text-exposition encoding of the current metric values, for
    /// the `/metrics` handler: `(Content-Type, body)`.
    pub fn encode(&self) -> (String, Vec<u8>) {
        let encoder = TextEncoder::new();
        let mut metric_families = self.registry.gather();
        let seeds = self.histogram_seed.lock().unwrap();
        if !seeds.is_empty() {
            let name = "codexproxy_request_duration_seconds";
            if !metric_families.iter().any(|f| f.get_name() == name) {
                let mut f = MetricFamily::default();
                f.set_name(name.into());
                f.set_help("Request duration in seconds, start to completion (or client disconnect)".into());
                f.set_field_type(prometheus::proto::MetricType::HISTOGRAM);
                metric_families.push(f);
            }
            let family = metric_families.iter_mut().find(|f| f.get_name() == name).unwrap();
            for (labels, count, sum, buckets) in seeds.iter() {
                let names = ["endpoint", "client", "account", "model"];
                if labels.len() != names.len() { continue; }
                let found = family.get_metric().iter().position(|m| names.iter().zip(labels).all(|(n,v)| m.get_label().iter().any(|l| l.get_name() == *n && l.get_value() == v)));
                let mut m = found.map(|i| family.get_metric()[i].clone()).unwrap_or_default();
                if found.is_none() {
                    let mut pairs: Vec<_> = names.iter().zip(labels).map(|(n,v)| { let mut p = prometheus::proto::LabelPair::default(); p.set_name((*n).into()); p.set_value(v.clone()); p }).collect();
                    pairs.sort_by(|a,b| a.get_name().cmp(b.get_name()));
                    m.set_label(pairs);
                }
                let h = m.get_histogram();
                let mut combined = h.clone();
                combined.set_sample_count(h.get_sample_count() + count);
                combined.set_sample_sum(h.get_sample_sum() + sum);
                let mut result = Vec::new();
                for (bound, amount) in buckets {
                    let old = h.get_bucket().iter().find(|b| b.get_upper_bound() == *bound).map(|b| b.get_cumulative_count()).unwrap_or(0);
                    let mut b = prometheus::proto::Bucket::default();
                    b.set_upper_bound(*bound);
                    b.set_cumulative_count(old + amount);
                    result.push(b);
                }
                combined.set_bucket(result);
                m.set_histogram(combined);
                if let Some(i) = found { family.mut_metric()[i] = m; } else { family.mut_metric().push(m); }
            }
        }
        let mut buffer = Vec::new();
        encoder
            .encode(&metric_families, &mut buffer)
            .expect("encoding an in-process Prometheus registry cannot fail");
        (encoder.format_type().to_string(), buffer)
    }
}

/// Pool-account gauges, computed at scrape time rather than set as things
/// happen: an account's state changes without any event (a cooldown just
/// lapses), and a window or account that stops being reported must drop
/// out instead of freezing at its last value — so every scrape starts from
/// empty gauges and refills them from the pool.
struct PoolCollector {
    source: Box<dyn Fn() -> Vec<AccountStatus> + Send + Sync>,
    state: GaugeVec,
    used_percent: GaugeVec,
    reset_at: GaugeVec,
    credits_balance: GaugeVec,
    observed_at: GaugeVec,
    info: GaugeVec,
    poll_at: GaugeVec,
    poll_ok: GaugeVec,
    pool_accounts: GaugeVec,
    /// Serializes scrapes: each one resets then refills the shared gauges.
    scrape: Mutex<()>,
}

impl PoolCollector {
    fn new(source: Box<dyn Fn() -> Vec<AccountStatus> + Send + Sync>) -> anyhow::Result<Self> {
        let gauge =
            |name: &str, help: &str, labels: &[&str]| GaugeVec::new(Opts::new(name, help), labels);
        Ok(Self {
            source,
            state: gauge(
                "codexproxy_account_state",
                "1 for the state each pool account is in right now (ready|cooling|quota_held), 0 for the others",
                &["account", "state"],
            )?,
            used_percent: gauge(
                "codexproxy_account_quota_used_percent",
                "Share of the account's subscription quota window used, as upstream last reported it; window is the window length (5h, 7d)",
                &["account", "window"],
            )?,
            reset_at: gauge(
                "codexproxy_account_quota_reset_timestamp_seconds",
                "Unix time the account's quota window resets",
                &["account", "window"],
            )?,
            credits_balance: gauge(
                "codexproxy_account_credits_balance",
                "The account's ChatGPT credits balance",
                &["account"],
            )?,
            observed_at: gauge(
                "codexproxy_account_quota_observed_timestamp_seconds",
                "Unix time of the account's last quota report (a /responses answer or a usage poll)",
                &["account"],
            )?,
            info: gauge(
                "codexproxy_account_info",
                "Always 1; carries the account's ChatGPT plan",
                &["account", "plan_type"],
            )?,
            poll_at: gauge("codexproxy_account_quota_poll_timestamp_seconds", "Unix time of most recent usage poll attempt", &["account"])?,
            poll_ok: gauge("codexproxy_account_quota_poll_success", "1 if the most recent usage poll succeeded", &["account"])?,
            pool_accounts: gauge("codexproxy_pool_accounts", "Number of Codex pool accounts in each routing state", &["state"])?,
            scrape: Mutex::new(()),
        })
    }

    fn gauges(&self) -> [&GaugeVec; 9] {
        [
            &self.state,
            &self.used_percent,
            &self.reset_at,
            &self.credits_balance,
            &self.observed_at,
            &self.info,
            &self.poll_at,
            &self.poll_ok,
            &self.pool_accounts,
        ]
    }
}

impl Collector for PoolCollector {
    fn desc(&self) -> Vec<&Desc> {
        self.gauges().into_iter().flat_map(|g| g.desc()).collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let _scrape = self.scrape.lock().unwrap();
        for g in self.gauges() {
            g.reset();
        }
        for state in ACCOUNT_STATES {
            self.pool_accounts.with_label_values(&[state]).set(0.0);
        }
        for status in (self.source)() {
            let account = &*status.account;
            self.pool_accounts.with_label_values(&[status.state]).inc();
            if let Some((at, ok)) = status.poll {
                self.poll_at.with_label_values(&[account]).set(at as f64);
                self.poll_ok.with_label_values(&[account]).set(if ok { 1.0 } else { 0.0 });
            }
            for state in ACCOUNT_STATES {
                let on = if *state == status.state { 1.0 } else { 0.0 };
                self.state.with_label_values(&[account, state]).set(on);
            }
            let Some(quota) = status.quota else {
                continue;
            };
            for window in &quota.windows {
                let labels = [account, window.label.as_str()];
                self.used_percent
                    .with_label_values(&labels)
                    .set(window.used_percent);
                if let Some(at) = window.reset_at {
                    self.reset_at.with_label_values(&labels).set(at as f64);
                }
            }
            if let Some(balance) = quota.credits_balance {
                self.credits_balance
                    .with_label_values(&[account])
                    .set(balance);
            }
            self.observed_at
                .with_label_values(&[account])
                .set(quota.observed_at as f64);
            let plan = quota.plan_type.as_deref().unwrap_or("unknown");
            self.info.with_label_values(&[account, plan]).set(1.0);
        }
        self.gauges()
            .into_iter()
            .flat_map(|g| g.collect())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn family(m: &Metrics, name: &str) -> prometheus::proto::MetricFamily {
        m.registry
            .gather()
            .into_iter()
            .find(|f| f.get_name() == name)
            .unwrap_or_else(|| panic!("metric family {name} not registered"))
    }

    #[test]
    fn seeded_histogram_and_new_observations_are_combined() {
        let path = std::env::temp_dir().join(format!("codex-hist-seed-{}", std::process::id()));
        let bounds = [0.1,0.5,1.0,2.5,5.0,10.0,30.0,60.0,120.0,300.0];
        let event = Event::SeedHistogram { labels: vec!["/v1/responses".into(),"alice".into(),"data".into(),"model".into()], count: 2, sum: 3.0, buckets: bounds.iter().map(|v|(*v, if *v >= 2.5 {2} else {0})).collect() };
        std::fs::write(&path, format!("{}\n", serde_json::to_string(&event).unwrap())).unwrap();
        let m = Metrics::persistent(&path).unwrap();
        m.record(RequestOutcome { endpoint: "/v1/responses", client: "alice", account: "data", model: "model", status: 200, usage: None, duration_secs: 1.0, cost: None });
        let text = String::from_utf8(m.encode().1).unwrap();
        assert!(text.contains("} 4\n"), "sum missing: {text}");
        assert!(text.contains("} 3\n"), "count missing: {text}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn seeded_counter_is_restored_before_new_requests() {
        let path = std::env::temp_dir().join(format!("codex-metrics-seed-{}", std::process::id()));
        let event = Event::SeedCounter { name: "codexproxy_tokens_total".into(), labels: vec!["alice".into(),"data".into(),"model".into(),"prompt".into()], value: 123 };
        std::fs::write(&path, format!("{}\n", serde_json::to_string(&event).unwrap())).unwrap();
        let text = String::from_utf8(Metrics::persistent(&path).unwrap().encode().1).unwrap();
        assert!(text.contains(r#"codexproxy_tokens_total{account="data",client="alice",kind="prompt",model="model"} 123"#), "{text}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn ignores_incomplete_final_journal_entry_after_crash() {
        let path = std::env::temp_dir().join(format!("codex-metrics-partial-{}", std::process::id()));
        std::fs::write(&path, b"{\"type\":\"Request\"").unwrap();
        assert!(Metrics::persistent(&path).is_ok());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn completed_request_survives_reopening_metrics() {
        let path = std::env::temp_dir().join(format!("codex-metrics-test-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let m = Metrics::persistent(&path).unwrap();
        m.record(RequestOutcome { endpoint: "/v1/responses", client: "alice", account: "data", model: "test", status: 200, usage: Some(TokenUsage::new(123, 45)), duration_secs: 2.5, cost: None });
        let before = m.encode().1;
        drop(m);
        let restored = Metrics::persistent(&path).unwrap();
        assert_eq!(before, restored.encode().1);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn record_increments_requests_and_tokens_with_expected_labels() {
        let metrics = Metrics::new().unwrap();
        metrics.record(RequestOutcome {
            endpoint: "/v1/chat/completions",
            client: "alice",
            account: "primary",
            model: "gpt-5.5",
            status: 200,
            usage: Some(TokenUsage::new(10, 20)),
            duration_secs: 1.5,
            cost: None,
        });

        let requests = metrics.registry.gather();
        let requests_family = requests
            .iter()
            .find(|f| f.get_name() == "codexproxy_requests_total")
            .unwrap();
        let metric = &requests_family.get_metric()[0];
        assert_eq!(metric.get_counter().get_value(), 1.0);
        let labels: std::collections::HashMap<_, _> = metric
            .get_label()
            .iter()
            .map(|l| (l.get_name(), l.get_value()))
            .collect();
        assert_eq!(labels["endpoint"], "/v1/chat/completions");
        assert_eq!(labels["client"], "alice");
        assert_eq!(labels["account"], "primary");
        assert_eq!(labels["model"], "gpt-5.5");
        assert_eq!(labels["status"], "200");

        let tokens_family = family(&metrics, "codexproxy_tokens_total");
        let mut by_kind = std::collections::HashMap::new();
        for m in tokens_family.get_metric() {
            let kind = m
                .get_label()
                .iter()
                .find(|l| l.get_name() == "kind")
                .unwrap()
                .get_value()
                .to_string();
            by_kind.insert(kind, m.get_counter().get_value());
        }
        assert_eq!(by_kind["prompt"], 10.0);
        assert_eq!(by_kind["completion"], 20.0);
    }

    #[test]
    fn record_without_usage_does_not_touch_tokens_total() {
        let metrics = Metrics::new().unwrap();
        metrics.record(RequestOutcome {
            endpoint: "/v1/responses",
            client: "bob",
            account: "-",
            model: "-",
            status: 429,
            usage: None,
            duration_secs: 0.05,
            cost: None,
        });

        // No sample was ever recorded for this metric, so a never-observed
        // `IntCounterVec` doesn't appear in `gather()` at all (not present
        // with zero series — genuinely absent).
        let has_tokens_family = metrics
            .registry
            .gather()
            .into_iter()
            .any(|f| f.get_name() == "codexproxy_tokens_total");
        assert!(!has_tokens_family);
    }

    #[test]
    fn pool_gauges_follow_the_pool_at_scrape_time() {
        use crate::upstream::{QuotaSnapshot, QuotaWindow};
        use std::sync::Arc;

        let metrics = Metrics::new().unwrap();
        // (account, state, has a quota report)
        type Entry = (&'static str, &'static str, bool);
        let pool: Arc<Mutex<Vec<Entry>>> = Arc::new(Mutex::new(vec![
            ("data", "ready", true),
            ("spare", "quota_held", false),
        ]));
        let source = pool.clone();
        metrics
            .register_pool(move || {
                source
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|&(account, state, has_quota)| AccountStatus {
                        poll: None,
                        account: account.into(),
                        state,
                        quota: has_quota.then(|| QuotaSnapshot {
                            windows: vec![QuotaWindow {
                                label: "7d".into(),
                                used_percent: 17.0,
                                reset_at: Some(1_790_706_958),
                            }],
                            plan_type: Some("pro".into()),
                            credits_balance: Some(0.0),
                            observed_at: 1_000,
                        }),
                    })
                    .collect()
            })
            .unwrap();

        let text = String::from_utf8(metrics.encode().1).unwrap();
        for line in [
            r#"codexproxy_account_state{account="data",state="ready"} 1"#,
            r#"codexproxy_account_state{account="data",state="quota_held"} 0"#,
            r#"codexproxy_account_state{account="spare",state="quota_held"} 1"#,
            r#"codexproxy_account_quota_used_percent{account="data",window="7d"} 17"#,
            r#"codexproxy_account_quota_reset_timestamp_seconds{account="data",window="7d"} 1790706958"#,
            r#"codexproxy_account_credits_balance{account="data"} 0"#,
            r#"codexproxy_account_quota_observed_timestamp_seconds{account="data"} 1000"#,
            r#"codexproxy_account_info{account="data",plan_type="pro"} 1"#,
        ] {
            assert!(text.contains(line), "missing `{line}` in:\n{text}");
        }
        assert!(
            !text.contains(r#"used_percent{account="spare""#),
            "an account with no report exports no quota"
        );

        // An account that leaves the pool drops out instead of freezing.
        pool.lock()
            .unwrap()
            .retain(|(account, ..)| *account == "spare");
        let text = String::from_utf8(metrics.encode().1).unwrap();
        assert!(!text.contains(r#"account="data""#), "{text}");
    }

    #[test]
    fn encode_produces_prometheus_text_exposition_format() {
        let metrics = Metrics::new().unwrap();
        metrics.record(RequestOutcome {
            endpoint: "/v1/chat/completions",
            client: "alice",
            account: "primary",
            model: "gpt-5.5",
            status: 200,
            usage: Some(TokenUsage::new(1, 2)),
            duration_secs: 0.1,
            cost: None,
        });

        let (content_type, body) = metrics.encode();
        assert!(content_type.starts_with("text/plain"));
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("# HELP codexproxy_requests_total"));
        assert!(text.contains("# TYPE codexproxy_requests_total counter"));
        assert!(text.contains("codexproxy_tokens_total"));
        assert!(text.contains("codexproxy_request_duration_seconds"));
    }
}
