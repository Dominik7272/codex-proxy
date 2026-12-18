//! Device flow adapted from OpenAI Codex (Apache-2.0):
//! https://github.com/openai/codex/blob/main/codex-rs/login/src/device_code_auth.rs
//! The proxy stages credentials in memory instead of writing a CLI profile.
use super::*;
use axum::http::HeaderMap;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

const TTL: Duration = Duration::from_secs(900);
type Owner = [u8; 32];
type Attempt = Arc<Mutex<Progress>>;

pub(super) struct Device {
    http: reqwest::Client,
    issuer: reqwest::Url,
    enabled: bool,
    attempts: std::sync::Mutex<HashMap<String, Ticket>>,
    starts: tokio::sync::Semaphore,
}
struct Ticket {
    owner: Owner,
    expires: Instant,
    attempt: Attempt,
}
struct Progress {
    code: DeviceCode,
    interval: Duration,
    next_poll: Instant,
    state: Outcome,
}
enum Outcome {
    Pending,
    Exchanging,
    Ready(store::AuthDotJson),
    Failed,
}

#[derive(Deserialize)]
struct DeviceCode {
    device_auth_id: String,
    #[serde(alias = "usercode")]
    user_code: String,
    interval: Option<Interval>,
}
#[derive(Copy, Clone, Deserialize)]
#[serde(untagged)]
enum Interval {
    Seconds(u64),
    TextSeconds(StringNumber),
}
#[derive(Copy, Clone)]
struct StringNumber(u64);
impl<'de> Deserialize<'de> for StringNumber {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.trim().parse().map(Self).map_err(serde::de::Error::custom)
    }
}
#[derive(Deserialize)]
struct Approved {
    authorization_code: String,
    code_verifier: String,
}

impl Device {
    pub(super) fn new(config: &UpstreamConfig, secure_ui: bool) -> anyhow::Result<Self> {
        let issuer = reqwest::Url::parse(config.issuer.trim_end_matches('/'))?;
        anyhow::ensure!(
            !issuer.cannot_be_a_base()
                && issuer.username().is_empty()
                && issuer.password().is_none()
                && issuer.query().is_none()
                && issuer.fragment().is_none(),
            "invalid device sign-in issuer URL"
        );
        let loopback = issuer.host_str().is_some_and(|host| {
            host.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        });
        let enabled =
            (secure_ui && issuer.scheme() == "https") || (loopback && issuer.scheme() == "http");
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(12));
        if let Some(proxy) = &config.proxy {
            builder = builder.proxy(reqwest::Proxy::all(proxy)?);
        }
        Ok(Self {
            http: builder.build()?,
            issuer,
            enabled,
            attempts: std::sync::Mutex::default(),
            starts: tokio::sync::Semaphore::new(4),
        })
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.issuer.as_str().trim_end_matches('/'))
    }

    fn lookup(&self, owner: Owner, id: &str) -> Result<Attempt, ApiError> {
        let mut entries = self.attempts.lock().unwrap();
        entries.retain(|_, t| t.expires > Instant::now());
        entries
            .get(id)
            .filter(|t| t.owner == owner)
            .map(|t| t.attempt.clone())
            .ok_or_else(missing)
    }

    pub(super) fn discard(&self, owner: Owner, id: &str) {
        let mut entries = self.attempts.lock().unwrap();
        if entries.get(id).is_some_and(|t| t.owner == owner) {
            entries.remove(id);
        }
    }

    pub(super) fn discard_owner(&self, owner: Owner) {
        self.attempts
            .lock()
            .unwrap()
            .retain(|_, t| t.owner != owner);
    }

    pub(super) async fn credentials(
        &self,
        owner: Owner,
        id: &str,
    ) -> Result<store::AuthDotJson, ApiError> {
        let attempt = self.lookup(owner, id)?;
        let progress = attempt.lock().await;
        self.lookup(owner, id)?;
        match &progress.state {
            Outcome::Ready(auth) => Ok(auth.clone()),
            _ => Err(error(
                StatusCode::CONFLICT,
                "Finish connecting the account before saving",
            )),
        }
    }
}

fn owner(headers: &HeaderMap) -> Result<Owner, ApiError> {
    login::from_cookie(headers)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "Sign in to continue"))
}
fn missing() -> ApiError {
    error(
        StatusCode::NOT_FOUND,
        "This connection expired or was canceled. Start again.",
    )
}
fn provider(message: &str) -> ApiError {
    error(StatusCode::BAD_GATEWAY, message)
}
fn limit() -> ApiError {
    error(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many pending connections. Cancel one and try again.",
    )
}

pub(super) async fn start(
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let owner = owner(&headers)?;
    let device = &admin.device;
    if !device.enabled {
        return Err(error(StatusCode::FORBIDDEN, "ChatGPT sign-in requires the admin UI to be served over HTTPS. File import is still available."));
    }
    let _slot = device.starts.try_acquire().map_err(|_| limit())?;
    let availability = |entries: &mut HashMap<String, Ticket>| {
        entries.retain(|_, t| t.expires > Instant::now());
        if entries.len() >= 32 || entries.values().filter(|t| t.owner == owner).count() >= 8 {
            Err(limit())
        } else {
            Ok(())
        }
    };
    availability(&mut device.attempts.lock().unwrap())?;
    let response = device
        .http
        .post(device.endpoint("/api/accounts/deviceauth/usercode"))
        .json(&json!({"client_id": admin.config.client_id}))
        .send()
        .await
        .map_err(|_| provider("Could not reach OpenAI sign-in"))?;
    if !response.status().is_success() {
        return Err(provider("Could not start device sign-in. Check that device login is enabled for your account or workspace."));
    }
    let code: DeviceCode = response
        .json()
        .await
        .map_err(|_| provider("Invalid device sign-in response"))?;
    if code.user_code.is_empty()
        || code.user_code.len() > 128
        || code.device_auth_id.is_empty()
        || code.device_auth_id.len() > 2048
    {
        return Err(provider("Invalid device sign-in response"));
    }
    let seconds = code
        .interval
        .map_or(5, |i| match i {
            Interval::Seconds(n) | Interval::TextSeconds(StringNumber(n)) => n,
        })
        .max(1);
    let interval = Duration::from_secs(seconds.min(TTL.as_secs()));
    let id = random_hex::<24>().map_err(internal)?;
    let body = json!({"id":id,"url":device.endpoint("/codex/device"),"code":code.user_code,"poll_ms":interval.as_millis()});
    let now = Instant::now();
    let mut entries = device.attempts.lock().unwrap();
    availability(&mut entries)?;
    entries.insert(
        id.clone(),
        Ticket {
            owner,
            expires: now + TTL,
            attempt: Arc::new(Mutex::new(Progress {
                code,
                interval,
                next_poll: now + interval,
                state: Outcome::Pending,
            })),
        },
    );
    let weak = Arc::downgrade(&admin);
    tokio::spawn(async move {
        tokio::time::sleep(TTL).await;
        if let Some(admin) = weak.upgrade() {
            admin.device.discard(owner, &id);
        }
    });
    Ok(Json(body))
}

pub(super) async fn poll(
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let owner = owner(&headers)?;
    let device = &admin.device;
    let attempt = device.lookup(owner, &id)?;
    let Ok(mut progress) = attempt.try_lock() else {
        return Ok(Json(json!({"ready":false,"poll_ms":1000})));
    };
    match progress.state {
        Outcome::Ready(_) => return Ok(Json(json!({"ready":true}))),
        Outcome::Failed | Outcome::Exchanging => {
            return Err(provider("Sign-in could not be completed. Start again."))
        }
        Outcome::Pending => {}
    }
    if Instant::now() >= progress.next_poll {
        let response = device.http.post(device.endpoint("/api/accounts/deviceauth/token"))
            .json(&json!({"device_auth_id":progress.code.device_auth_id,"user_code":progress.code.user_code})).send().await;
        progress.next_poll = Instant::now() + progress.interval;
        let response = response.map_err(|_| provider("Could not check the sign-in. Try again."))?;
        match response.status() {
            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN => {}
            StatusCode::TOO_MANY_REQUESTS => {
                let delay = response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(15);
                progress.next_poll = Instant::now()
                    + progress
                        .interval
                        .max(Duration::from_secs(delay.min(TTL.as_secs())));
            }
            status if status.is_success() => {
                progress.state = Outcome::Exchanging;
                let result = exchange(&admin, response).await;
                device.lookup(owner, &id)?;
                progress.state = Outcome::Failed;
                let auth = result?;
                progress.state = Outcome::Ready(auth);
                return Ok(Json(json!({"ready":true})));
            }
            _ => {
                progress.state = Outcome::Failed;
                return Err(provider(
                    "OpenAI did not complete device sign-in. Start again.",
                ));
            }
        }
    }
    device.lookup(owner, &id)?;
    Ok(Json(
        json!({"ready":false,"poll_ms":progress.next_poll.saturating_duration_since(Instant::now()).as_millis().max(250)}),
    ))
}

async fn exchange(
    admin: &Admin,
    response: reqwest::Response,
) -> Result<store::AuthDotJson, ApiError> {
    let invalid = || provider("Could not complete the OpenAI token exchange. Start again.");
    let approved: Approved = response.json().await.map_err(|_| invalid())?;
    let device = &admin.device;
    let response = device
        .http
        .post(device.endpoint("/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", &admin.config.client_id),
            ("redirect_uri", &device.endpoint("/deviceauth/callback")),
            ("code", &approved.authorization_code),
            ("code_verifier", &approved.code_verifier),
        ])
        .send()
        .await
        .map_err(|_| invalid())?;
    if !response.status().is_success() {
        return Err(invalid());
    }
    let mut tokens: store::Tokens = response.json().await.map_err(|_| invalid())?;
    tokens.account_id =
        jwt::account_id(&tokens.id_token).or_else(|| jwt::account_id(&tokens.access_token));
    if tokens.account_id.is_none() {
        return Err(provider("OpenAI did not return a Codex account ID"));
    }
    Ok(store::AuthDotJson {
        tokens: Some(tokens),
        last_refresh: Some(chrono::Utc::now()),
        ..Default::default()
    })
}

pub(super) async fn cancel(
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    admin.device.discard(owner(&headers)?, &id);
    Ok(StatusCode::NO_CONTENT)
}
