use std::{
    collections::{HashMap, VecDeque},
    num::NonZeroU32,
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use ring::{digest, pbkdf2};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::Semaphore;

use super::{error, random_bytes, random_hex, Admin, ApiError};

const COOKIE: &str = "codexproxy_admin_session";
const LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);
const ATTEMPT_WINDOW: Duration = Duration::from_secs(30);
const ITERATIONS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
const REQUEST_HEADER: &str = "x-codexproxy-admin";

pub(super) struct Login {
    email: String,
    salt: [u8; 32],
    verifier: [u8; 32],
    secure: bool,
    sessions: Mutex<HashMap<[u8; 32], Instant>>,
    attempts: Mutex<VecDeque<Instant>>,
    verifier_slots: Arc<Semaphore>,
}

fn session_digest(token: &str) -> [u8; 32] {
    digest::digest(&digest::SHA256, token.as_bytes())
        .as_ref()
        .try_into()
        .unwrap()
}

impl Login {
    pub(super) fn new(email: &str, password: &str, secure: bool) -> anyhow::Result<Self> {
        let email = email.trim().to_ascii_lowercase();
        anyhow::ensure!(
            email.len() <= 254
                && !email.chars().any(|c| c.is_whitespace() || c.is_control())
                && email
                    .split_once('@')
                    .is_some_and(|(local, domain)| !local.is_empty()
                        && !domain.is_empty()
                        && !domain.contains('@')),
            "invalid admin email"
        );
        anyhow::ensure!(
            password.chars().count() >= 12 && password.len() <= 1024,
            "admin password must be at least 12 characters and at most 1024 bytes"
        );
        let salt = random_bytes()?;
        let mut verifier = [0; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ITERATIONS,
            &salt,
            password.as_bytes(),
            &mut verifier,
        );
        Ok(Self {
            email,
            salt,
            verifier,
            secure,
            sessions: Mutex::default(),
            attempts: Mutex::default(),
            verifier_slots: Arc::new(Semaphore::new(2)),
        })
    }

    fn cookie(&self, value: &str, max_age: u64) -> String {
        format!(
            "{COOKIE}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict{}",
            if self.secure { "; Secure" } else { "" }
        )
    }

    fn rate_limit(&self) -> Result<(), ApiError> {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().unwrap();
        while attempts
            .front()
            .is_some_and(|at| now.duration_since(*at) >= ATTEMPT_WINDOW)
        {
            attempts.pop_front();
        }
        if attempts.len() >= 5 {
            return Err(throttled());
        }
        attempts.push_back(now);
        Ok(())
    }
}

fn throttled() -> ApiError {
    error(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many sign-in attempts. Try again in 30 seconds.",
    )
}
fn unauthorized() -> ApiError {
    error(StatusCode::UNAUTHORIZED, "Sign in to continue")
}
pub(super) fn from_cookie(headers: &HeaderMap) -> Option<[u8; 32]> {
    let mut matching = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().strip_prefix("codexproxy_admin_session="));
    let token = matching.next()?;
    if matching.next().is_some()
        || token.len() != 64
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(session_digest(token))
}

fn csrf_ok(headers: &HeaderMap) -> bool {
    headers.get(REQUEST_HEADER).is_some_and(|v| v == "1")
        && headers
            .get("sec-fetch-site")
            .is_none_or(|v| v == "same-origin" || v == "none")
}
fn csrf_denied() -> ApiError {
    error(StatusCode::FORBIDDEN, "Request must come from the admin UI")
}

#[derive(Deserialize)]
pub(super) struct Credentials {
    email: String,
    password: String,
}

pub(super) async fn sign_in(
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Json(input): Json<Credentials>,
) -> Result<impl IntoResponse, ApiError> {
    if !csrf_ok(&headers) {
        return Err(csrf_denied());
    }
    let login = &admin.login;
    let slot = login
        .verifier_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| throttled())?;
    login.rate_limit()?;
    let email_ok = login.email.eq_ignore_ascii_case(input.email.trim());
    let (salt, verifier) = (login.salt, login.verifier);
    // Always check the password, even if the email does not match.
    let password_ok = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        input.password.len() <= 1024
            && pbkdf2::verify(
                pbkdf2::PBKDF2_HMAC_SHA256,
                ITERATIONS,
                &salt,
                input.password.as_bytes(),
                &verifier,
            )
            .is_ok()
    })
    .await
    .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Could not sign in"))?;
    if !(email_ok && password_ok) {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "Incorrect email or password",
        ));
    }
    let token = random_hex::<32>().map_err(super::internal)?;
    let now = Instant::now();
    let mut sessions = login.sessions.lock().unwrap();
    sessions.retain(|_, expiry| *expiry > now);
    if let Some(old) = from_cookie(&headers) {
        sessions.remove(&old);
    }
    if sessions.len() >= 64 {
        if let Some(old) = sessions
            .iter()
            .min_by_key(|(_, expiry)| *expiry)
            .map(|(key, _)| *key)
        {
            sessions.remove(&old);
        }
    }
    sessions.insert(session_digest(&token), now + LIFETIME);
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, login.cookie(&token, LIFETIME.as_secs()))],
    ))
}

pub(super) async fn sign_out(
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    if !csrf_ok(&headers) {
        return Err(csrf_denied());
    }
    if let Some(id) = from_cookie(&headers) {
        admin.login.sessions.lock().unwrap().remove(&id);
        admin.device.discard_owner(id);
    }
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, admin.login.cookie("", 0))],
    ))
}

pub(super) async fn authenticate(
    State(admin): State<Arc<Admin>>,
    req: Request,
    next: Next,
) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD && !csrf_ok(req.headers()) {
        return csrf_denied().into_response();
    }
    let valid = from_cookie(req.headers()).is_some_and(|id| {
        let mut sessions = admin.login.sessions.lock().unwrap();
        let now = Instant::now();
        sessions.retain(|_, expiry| *expiry > now);
        sessions.contains_key(&id)
    });
    if !valid {
        return unauthorized().into_response();
    }
    next.run(req).await
}
