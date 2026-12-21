use std::{collections::BTreeSet, sync::Arc};

use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{bad, internal, Admin, ApiError};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Price {
    input: Option<f64>,
    cached_input: Option<f64>,
    output: Option<f64>,
}

/// Keep an actual upstream cost, including zero, ahead of any local estimate.
pub(crate) fn usage_cost(usage: &Value, price: Option<&Price>) -> Option<f64> {
    if let Some(cost) = usage.get("cost").and_then(|v| {
        v.as_f64().or_else(|| v.as_str()?.parse().ok())
    }).filter(|v| v.is_finite() && *v >= 0.0) {
        return Some(cost);
    }
    let price = price?;
    let input = usage.get("input_tokens")?.as_u64()?;
    let output = usage.get("output_tokens")?.as_u64()?;
    let cached = usage.pointer("/input_tokens_details/cached_tokens").filter(|v| !v.is_null()).map_or(Some(0), Value::as_u64)?;
    let uncached = input.checked_sub(cached)?;
    // Missing rates aren't free. Cache writes are included in regular input.
    let part = |tokens: u64, rate: Option<f64>| {
        if tokens == 0 { Some(0.0) } else { Some((tokens as f64 / 1_000_000.0) * rate?) }
    };
    let cost = part(uncached, price.input)? + part(cached, price.cached_input)? + part(output, price.output)?;
    (cost.is_finite() && cost >= 0.0).then_some(cost)
}

#[derive(Deserialize)]
pub(super) struct Update {
    id: String,
    price: Option<Price>,
}

fn current_ids(admin: &Admin) -> impl Iterator<Item = String> + '_ {
    crate::server::model_ids(&admin.upstream, &admin.model_aliases)
        .into_iter()
        .chain(admin.extra_models.iter().cloned())
}

pub(super) async fn list(State(admin): State<Arc<Admin>>) -> Json<Value> {
    let settings = admin.settings.lock().await;
    let ids: BTreeSet<_> = current_ids(&admin)
        .chain(settings.model_prices.keys().cloned())
        .collect();
    let models: Vec<_> = ids.iter().map(|id| {
        json!({"id": id, "price": settings.model_prices.get(id)})
    }).collect();
    Json(json!({"models": models}))
}

pub(super) async fn save(
    State(admin): State<Arc<Admin>>,
    Json(update): Json<Update>,
) -> Result<StatusCode, ApiError> {
    let mut settings = admin.settings.lock().await;
    if !settings.model_prices.contains_key(&update.id) && !current_ids(&admin).any(|id| id == update.id) {
        return Err(bad("Unknown model"));
    }
    let mut next = settings.clone();
    let price = if let Some(price) = update.price {
        let values = [price.input, price.cached_input, price.output];
        if values.iter().flatten().any(|v| !v.is_finite() || *v < 0.0) {
            return Err(bad("Prices must be non-negative numbers"));
        }
        values.iter().any(Option::is_some).then_some(price)
    } else {
        None
    };
    if let Some(price) = price {
        next.model_prices.insert(update.id, price);
    } else {
        next.model_prices.remove(&update.id);
    }
    admin.save(&next).map_err(internal)?;
    *settings = next;
    Ok(StatusCode::NO_CONTENT)
}
