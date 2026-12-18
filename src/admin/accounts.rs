use super::*;

pub(crate) fn account_pool(config: &Config) -> anyhow::Result<Vec<(PathBuf, String)>> {
    let root = config.primary_data_dir();
    let settings: Settings = match std::fs::read(root.join("proxy-admin.json")) {
        Ok(data) => serde_json::from_slice(&data)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Settings::default(),
        Err(err) => return Err(err.into()),
    };
    let mut pool = config.account_pool();
    pool.retain(|(_, label)| !settings.removed_accounts.contains(label));
    for id in settings
        .order
        .iter()
        .filter(|id| settings.managed_accounts.contains(*id))
    {
        anyhow::ensure!(
            id.strip_prefix("account-").is_some_and(
                |suffix| suffix.len() == 24 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
            ),
            "invalid managed account identifier"
        );
        pool.push((root.join(".proxy-accounts").join(id), id.clone()));
    }
    Ok(pool)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Row {
    Existing(String),
    Connected { name: String, connection: String },
    New(Import),
}

#[derive(Deserialize)]
pub(super) struct Edit {
    base: Vec<String>,
    accounts: Vec<Row>,
}

pub(super) async fn save(
    State(admin): State<Arc<Admin>>,
    headers: axum::http::HeaderMap,
    Json(edit): Json<Edit>,
) -> Result<StatusCode, ApiError> {
    let mut settings = admin.settings.lock().await;
    let current: Vec<_> = admin
        .upstream
        .account_statuses()
        .iter()
        .map(|a| a.account.to_string())
        .collect();
    if edit.base != current {
        return Err(error(
            StatusCode::CONFLICT,
            "Accounts changed in another session. Cancel and reopen Edit accounts.",
        ));
    }
    let mut updated = settings.clone();
    updated.order.clear();
    let mut imports = Vec::new();
    let mut identities = HashSet::new();
    let owner = login::from_cookie(&headers)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "Sign in to continue"))?;
    let mut connections = Vec::new();
    for row in edit.accounts {
        let row = match row {
            Row::Connected { name, connection } => {
                let auth = admin.device.credentials(owner, &connection).await?;
                connections.push(connection);
                Row::New(Import {
                    name,
                    auth: serde_json::to_value(auth).map_err(|e| internal(e.into()))?,
                })
            }
            row => row,
        };
        match row {
            Row::Connected { .. } => unreachable!(),
            Row::Existing(id) => {
                if !current.contains(&id) || updated.order.contains(&id) {
                    return Err(bad("Invalid or duplicated account"));
                }
                updated.order.push(id);
            }
            Row::New(input) => {
                let (name, auth, identity) = parse_import(input)?;
                if !identities.insert(identity.clone())
                    || admin.upstream.contains_identity(&identity).await
                {
                    return Err(error(
                        StatusCode::CONFLICT,
                        "This Codex account already exists",
                    ));
                }
                let id = format!("account-{}", random_hex::<12>().map_err(internal)?);
                updated.names.insert(id.clone(), name);
                updated.managed_accounts.insert(id.clone());
                updated.order.push(id.clone());
                imports.push((id, auth));
            }
        }
    }
    for id in current.iter().filter(|id| !updated.order.contains(id)) {
        updated.removed_accounts.insert(id.clone());
        updated.managed_accounts.remove(id);
        updated.names.remove(id);
    }
    let mut staged = Vec::new();
    let result = (|| {
        let mut managers = Vec::new();
        for (id, auth) in imports {
            // Nested credentials are not discovered until the manifest commit succeeds.
            let root = admin.dir.join(".proxy-accounts");
            std::fs::create_dir_all(&root)?;
            let dir = root.join(&id);
            std::fs::create_dir(&dir)?;
            staged.push(dir.clone());
            store::save(&dir, &auth)?;
            managers.push((
                AuthManager::load(&admin.config, dir, admin.http.clone())?,
                id,
            ));
        }
        admin.save(&updated)?;
        Ok(managers)
    })();
    match result {
        Ok(managers) => {
            admin.upstream.replace_order(&updated.order, managers);
            *settings = updated;
            for id in connections {
                admin.device.discard(owner, &id);
            }
            Ok(StatusCode::NO_CONTENT)
        }
        Err(err) => {
            for dir in staged {
                let _ = std::fs::remove_dir_all(dir);
            }
            Err(internal(err))
        }
    }
}
