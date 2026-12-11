use super::{authenticate, require, validate_origin, ApiError, ApiResult, AppState};
use crate::db::proxies::{
    DeleteProxyListOutcome, ProxyCatalog, ProxyCheckConfig, SaveProxyListError, StoredProxyList,
    MAX_PROXY_LISTS,
};
use crate::domain::Role;
use crate::net::socks::SocksProtocol;
use crate::proxies::{self, StartCheckError};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadProxyListBody {
    filename: Option<String>,
    contents: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RunProxyCheckBody {
    list_id: Option<String>,
    target_host: Option<String>,
    target_port: Option<u16>,
    timeout_seconds: Option<u64>,
    negative_check_enabled: Option<bool>,
    closed_target_host: Option<String>,
    closed_target_port: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelProxyCheckBody {
    check_id: Option<String>,
}

fn list_summary(list: &StoredProxyList) -> Value {
    let preview: Vec<_> = list.entries.iter().take(25).collect();
    json!({
        "id": list.id,
        "filename": list.filename,
        "uploaded_by": list.uploaded_by,
        "uploaded_at": list.uploaded_at,
        "total_lines": list.total_lines,
        "valid_count": list.valid_count,
        "invalid_count": list.invalid_count,
        "preview": preview,
        "invalid_entries": list.invalid_entries,
    })
}

pub async fn status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<([(header::HeaderName, &'static str); 1], Json<Value>)> {
    let session = authenticate(&state, &headers)?;
    require(&session, Role::Admin)?;
    state
        .proxy_checker
        .recover_orphaned_checks(&state.db)
        .await
        .map_err(ApiError::internal)?;
    let list = state.db.get_proxy_list().map_err(ApiError::internal)?;
    let check = match &list {
        Some(list) => state
            .db
            .latest_proxy_check_for_list(&list.id)
            .map_err(ApiError::internal)?,
        None => None,
    };
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "list": list.as_ref().map(list_summary),
            "defaults": ProxyCheckConfig::default(),
            "check": check,
        })),
    ))
}

pub async fn availability(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<([(header::HeaderName, &'static str); 1], Json<Value>)> {
    let session = authenticate(&state, &headers)?;
    require(&session, Role::Viewer)?;
    let combined = state
        .db
        .combined_proxy_results()
        .map_err(ApiError::internal)?;
    let working_count = combined.as_ref().map_or(0, Vec::len);
    let unverified_count = combined.as_ref().map_or(0, |items| {
        items
            .iter()
            .filter(|item| !item.negative_check_enabled)
            .count()
    });
    let checked_at = combined
        .as_ref()
        .and_then(|items| items.iter().map(|item| item.checked_at.as_str()).max())
        .map(str::to_string);
    let catalog = state.db.proxy_catalog().map_err(ApiError::internal)?;
    let lists: Vec<Value> = catalog
        .lists
        .iter()
        .map(|list| {
            let negative_check_enabled = state
                .db
                .latest_proxy_check_for_list(&list.id)
                .ok()
                .flatten()
                .map(|run| run.config.negative_check_enabled);
            json!({
                "id": list.id,
                "filename": list.filename,
                "working_count": list.working_count.unwrap_or(0),
                "last_checked_at": list.last_checked_at,
                "status": list.check.as_ref().map(|check| check.status.clone()),
                "negative_check_enabled": negative_check_enabled,
            })
        })
        .collect();
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "working_count": working_count,
            "unverified_count": unverified_count,
            "checked_at": checked_at,
            "proxychains_configured": state.config.proxychains_available(),
            "proxy_attempts": crate::tasks::proxy_scan::DEFAULT_ATTEMPTS,
            "proxy_confirmations": crate::tasks::proxy_scan::DEFAULT_CONFIRMATIONS,
            "proxy_attempts_max": crate::tasks::proxy_scan::MAX_ATTEMPTS,
            "lists": lists,
        })),
    ))
}

pub async fn lists(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<([(header::HeaderName, &'static str); 1], Json<ProxyCatalog>)> {
    let session = authenticate(&state, &headers)?;
    require(&session, Role::Admin)?;
    state
        .proxy_checker
        .recover_orphaned_checks(&state.db)
        .await
        .map_err(ApiError::internal)?;
    let catalog = state.db.proxy_catalog().map_err(ApiError::internal)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(catalog)))
}

pub async fn upload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<UploadProxyListBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let session = authenticate(&state, &headers)?;
    require(&session, Role::Admin)?;
    validate_origin(&Method::POST, &headers, Some(&session))?;

    let pasted = body.filename.is_none();
    let filename = match body.filename.as_deref().map(str::trim) {
        None => "Pasted list",
        Some(filename)
            if filename.chars().count() <= 120
                && !filename.chars().any(char::is_control)
                && !filename.contains(['/', '\\'])
                && filename.to_ascii_lowercase().ends_with(".txt") =>
        {
            filename
        }
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_filename",
                "Choose a .txt filename up to 120 characters",
            ));
        }
    };
    let (entries, invalid) = proxies::parse_proxy_list(&body.contents, pasted)
        .map_err(|error| ApiError::bad_request("invalid_proxy_list", error.to_string()))?;

    state
        .proxy_checker
        .recover_orphaned_checks(&state.db)
        .await
        .map_err(ApiError::internal)?;

    let list = state
        .db
        .save_proxy_list(&session.user.username, filename, &entries, &invalid)
        .map_err(|error| match error {
            SaveProxyListError::CheckRunning => ApiError::conflict(
                "check_in_progress",
                "Wait for the running SOCKS check to finish or cancel it before saving a new list",
            ),
            SaveProxyListError::LimitReached => ApiError::conflict(
                "proxy_list_limit",
                format!(
                    "Delete a saved list before adding another. The limit is {MAX_PROXY_LISTS}."
                ),
            ),
            SaveProxyListError::Other(err) => ApiError::internal(err),
        })?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "list": list_summary(&list) })),
    ))
}

pub async fn delete_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(list_id): Path<String>,
) -> ApiResult<StatusCode> {
    let session = authenticate(&state, &headers)?;
    require(&session, Role::Admin)?;
    validate_origin(&Method::DELETE, &headers, Some(&session))?;
    state
        .proxy_checker
        .recover_orphaned_checks(&state.db)
        .await
        .map_err(ApiError::internal)?;
    match state
        .db
        .delete_proxy_list(&session.user.username, &list_id)
        .map_err(ApiError::internal)?
    {
        DeleteProxyListOutcome::Deleted => Ok(StatusCode::NO_CONTENT),
        DeleteProxyListOutcome::NotFound => Err(ApiError::not_found("SOCKS proxy list not found")),
        DeleteProxyListOutcome::CheckRunning => Err(ApiError::conflict(
            "check_in_progress",
            "Cancel the check or wait for it to finish before deleting this list",
        )),
    }
}

pub async fn check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<RunProxyCheckBody>>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let session = authenticate(&state, &headers)?;
    require(&session, Role::Admin)?;
    validate_origin(&Method::POST, &headers, Some(&session))?;

    let defaults = ProxyCheckConfig::default();
    let payload = body.map(|json| json.0).unwrap_or_default();
    let check_config = ProxyCheckConfig {
        target_host: payload.target_host.unwrap_or(defaults.target_host),
        target_port: payload.target_port.unwrap_or(defaults.target_port),
        timeout_seconds: payload.timeout_seconds.unwrap_or(defaults.timeout_seconds),
        negative_check_enabled: payload
            .negative_check_enabled
            .unwrap_or(defaults.negative_check_enabled),
        closed_target_host: payload
            .closed_target_host
            .unwrap_or(defaults.closed_target_host),
        closed_target_port: payload
            .closed_target_port
            .unwrap_or(defaults.closed_target_port),
    };

    let run = proxies::start_proxy_check(
        state.db.clone(),
        (*state.config).clone(),
        state.proxy_checker.clone(),
        session.user.username.clone(),
        payload.list_id.as_deref(),
        check_config,
    )
    .await
    .map_err(|error| match error {
        StartCheckError::InvalidConfig(msg) => ApiError::bad_request("invalid_params", msg),
        StartCheckError::NoList if payload.list_id.is_some() => {
            ApiError::not_found("SOCKS proxy list not found")
        }
        StartCheckError::NoList => ApiError::bad_request(
            "no_proxy_list",
            "Upload a TXT file or paste a proxy list before running the check",
        ),
        StartCheckError::EmptyList => {
            ApiError::bad_request("invalid_proxy_list", "Uploaded proxy list is empty")
        }
        StartCheckError::AlreadyRunning => {
            ApiError::conflict("check_in_progress", "A SOCKS check is already running")
        }
        StartCheckError::Internal(err) => ApiError::internal(err),
    })?;

    Ok((StatusCode::ACCEPTED, Json(json!({ "check": run }))))
}

pub async fn cancel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<CancelProxyCheckBody>>,
) -> ApiResult<Json<Value>> {
    let session = authenticate(&state, &headers)?;
    require(&session, Role::Admin)?;
    validate_origin(&Method::POST, &headers, Some(&session))?;

    let check_id = body.as_ref().and_then(|body| body.check_id.as_deref());
    let cancelled = state.proxy_checker.cancel(check_id).await;
    if let Some(check_id) = &cancelled {
        state
            .db
            .audit(
                &session.user.username,
                "proxy_check.cancel",
                "proxy_check",
                Some(check_id),
                &json!({}),
            )
            .map_err(ApiError::internal)?;
    }
    Ok(Json(json!({
        "cancelled": cancelled.is_some(),
        "check_id": cancelled,
    })))
}

pub async fn export(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(format): Path<String>,
) -> ApiResult<Response> {
    let session = authenticate(&state, &headers)?;
    require(&session, Role::Admin)?;

    let content_type = match format.as_str() {
        "txt" => "text/plain; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        _ => {
            return Err(ApiError::not_found(
                "unsupported proxy export format; use txt or json",
            ))
        }
    };
    let alive = state
        .db
        .combined_proxy_results()
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::conflict("check_not_run", "Complete a SOCKS check first"))?;

    let body = if format == "txt" {
        let mut text = String::new();
        for item in &alive {
            if item.proxy_type == SocksProtocol::Socks4 {
                text.push_str("socks4://");
            }
            if item.host.contains(':') {
                text.push_str(&format!("[{}]:{}\n", item.host, item.port));
            } else {
                text.push_str(&format!("{}:{}\n", item.host, item.port));
            }
        }
        text.into_bytes()
    } else {
        let mut data = serde_json::to_vec_pretty(&alive).map_err(ApiError::internal)?;
        data.push(b'\n');
        data
    };

    state
        .db
        .audit(
            &session.user.username,
            "proxy_list.export",
            "proxy_catalog",
            None,
            &json!({"format": format, "alive_count": alive.len()}),
        )
        .map_err(ApiError::internal)?;

    Ok((
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"socks-alive.{format}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        body,
    )
        .into_response())
}
