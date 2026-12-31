use crate::SharedData;
use crate::http::error::AppError;
use crate::storage::repository::TrustRecordRepository;
use axum::{
    Json,
    extract::State,
    response::{IntoResponse, Response},
};

/// `GET /.well-known/did.json`: the registry's DID document, or `404` when it
/// has none (a REST-only or embedded registry publishes none). The configured
/// one until a published one of a proven version has been read, then that
/// ([`own_did`](crate::own_did)). A registry whose keys were withdrawn serves only
/// the published one. Nothing is logged per request.
pub async fn handle_wellknown_did_json<R>(State(state): State<SharedData<R>>) -> Response
where
    R: TrustRecordRepository + Send + ?Sized + 'static,
{
    let not_found = || {
        AppError::NotFound {
            detail: "This registry publishes no DID document".into(),
        }
        .into_response()
    };
    let Some(configured) = &state.config.didcomm_config.did_document else {
        return not_found();
    };
    let published = state
        .own_document
        .as_ref()
        .and_then(|own| own.current().document.clone());
    match published {
        Some(document) => Json(document.as_ref()).into_response(),
        // It lists keys that may not be used any more.
        None if state.query_tasks.withdrawn() => not_found(),
        None => Json(configured).into_response(),
    }
}
