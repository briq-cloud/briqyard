//! Namespaces: listing, gateway and quota.

use super::*;

pub(super) async fn list_namespaces(State(st): S) -> Result<Json<Vec<api::Namespace>>, AppError> {
    st.mgr.check_move_listing(None)?;
    Ok(Json(st.mgr.namespaces()))
}

pub(super) async fn get_namespace(
    State(st): S,
    Path(id): Path<String>,
) -> Result<Json<api::Namespace>, AppError> {
    Ok(Json(st.mgr.namespace(&id)?))
}

pub(super) async fn delete_namespace(
    State(st): S,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let m = st.mgr.clone();
    detached(async move { m.delete_namespace(&id).await }).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn set_gateway(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(spec): Json<api::GatewaySpec>,
) -> Result<Json<api::Namespace>, AppError> {
    let m = st.mgr.clone();
    let token = count_token(&headers);
    Ok(Json(
        detached(async move {
            let counting = m.counting_gateway(token.as_deref(), &id, spec.size());
            let namespace = m.set_gateway(&id, spec).await?;
            counting.answered();
            Ok(namespace)
        })
        .await?,
    ))
}

/// The gateway put at a generation, as a route of its own (ADR 0180): the fleet writes an
/// ordered put through it, so a host that does not have it (an older one, or one rolled back after
/// the capability was read) refuses with an unknown route and writes nothing, where it would
/// ignore a field and write.
pub(super) async fn set_gateway_at(
    State(st): S,
    Path((id, generation)): Path<(String, String)>,
    headers: HeaderMap,
    Json(spec): Json<api::GatewaySpec>,
) -> Result<Json<api::Namespace>, AppError> {
    let generation: u64 = generation.parse().map_err(|_| {
        MError::Invalid(format!(
            "generation {generation:?}: want a number above 0, the caller's own order of its puts"
        ))
    })?;
    let m = st.mgr.clone();
    let token = count_token(&headers);
    Ok(Json(
        detached(async move {
            let counting = m.counting_gateway(token.as_deref(), &id, spec.size());
            let namespace = m.set_gateway_at(&id, spec, generation).await?;
            counting.answered();
            Ok(namespace)
        })
        .await?,
    ))
}

pub(super) async fn delete_gateway(
    State(st): S,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let m = st.mgr.clone();
    detached(async move { m.delete_gateway(&id).await }).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn gateway_policy_status(
    State(st): S,
    Path(id): Path<String>,
    Json(request): Json<api::GatewayPolicyStatusRequest>,
) -> Result<Json<api::GatewayPolicyStatus>, AppError> {
    let m = st.mgr.clone();
    Ok(Json(
        detached(async move { m.gateway_policy_status(&id, request).await }).await?,
    ))
}

pub(super) async fn get_quota(
    State(st): S,
    Path(id): Path<String>,
) -> Result<Json<api::NamespaceQuota>, AppError> {
    Ok(Json(st.mgr.quota(&id).await?))
}

pub(super) async fn set_quota(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(q): Json<api::Quota>,
) -> Result<Json<api::NamespaceQuota>, AppError> {
    if headers.contains_key(axum::http::header::IF_MATCH) {
        return Err(MError::Invalid(format!(
            "If-Match is not read on this route: use PUT /v1/namespaces/{id}/quota/at/{{version}}"
        ))
        .into());
    }
    let m = st.mgr.clone();
    Ok(Json(
        detached(async move { m.set_quota(&id, q, None).await }).await?,
    ))
}

/// The quota put only at a version, as a route of its own: the fleet writes a conditional
/// quota through it, so a host that does not have it (an older one, or one rolled back after
/// the capability was read) refuses with an unknown route and writes nothing, where it would
/// ignore an `If-Match` and write (ADR 0027).
pub(super) async fn set_quota_at(
    State(st): S,
    Path((id, version)): Path<(String, String)>,
    Json(q): Json<api::Quota>,
) -> Result<Json<api::NamespaceQuota>, AppError> {
    let at: u64 = version.parse().map_err(|_| {
        MError::Invalid(format!(
            "version {version:?}: want a quota's version, a number"
        ))
    })?;
    let m = st.mgr.clone();
    Ok(Json(
        detached(async move { m.set_quota(&id, q, Some(at)).await }).await?,
    ))
}
