//! Machines: list, create, update and their lifecycle.

use super::*;

#[derive(Deserialize)]
pub(super) struct ListQuery {
    #[serde(alias = "tenant")]
    pub(super) namespace: Option<String>,
}

/// A listing's query: the namespace, and the label selectors, each `label=` one (ADR 0025).
pub(super) fn list_query(query: Option<&str>) -> Result<(Option<String>, Vec<api::Label>), MError> {
    let (mut namespace, mut labels) = (None, Vec::new());
    for (k, v) in url::form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
        match k.as_ref() {
            "namespace" | "tenant" => namespace = Some(v.into_owned()),
            "label" => labels.push(api::Label::parse(&v).map_err(MError::Invalid)?),
            _ => {}
        }
    }
    Ok((namespace, labels))
}

pub(super) async fn list_machines(
    State(st): S,
    RawQuery(query): RawQuery,
) -> Result<Json<Vec<api::Machine>>, AppError> {
    let (namespace, labels) = list_query(query.as_deref())?;
    st.mgr.check_move_listing(namespace.as_deref())?;
    Ok(Json(st.mgr.list(namespace.as_deref(), &labels)))
}

// Every transition runs through `detached`: axum drops a handler's future when the client
// hangs up, and a create, start, stop or destroy cut short would leave the machine half-moved.

/// 201 once the machine is recorded, in `creating` (ADR 0048): its image, disks and start
/// follow; `/wait` waits for them.
pub(super) async fn create_machine(
    State(st): S,
    headers: HeaderMap,
    Json(req): Json<api::CreateMachineRequest>,
) -> Result<(StatusCode, Json<api::Machine>), AppError> {
    let m = st.mgr.clone();
    let token = count_token(&headers);
    let made = detached(async move {
        let counting = m.counting(token.as_deref(), &req.namespace, &req.name, req.size);
        let made = m.create(req).await?;
        counting.answered();
        Ok(made)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(made)))
}

pub(super) async fn get_machine(
    State(st): S,
    Path(id): Path<String>,
) -> Result<Json<api::Machine>, AppError> {
    Ok(Json(st.mgr.get(&id)?))
}

/// The sender's token of a request it wants to see counted (ADR 0214).
pub(super) fn count_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(api::COUNT_TOKEN_HEADER)?;
    value.to_str().ok().map(str::to_owned)
}

/// `If-Match: <version>` (ADR 0019), the quotes of an HTTP entity tag allowed; absent is no
/// condition.
pub(super) fn if_match(headers: &HeaderMap) -> Result<Option<u64>, AppError> {
    let Some(v) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let text = v.to_str().unwrap_or("").trim().trim_matches('"');
    match text.parse() {
        Ok(n) => Ok(Some(n)),
        Err(_) => {
            Err(MError::Invalid(format!("If-Match {text:?}: want a version, a number")).into())
        }
    }
}

pub(super) async fn update_machine(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<api::UpdateMachineRequest>,
) -> Result<Json<api::Machine>, AppError> {
    let at = if_match(&headers)?;
    // Detached too: a policy swap cut short between its two steps would leave none.
    let m = st.mgr.clone();
    Ok(Json(
        detached(async move { m.update(&id, req, at).await }).await?,
    ))
}

pub(super) async fn destroy_machine(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let at = if_match(&headers)?;
    let publish = url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find_map(|(key, value)| (key == "publish").then(|| value.into_owned()));
    let wants_publish = publish.is_some();
    let m = st.mgr.clone();
    let result = detached(async move { m.destroy_with_publish(&id, at, publish).await }).await?;
    if wants_publish {
        Ok(Json(result).into_response())
    } else {
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

pub(super) async fn start_machine(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<api::Machine>, AppError> {
    let at = if_match(&headers)?;
    let m = st.mgr.clone();
    Ok(Json(detached(async move { m.start(&id, at).await }).await?))
}

pub(super) async fn wake_machine(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<api::Machine>, AppError> {
    let at = if_match(&headers)?;
    let m = st.mgr.clone();
    Ok(Json(detached(async move { m.wake(&id, at).await }).await?))
}

pub(super) async fn stop_machine(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Option<Json<api::StopRequest>>,
) -> Result<Json<api::Machine>, AppError> {
    let at = if_match(&headers)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let m = st.mgr.clone();
    Ok(Json(
        detached(async move {
            m.stop(&id, stop_timeout(req.timeout_sec), req.suspend, at)
                .await
        })
        .await?,
    ))
}

pub(super) async fn restart_machine(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<api::Machine>, AppError> {
    let at = if_match(&headers)?;
    let m = st.mgr.clone();
    Ok(Json(
        detached(async move { m.restart(&id, at).await }).await?,
    ))
}

pub(super) async fn move_machine(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<api::MoveRequest>,
) -> Result<Json<api::MoveResult>, AppError> {
    let at = if_match(&headers)?;
    let m = st.mgr.clone();
    Ok(Json(
        detached(async move { m.move_machine(&id, &req.namespace, at).await }).await?,
    ))
}

pub(super) async fn touch_machine(
    State(st): S,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    st.mgr.touch(&id)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Read-only accepted-create lookup. Generic not-found is never an authoritative miss.
pub(super) async fn sandbox_request_lookup(
    State(st): S,
    Json(query): Json<api::SandboxRequestLookup>,
) -> Result<Response, AppError> {
    if st.token.is_empty() {
        return Err(
            MError::Conflict("sandbox lookup requires configured authentication".into()).into(),
        );
    }
    match st.mgr.sandbox_request_lookup(query).await? {
        Some(machine) => Ok(Json(machine).into_response()),
        None => Ok((
            StatusCode::NOT_FOUND,
            Json(api::ApiError {
                error: "sandbox request was not accepted".into(),
                code: "sandbox_request_unknown".into(),
                request_id: String::new(),
                machine: None,
                oldest: None,
                quota: None,
            }),
        )
            .into_response()),
    }
}

/// No fallback to PATCH: older daemons must reject the named operation before effects.
pub(super) async fn stopped_update(
    State(st): S,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<api::StoppedUpdateRequest>,
) -> Result<Json<api::StoppedUpdateReceipt>, AppError> {
    let at = stopped_update_version(&headers)?;
    let m = st.mgr.clone();
    Ok(Json(
        detached(async move { m.stopped_update(&id, req, at).await }).await?,
    ))
}

pub(super) async fn stopped_update_receipt(
    State(st): S,
    Path((id, nonce)): Path<(String, String)>,
) -> Result<Json<api::StoppedUpdateReceipt>, AppError> {
    Ok(Json(st.mgr.stopped_update_receipt(&id, &nonce).await?))
}

fn stopped_update_version(headers: &HeaderMap) -> Result<u64, AppError> {
    if_match(headers)?
        .ok_or_else(|| MError::Invalid("stopped update requires If-Match".into()).into())
}

#[cfg(test)]
mod stopped_update_tests {
    use super::*;
    #[test]
    fn stopped_update_requires_a_numeric_cas() {
        assert!(stopped_update_version(&HeaderMap::new()).is_err());
        let mut headers = HeaderMap::new();
        headers.insert(header::IF_MATCH, "123".parse().unwrap());
        assert_eq!(stopped_update_version(&headers).ok(), Some(123));
        headers.insert(header::IF_MATCH, "*".parse().unwrap());
        assert!(stopped_update_version(&headers).is_err());
    }
}
