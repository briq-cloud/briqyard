//! Every error response, as the API answers it.

use super::*;

/// Every error response's body, with the status it maps to.
pub struct AppError {
    pub(super) status: StatusCode,
    pub(super) code: &'static str,
    pub(super) error: String,
    /// With `boot_failed`: the machine left in `error`; with a stale `If-Match`, the machine.
    pub(super) machine: Option<Box<api::Machine>>,
    /// With `gone`: the oldest event seq kept.
    pub(super) oldest: Option<u64>,
    /// With `conflict` when the version in a quota `PUT` path is stale: the quota as it is.
    pub(super) quota: Option<Box<api::NamespaceQuota>>,
    /// With `namespace_protected`: seconds until the protection ends, as `Retry-After`.
    pub(super) retry_after: Option<u64>,
    pub(super) host_memory_refused: bool,
}

/// The status and code of each manager error. `boot_failed` is a 409 like the other
/// "not in that state" answers; `capacity` stays a 503, which the control plane retries later.
fn status_of(e: &MError) -> (StatusCode, &'static str) {
    match e {
        MError::NotFound | MError::NoBackup(_) | MError::NoSnapshot(_) => {
            (StatusCode::NOT_FOUND, "not_found")
        }
        MError::ExecStreamUnsupported => (StatusCode::CONFLICT, "unsupported"),
        MError::PoolEmpty => (StatusCode::CONFLICT, "pool_empty"),
        MError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid"),
        MError::PathRefused(_) => (StatusCode::UNPROCESSABLE_ENTITY, "path_refused"),
        MError::Conflict(_) | MError::NameTaken(_) => (StatusCode::CONFLICT, "conflict"),
        MError::Unclean(_) => (StatusCode::CONFLICT, "unclean"),
        MError::NotRunning(_) => (StatusCode::CONFLICT, "not_running"),
        MError::BadState(_) | MError::Refused(_) => (StatusCode::CONFLICT, "bad_state"),
        MError::BootFailed(_) => (StatusCode::CONFLICT, "boot_failed"),
        MError::PullFailed(_) => (StatusCode::CONFLICT, "pull_failed"),
        MError::CreateFailed(_) => (StatusCode::CONFLICT, "create_failed"),
        MError::Moved(_) | MError::QuotaMoved(_) => (StatusCode::CONFLICT, "conflict"),
        MError::NotReady(_) => (StatusCode::CONFLICT, "not_ready"),
        MError::Gone { .. } => (StatusCode::GONE, "gone"),
        MError::KeyUnavailable(_) => (StatusCode::CONFLICT, "key_unavailable"),
        MError::KeyUnreachable(_) => (StatusCode::SERVICE_UNAVAILABLE, "key_unreachable"),
        MError::Capacity(_) | MError::HostMemoryRefused(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "capacity")
        }
        MError::MoveUnresolved => (StatusCode::SERVICE_UNAVAILABLE, "move_unresolved"),
        MError::QuotaUnsynced(_) => (StatusCode::SERVICE_UNAVAILABLE, "quota_unsynced"),
        MError::Quota(_) => (StatusCode::FORBIDDEN, "quota"),
        MError::NamespaceInUse => (StatusCode::CONFLICT, "namespace_in_use"),
        MError::NamespaceProtected(_) => (StatusCode::CONFLICT, "namespace_protected"),
        MError::GatewayInUse => (StatusCode::CONFLICT, "gateway_in_use"),
        MError::GatewayPolicy(_) => (StatusCode::CONFLICT, "gateway_policy_unverified"),
        MError::PolicyFork(_) => (StatusCode::CONFLICT, "policy_fork_mismatch"),
        MError::Unsupported(_) => (StatusCode::CONFLICT, "capability_unsupported"),
        MError::Gateway(_) => (StatusCode::CONFLICT, "gateway"),
        MError::Other(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    }
}

impl From<MError> for AppError {
    fn from(e: MError) -> Self {
        let (status, code) = status_of(&e);
        let host_memory_refused = matches!(e, MError::HostMemoryRefused(_));
        let error = match &e {
            MError::Other(err) => format!("{err:#}"),
            other => other.to_string(),
        };
        let oldest = match &e {
            MError::Gone { oldest, .. } => Some(*oldest),
            _ => None,
        };
        let retry_after = match &e {
            MError::NamespaceProtected(p) => Some(p.retry_after_ms.div_ceil(1000)),
            _ => None,
        };
        let quota = match &e {
            MError::QuotaMoved(q) => Some(q.clone()),
            _ => None,
        };
        let machine = match e {
            MError::BootFailed(m) => {
                // The image's fault, not an operator's: a warning.
                tracing::warn!(machine = m.id, err = %error, "boot failed");
                Some(m)
            }
            // A create's failure was logged where it happened (ADR 0048); a `/wait` reads it.
            MError::Moved(m)
            | MError::NotReady(m)
            | MError::PullFailed(m)
            | MError::CreateFailed(m)
            | MError::NameTaken(m) => Some(m),
            MError::Other(_) => {
                tracing::error!(err = %error, "request failed");
                None
            }
            _ => None,
        };
        AppError {
            status,
            code,
            error,
            machine,
            oldest,
            quota,
            retry_after,
            host_memory_refused,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        #[derive(serde::Serialize)]
        struct Answer {
            #[serde(flatten)]
            error: api::ApiError,
            #[serde(skip_serializing_if = "Option::is_none")]
            host_memory_refused: Option<bool>,
        }
        let mut resp = (
            self.status,
            Json(Answer {
                error: api::ApiError {
                    error: self.error,
                    code: self.code.into(),
                    request_id: String::new(),
                    machine: self.machine,
                    oldest: self.oldest,
                    quota: self.quota,
                },
                host_memory_refused: self.host_memory_refused.then_some(true),
            }),
        )
            .into_response();
        if let Some(secs) = self.retry_after {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, secs.into());
        }
        resp.extensions_mut().insert(IsError);
        resp
    }
}
