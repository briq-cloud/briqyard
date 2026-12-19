use super::*;
use serde::de::{value::MapAccessDeserializer, DeserializeOwned, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::{fmt, marker::PhantomData};

// Ordinary fleet bodies use Axum's default Bytes extractor. Apply the same limit to
// internal callers and to a create after resolving its snapshot or backup.
const MAX_BYTES: usize = 2 * 1024 * 1024;

pub(crate) fn check_length(body: &[u8]) -> Result<(), Refusal> {
    if body.len() > MAX_BYTES {
        Err(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid",
            "request body exceeds 2 MiB",
        ))
    } else {
        Ok(())
    }
}

pub(crate) fn object<T: DeserializeOwned>(body: &[u8]) -> Result<T, Refusal> {
    check_length(body)?;
    serde_json::from_slice::<Object<T>>(body)
        .map(|obj| obj.0)
        .map_err(|e| {
            err(
                StatusCode::BAD_REQUEST,
                "invalid",
                format!(
                    "invalid request body at line {}, column {}",
                    e.line(),
                    e.column()
                ),
            )
        })
}

// Serde structs can also be positional arrays. The API describes objects: field names,
// not the order in two different structs, determine the meaning of an egress or a create.
pub(crate) struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Fields<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Fields<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(Fields(PhantomData))
    }
}

#[derive(Deserialize)]
struct EgressFields {
    #[serde(default)]
    siblings: bool,
    gateway_policy: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct MachineFields {
    egress: Option<Object<EgressFields>>,
    restore: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct GatewayFields {
    #[serde(rename = "size")]
    _size: Option<Object<IgnoredAny>>,
    policy: Option<Object<IgnoredAny>>,
}

pub(crate) fn gateway(body: &[u8]) -> Result<api::GatewaySpec, Refusal> {
    let _: GatewayFields = object(body)?;
    object(body)
}

#[derive(Default)]
pub(crate) struct Capabilities {
    pub siblings: bool,
    pub gateway_policy: bool,
    pub policy_fork: bool,
}

/// A gateway put, plain or at a generation (`/gateway/at/{generation}`, ADR 0180).
fn is_gateway_put(route: &str) -> bool {
    route.ends_with("/gateway")
        || route
            .rsplit_once("/gateway/at/")
            .is_some_and(|(_, generation)| !generation.contains('/'))
}

pub(crate) fn capabilities(
    method: &Method,
    path: &str,
    body: &[u8],
) -> Result<Capabilities, Refusal> {
    check_length(body)?;
    let route = path.split('?').next().unwrap_or(path);
    let namespace = route.starts_with("/v1/namespaces/") || route.starts_with("/v1/tenants/");
    let mut needs = Capabilities::default();
    if namespace && route.ends_with("/gateway/policy-status") {
        needs.gateway_policy = true;
    } else if *method == Method::PUT && namespace && is_gateway_put(route) {
        needs.gateway_policy = object::<GatewayFields>(body)?.policy.is_some();
    } else if matches!(*method, Method::POST | Method::PATCH) && route.starts_with("/v1/machines") {
        let subresource = route
            .strip_prefix("/v1/machines/")
            .is_some_and(|rest| rest.contains('/'));
        // A subresource can have no JSON body (for example start or touch). Keep its bytes
        // opaque unless it carries an object whose named fields need a capability check.
        if subresource && body.trim_ascii_start().first() != Some(&b'{') {
            return Ok(needs);
        }
        let fields: MachineFields = object(body)?;
        needs.gateway_policy = (*method == Method::POST
            && route == "/v1/machines"
            && fields.restore.is_some()
            && fields.egress.is_none())
            || fields
                .egress
                .as_ref()
                .is_some_and(|e| e.0.gateway_policy.is_some());
        needs.siblings = fields.egress.is_some_and(|e| e.0.siblings);
    }
    Ok(needs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_object_limit_includes_two_mib_and_malformed_json_does_not_pass() {
        let mut bytes = br#"{"namespace":"ns","name":"ok"}"#.to_vec();
        bytes.resize(MAX_BYTES, b' ');
        assert!(object::<MachineFields>(&bytes).is_ok());
        bytes.push(b' ');
        assert_eq!(
            object::<MachineFields>(&bytes).err().unwrap().status,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            object::<MachineFields>(b"{").err().unwrap().status,
            StatusCode::BAD_REQUEST
        );
    }
}
