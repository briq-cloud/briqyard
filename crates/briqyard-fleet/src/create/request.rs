use super::*;
use request_body::Object;
use serde::{de::IgnoredAny, Deserialize};
use serde_json::{Map, Value};

type Fields = Map<String, Value>;

pub(super) fn decode(body: &[u8]) -> Result<api::CreateMachineRequest, Refusal> {
    #[derive(Deserialize)]
    struct Shapes {
        #[serde(rename = "egress")]
        _egress: Option<Object<IgnoredAny>>,
        #[serde(rename = "size")]
        _size: Option<Object<IgnoredAny>>,
        #[serde(rename = "fork")]
        _fork: Option<Object<IgnoredAny>>,
        #[serde(rename = "restore")]
        _restore: Option<Object<IgnoredAny>>,
    }
    let _: Shapes = request_body::object(body)?;
    let req: api::CreateMachineRequest = request_body::object(body)?;
    let invalid = |why| err(StatusCode::BAD_REQUEST, "invalid", why);
    if !api::valid_id(&req.namespace) {
        return Err(invalid("invalid namespace id"));
    }
    if req.fork.as_ref().is_some_and(|f| {
        !api::valid_id(&f.machine_id) || f.snapshot.as_deref().is_some_and(|id| !api::valid_id(id))
    }) {
        return Err(invalid("invalid fork source"));
    }
    if req
        .restore
        .as_ref()
        .is_some_and(|r| !api::valid_id(&r.machine_id))
    {
        return Err(invalid("restore.machine_id is not a machine id"));
    }
    if let Some(egress) = &req.egress {
        egress
            .check()
            .map_err(|why| err(StatusCode::BAD_REQUEST, "invalid", why))?;
    }
    req.check_sandbox_seed().map_err(invalid)?;
    Ok(req)
}

/// Only a selector that needs resolution is rewritten. Keep every other field from the
/// caller's document, including fields a newer host understands in the selector or size.
pub(super) struct Document {
    fields: Fields,
    selector: Fields,
    key: &'static str,
}

impl Document {
    pub(super) fn read(body: &[u8], key: &'static str) -> Result<Self, Refusal> {
        let mut fields: Fields = request_body::object(body)?;
        if fields.get("size").is_some_and(|size| !size.is_object()) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "invalid",
                "expected a size object",
            ));
        }
        let Some(Value::Object(selector)) = fields.remove(key) else {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "invalid",
                "expected a selector object",
            ));
        };
        Ok(Self {
            fields,
            selector,
            key,
        })
    }

    pub(super) fn resolve(
        mut self,
        field: &str,
        id: String,
        size: Option<api::Size>,
    ) -> Result<Bytes, Refusal> {
        if let Some(size) = size {
            let fields = self
                .fields
                .entry("size")
                .or_insert_with(|| Value::Object(Fields::new()));
            let size_fields = fields
                .as_object_mut()
                .expect("read checked the size object");
            size_fields.insert("vcpus".into(), size.vcpus.into());
            size_fields.insert("memory_mb".into(), size.memory_mb.into());
            if let Some(millis) = size.cpu_millis {
                size_fields.insert("cpu_millis".into(), millis.into());
            } else {
                size_fields.remove("cpu_millis");
            }
        }
        self.selector.insert(field.into(), id.into());
        self.fields
            .insert(self.key.into(), Value::Object(self.selector));
        let body = Bytes::from(serde_json::to_vec(&self.fields).expect("JSON fields serialize"));
        request_body::check_length(&body)?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn resolving_either_selector_keeps_unknown_fields_at_every_level() {
        for (key, field, resolved) in [("restore", "backup", "b1"), ("fork", "snapshot", "s_1")] {
            let mut request = json!({
                "namespace":"t1", "name":"copy", "extra":{"nested":[1,2]},
                "size":{"vcpus":0,"memory_mb":0,"extra":{"nested":[3]}},
                key: {"machine_id":"m_1",field:"selected","extra":{"nested":[4]}}
            });
            let bytes = serde_json::to_vec(&request).unwrap();
            let doc = Document::read(&bytes, key).ok().unwrap();
            let size = api::Size {
                vcpus: 1,
                memory_mb: 512,
                cpu_millis: Some(250),
            };
            let forwarded = doc
                .resolve(field, resolved.into(), Some(size))
                .ok()
                .unwrap();
            request[key][field] = resolved.into();
            request["size"]["vcpus"] = 1.into();
            request["size"]["memory_mb"] = 512.into();
            request["size"]["cpu_millis"] = 250.into();
            assert_eq!(
                serde_json::from_slice::<Value>(&forwarded).unwrap(),
                request
            );
        }
    }
}
