//! Source-only contract for a redacted Studio MCP status snapshot.
//!
//! This is a deliberately conservative synthetic contract, not evidence that an
//! installed StudioMCP implements it. It never launches or calls any helper and
//! cannot authenticate the source. A future caller must perform real local
//! opt-in, helper/compatibility verification, handshake, and bounded frame
//! decoding that rejects duplicate object keys *before* giving us a JSON Value.
//! No session member, title, identifier, or free-form diagnostic is surfaced.

use serde_json::{Map, Value};

const TOOL_NAME: &str = "list_roblox_studios";
const MAX_CATALOG_TOOLS: usize = 128;
const MAX_REPORTED_SESSIONS: usize = 64;
type Object = Map<String, Value>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownReason {
    InvalidEnvelope,
    WrongRequest,
    HelperRejected,
    IncompleteCatalog,
    MissingCapability,
    UnverifiedContract,
    InvalidSnapshot,
    IncompleteSnapshot,
    TooManySessions,
}

/// This is the number of sessions in the helper's declared snapshot, never the
/// number of OS windows, open projects, or game instances. Unknown is not zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StudioStatus {
    ReportedSessions(u8),
    Unknown(UnknownReason),
}

#[derive(Debug, PartialEq, Eq)]
pub struct StudioStatusContract {
    catalog_id: u64,
    array_key: &'static str,
}

fn only_keys(object: &Object, keys: &[&str]) -> bool {
    object.keys().all(|key| keys.contains(&key.as_str()))
}

fn result(reply: &Value, id: u64) -> Result<&Object, UnknownReason> {
    let envelope = reply.as_object().ok_or(UnknownReason::InvalidEnvelope)?;
    if envelope.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(UnknownReason::InvalidEnvelope);
    }
    if id == 0 || envelope.get("id").and_then(Value::as_u64) != Some(id) {
        return Err(UnknownReason::WrongRequest);
    }
    // Exactly one result or error; reject notifications, requests, and mixed replies.
    if envelope.len() != 3 {
        return Err(UnknownReason::InvalidEnvelope);
    }
    if let Some(error) = envelope.get("error") {
        return Err(if error.is_object() {
            UnknownReason::HelperRejected
        } else {
            UnknownReason::InvalidEnvelope
        });
    }
    envelope
        .get("result")
        .and_then(Value::as_object)
        .ok_or(UnknownReason::InvalidEnvelope)
}

fn object_schema(schema: &Object) -> bool {
    schema.get("type").and_then(Value::as_str) == Some("object")
        && only_keys(
            schema,
            &[
                "type",
                "description",
                "title",
                "properties",
                "required",
                "additionalProperties",
            ],
        )
        && schema
            .get("additionalProperties")
            .is_none_or(Value::is_boolean)
}

fn no_args(schema: &Value) -> bool {
    schema.as_object().is_some_and(|object| {
        object_schema(object)
            && object
                .get("properties")
                .is_none_or(|p| p.as_object().is_some_and(Object::is_empty))
            && object
                .get("required")
                .is_none_or(|r| r.as_array().is_some_and(Vec::is_empty))
    })
}

fn snapshot_key(schema: &Value) -> Option<&'static str> {
    let schema = schema.as_object().filter(|o| object_schema(o))?;
    let properties = schema.get("properties")?.as_object()?;
    if properties.len() != 2 {
        return None;
    }
    let mut list_keys = ["studios", "sessions"]
        .into_iter()
        .filter(|key| properties.contains_key(*key));
    let key = list_keys.next()?;
    if list_keys.next().is_some() {
        return None;
    }
    let rows = properties.get(key)?.as_object()?;
    let complete = properties.get("complete")?.as_object()?;
    if rows.get("type").and_then(Value::as_str) != Some("array")
        || !only_keys(rows, &["type", "items", "description", "title"])
        || rows.get("items")?.get("type").and_then(Value::as_str) != Some("object")
        || complete.get("type").and_then(Value::as_str) != Some("boolean")
        || !only_keys(complete, &["type", "description", "title"])
    {
        return None;
    }

    let required = schema.get("required")?.as_array()?;
    (required.len() == 2
        && required.iter().any(|v| v.as_str() == Some("complete"))
        && required.iter().any(|v| v.as_str() == Some(key)))
    .then_some(key)
}

impl StudioStatusContract {
    /// Verify a complete tools/list catalog and bind one compatible declaration.
    /// The caller still needs to bind this declaration to the same helper session.
    pub fn discover(catalog_id: u64, reply: &Value) -> Result<Self, UnknownReason> {
        let body = result(reply, catalog_id)?;
        if !only_keys(body, &["tools", "nextCursor"]) {
            return Err(UnknownReason::InvalidEnvelope);
        }
        match body.get("nextCursor") {
            None | Some(Value::Null) => {}
            Some(Value::String(cursor)) if !cursor.is_empty() => {
                return Err(UnknownReason::IncompleteCatalog);
            }
            _ => return Err(UnknownReason::InvalidEnvelope),
        }
        let tools = body
            .get("tools")
            .and_then(Value::as_array)
            .filter(|tools| tools.len() <= MAX_CATALOG_TOOLS)
            .ok_or(UnknownReason::InvalidEnvelope)?;

        let mut found = None;
        for declaration in tools {
            let name = declaration
                .get("name")
                .and_then(Value::as_str)
                .ok_or(UnknownReason::InvalidEnvelope)?;
            if name != TOOL_NAME {
                continue;
            }
            if found.is_some() {
                return Err(UnknownReason::UnverifiedContract);
            }
            if !no_args(&declaration["inputSchema"]) {
                return Err(UnknownReason::UnverifiedContract);
            }
            found = Some(
                snapshot_key(&declaration["outputSchema"])
                    .ok_or(UnknownReason::UnverifiedContract)?,
            );
        }
        Ok(Self {
            catalog_id,
            array_key: found.ok_or(UnknownReason::MissingCapability)?,
        })
    }

    pub fn summarize(&self, call_id: u64, reply: &Value) -> StudioStatus {
        match self.checked_count(call_id, reply) {
            Ok(count) => StudioStatus::ReportedSessions(count),
            Err(reason) => StudioStatus::Unknown(reason),
        }
    }

    fn checked_count(&self, call_id: u64, reply: &Value) -> Result<u8, UnknownReason> {
        if self.catalog_id == call_id {
            return Err(UnknownReason::WrongRequest);
        }
        let body = result(reply, call_id)?;
        if !only_keys(body, &["isError", "content", "structuredContent"]) {
            return Err(UnknownReason::InvalidSnapshot);
        }
        match body.get("isError") {
            None | Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => return Err(UnknownReason::HelperRejected),
            _ => return Err(UnknownReason::InvalidSnapshot),
        }
        if !body.get("content").is_some_and(Value::is_array) {
            return Err(UnknownReason::InvalidSnapshot);
        }
        // Never inspect items in the text/image content or parse embedded JSON strings.
        let snapshot = body
            .get("structuredContent")
            .and_then(Value::as_object)
            .ok_or(UnknownReason::InvalidSnapshot)?;
        if !only_keys(snapshot, &["complete", self.array_key]) {
            return Err(UnknownReason::InvalidSnapshot);
        }
        if snapshot.get("complete").and_then(Value::as_bool) != Some(true) {
            return Err(UnknownReason::IncompleteSnapshot);
        }
        let rows = snapshot
            .get(self.array_key)
            .and_then(Value::as_array)
            .ok_or(UnknownReason::InvalidSnapshot)?;
        if rows.len() > MAX_REPORTED_SESSIONS {
            return Err(UnknownReason::TooManySessions);
        }
        // Structural check only. We never look up, copy, or return a row field.
        if !rows.iter().all(Value::is_object) {
            return Err(UnknownReason::InvalidSnapshot);
        }
        Ok(rows.len() as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reply(id: u64, result: Value) -> Value {
        json!({"jsonrpc":"2.0","id":id,"result":result})
    }

    fn declaration(key: &str) -> Value {
        json!({
            "name": TOOL_NAME,
            "inputSchema": {"type":"object","properties":{},"required":[]},
            "outputSchema": {
                "type":"object",
                "properties": {
                    (key):{"type":"array","items":{"type":"object"}},
                    "complete":{"type":"boolean"},
                },
                "required":["complete", key],
            },
        })
    }

    fn contract(key: &str) -> StudioStatusContract {
        StudioStatusContract::discover(1, &reply(1, json!({"tools":[declaration(key)]}))).unwrap()
    }

    fn snapshot(body: Value) -> Value {
        reply(
            2,
            json!({"isError":false,"content":[],"structuredContent":body}),
        )
    }

    #[test]
    fn verified_empty_and_nonempty_snapshots_count_only_sessions() {
        for key in ["studios", "sessions"] {
            let gate = contract(key);
            assert_eq!(
                gate.summarize(2, &snapshot(json!({"complete":true,(key):[]}))),
                StudioStatus::ReportedSessions(0)
            );
            assert_eq!(
                gate.summarize(
                    2,
                    &snapshot(json!({"complete":true,(key):[{},{"synthetic":"never returned"}]})),
                ),
                StudioStatus::ReportedSessions(2)
            );
        }
    }

    #[test]
    fn status_requires_complete_snapshot_not_just_empty_array() {
        let gate = contract("studios");
        for body in [
            json!({"studios":[]}),
            json!({"complete":false,"studios":[]}),
            json!({"complete":"true","studios":[]}),
        ] {
            assert_eq!(
                gate.summarize(2, &snapshot(body)),
                StudioStatus::Unknown(UnknownReason::IncompleteSnapshot)
            );
        }
        for body in [
            json!({"complete":true}),
            json!({"complete":true,"sessions":[]}),
            json!({"complete":true,"studios":[],"nextCursor":"another page"}),
            json!({"complete":true,"studios":[null]}),
        ] {
            assert_eq!(
                gate.summarize(2, &snapshot(body)),
                StudioStatus::Unknown(UnknownReason::InvalidSnapshot)
            );
        }
    }

    #[test]
    fn opaque_and_error_content_never_falls_back_to_text_or_zero() {
        let gate = contract("studios");
        let text = reply(
            2,
            json!({"content":[{"type":"text","text":"{\"studios\":[],\"complete\":true}"}]}),
        );
        assert_eq!(
            gate.summarize(2, &text),
            StudioStatus::Unknown(UnknownReason::InvalidSnapshot)
        );
        let err = reply(
            2,
            json!({"isError":true,"content":[{"type":"text","text":"synthetic helper text"}],
                   "structuredContent":{"complete":true,"studios":[]}}),
        );
        assert_eq!(
            gate.summarize(2, &err),
            StudioStatus::Unknown(UnknownReason::HelperRejected)
        );
    }

    #[test]
    fn catalog_requires_no_args_exact_output_and_full_discovery() {
        let one = declaration("studios");
        let mut missing = one.clone();
        missing["outputSchema"]["properties"]
            .as_object_mut()
            .unwrap()
            .remove("complete");
        assert_eq!(
            StudioStatusContract::discover(1, &reply(1, json!({"tools":[missing]}))),
            Err(UnknownReason::UnverifiedContract)
        );
        let mut args = one.clone();
        args["inputSchema"] = json!({"type":"object","required":["unexpected"]});
        assert_eq!(
            StudioStatusContract::discover(1, &reply(1, json!({"tools":[args]}))),
            Err(UnknownReason::UnverifiedContract)
        );
        let mut required = one.clone();
        required["outputSchema"]["required"] = json!(["studios"]);
        assert_eq!(
            StudioStatusContract::discover(1, &reply(1, json!({"tools":[required]}))),
            Err(UnknownReason::UnverifiedContract)
        );
        assert_eq!(
            StudioStatusContract::discover(
                1,
                &reply(1, json!({"tools":[one],"nextCursor":"more"}))
            ),
            Err(UnknownReason::IncompleteCatalog)
        );
        assert_eq!(
            StudioStatusContract::discover(1, &reply(1, json!({"tools":[]}))),
            Err(UnknownReason::MissingCapability)
        );
    }

    #[test]
    fn correlation_duplicate_tools_and_mixed_envelopes_fail_closed() {
        let one = declaration("studios");
        assert_eq!(
            StudioStatusContract::discover(1, &reply(1, json!({"tools":[one,one]}))),
            Err(UnknownReason::UnverifiedContract)
        );
        let gate = contract("studios");
        let valid = snapshot(json!({"complete":true,"studios":[]}));
        for wrong_id in [0, 1, 7] {
            assert_eq!(
                gate.summarize(wrong_id, &valid),
                StudioStatus::Unknown(UnknownReason::WrongRequest)
            );
        }
        let mut mixed = valid;
        mixed["error"] = json!({"message":"synthetic protocol failure"});
        assert_eq!(
            gate.summarize(2, &mixed),
            StudioStatus::Unknown(UnknownReason::InvalidEnvelope)
        );
    }

    #[test]
    fn status_never_counts_beyond_row_cap() {
        let gate = contract("studios");
        let cap = vec![json!({}); MAX_REPORTED_SESSIONS];
        assert_eq!(
            gate.summarize(2, &snapshot(json!({"complete":true,"studios":cap}))),
            StudioStatus::ReportedSessions(MAX_REPORTED_SESSIONS as u8)
        );
        let excessive = vec![json!({}); MAX_REPORTED_SESSIONS + 1];
        assert_eq!(
            gate.summarize(2, &snapshot(json!({"complete":true,"studios":excessive}))),
            StudioStatus::Unknown(UnknownReason::TooManySessions)
        );
    }
}
