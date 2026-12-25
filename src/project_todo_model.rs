//! Pure, unregistered validation and replacement model for legacy plan data.
//!
//! One instance represents one explicitly chosen project in memory. It does not
//! select projects, read legacy todos, write a store, share plans across clients,
//! or survive restart. Do not register this as legacy todo_read/todo_write:
//! Bridge 2 exposed one shared, durable bridge-level plan with a different scope.

use serde_json::{Value, json};

const MAX_ITEMS: usize = 200;
const MAX_LEGACY_JSON_BYTES: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TodoError {
    UnexpectedArguments,
    NotAList,
    TooManyItems,
    InvalidItem,
    InvalidStatus,
    EmptyContent,
    InvalidActiveForm,
    MultipleInProgress,
    TooLarge,
}

impl TodoError {
    pub(crate) fn client_text(self) -> &'static str {
        match self {
            Self::UnexpectedArguments => "Unexpected plan arguments.",
            Self::NotAList | Self::TooManyItems => "todos must be a list of at most 200 items.",
            Self::InvalidItem | Self::InvalidStatus => {
                "Each todo needs content and status pending/in_progress/completed."
            }
            Self::EmptyContent => "Todo content must be a nonempty string.",
            Self::InvalidActiveForm => "activeForm must be a string.",
            Self::MultipleInProgress => "Only one todo may be in progress.",
            Self::TooLarge => "Todo list exceeds 100 KB.",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Pending,
    InProgress,
    Completed,
}

impl Status {
    fn parse(value: Option<&Value>) -> Result<Self, TodoError> {
        match value.and_then(Value::as_str) {
            Some("pending") => Ok(Self::Pending),
            Some("in_progress") => Ok(Self::InProgress),
            Some("completed") => Ok(Self::Completed),
            _ => Err(TodoError::InvalidStatus),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
        }
    }
}

// No Debug for user-controlled task bodies.
struct Item {
    content: String,
    status: Status,
    active_form: Option<String>,
}

impl Item {
    fn value(&self) -> Value {
        let mut item = json!({"content": self.content, "status": self.status.as_str()});
        if let Some(active_form) = &self.active_form {
            item["activeForm"] = json!(active_form);
        }
        item
    }
}

#[derive(Default)]
pub(crate) struct TodoPlan {
    items: Vec<Item>,
}

impl TodoPlan {
    pub(crate) fn read(&self, args: Option<&Value>) -> Result<Value, TodoError> {
        if args.is_some_and(|value| !value.as_object().is_some_and(|v| v.is_empty())) {
            return Err(TodoError::UnexpectedArguments);
        }
        Ok(reply(&self.items))
    }

    pub(crate) fn replace(&mut self, args: Option<&Value>) -> Result<Value, TodoError> {
        let args = args
            .and_then(Value::as_object)
            .filter(|object| object.len() == 1)
            .ok_or(TodoError::UnexpectedArguments)?;
        let pending = validate(args.get("todos").ok_or(TodoError::UnexpectedArguments)?)?;
        // Build the complete result before replacing the previous plan.
        let result = reply(&pending);
        self.items = pending;
        Ok(result)
    }
}

fn reply(items: &[Item]) -> Value {
    json!({"todos": items.iter().map(Item::value).collect::<Vec<_>>()})
}

fn python_whitespace(c: char) -> bool {
    // Python's str.strip additionally recognizes these ASCII record separators.
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn quoted_json_size(input: &str) -> usize {
    // Python json.dumps(..., ensure_ascii=False): quotes/backslashes and ASCII
    // control characters are escaped, everything else contributes its original
    // UTF-8 byte length. Avoid allocating an intermediate string.
    if input.len() > MAX_LEGACY_JSON_BYTES {
        return MAX_LEGACY_JSON_BYTES + 1;
    }
    input.bytes().fold(2, |sum, byte| {
        sum + match byte {
            b'"' | b'\\' | 0x08 | b'\t' | b'\n' | 0x0c | b'\r' => 2,
            0x00..=0x1f => 6,
            _ => 1,
        }
    })
}

fn validate(value: &Value) -> Result<Vec<Item>, TodoError> {
    let list = value.as_array().ok_or(TodoError::NotAList)?;
    if list.len() > MAX_ITEMS {
        return Err(TodoError::TooManyItems);
    }

    let mut checked = Vec::with_capacity(list.len());
    let mut seen_in_progress = false;
    // Legacy size includes the array brackets and default JSON separator spaces.
    let mut size = 2;
    for item in list {
        let object = item.as_object().ok_or(TodoError::InvalidItem)?;
        let status = Status::parse(object.get("status"))?;
        let content = object
            .get("content")
            .and_then(Value::as_str)
            .filter(|text| !text.chars().all(python_whitespace))
            .ok_or(TodoError::EmptyContent)?;
        let active_form = object
            .get("activeForm")
            .map(|value| value.as_str().ok_or(TodoError::InvalidActiveForm))
            .transpose()?;
        if status == Status::InProgress {
            if seen_in_progress {
                return Err(TodoError::MultipleInProgress);
            }
            seen_in_progress = true;
        }

        size += if checked.is_empty() {
            0
        } else {
            2 /* comma + space */
        };
        size += b"{\"content\": ".len() + quoted_json_size(content);
        size += b", \"status\": ".len() + quoted_json_size(status.as_str());
        if let Some(active_form) = active_form {
            size += b", \"activeForm\": ".len() + quoted_json_size(active_form);
        }
        size += 1; // object close
        if size > MAX_LEGACY_JSON_BYTES {
            return Err(TodoError::TooLarge);
        }

        // Legacy projects away unrecognized item keys, without trimming data.
        checked.push(Item {
            content: content.to_owned(),
            status,
            active_form: active_form.map(str::to_owned),
        });
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan_with(list: Value) -> Result<Value, TodoError> {
        TodoPlan::default().replace(Some(&json!({"todos": list})))
    }

    #[test]
    fn equivalent_envelopes_and_order_without_external_or_durable_state() {
        let mut first = TodoPlan::default();
        let second = TodoPlan::default();
        assert_eq!(first.read(None), Ok(json!({"todos": []})));
        let items = json!([
            {"content":"  Synthetic task ✓  ","status":"pending","discard":"unknown"},
            {"content":"Synthetic task 2","status":"in_progress","activeForm":""},
            {"content":"Synthetic task 3","status":"completed"}
        ]);
        let expected = json!({"todos":[
            {"content":"  Synthetic task ✓  ","status":"pending"},
            {"content":"Synthetic task 2","status":"in_progress","activeForm":""},
            {"content":"Synthetic task 3","status":"completed"}
        ]});
        assert_eq!(
            first.replace(Some(&json!({"todos":items}))),
            Ok(expected.clone())
        );
        let mut outgoing = first.read(Some(&json!({}))).unwrap();
        assert_eq!(outgoing, expected);
        outgoing["todos"] = Value::Null;
        assert_eq!(first.read(None), Ok(expected));
        assert_eq!(second.read(None), Ok(json!({"todos":[]})));
        assert_eq!(TodoPlan::default().read(None), Ok(json!({"todos":[]})));
        assert_eq!(
            first.replace(Some(&json!({"todos":[]}))),
            Ok(json!({"todos":[]}))
        );
    }

    #[test]
    fn validation_rejects_bad_shapes_without_overwriting_the_plan() {
        let mut state = TodoPlan::default();
        let prior = json!({"todos":[{"content":"synthetic fixture","status":"pending"}]});
        assert_eq!(state.replace(Some(&prior)), Ok(prior.clone()));
        for (args, error) in [
            (
                json!({"todos":[],"project":"remote override"}),
                TodoError::UnexpectedArguments,
            ),
            (json!({"not_todos":[]}), TodoError::UnexpectedArguments),
            (json!({"todos":null}), TodoError::NotAList),
            (json!({"todos":[null]}), TodoError::InvalidItem),
            (
                json!({"todos":[{"content":"synthetic","status":"unknown"}]}),
                TodoError::InvalidStatus,
            ),
            (
                json!({"todos":[{"content":"synthetic","status":[]}]}),
                TodoError::InvalidStatus,
            ),
            (
                json!({"todos":[{"status":"completed"}]}),
                TodoError::EmptyContent,
            ),
            (
                json!({"todos":[{"content":17,"status":"completed"}]}),
                TodoError::EmptyContent,
            ),
            (
                json!({"todos":[{"content":" \t\u{1c}\u{1f}\u{2003}","status":"completed"}]}),
                TodoError::EmptyContent,
            ),
            (
                json!({"todos":[{"content":"synthetic","status":"pending","activeForm":null}]}),
                TodoError::InvalidActiveForm,
            ),
            (
                json!({"todos":[{"content":"task one","status":"in_progress"},{"content":"task two","status":"in_progress"}]}),
                TodoError::MultipleInProgress,
            ),
        ] {
            assert_eq!(state.replace(Some(&args)), Err(error));
            assert_eq!(state.read(None), Ok(prior.clone()));
            assert!(!error.client_text().contains("fixture"));
        }
        assert_eq!(
            state.read(Some(&json!({"project":"override"}))),
            Err(TodoError::UnexpectedArguments)
        );
    }

    #[test]
    fn two_hundred_items_are_allowed_but_no_more() {
        let item = json!({"content":"a","status":"pending"});
        assert!(plan_with(Value::Array(vec![item.clone(); MAX_ITEMS])).is_ok());
        assert_eq!(
            plan_with(Value::Array(vec![item; MAX_ITEMS + 1])),
            Err(TodoError::TooManyItems)
        );
    }

    #[test]
    fn exact_legacy_utf8_encoding_budget_counts_ascii_unicode_and_escapes() {
        let base = br#"[{"content": "", "status": "pending"}]"#.len();
        let room = MAX_LEGACY_JSON_BYTES - base;
        for pieces in ["a", "雪", "\"", "\r", "x\u{001b}", "a💡"] {
            let quoted = quoted_json_size(pieces) - 2;
            // A non-whitespace anchor also exercises the full budget for CR.
            let mut boundary = "a".to_owned();
            boundary.push_str(&pieces.repeat((room - 1) / quoted));
            boundary.push_str(&"a".repeat((room - 1) % quoted));
            assert_eq!(
                quoted_json_size(&boundary) + base - 2,
                MAX_LEGACY_JSON_BYTES
            );
            assert!(plan_with(json!([{"content":boundary,"status":"pending"}])).is_ok());
            boundary.push('x');
            assert_eq!(
                plan_with(json!([{"content":boundary,"status":"pending"}])),
                Err(TodoError::TooLarge)
            );
        }
    }

    #[test]
    fn cap_includes_optional_fields_and_spaces_between_entries() {
        let base = br#"[{"content": "A", "status": "completed", "activeForm": ""}, {"content": "B", "status": "pending"}]"#.len();
        let at_limit = "x".repeat(MAX_LEGACY_JSON_BYTES - base);
        let batch = |active_form: &str| {
            json!([
                {"content":"A","status":"completed","activeForm":active_form,"ignored":"unused"},
                {"content":"B","status":"pending"}
            ])
        };
        assert!(plan_with(batch(&at_limit)).is_ok());
        assert_eq!(
            plan_with(batch(&(at_limit + "x"))),
            Err(TodoError::TooLarge)
        );
    }
}
