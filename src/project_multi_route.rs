//! One-file, reviewed multi-edit for the native Projects writer.
//!
//! Install only on the same owner-authorized, serialized, recovery-aware route
//! as single-file edits. Parsing only plans against caller data. Compare the
//! entire reviewed snapshot under an exclusive handle before touching a file.
//! No external grant, implicit root, replace-all, cascading edit, or I/O retry.
use super::multi_plan::{self, ExactEdit, MultiEditPlan, PlanError};
use super::project_restore::MAX_EXPECTED_CURRENT;
use super::{
    BACKUP_ERROR, ENCRYPTED_REFUSAL, EditFailure, FILE_ATTRIBUTE_ENCRYPTED, FILE_WRITE_DATA,
    INVALID, MAX_PATH_BYTES, NativeOpen, ProjectEditError, ProjectFiles, READ_ACCESS, UNAVAILABLE,
    approved_text, check_file, check_fragments, check_proposal_path, commit_or_restore,
    normalized_name_is, open_directory, open_relative_native, path_parts, read_approved_file,
    recovery_id, safe_recovery_handle, save_recovery,
};
use serde_json::{Value, json};
use std::{ffi::OsStr, os::windows::fs::MetadataExt};

pub(crate) const NAME: &str = "project_replace_text_multi";
const EXTERNAL_ALIAS: &str = "ApprovedProject";
const BAD_ARGS: &str = "Supply only path, expectedCurrent, and edits.";
const BAD_PATH: &str = "Use an eligible relative file path inside the Bridge Projects workspace.";
const BAD_EDITS: &str =
    "Supply 1 to 16 exact edit objects; only old_string and new_string are supported.";
const BAD_PART: &str = "Each edit must change a nonempty anchor and use approved UTF-8 fragments of at most 4096 bytes each.";
const BAD_CURRENT: &str = "Supply the complete approved current UTF-8 file, up to 8192 bytes.";
const BAD_RESULT: &str = "The revised file must be approved UTF-8 text of at most 8192 bytes.";
const STALE: &str =
    "The locked file does not match expectedCurrent. No project content was changed.";

/// This binds an already validated candidate to the exact snapshot, batch and
/// lexical path from a single argument object. Do not log either byte buffer.
pub(crate) struct MultiRequest {
    path: String,
    expected: String,
    plan: MultiEditPlan,
}

pub(crate) fn tool_spec() -> Value {
    json!({
        "name": NAME,
        "description": "Apply a reviewed batch of unique, disjoint exact edits to one existing Bridge Projects text file. Match all anchors in the complete expectedCurrent input, not in prior edit results. File changes only if the current bytes still match and a recovery copy is verified. Requires user approval. Cannot edit the read-only alias or run commands.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type":"string", "minLength":1, "maxLength":MAX_PATH_BYTES,
                    "description":"Forward-slash path relative to the native Bridge Projects workspace."},
                "expectedCurrent": {"type":"string", "maxLength": MAX_EXPECTED_CURRENT,
                    "description":"Complete, exact current text including any BOM and line endings, up to 8192 UTF-8 bytes. The result must also fit this undo limit."},
                "edits": {"type":"array", "minItems":1, "maxItems":multi_plan::MAX_EDITS,
                    "description":"Unique exact anchors in original text and their replacements; at most 16384 UTF-8 bytes across all fragments.",
                    "items":{"type":"object","additionalProperties":false,
                        "required":["old_string","new_string"],
                        "properties":{
                            "old_string":{"type":"string","minLength":1,"maxLength":multi_plan::MAX_FRAGMENT_BYTES},
                            "new_string":{"type":"string","maxLength":multi_plan::MAX_FRAGMENT_BYTES}
                        }}}
            },
            "required": ["path", "expectedCurrent", "edits"],
            "additionalProperties": false
        },
        "annotations": {"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":false}
    })
}

fn bridge_component(part: &str) -> bool {
    let compact: String = part
        .split('.')
        .next()
        .unwrap_or(part)
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect();
    compact.contains("pcbridge")
        || compact
            .strip_prefix("bridge")
            .and_then(|rest| rest.bytes().next())
            .is_some_and(|b| b.is_ascii_digit())
}

fn write_path(rel: &str) -> Result<Vec<&str>, &'static str> {
    let parts = path_parts(rel).map_err(|_| BAD_PATH)?;
    let first = parts.first().ok_or(BAD_PATH)?;
    if first.eq_ignore_ascii_case(EXTERNAL_ALIAS)
        || parts.iter().any(|part| bridge_component(part))
        || check_proposal_path(rel).is_err()
    {
        return Err(BAD_PATH);
    }
    Ok(parts)
}

fn explain(err: PlanError) -> &'static str {
    use PlanError::*;
    match err {
        SnapshotTooLarge | InvalidUtf8 => BAD_CURRENT,
        EmptyEdits | TooManyEdits => BAD_EDITS,
        EmptyAnchor { .. } | UnchangedFragment { .. } | FragmentTooLarge { .. } => BAD_PART,
        EditsTooLarge => "Keep all edit fragments combined within 16384 UTF-8 bytes.",
        DuplicateAnchor { .. } | Overlap { .. } => "Anchors in a batch cannot repeat or overlap.",
        MissingAnchor { .. } | AmbiguousAnchor { .. } => {
            "Each anchor must occur exactly once in expectedCurrent, including overlapping occurrences."
        }
        ResultTooLarge => BAD_RESULT,
        NoNetChange => "The batch would not change the current text.",
    }
}

pub(crate) fn arguments(args: Option<&Value>) -> Result<(&str, MultiRequest), &'static str> {
    let object = args.and_then(Value::as_object).ok_or(BAD_ARGS)?;
    if object.len() != 3 {
        return Err(BAD_ARGS);
    }
    let path = object.get("path").and_then(Value::as_str).ok_or(BAD_PATH)?;
    write_path(path)?;
    let expected = object
        .get("expectedCurrent")
        .and_then(Value::as_str)
        .ok_or(BAD_CURRENT)?;
    if expected.len() > MAX_EXPECTED_CURRENT || approved_text(expected.as_bytes()).is_err() {
        return Err(BAD_CURRENT);
    }
    let list = object
        .get("edits")
        .and_then(Value::as_array)
        .ok_or(BAD_EDITS)?;
    if list.is_empty() || list.len() > multi_plan::MAX_EDITS {
        return Err(BAD_EDITS);
    }
    let mut edits = Vec::with_capacity(list.len());
    for entry in list {
        let edit = entry
            .as_object()
            .filter(|v| v.len() == 2)
            .ok_or(BAD_EDITS)?;
        let old_string = edit
            .get("old_string")
            .and_then(Value::as_str)
            .ok_or(BAD_EDITS)?;
        let new_string = edit
            .get("new_string")
            .and_then(Value::as_str)
            .ok_or(BAD_EDITS)?;
        check_fragments(old_string, new_string).map_err(|_| BAD_PART)?;
        edits.push(ExactEdit {
            old_string,
            new_string,
        });
    }
    let plan = multi_plan::plan(expected.as_bytes(), &edits).map_err(explain)?;
    // Independently check the complete new text; guards must also catch a
    // forbidden pattern spanning a fragment boundary. Matching the existing
    // restore limit means a successful operation remains undoable via MCP.
    if plan.candidate.len() > MAX_EXPECTED_CURRENT || approved_text(&plan.candidate).is_err() {
        return Err(BAD_RESULT);
    }
    Ok((
        path,
        MultiRequest {
            path: path.to_owned(),
            expected: expected.to_owned(),
            plan,
        },
    ))
}

impl ProjectFiles {
    /// Native recoverable write; all handles stay pinned through readback or rollback.
    /// Call only through the owner-authorized edit stage and its write permit.
    pub(crate) fn replace_multiple(
        &self,
        rel: &str,
        request: &MultiRequest,
    ) -> Result<Value, ProjectEditError> {
        if self.allow.is_some() || rel != request.path {
            return Err(INVALID.into());
        }
        let parts = write_path(rel)?;
        let (name, dirs) = parts.split_last().ok_or(INVALID)?;
        self.check_read_name(name, dirs)?;
        let chain = open_directory(&self.root, dirs)?;
        let parent = chain.last().unwrap_or(&self.root);
        let mut target = open_relative_native(
            parent,
            OsStr::new(name),
            NativeOpen {
                access: READ_ACCESS | FILE_WRITE_DATA,
                share: 0,
                ..NativeOpen::READ
            },
        )
        .map_err(|_| UNAVAILABLE)?;
        check_file(&target)?;
        if !normalized_name_is(&target, name) {
            return Err(UNAVAILABLE.into());
        }
        let metadata = target.metadata().map_err(|_| UNAVAILABLE)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0 {
            return Err(ENCRYPTED_REFUSAL.into());
        }
        if metadata.len() != request.expected.len() as u64 {
            return Err(STALE.into());
        }
        let actual = read_approved_file(&target)?;
        if actual.as_bytes() != request.expected.as_bytes() {
            return Err(STALE.into());
        }
        let recovery_parent = self.recovery_parent.as_ref().ok_or(BACKUP_ERROR)?;
        let recovery = save_recovery(recovery_parent, rel, actual.as_bytes())?;
        let id = recovery_id(recovery.slot);
        if !safe_recovery_handle(&recovery._backup, &format!("{id}.recovery")) {
            return Err(BACKUP_ERROR.into());
        }
        match commit_or_restore(&mut target, actual.as_bytes(), &request.plan.candidate) {
            Ok(()) => Ok(json!({
                "updated":true,
                "recoveryId":id,
                "resultingBytes":request.plan.candidate.len(),
                "appliedEdits":request.plan.matches.len(),
                "oldBytes":request.plan.removed_bytes,
                "replacementBytes":request.plan.inserted_bytes,
            })),
            Err(EditFailure::Restored) => Err(ProjectEditError::Restored),
            Err(EditFailure::RecoveryNeeded) => Err(ProjectEditError::RecoveryNeeded {
                slot: recovery.slot,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Allowlist;
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU32, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    const PATH: &str = "Demo/src/sample.txt";
    const ORIGINAL: &str = "\u{feff}red: 🐟\r\nblue: 7\r\n";
    const CHANGED: &str = "\u{feff}gray: 🐟\r\nblue: 8\r\n";

    fn args(path: &str, expected: &str, edits: Value) -> Value {
        json!({"path":path,"expectedCurrent":expected,"edits":edits})
    }

    fn example(path: &str) -> Value {
        args(
            path,
            ORIGINAL,
            json!([
                {"old_string":"blue: 7","new_string":"blue: 8"},
                {"old_string":"red","new_string":"gray"}
            ]),
        )
    }

    #[test]
    fn arguments_are_strict_and_use_bytes() {
        let good = example(PATH);
        let (path, parsed) = arguments(Some(&good)).unwrap();
        assert_eq!(path, PATH);
        assert_eq!(parsed.plan.candidate, CHANGED.as_bytes());
        let mut bad = good.clone();
        bad["root"] = json!(".");
        assert_eq!(arguments(Some(&bad)).err(), Some(BAD_ARGS));
        let mut bad = good.clone();
        bad["edits"][0]["replace_all"] = json!(false);
        assert_eq!(arguments(Some(&bad)).err(), Some(BAD_EDITS));
        let mut bad = good.clone();
        bad["edits"][0]["new_string"] = json!("🧭".repeat(1025));
        assert_eq!(arguments(Some(&bad)).err(), Some(BAD_PART));
        for rel in [
            "C:/Demo/src/sample.txt",
            "Demo/../sample.txt",
            "Demo\\src\\sample.txt",
            "/Demo/src/sample.txt",
            "approvedproject/Demo/src/sample.txt",
            "Demo/AGENTS.md",
            "PC Bridge 4/src/sample.txt",
            "Demo/src/pc_bridge_tools.rs",
            "Demo/src/bridge-2-tools.txt",
            "Demo/settings/sample.txt",
        ] {
            assert!(arguments(Some(&example(rel))).is_err(), "{rel}");
        }
    }

    #[test]
    fn candidate_obeys_undo_limit_and_complete_text_guard() {
        let full = format!("x{}", ".".repeat(MAX_EXPECTED_CURRENT - 1));
        let bad = args(PATH, &full, json!([{"old_string":"x","new_string":"xx"}]));
        assert_eq!(arguments(Some(&bad)).err(), Some(BAD_RESULT));
        // The fake marker only appears when the separate replacements meet.
        let bad = args(
            PATH,
            "aa bb",
            json!([
                {"old_string":"aa","new_string":"pass"},
                {"old_string":" bb","new_string":"word=synthetic-placeholder"}
            ]),
        );
        assert_eq!(arguments(Some(&bad)).err(), Some(BAD_RESULT));
    }

    struct Fixture {
        home: PathBuf,
        root: PathBuf,
        target: PathBuf,
    }
    impl Fixture {
        fn new(text: &str, with_settings: bool) -> Self {
            static COUNT: AtomicU32 = AtomicU32::new(0);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let base = std::env::temp_dir().canonicalize().unwrap();
            let home = base.join(format!(
                "bridge4-multi-{}-{now}-{}",
                std::process::id(),
                COUNT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&home).unwrap();
            let root = home.join("PCBridge4");
            let target = root.join("workspace/Projects").join(PATH);
            let f = Self { home, root, target };
            fs::create_dir_all(f.target.parent().unwrap()).unwrap();
            if with_settings {
                fs::create_dir(f.root.join("settings")).unwrap();
            }
            fs::write(&f.target, text).unwrap();
            f
        }

        fn files(&self) -> ProjectFiles {
            ProjectFiles::workspace(&self.root).unwrap()
        }

        fn recovery(&self) -> PathBuf {
            self.root.join("settings/ProjectRecovery")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Exact fixture entries only; no recursive cleanup.
            for name in ["project-01.recovery", "project-02.recovery"] {
                let _ = fs::remove_file(self.recovery().join(name));
            }
            let _ = fs::remove_file(&self.target);
            let _ = fs::remove_file(self.home.join("synthetic-link.txt"));
            for subdir in [
                "workspace/Projects/Demo/src",
                "workspace/Projects/Demo",
                "workspace/Projects",
                "workspace",
                "settings/ProjectRecovery",
                "settings",
            ] {
                let _ = fs::remove_dir(self.root.join(subdir));
            }
            let _ = fs::remove_dir(&self.root);
            let _ = fs::remove_dir(&self.home);
        }
    }

    #[test]
    fn native_commit_readback_recovery_and_existing_undo_use_one_disposable_file() {
        let fixture = Fixture::new(ORIGINAL, true);
        let files = fixture.files();
        let good = example(PATH);
        let (path, request) = arguments(Some(&good)).unwrap();
        let result = files.replace_multiple(path, &request).unwrap();
        assert_eq!(result["updated"], true);
        assert_eq!(result["appliedEdits"], 2);
        assert_eq!(result["resultingBytes"], CHANGED.len());
        assert_eq!(result["recoveryId"], "project-01");
        assert!(!result.to_string().contains("gray"));
        assert_eq!(fs::read(&fixture.target).unwrap(), CHANGED.as_bytes());
        let backup = fs::read(fixture.recovery().join("project-01.recovery")).unwrap();
        assert_eq!(
            backup,
            format!(
                "PCBridge4 project recovery v1\n{PATH}\n{}\n\n{ORIGINAL}",
                ORIGINAL.len()
            )
            .as_bytes()
        );
        let undo = files.restore_text(path, "project-01", CHANGED).unwrap();
        assert_eq!(undo["recoveryId"], "project-02");
        assert_eq!(fs::read(&fixture.target).unwrap(), ORIGINAL.as_bytes());
    }

    #[test]
    fn native_rejects_same_size_stale_content_and_no_backup_starts() {
        // The reviewed anchors are still unique after this unrelated change.
        let stale = ORIGINAL.replace('🐟', "🧭");
        assert_eq!(stale.len(), ORIGINAL.len());
        let fixture = Fixture::new(&stale, true);
        let files = fixture.files();
        let good = example(PATH);
        let (path, request) = arguments(Some(&good)).unwrap();
        assert_eq!(files.replace_multiple(path, &request), Err(STALE.into()));
        assert_eq!(fs::read(&fixture.target).unwrap(), stale.as_bytes());
        assert!(!fixture.recovery().exists());
    }

    #[test]
    fn native_refuses_missing_recovery_store_busy_handle_extra_link_or_curated_root() {
        let good = example(PATH);
        let (path, request) = arguments(Some(&good)).unwrap();
        {
            let fixture = Fixture::new(ORIGINAL, false);
            let files = fixture.files();
            assert_eq!(
                files.replace_multiple(path, &request),
                Err(BACKUP_ERROR.into())
            );
            assert_eq!(fs::read(&fixture.target).unwrap(), ORIGINAL.as_bytes());
        }
        let fixture = Fixture::new(ORIGINAL, true);
        let files = fixture.files();
        let file = fs::File::open(&fixture.target).unwrap();
        assert!(matches!(
            files.replace_multiple(path, &request),
            Err(ProjectEditError::Refused(_))
        ));
        drop(file);
        assert!(matches!(
            files.replace_multiple("Demo/src/different.txt", &request),
            Err(ProjectEditError::Refused(_))
        ));
        fs::hard_link(&fixture.target, fixture.home.join("synthetic-link.txt")).unwrap();
        assert!(matches!(
            files.replace_multiple(path, &request),
            Err(ProjectEditError::Refused(_))
        ));
        let curated = ProjectFiles::new(
            &fixture.root.join("workspace/Projects"),
            Allowlist {
                source_dirs: &["Demo"],
                root_docs: &[],
            },
        )
        .unwrap();
        assert!(matches!(
            curated.replace_multiple(path, &request),
            Err(ProjectEditError::Refused(_))
        ));
        assert_eq!(fs::read(&fixture.target).unwrap(), ORIGINAL.as_bytes());
        assert!(!fixture.recovery().exists());
    }
}
