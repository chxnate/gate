//! Native, locally enabled undo for one existing text file on the Projects shelf.
//! This module registers no MCP tool; only an authorized editor may call the method.
//! A v1 record proves neither the committed post-edit bytes nor later file identity.
//! Undo therefore requires the caller to supply the complete approved current text,
//! obtained independently of the recovery record. We validate that exact snapshot
//! against the existing target under the same exclusive handle used for commit.

use super::{
    BACKUP_ERROR, DIR_ACCESS, DISALLOWED_ATTRS, ENCRYPTED_REFUSAL, EditFailure,
    FILE_ATTRIBUTE_ENCRYPTED, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA, INVALID,
    MAX_PATH_BYTES, MAX_TEXT, NativeOpen, ProjectEditError, ProjectFiles, READ_ACCESS,
    RECOVERY_DIR, RECOVERY_SLOTS, UNAVAILABLE, approved_text, check_dir, check_file,
    check_proposal_path, commit_or_restore, normalized_name_is, open_directory,
    open_relative_native, path_parts, read_approved_file, recovery_id, safe_recovery_handle,
    save_recovery,
};
use serde_json::{Value, json};
use std::{ffi::OsStr, fs::File, io::Read, os::windows::fs::MetadataExt};

const MAGIC: &[u8] = b"PCBridge4 project recovery v1\n";
const MAX_RECORD: usize = MAGIC.len() + MAX_PATH_BYTES + 1 + 5 + 2 + MAX_TEXT;
pub(super) const MAX_EXPECTED_CURRENT: usize = 8 * 1024;
const BAD_RECORD: &str = "The selected project recovery copy is unavailable or invalid.";
const BAD_SLOT: &str = "The recovery ID must be a canonical project-01 through project-64 slot.";
const BAD_CURRENT: &str = "Expected current text must be the entire approved file, up to 8 KiB.";
const WRONG_TARGET: &str = "The recovery copy does not match the approved project file.";
const STALE_CURRENT: &str =
    "The current file does not exactly match the supplied complete text; no file was changed.";
const ALREADY_ORIGINAL: &str = "The file already matches the recovery copy; no file was changed.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestoreError {
    InvalidSlot,
    DifferentSlot,
    InvalidRecord,
    InvalidTarget,
    DifferentTarget,
    InvalidText,
    InvalidSnapshot,
    StaleCurrent,
    AlreadyOriginal,
}

impl From<RestoreError> for ProjectEditError {
    fn from(err: RestoreError) -> Self {
        match err {
            RestoreError::InvalidSlot | RestoreError::DifferentSlot => BAD_SLOT,
            RestoreError::InvalidRecord | RestoreError::InvalidText => BAD_RECORD,
            RestoreError::InvalidTarget | RestoreError::DifferentTarget => WRONG_TARGET,
            RestoreError::InvalidSnapshot => BAD_CURRENT,
            RestoreError::StaleCurrent => STALE_CURRENT,
            RestoreError::AlreadyOriginal => ALREADY_ORIGINAL,
        }
        .into()
    }
}

fn slot_id(id: &str) -> Option<u8> {
    let suffix = id.strip_prefix("project-")?.as_bytes();
    match suffix {
        [a, b] if a.is_ascii_digit() && b.is_ascii_digit() => {
            let id = (a - b'0') * 10 + (b - b'0');
            (1..=RECOVERY_SLOTS).contains(&id).then_some(id)
        }
        _ => None,
    }
}

fn relative_shape(path: &str) -> bool {
    !path.is_empty() && path_parts(path).is_ok_and(|parts| !parts.is_empty())
}

struct VerifiedCurrent<'current>(&'current [u8]);

fn check_snapshot(expected: &[u8]) -> Result<(), RestoreError> {
    if expected.len() <= MAX_EXPECTED_CURRENT && approved_text(expected).is_ok() {
        Ok(())
    } else {
        Err(RestoreError::InvalidSnapshot)
    }
}

fn verify_current<'current>(
    expected: &[u8],
    locked_actual: &'current [u8],
) -> Result<VerifiedCurrent<'current>, RestoreError> {
    check_snapshot(expected)?;
    if locked_actual != expected {
        return Err(RestoreError::StaleCurrent);
    }
    Ok(VerifiedCurrent(locked_actual))
}

struct RestoreBinding<'a> {
    selected_slot: &'a str,
    verified_slot: &'a str,
    approved_relative: &'a str,
}

/// Exact writer framing. Keep content bytes borrowed and never return any field to MCP.
fn check_record<'record>(
    record: &'record [u8],
    binding: RestoreBinding<'_>,
    current: &VerifiedCurrent<'_>,
) -> Result<&'record str, RestoreError> {
    let selected = slot_id(binding.selected_slot).ok_or(RestoreError::InvalidSlot)?;
    let verified = slot_id(binding.verified_slot).ok_or(RestoreError::InvalidSlot)?;
    if selected != verified {
        return Err(RestoreError::DifferentSlot);
    }
    if record.len() > MAX_RECORD || !record.starts_with(MAGIC) {
        return Err(RestoreError::InvalidRecord);
    }

    let after = &record[MAGIC.len()..];
    let path_end = after
        .iter()
        .take(MAX_PATH_BYTES + 1)
        .position(|&b| b == b'\n')
        .ok_or(RestoreError::InvalidRecord)?;
    let relative =
        std::str::from_utf8(&after[..path_end]).map_err(|_| RestoreError::InvalidTarget)?;
    if !relative_shape(relative) || !relative_shape(binding.approved_relative) {
        return Err(RestoreError::InvalidTarget);
    }
    if relative != binding.approved_relative {
        return Err(RestoreError::DifferentTarget);
    }
    // The native caller also checks the provider's file extension and folder policy before I/O.
    check_proposal_path(relative).map_err(|_| RestoreError::InvalidTarget)?;

    let rest = &after[path_end + 1..];
    let n = rest
        .iter()
        .take(6)
        .position(|&b| b == b'\n')
        .ok_or(RestoreError::InvalidRecord)?;
    let digits = &rest[..n];
    if digits.is_empty()
        || (digits.len() != 1 && digits[0] == b'0')
        || !digits.iter().all(u8::is_ascii_digit)
    {
        return Err(RestoreError::InvalidRecord);
    }
    let size = digits
        .iter()
        .fold(0usize, |v, b| v * 10 + (b - b'0') as usize);
    let payload = rest
        .get(n + 1..)
        .and_then(|b| b.strip_prefix(b"\n"))
        .ok_or(RestoreError::InvalidRecord)?;
    if size > MAX_TEXT || payload.len() != size {
        return Err(RestoreError::InvalidRecord);
    }
    let before = approved_text(payload).map_err(|_| RestoreError::InvalidText)?;
    if payload == current.0 {
        return Err(RestoreError::AlreadyOriginal);
    }
    Ok(before)
}

struct LockedRecovery {
    record: Vec<u8>,
    _record_handle: File,
    _directory_handle: File,
}

fn read_locked_recovery(parent: &File, id: &str) -> Result<LockedRecovery, ProjectEditError> {
    // Defense in depth: the file name is formed only from a canonical opaque slot.
    let slot = slot_id(id).ok_or(RestoreError::InvalidSlot)?;
    let dir = open_relative_native(
        parent,
        OsStr::new(RECOVERY_DIR),
        NativeOpen {
            access: DIR_ACCESS,
            share: FILE_SHARE_READ | FILE_SHARE_WRITE,
            // Match the checked recovery-status open. Combining FILE_DIRECTORY_FILE with
            // the no-reparse native read flags can be rejected with STATUS_INVALID_PARAMETER.
            ..NativeOpen::READ
        },
    )
    .map_err(|_| BAD_RECORD)?;
    check_dir(&dir, DISALLOWED_ATTRS).map_err(|_| BAD_RECORD)?;
    if !normalized_name_is(&dir, RECOVERY_DIR) {
        return Err(BAD_RECORD.into());
    }

    let name = format!("{}.recovery", recovery_id(slot));
    let mut record_file =
        open_relative_native(&dir, OsStr::new(&name), NativeOpen::READ).map_err(|_| BAD_RECORD)?;
    if !safe_recovery_handle(&record_file, &name) {
        return Err(BAD_RECORD.into());
    }
    let meta = record_file.metadata().map_err(|_| BAD_RECORD)?;
    if meta.len() > MAX_RECORD as u64 || meta.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0 {
        return Err(BAD_RECORD.into());
    }
    let mut record = Vec::with_capacity(meta.len() as usize);
    (&mut record_file)
        .take((MAX_RECORD + 1) as u64)
        .read_to_end(&mut record)
        .map_err(|_| BAD_RECORD)?;
    if record.len() as u64 != meta.len() || !safe_recovery_handle(&record_file, &name) {
        return Err(BAD_RECORD.into());
    }
    Ok(LockedRecovery {
        record,
        _record_handle: record_file,
        _directory_handle: dir,
    })
}

impl ProjectFiles {
    /// Undo an existing file's contents only after the owner has enabled project editing.
    /// The file name, location, and source recovery record are never changed. Like
    /// exact replacement, this is durably recoverable but not crash-atomic.
    pub(crate) fn restore_text(
        &self,
        rel: &str,
        selected_slot: &str,
        expected_current: &str,
    ) -> Result<Value, ProjectEditError> {
        if self.allow.is_some() {
            return Err(INVALID.into());
        }
        let slot = slot_id(selected_slot).ok_or(RestoreError::InvalidSlot)?;
        let verified_slot = recovery_id(slot);
        check_snapshot(expected_current.as_bytes())?;
        check_proposal_path(rel)?;
        let parts = path_parts(rel)?;
        let (name, dirs) = parts.split_last().ok_or(INVALID)?;
        self.check_read_name(name, dirs)?;

        let ancestry = open_directory(&self.root, dirs)?;
        let parent = ancestry.last().unwrap_or(&self.root);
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
        let meta = target.metadata().map_err(|_| UNAVAILABLE)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0 {
            return Err(ENCRYPTED_REFUSAL.into());
        }
        if meta.len() != expected_current.len() as u64 {
            return Err(RestoreError::StaleCurrent.into());
        }
        let actual_current = read_approved_file(&target)?;
        let current = verify_current(expected_current.as_bytes(), actual_current.as_bytes())?;

        let recovery_parent = self.recovery_parent.as_ref().ok_or(BAD_RECORD)?;
        let source = read_locked_recovery(recovery_parent, &verified_slot)?;
        let before = check_record(
            &source.record,
            RestoreBinding {
                selected_slot,
                verified_slot: &verified_slot,
                approved_relative: rel,
            },
            &current,
        )?;
        let recovery = save_recovery(recovery_parent, rel, current.0)?;
        let new_recovery_id = recovery_id(recovery.slot);
        // Check the new, pinned record's metadata as well as the writer's durable byte readback.
        if !safe_recovery_handle(&recovery._backup, &format!("{new_recovery_id}.recovery")) {
            return Err(BACKUP_ERROR.into());
        }
        // All target ancestors, the target, and both recovery handles remain open through
        // commit or its in-place rollback. A failed backup never enters this function.
        match commit_or_restore(&mut target, current.0, before.as_bytes()) {
            Ok(()) => Ok(json!({
                "restored": true,
                "sourceRecoveryId": verified_slot,
                "recoveryId": new_recovery_id,
                "resultingBytes": before.len(),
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
    use super::*;

    const REL: &str = "Demo/src/main.rs";
    const SLOT: &str = "project-01";

    fn record(rel: &str, body: &[u8]) -> Vec<u8> {
        let mut r =
            format!("PCBridge4 project recovery v1\n{rel}\n{}\n\n", body.len()).into_bytes();
        r.extend_from_slice(body);
        r
    }

    fn binding(relative: &str) -> RestoreBinding<'_> {
        RestoreBinding {
            selected_slot: SLOT,
            verified_slot: SLOT,
            approved_relative: relative,
        }
    }

    fn check<'a>(r: &'a [u8], current: &[u8]) -> Result<&'a str, RestoreError> {
        check_record(r, binding(REL), &verify_current(b"new", current)?)
    }

    #[test]
    fn canonical_round_trip_preserves_exact_body_bytes() {
        for body in ["", "old\r\n", "α\n\nβ\n", "PCBridge4 project recovery v1\n"] {
            assert_eq!(check(&record(REL, body.as_bytes()), b"new"), Ok(body));
        }
        let body = "x".repeat(MAX_TEXT);
        assert_eq!(
            check(&record(REL, body.as_bytes()), b"new"),
            Ok(body.as_str())
        );
    }

    #[test]
    fn exact_slot_range_and_independent_handle_binding() {
        for i in 1..=RECOVERY_SLOTS {
            assert_eq!(slot_id(&recovery_id(i)), Some(i));
        }
        for bad in [
            "project-00",
            "project-65",
            "project-1",
            "project-001",
            "Project-01",
            "project-١١",
            "project-01.recovery",
            "project-01 ",
            "../project-01",
        ] {
            assert_eq!(slot_id(bad), None);
        }
        let current = verify_current(b"new", b"new").unwrap();
        let r = record(REL, b"old");
        assert_eq!(
            check_record(
                &r,
                RestoreBinding {
                    verified_slot: "project-02",
                    ..binding(REL)
                },
                &current,
            ),
            Err(RestoreError::DifferentSlot),
        );
    }

    #[test]
    fn invalid_header_numbers_and_lengths_are_not_normalized() {
        let prefix = [MAGIC, REL.as_bytes(), b"\n"].concat();
        for tail in [
            b"03\n\nold".as_slice(),
            b"+3\n\nold",
            b"3\r\n\nold",
            b"3\nold",
            b"\n\n",
            b"2\n\nold",
            b"4\n\nold",
            b"65537\n\n",
            b"999999\n\n",
            b"3\n\nold\n",
        ] {
            let r = [prefix.as_slice(), tail].concat();
            assert_eq!(check(&r, b"new"), Err(RestoreError::InvalidRecord));
        }
        assert_eq!(
            check(b"PCBridge4 project recovery v2\n", b"new"),
            Err(RestoreError::InvalidRecord)
        );
    }

    #[test]
    fn paths_are_bound_and_protected_instructions_remain_ineligible() {
        for p in [
            "/Demo/x.rs",
            "Demo/../x.rs",
            "a\\b.rs",
            "C:foo",
            ".git/a",
            "a/NUL.txt",
            "a/COM3.txt",
            "a//b.rs",
            "a/b.",
            "a/ b",
            "a/\nx",
        ] {
            assert!(!relative_shape(p));
        }
        assert_eq!(
            check(&record("demo/src/main.rs", b"old"), b"new"),
            Err(RestoreError::DifferentTarget),
        );
        let p = "Demo/src/AGENTS.md";
        let r = record(p, b"old");
        assert_eq!(
            check_record(&r, binding(p), &VerifiedCurrent(b"new")),
            Err(RestoreError::InvalidTarget),
        );
    }

    #[test]
    fn whole_snapshot_cap_and_approved_text_guard() {
        let r = record(REL, b"old");
        assert_eq!(check(&r, b"ned"), Err(RestoreError::StaleCurrent));
        assert_eq!(check(&r, b"prefix-new"), Err(RestoreError::StaleCurrent));
        assert_eq!(check(&r, b"new\n"), Err(RestoreError::StaleCurrent));
        assert_eq!(
            check(&record(REL, b"new"), b"new"),
            Err(RestoreError::AlreadyOriginal)
        );
        for raw in [b"\xff".as_slice(), b"\0", b"\x1b"] {
            assert_eq!(
                check(&record(REL, raw), b"new"),
                Err(RestoreError::InvalidText)
            );
            assert_eq!(check_snapshot(raw), Err(RestoreError::InvalidSnapshot));
        }
        assert!(check_snapshot(b"").is_ok());
        assert!(check_snapshot(&vec![b'x'; MAX_EXPECTED_CURRENT]).is_ok());
        assert_eq!(
            check_snapshot(&vec![b'x'; MAX_EXPECTED_CURRENT + 1]),
            Err(RestoreError::InvalidSnapshot),
        );
    }
}
