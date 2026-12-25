//! Bounded Git HEAD metadata for a project placed on the local Projects shelf.
//!
//! Include as a child of project_files. The adapter uses only its held native
//! workspace handle and one immediate project folder name, never an absolute
//! path, external grant, or parent-directory discovery. No Git process,
//! config, hooks, history, refs, object database, or gitdir pointer is used.

#[path = "project_git_read.rs"]
pub(crate) mod project_git_read;

use super::{
    DISALLOWED_ATTRS, ProjectFiles, check_dir, has_obvious_secret, normalized_name_is,
    open_checked, open_relative, safe_component, safe_dir_name,
};

use serde_json::{Value, json};
use std::{ffi::OsStr, fs::File, io::Read, os::windows::fs::MetadataExt};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_HIDDEN, FILE_READ_ATTRIBUTES, FILE_TRAVERSE,
    SYNCHRONIZE,
};

const MAX_RECORD_BYTES: usize = 256;
const MAX_BRANCH_BYTES: usize = 160;
const MAX_PARTS: usize = 8;
const EXTERNAL_ALIAS: &str = "ApprovedProject";
const REF_PREFIX: &str = "ref: refs/heads/";
const UNAVAILABLE: &str =
    "Bounded Git HEAD metadata is unavailable for the currently approved project.";

#[derive(Debug, PartialEq, Eq)]
enum Head<'a> {
    // A symbolic HEAD alone does not prove the branch exists (it could be unborn).
    Symbolic(&'a str),
    // A prefix, not an independently verified object or a full token-shaped string.
    Detached(&'a str),
}

fn branch_ok(branch: &str) -> bool {
    if branch.is_empty()
        || branch.len() > MAX_BRANCH_BYTES
        || branch.split('/').count() > MAX_PARTS
        || has_obvious_secret(branch)
    {
        return false;
    }
    branch.split('/').all(|part| {
        !part.is_empty()
            && part.len() <= 63
            && safe_component(part)
            && !part.starts_with('-')
            && !part.eq_ignore_ascii_case("HEAD")
            && !part.to_ascii_lowercase().ends_with(".lock")
            && !part.contains("..")
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            && !part
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| {
                    word.len() >= 32
                        && (word.bytes().all(|b| b.is_ascii_hexdigit())
                            || word.bytes().any(|b| b.is_ascii_digit()))
                })
    })
}

fn parse_record(bytes: &[u8]) -> Option<Head<'_>> {
    if bytes.len() > MAX_RECORD_BYTES {
        return None;
    }
    // Accept Git's conventional final LF and Windows CRLF, but not a second
    // line, trailing spaces, BOM, embedded NUL, or freeform gitdir pointers.
    let line = std::str::from_utf8(bytes).ok()?;
    let line = if let Some(line) = line.strip_suffix('\n') {
        line.strip_suffix('\r').unwrap_or(line)
    } else {
        line
    };
    if let Some(branch) = line.strip_prefix(REF_PREFIX) {
        return branch_ok(branch).then_some(Head::Symbolic(branch));
    }
    if matches!(line.len(), 40 | 64)
        && line.bytes().all(|byte| byte.is_ascii_hexdigit())
        && line.bytes().any(|byte| byte != b'0')
    {
        return Some(Head::Detached(&line[..12]));
    }
    None
}

fn read_record(file: &File) -> Option<Value> {
    let meta = file.metadata().ok()?;
    if meta.len() > MAX_RECORD_BYTES as u64
        || meta.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0
    {
        return None;
    }
    // Bound the actual read even if the metadata changes. No arbitrary bytes,
    // file names, paths or raw errors can escape on failure.
    let mut bytes = Vec::with_capacity(MAX_RECORD_BYTES + 1);
    file.take((MAX_RECORD_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    parse_record(&bytes).map(head_value)
}

fn head_value(head: Head<'_>) -> Value {
    match head {
        Head::Symbolic(branch) => json!({
            "headKind": "symbolic", "branch": branch, "workingTreeChecked": false,
            "statusChecked": false, "objectVerified": false,
        }),
        Head::Detached(prefix) => json!({
            "headKind": "detached", "objectIdPrefix": prefix.to_ascii_lowercase(),
            "workingTreeChecked": false, "statusChecked": false, "objectVerified": false,
        }),
    }
}

fn head_from_pinned_root(root: &File) -> Option<Value> {
    // Hidden is typical for exactly ".git" on Windows; all the other
    // exclusions (reparse, system, offline, recall) and EFS still apply.
    // The initial open does not request FILE_READ_DATA and never dereferences
    // a gitdir pointer. check_dir rejects plain files before inspecting HEAD.
    let db = open_relative(
        root,
        OsStr::new(".git"),
        FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE,
    )
    .ok()?;
    check_dir(
        &db,
        (DISALLOWED_ATTRS & !FILE_ATTRIBUTE_HIDDEN) | FILE_ATTRIBUTE_ENCRYPTED,
    )
    .ok()?;
    if !normalized_name_is(&db, ".git") {
        return None;
    }

    // The existing checked open is relative to the held db handle, refuses
    // reparse/offline/alias/multi-link/non-disk files, and denies write and
    // delete sharing. Both parent handles stay live for the read.
    let file = open_checked(&db, "HEAD", false).ok()?;
    read_record(&file)
}

fn workspace_project_name(project: &str) -> bool {
    safe_dir_name(project) && !project.eq_ignore_ascii_case(EXTERNAL_ALIAS)
}

/// Reads only an immediate real project's fixed ".git/HEAD" from the built-in
/// Projects workspace. Use ProjectFiles::workspace, not the curated/external
/// provider. This does not establish branch or object existence or Git status.
pub(crate) fn head_in_workspace(files: &ProjectFiles, project: &str) -> Result<Value, String> {
    if files.allow.is_some() || !workspace_project_name(project) {
        return Err(UNAVAILABLE.into());
    }

    let project_dir = open_checked(&files.root, project, true).map_err(|_| UNAVAILABLE)?;
    // The opened project and workspace handles are retained for the operation;
    // move, link, cloud recall and alias checks remain those of the provider.
    check_dir(&project_dir, DISALLOWED_ATTRS | FILE_ATTRIBUTE_ENCRYPTED)
        .map_err(|_| UNAVAILABLE)?;
    head_from_pinned_root(&project_dir).ok_or_else(|| UNAVAILABLE.to_owned())
}

#[cfg(test)]
mod tests {
    use super::super::{Allowlist, open_root};
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    const OID40: &str = "abcdef0123456789abcdef0123456789abcdef01";
    const OID64: &str = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

    #[test]
    fn symbolic_accepts_strict_local_names_with_lf_crlf_or_no_terminator() {
        for ending in ["", "\n", "\r\n"] {
            let line = format!("{REF_PREFIX}feature/PIER-012.paint_v2{ending}");
            assert_eq!(
                parse_record(line.as_bytes()),
                Some(Head::Symbolic("feature/PIER-012.paint_v2")),
            );
        }
    }

    #[test]
    fn detached_is_only_a_prefix_and_does_not_claim_an_object_exists() {
        for oid in [OID40, OID64] {
            let mut record = oid.to_ascii_uppercase();
            record.push('\n');
            let value = head_value(parse_record(record.as_bytes()).unwrap());
            assert_eq!(value["headKind"], "detached");
            assert_eq!(value["objectIdPrefix"], oid[..12].to_owned());
            assert_eq!(value["objectVerified"], false);
            assert_eq!(value["workingTreeChecked"], false);
            assert_eq!(value["statusChecked"], false);
            assert_eq!(value.as_object().unwrap().len(), 5);
            assert!(!value.to_string().contains(oid));
        }
    }

    #[test]
    fn rejects_oversize_extra_records_invalid_ids_and_gitdir_pointers() {
        for bad in [
            vec![],
            vec![0xff],
            vec![b'a'; MAX_RECORD_BYTES + 1],
            b"gitdir: ../elsewhere\n".to_vec(),
            b"ref: refs/remotes/origin/main\n".to_vec(),
            b"ref: refs/heads/main\nref: refs/heads/other\n".to_vec(),
            b"ref: refs/heads/main\r".to_vec(),
            b"ref: refs/heads/main\0".to_vec(),
            vec![b'0'; 64],
            vec![b'a'; 39],
            vec![b'g'; 40],
        ] {
            assert_eq!(parse_record(&bad), None);
        }
    }

    #[test]
    fn rejects_aliases_and_secret_like_ref_names() {
        for branch in [
            "",
            "/foo",
            "x//y",
            "x/",
            " a",
            "-bad",
            ".private",
            "fix.lock",
            "fix.LOCK",
            "main~2",
            "foo..bar",
            "foo@{2}",
            "NUL.txt",
            "a\\b",
            "foo:bar",
            "feature/HEAD",
            "a/b/c/d/e/f/g/h/i",
            "feature/credentials",
            "x/ghp_dummyexample012345",
            "x/1234567890abcdef1234567890abcdef",
        ] {
            assert!(!branch_ok(branch), "unexpectedly accepted synthetic ref");
        }
    }

    // Synthetic fixtures only. Never inspect the checkout or any real repo.
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "pcbridge4-git-fixture-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Fixture {
        fn create_workspace(&self) -> (PathBuf, ProjectFiles) {
            let app = self.0.join("PCBridge4");
            let shelf = app.join("workspace").join("Projects");
            fs::create_dir_all(&shelf).unwrap();
            (shelf, ProjectFiles::workspace(&app).unwrap())
        }
    }

    fn write_symbolic_at(root: &std::path::Path, branch: &[u8]) {
        let db = root.join(".git");
        fs::create_dir(&db).unwrap();
        fs::write(db.join("HEAD"), branch).unwrap();
    }

    fn remove_git_fixture(root: &std::path::Path) {
        let db = root.join(".git");
        let _ = fs::remove_file(db.join("HEAD"));
        let _ = fs::remove_file(db.join("FIXTURE"));
        let _ = fs::remove_dir(&db);
        let _ = fs::remove_file(&db);
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Remove only the exact synthetic entries this fixture creates.
            let app = self.0.join("PCBridge4");
            let workspace = app.join("workspace");
            let shelf = workspace.join("Projects");
            for path in [
                shelf.join("Pier 07").join("Nested"),
                shelf.join("Pier 07"),
                shelf.join(EXTERNAL_ALIAS),
                shelf.clone(),
                workspace,
                app,
            ] {
                remove_git_fixture(&path);
                let _ = fs::remove_dir(&path);
                if path == shelf.join("Pier 07") {
                    let _ = fs::remove_file(&path);
                }
            }
            remove_git_fixture(&self.0);
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn workspace_metadata_opens_only_one_immediate_real_project() {
        let fixture = Fixture::new();
        let (shelf, files) = fixture.create_workspace();
        let project = shelf.join("Pier 07");
        fs::create_dir(&project).unwrap();
        write_symbolic_at(&project, b"ref: refs/heads/main\n");
        let nested = project.join("Nested");
        fs::create_dir(&nested).unwrap();
        write_symbolic_at(&nested, b"ref: refs/heads/ignore-me\n");
        // Even a usable HEAD directly on the shelf or in the reserved alias
        // must not become a fallback repository or an accessible project.
        write_symbolic_at(&shelf, b"ref: refs/heads/ignore-me\n");
        let reserved = shelf.join(EXTERNAL_ALIAS);
        fs::create_dir(&reserved).unwrap();
        write_symbolic_at(&reserved, b"ref: refs/heads/ignore-me\n");

        let answer = head_in_workspace(&files, "Pier 07").unwrap();
        assert_eq!(answer["headKind"], "symbolic");
        assert_eq!(answer["branch"], "main");
        assert_eq!(answer["workingTreeChecked"], false);
        assert_eq!(answer["statusChecked"], false);
        assert_eq!(answer["objectVerified"], false);
        assert_eq!(answer.as_object().unwrap().len(), 5);

        for invalid in [
            "",
            ".",
            "..",
            ".git",
            "ApprovedProject",
            "aPpRoVeDpRoJeCt",
            "ApprovedProject/X",
            "Pier 07/Nested",
            "Pier 07\\Nested",
            "Pier 07/",
            "/Pier 07",
            "..\\Pier 07",
            "Pier 07:HEAD",
            "Pier 07.",
            " Pier 07",
            "Pier 07 ",
            "NUL",
            "PRN",
            "COM1",
            "PCBridge4~1",
            r"C:\Pier 07",
            r"\\host\Pier 07",
            "Missing",
        ] {
            assert_eq!(
                head_in_workspace(&files, invalid),
                Err(UNAVAILABLE.to_owned())
            );
        }
    }

    #[test]
    fn workspace_metadata_rejects_curated_provider_even_with_valid_project() {
        let fixture = Fixture::new();
        let (shelf, files) = fixture.create_workspace();
        let project = shelf.join("Pier 07");
        fs::create_dir(&project).unwrap();
        write_symbolic_at(&project, b"ref: refs/heads/main\n");
        assert!(head_in_workspace(&files, "Pier 07").is_ok());
        let curated = ProjectFiles::new(
            &shelf,
            Allowlist {
                source_dirs: &["Pier 07"],
                root_docs: &[],
            },
        )
        .unwrap();
        assert_eq!(
            head_in_workspace(&curated, "Pier 07"),
            Err(UNAVAILABLE.to_owned())
        );
    }

    #[test]
    fn workspace_metadata_rejects_regular_file_or_gitdir_pointer() {
        let fixture = Fixture::new();
        let (shelf, files) = fixture.create_workspace();
        let project = shelf.join("Pier 07");
        fs::write(&project, b"not a project\n").unwrap();
        assert_eq!(
            head_in_workspace(&files, "Pier 07"),
            Err(UNAVAILABLE.to_owned())
        );
        fs::remove_file(&project).unwrap();
        fs::create_dir(&project).unwrap();
        // A malicious path pointer isn't a separate layout this adapter supports.
        fs::write(project.join(".git"), b"gitdir: ../elsewhere\n").unwrap();
        assert_eq!(
            head_in_workspace(&files, "Pier 07"),
            Err(UNAVAILABLE.to_owned())
        );
    }

    #[test]
    fn pinned_synthetic_tree_reads_symbolic_and_never_claims_clean() {
        let fixture = Fixture::new();
        let db = fixture.0.join(".git");
        fs::create_dir(&db).unwrap();
        fs::write(db.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        let root = open_root(&fixture.0).unwrap();
        let answer = head_from_pinned_root(&root).unwrap();
        assert_eq!(answer["branch"], "main");
        assert_eq!(answer["headKind"], "symbolic");
        assert_eq!(answer["workingTreeChecked"], false);
        assert_eq!(answer["objectVerified"], false);
        assert_eq!(answer["statusChecked"], false);
        assert_eq!(answer.as_object().unwrap().len(), 5);
    }

    #[test]
    fn pinned_synthetic_tree_refuses_a_multi_link_head() {
        let fixture = Fixture::new();
        let db = fixture.0.join(".git");
        fs::create_dir(&db).unwrap();
        fs::write(db.join("FIXTURE"), b"ref: refs/heads/synthetic\n").unwrap();
        fs::hard_link(db.join("FIXTURE"), db.join("HEAD")).unwrap();
        let root = open_root(&fixture.0).unwrap();
        assert!(head_from_pinned_root(&root).is_none());
    }

    #[test]
    fn pinned_synthetic_tree_refuses_pointer_file_and_oversized_head() {
        let fixture = Fixture::new();
        let db = fixture.0.join(".git");
        fs::write(&db, b"gitdir: ../other\n").unwrap();
        {
            let root = open_root(&fixture.0).unwrap();
            assert!(head_from_pinned_root(&root).is_none());
        }
        fs::remove_file(&db).unwrap();
        fs::create_dir(&db).unwrap();
        fs::write(db.join("HEAD"), vec![b'A'; MAX_RECORD_BYTES + 1]).unwrap();
        let root = open_root(&fixture.0).unwrap();
        assert!(head_from_pinned_root(&root).is_none());
    }
}
