//! Same-project, source-only UTF-8 copy. Never overwrites, moves, or deletes
//! either named path. Use only in the owner-authorized serialized write stage.
//! The validated source is held open through the existing staged create path.
use super::project_create::{self, CreateError, MAX_CREATE_BYTES, protected_name};
use super::{
    FILE_ATTRIBUTE_ENCRYPTED, FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, MAX_PATH_BYTES,
    ProjectFiles, VOLUME_NAME_NONE, check_proposal_path, open_checked, open_directory, path_parts,
    read_approved_file, safe_dir_name, safe_file_name,
};
use serde_json::{Value, json};
use std::{
    fs::File,
    os::windows::{fs::MetadataExt, io::AsRawHandle},
    path::Path,
};

pub(crate) const NAME: &str = "project_copy_text";
const EXTERNAL_ALIAS: &str = "ApprovedProject";
const BAD_ARGS: &str = "Supply only the source and destination project-relative paths.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CopyError {
    Path,
    SamePath,
    DifferentProject,
    Extension,
    Scope,
    SourceUnavailable,
    SourceUnsafe,
    Destination(CreateError),
    CleanupUnverified,
}

impl CopyError {
    pub(crate) fn client_text(self) -> &'static str {
        match self {
            Self::Path => "Use eligible file paths inside a named Bridge Projects project.",
            Self::SamePath => "Source and destination must be different file names.",
            Self::DifferentProject => {
                "Source and destination must be in the same project. Match the project's exact folder name."
            }
            Self::Extension => {
                "Copy only between approved source or documentation files of the same extension."
            }
            Self::Scope => {
                "Text copies require the dedicated Bridge Projects workspace, not an external read-only grant."
            }
            Self::SourceUnavailable => "The approved source could not be opened.",
            Self::SourceUnsafe => {
                "The source must be approved non-encrypted UTF-8 text of at most 8192 bytes."
            }
            Self::Destination(error) => error.client_text(),
            Self::CleanupUnverified => {
                "The copy outcome or temporary-file cleanup could not be verified."
            }
        }
    }
}

pub(crate) fn tool_spec() -> Value {
    let path = json!({"type":"string","minLength":1,"maxLength":MAX_PATH_BYTES});
    json!({
        "name": NAME,
        "description": "Copy up to 8192 bytes of approved source or documentation UTF-8, unchanged, to a new same-extension file in the same Bridge Projects project. Both parents must exist. Never overwrites, moves, or deletes existing files; does not copy folders, binary files, archives or external grants. Requires user approval.",
        "inputSchema":{"type":"object","properties":{"source":path,"destination":path},
            "required":["source","destination"],"additionalProperties":false},
        "annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":false}
    })
}

struct NamedFile<'a> {
    project: &'a str,
    parents: Vec<&'a str>,
    leaf: &'a str,
}

fn split_file(rel: &str) -> Result<NamedFile<'_>, CopyError> {
    let mut parents = path_parts(rel).map_err(|_| CopyError::Path)?;
    let leaf = parents.pop().ok_or(CopyError::Path)?;
    let project = *parents.first().ok_or(CopyError::Path)?;
    if project.eq_ignore_ascii_case(EXTERNAL_ALIAS) {
        return Err(CopyError::Scope);
    }
    if check_proposal_path(rel).is_err()
        || !safe_file_name(leaf)
        || protected_name(leaf)
        || parents
            .iter()
            .any(|part| !safe_dir_name(part) || protected_name(part))
    {
        return Err(CopyError::Path);
    }
    Ok(NamedFile {
        project,
        parents,
        leaf,
    })
}

fn check_pair<'a>(source: &'a str, destination: &str) -> Result<NamedFile<'a>, CopyError> {
    let src = split_file(source)?;
    let dst = split_file(destination)?;
    // Do not treat case-only distinct project directories as equivalent.
    if src.project != dst.project {
        return Err(CopyError::DifferentProject);
    }
    if source.eq_ignore_ascii_case(destination) {
        return Err(CopyError::SamePath);
    }
    let extension = |name: &str| {
        name.rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase())
    };
    if extension(src.leaf) != extension(dst.leaf) {
        return Err(CopyError::Extension);
    }
    Ok(src)
}

pub(crate) fn arguments(args: Option<&Value>) -> Result<(&str, &str), &'static str> {
    let object = args.and_then(Value::as_object).ok_or(BAD_ARGS)?;
    if object.len() != 2 {
        return Err(BAD_ARGS);
    }
    let source = object
        .get("source")
        .and_then(Value::as_str)
        .ok_or(BAD_ARGS)?;
    let destination = object
        .get("destination")
        .and_then(Value::as_str)
        .ok_or(BAD_ARGS)?;
    check_pair(source, destination).map_err(CopyError::client_text)?;
    Ok((source, destination))
}

/// Require the checked project handle to have the exact lexical name reused by
/// the staged creator. Even if an NTFS directory allows case-specific entries,
/// another directory cannot acquire the same name while this handle denies
/// delete/rename sharing.
fn exact_project_component(file: &File, name: &str) -> bool {
    let mut wide = [0u16; 1024];
    // SAFETY: both the File handle and the stated output storage are live.
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            wide.as_mut_ptr(),
            wide.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_NONE,
        )
    } as usize;
    len != 0
        && len < wide.len()
        && wide[..len]
            .rsplit(|&b| b == u16::from(b'\\'))
            .next()
            .is_some_and(|base| base.iter().copied().eq(name.encode_utf16()))
}

struct HeldSource {
    // Drop the source before releasing its verified directory chain.
    _file: File,
    _ancestors: Vec<File>,
    _project: File,
    text: String,
}

fn snapshot_source(files: &ProjectFiles, src: NamedFile<'_>) -> Result<HeldSource, CopyError> {
    files
        .check_read_name(src.leaf, &src.parents)
        .map_err(|_| CopyError::Path)?;
    let project =
        open_checked(&files.root, src.project, true).map_err(|_| CopyError::SourceUnavailable)?;
    if !exact_project_component(&project, src.project) {
        return Err(CopyError::DifferentProject);
    }
    let chain =
        open_directory(&project, &src.parents[1..]).map_err(|_| CopyError::SourceUnavailable)?;
    let source_file = open_checked(chain.last().unwrap_or(&project), src.leaf, false)
        .map_err(|_| CopyError::SourceUnavailable)?;
    let metadata = source_file
        .metadata()
        .map_err(|_| CopyError::SourceUnavailable)?;
    if metadata.len() > MAX_CREATE_BYTES as u64
        || metadata.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0
    {
        return Err(CopyError::SourceUnsafe);
    }
    let text = read_approved_file(&source_file).map_err(|_| CopyError::SourceUnsafe)?;
    if text.len() > MAX_CREATE_BYTES || text.len() as u64 != metadata.len() {
        return Err(CopyError::SourceUnsafe);
    }
    Ok(HeldSource {
        _file: source_file,
        _ancestors: chain,
        _project: project,
        text,
    })
}

/// Work only in the supplied fixed workspace. _app_root is used for disposable
/// fixtures; production creation independently checks the owner workspace.
pub(crate) fn copy_text(
    files: &ProjectFiles,
    _app_root: &Path,
    source: &str,
    destination: &str,
) -> Result<Value, CopyError> {
    if files.allow.is_some() {
        return Err(CopyError::Scope);
    }
    let src = snapshot_source(files, check_pair(source, destination)?)?;
    let text = &src.text;

    // Keep all source handles pinned until no-overwrite creation and readback
    // finish. The creator re-pins and matches the fixed workspace identity,
    // checks the destination policy, and publishes only an exclusive temp.
    #[cfg(not(test))]
    let result = project_create::create_text(files, destination, text);
    #[cfg(test)]
    let result = project_create::create_test_workspace(files, _app_root, destination, text);
    let metadata = result.map_err(|error| match error {
        CreateError::CleanupUnverified => CopyError::CleanupUnverified,
        other => CopyError::Destination(other),
    })?;
    if metadata["created"] != true || metadata["bytes"].as_u64() != Some(text.len() as u64) {
        return Err(CopyError::CleanupUnverified);
    }
    Ok(json!({"copied":true, "bytes":text.len()}))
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

    const SOURCE: &str = "Demo/src/primary.txt";
    const DEST: &str = "Demo/docs/copy.txt";
    const ORIGINAL: &str = "\u{feff}synthetic pier 🧭\r\nline two\r\n";

    fn args(source: &str, destination: &str) -> Value {
        json!({"source":source,"destination":destination})
    }

    #[test]
    fn parser_denies_scope_changes_and_unsupported_modes() {
        let valid = args(SOURCE, DEST);
        assert_eq!(arguments(Some(&valid)), Ok((SOURCE, DEST)));
        let mut overwrite = valid;
        overwrite["overwrite"] = json!(false);
        assert_eq!(arguments(Some(&overwrite)), Err(BAD_ARGS));
        for (source, dest) in [
            ("ApprovedProject/src/primary.txt", DEST),
            (SOURCE, "APPROVEDPROJECT/docs/copy.txt"),
            ("Demo/AGENTS.md", "Demo/docs/Info.md"),
            ("Demo/src/PCBridge4.rs", "Demo/src/Copy.rs"),
            ("Demo/src/conftest.py", "Demo/src/Copy.py"),
            (SOURCE, "Demo/docs/Agent.txt"),
            (SOURCE, "Other/docs/copy.txt"),
            (SOURCE, "demo/docs/copy.txt"),
            (SOURCE, "Demo/src/PRIMARY.txt"),
            (SOURCE, "Demo/src/copy.rs"),
            (SOURCE, "C:/Outside/copy.txt"),
            (SOURCE, "Demo/docs/../copy.txt"),
            (SOURCE, "Demo/docs/copy.txt:stream"),
            (SOURCE, "Demo/docs\\copy.txt"),
            (SOURCE, "Demo/docs/copy.zip"),
            (SOURCE, "Demo/docs/NUL.txt"),
            (SOURCE, "Demo/docs/COPY~1.txt"),
            (SOURCE, "Demo/docs/copy.txt."),
            (SOURCE, "//server/share/copy.txt"),
            (SOURCE, "README.txt"),
        ] {
            assert!(
                arguments(Some(&args(source, dest))).is_err(),
                "{source} -> {dest}"
            );
        }
    }

    struct Fixture {
        home: PathBuf,
        root: PathBuf,
        shelf: PathBuf,
    }

    impl Fixture {
        fn new(source: &[u8]) -> Self {
            static COUNT: AtomicU32 = AtomicU32::new(0);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let base = std::env::temp_dir().canonicalize().unwrap();
            let home = base.join(format!(
                "bridge4-copy-{}-{now}-{}",
                std::process::id(),
                COUNT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&home).unwrap();
            let root = home.join("PCBridge4");
            let shelf = root.join("workspace/Projects");
            let f = Self { home, root, shelf };
            fs::create_dir_all(f.shelf.join("Demo/src")).unwrap();
            fs::create_dir_all(f.shelf.join("Demo/docs")).unwrap();
            fs::write(f.shelf.join(SOURCE), source).unwrap();
            f
        }

        fn files(&self) -> ProjectFiles {
            ProjectFiles::workspace(&self.root).unwrap()
        }

        fn copy(&self, source: &str, destination: &str) -> Result<Value, CopyError> {
            copy_text(&self.files(), &self.root, source, destination)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Only our exact fixture entries; never recursively delete.
            for rel in [SOURCE, DEST, "Demo/src/second.txt"] {
                let _ = fs::remove_file(self.shelf.join(rel));
            }
            for rel in ["Demo/src", "Demo/docs", "Demo"] {
                let _ = fs::remove_dir(self.shelf.join(rel));
            }
            let _ = fs::remove_dir(&self.shelf);
            let _ = fs::remove_dir(self.root.join("workspace"));
            let _ = fs::remove_dir(&self.root);
            let _ = fs::remove_dir(&self.home);
        }
    }

    #[test]
    fn native_copy_is_exact_no_overwrite_and_does_not_return_text() {
        let fixture = Fixture::new(ORIGINAL.as_bytes());
        let result = fixture.copy(SOURCE, DEST).unwrap();
        assert_eq!(result, json!({"copied":true,"bytes":ORIGINAL.len()}));
        assert_eq!(
            fs::read(fixture.shelf.join(SOURCE)).unwrap(),
            ORIGINAL.as_bytes()
        );
        assert_eq!(
            fs::read(fixture.shelf.join(DEST)).unwrap(),
            ORIGINAL.as_bytes()
        );
        fs::write(fixture.shelf.join(DEST), b"do not replace").unwrap();
        assert_eq!(
            fixture.copy(SOURCE, DEST),
            Err(CopyError::Destination(CreateError::AlreadyExists))
        );
        assert_eq!(
            fs::read(fixture.shelf.join(DEST)).unwrap(),
            b"do not replace"
        );
        assert_eq!(
            fs::read_dir(fixture.shelf.join("Demo/docs"))
                .unwrap()
                .count(),
            1
        );
    }

    #[test]
    fn native_copy_does_not_create_a_parent_or_trust_case_aliases() {
        let fixture = Fixture::new(b"x");
        assert_eq!(
            fixture.copy(SOURCE, "Demo/missing/copy.txt"),
            Err(CopyError::Destination(CreateError::Unavailable))
        );
        assert!(!fixture.shelf.join("Demo/missing").exists());
        assert!(matches!(
            fixture.copy("demo/src/primary.txt", "demo/docs/copy.txt"),
            Err(CopyError::DifferentProject | CopyError::SourceUnavailable)
        ));
        assert!(!fixture.shelf.join(DEST).exists());
    }

    #[test]
    fn native_snapshot_excludes_writers_until_its_pinned_handle_is_released() {
        let fixture = Fixture::new(b"prior");
        let files = fixture.files();
        let target = fixture.shelf.join(SOURCE);
        let writer = fs::OpenOptions::new().write(true).open(&target).unwrap();
        let unavailable = copy_text(&files, &fixture.root, SOURCE, DEST).unwrap_err();
        assert_eq!(unavailable, CopyError::SourceUnavailable);
        assert!(!unavailable.client_text().contains("primary.txt"));
        assert!(!fixture.shelf.join(DEST).exists());
        drop(writer);

        let locked = snapshot_source(&files, check_pair(SOURCE, DEST).unwrap()).unwrap();
        assert_eq!(locked.text.as_bytes(), b"prior");
        assert!(fs::OpenOptions::new().write(true).open(&target).is_err());
        drop(locked);
        fs::write(&target, b"later").unwrap();
        assert_eq!(
            copy_text(&files, &fixture.root, SOURCE, DEST).unwrap()["bytes"],
            5
        );
        assert_eq!(fs::read(fixture.shelf.join(DEST)).unwrap(), b"later");
    }

    #[test]
    fn native_copy_does_not_replace_an_existing_destination_hard_link() {
        let fixture = Fixture::new(b"source");
        let guard = fixture.shelf.join("Demo/src/second.txt");
        fs::write(&guard, b"leave intact").unwrap();
        fs::hard_link(&guard, fixture.shelf.join(DEST)).unwrap();
        assert_eq!(
            fixture.copy(SOURCE, DEST),
            Err(CopyError::Destination(CreateError::AlreadyExists))
        );
        assert_eq!(fs::read(&guard).unwrap(), b"leave intact");
        assert_eq!(fs::read(fixture.shelf.join(DEST)).unwrap(), b"leave intact");
        assert_eq!(
            fs::read_dir(fixture.shelf.join("Demo/docs"))
                .unwrap()
                .count(),
            1
        );
    }

    #[test]
    fn native_copy_denies_unsafe_text_and_non_workspace_providers() {
        for content in [&[0xFFu8, b'z'][..], &[b'x'; MAX_CREATE_BYTES + 1]] {
            let fixture = Fixture::new(content);
            assert_eq!(fixture.copy(SOURCE, DEST), Err(CopyError::SourceUnsafe));
            assert!(!fixture.shelf.join(DEST).exists());
        }
        let fixture = Fixture::new(b"good");
        let curated = ProjectFiles::new(
            &fixture.shelf,
            Allowlist {
                source_dirs: &["Demo"],
                root_docs: &[],
            },
        )
        .unwrap();
        assert_eq!(
            copy_text(&curated, &fixture.root, SOURCE, DEST),
            Err(CopyError::Scope)
        );
        fs::hard_link(
            fixture.shelf.join(SOURCE),
            fixture.shelf.join("Demo/src/second.txt"),
        )
        .unwrap();
        assert_eq!(
            fixture.copy(SOURCE, DEST),
            Err(CopyError::SourceUnavailable)
        );
        assert!(!fixture.shelf.join(DEST).exists());
    }
}
