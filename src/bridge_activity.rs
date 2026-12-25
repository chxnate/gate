//! Bounded, best-effort diagnostics. Never write or display request data, paths or credentials.
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf, Prefix},
    sync::Mutex,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::SYSTEMTIME,
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_READONLY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType,
    },
    System::SystemInformation::GetSystemTime,
};

const NAME: &str = "project-activity.log";
const HEADER: &str = "PCBRIDGE4-ACTIVITY-V1\n";
const MAX_BYTES: usize = 4096;
const HISTORY: usize = 48;
const STAMP_LEN: usize = 23;
const FILE_PROTECTED: u32 = FILE_ATTRIBUTE_REPARSE_POINT
    | FILE_ATTRIBUTE_HIDDEN
    | FILE_ATTRIBUTE_SYSTEM
    | FILE_ATTRIBUTE_READONLY;

#[derive(Clone, Copy)]
#[allow(clippy::enum_variant_names)] // Project-specific diagnostic outcomes.
pub(crate) enum Event {
    ProjectStageStarted,
    ProjectStageStopped,
    ProjectListOk,
    ProjectReadOk,
    ProjectRequestDenied,
    ProjectRequestFailed,
    ProjectProposalOk,
    ProjectReplaceOk,
    ProjectCreateOk,
    ProjectRestoreOk,
    ToolReadOk,
    ToolActionOk,
}

impl Event {
    const ALL: [Self; 12] = [
        Self::ProjectStageStarted,
        Self::ProjectStageStopped,
        Self::ProjectListOk,
        Self::ProjectReadOk,
        Self::ProjectRequestDenied,
        Self::ProjectRequestFailed,
        Self::ProjectProposalOk,
        Self::ProjectReplaceOk,
        Self::ProjectCreateOk,
        Self::ProjectRestoreOk,
        Self::ToolReadOk,
        Self::ToolActionOk,
    ];

    const fn code(self) -> &'static str {
        match self {
            Self::ProjectStageStarted => "STARTED",
            Self::ProjectStageStopped => "STOPPED",
            Self::ProjectListOk => "LIST_OK",
            Self::ProjectReadOk => "READ_OK",
            Self::ProjectProposalOk => "PROPOSAL_OK",
            Self::ProjectReplaceOk => "REPLACE_OK",
            Self::ProjectCreateOk => "CREATE_OK",
            Self::ProjectRestoreOk => "RESTORE_OK",
            Self::ToolReadOk => "TOOL_READ_OK",
            Self::ToolActionOk => "TOOL_ACTION_OK",
            Self::ProjectRequestDenied => "DENIED",
            Self::ProjectRequestFailed => "FAILED",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::ProjectStageStarted => "Project staging listener started",
            Self::ProjectStageStopped => "Project staging listener stopped",
            Self::ProjectListOk => "Project files listed",
            Self::ProjectReadOk => "Project file read",
            Self::ProjectProposalOk => "Project edit preview checked; no file changed",
            Self::ProjectReplaceOk => "Project text replacement applied",
            Self::ProjectCreateOk => "Project file created",
            Self::ProjectRestoreOk => "Project file restored from verified recovery",
            Self::ToolReadOk => "Compatibility tool read completed",
            Self::ToolActionOk => "Compatibility tool action completed",
            Self::ProjectRequestDenied => "Project request denied",
            Self::ProjectRequestFailed => "Project request failed",
        }
    }

    const fn interval(self) -> Duration {
        match self {
            Self::ProjectStageStarted | Self::ProjectStageStopped => Duration::from_millis(250),
            Self::ProjectRequestDenied | Self::ProjectRequestFailed => Duration::from_secs(2),
            Self::ProjectListOk
            | Self::ProjectReadOk
            | Self::ProjectProposalOk
            | Self::ProjectReplaceOk
            | Self::ProjectCreateOk
            | Self::ProjectRestoreOk
            | Self::ToolReadOk
            | Self::ToolActionOk => Duration::from_secs(1),
        }
    }
}

static LAST: Mutex<[Option<Instant>; Event::ALL.len()]> = Mutex::new([None; Event::ALL.len()]);

/// A shared sortable prefix for the dashboard and the staging process.
pub(crate) fn utc_timestamp() -> String {
    let mut t = SYSTEMTIME::default();
    // SAFETY: t is a live writable SYSTEMTIME, read only after this call.
    unsafe { GetSystemTime(&mut t) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond,
    )
}

fn valid_stamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != STAMP_LEN || &b[19..] != b" UTC" {
        return false;
    }
    for (i, x) in b[..19].iter().enumerate() {
        let ok = match i {
            4 | 7 => *x == b'-',
            10 => *x == b' ',
            13 | 16 => *x == b':',
            _ => x.is_ascii_digit(),
        };
        if !ok {
            return false;
        }
    }
    let two = |i: usize| (b[i] - b'0') * 10 + (b[i + 1] - b'0');
    &b[..4] != b"0000"
        && (1..=12).contains(&two(5))
        && (1..=31).contains(&two(8))
        && two(11) < 24
        && two(14) < 60
        && two(17) < 60
}

fn records(journal: &str) -> impl DoubleEndedIterator<Item = (&str, Event)> {
    let data = journal.strip_prefix(HEADER).unwrap_or("");
    // Drop an incomplete final record if a process died between writes.
    let completed = data.rsplit_once('\n').map_or("", |(body, _)| body);
    completed.split('\n').filter_map(|line| {
        let (stamp, code) = line.split_once('\t')?;
        if !valid_stamp(stamp) {
            return None;
        }
        Event::ALL
            .iter()
            .copied()
            .find(|e| e.code() == code)
            .map(|event| (stamp, event))
    })
}

fn log_path(root: &Path) -> Option<(PathBuf, Vec<File>)> {
    if root
        .file_name()
        .is_none_or(|name| !name.eq_ignore_ascii_case("PCBridge4"))
    {
        return None;
    }
    let dir = root.join("logs");
    let mut parts = dir.components();
    let Component::Prefix(disk) = parts.next()? else {
        return None;
    };
    if !matches!(disk.kind(), Prefix::Disk(_)) || !matches!(parts.next(), Some(Component::RootDir))
    {
        return None;
    }
    let guard = |path: &Path| {
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .ok()?;
        let meta = file.metadata().ok()?;
        (meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
            .then_some(file)
    };
    let mut path = PathBuf::from(disk.as_os_str());
    path.push(r"\");
    let mut guards = vec![guard(&path)?];
    for part in parts {
        let Component::Normal(name) = part else {
            return None;
        };
        let text = name.to_string_lossy();
        if text.contains(':') || text.ends_with(['.', ' ']) {
            return None;
        }
        path.push(name);
        guards.push(guard(&path)?);
    }
    // Keep ordinary ancestors opened without share-write/delete until file I/O ends.
    Some((path.join(NAME), guards))
}

fn file_len(file: &File) -> Option<usize> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let h = file.as_raw_handle();
    // SAFETY: file owns the live handle and info points to a valid writable structure.
    if unsafe { GetFileType(h) != FILE_TYPE_DISK || GetFileInformationByHandle(h, &mut info) == 0 }
        || info.nNumberOfLinks != 1
    {
        return None;
    }
    let meta = file.metadata().ok()?;
    let len = usize::try_from(meta.len()).ok()?;
    (meta.is_file() && meta.file_attributes() & FILE_PROTECTED == 0 && len <= MAX_BYTES)
        .then_some(len)
}

fn read_bounded(file: &mut File) -> Option<String> {
    let mut s = String::new();
    file.take((MAX_BYTES + 1) as u64)
        .read_to_string(&mut s)
        .ok()?;
    (s.len() <= MAX_BYTES).then_some(s)
}

fn write_record(root: &Path, stamp: &str, event: Event) -> Option<()> {
    if !valid_stamp(stamp) {
        return None;
    }
    let (path, _guards) = log_path(root)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ) // Permit a concurrent dashboard reader, never another writer.
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let line = format!("{stamp}\t{}\n", event.code());
    match options.clone().create_new(true).open(&path) {
        Ok(mut file) => {
            if file_len(&file)? != 0 {
                return None;
            }
            file.write_all(format!("{HEADER}{line}").as_bytes()).ok()
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut file = options.open(&path).ok()?;
            let len = file_len(&file)?;
            let mut header = [0; HEADER.len()];
            file.read_exact(&mut header).ok()?;
            if header.as_slice() != HEADER.as_bytes() {
                return None; // Do not modify any file that is not ours.
            }
            if len + line.len() < MAX_BYTES {
                file.seek(SeekFrom::End(-1)).ok()?;
                let mut last = [0; 1];
                file.read_exact(&mut last).ok()?;
                if last != *b"\n" {
                    file.write_all(b"\n").ok()?;
                }
                return file.write_all(line.as_bytes()).ok();
            }
            // Compact only our private diagnostic file, not arbitrary targets.
            file.rewind().ok()?;
            let old = read_bounded(&mut file)?;
            let mut next = String::from(HEADER);
            let keep: Vec<_> = records(&old).rev().take(HISTORY - 1).collect();
            for (at, outcome) in keep.into_iter().rev() {
                next.push_str(at);
                next.push('\t');
                next.push_str(outcome.code());
                next.push('\n');
            }
            next.push_str(&line);
            if next.len() > MAX_BYTES {
                return None;
            }
            file.rewind().ok()?;
            file.write_all(next.as_bytes()).ok()?;
            file.set_len(next.len() as u64).ok()
        }
        Err(_) => None,
    }
}

/// Record a rate-limited static outcome. Logging failures do not affect the request.
pub(crate) fn record(root: &Path, event: Event) {
    {
        let Ok(mut pending) = LAST.try_lock() else {
            return;
        };
        let at = &mut pending[event as usize];
        if at.is_some_and(|last| last.elapsed() < event.interval()) {
            return;
        }
        *at = Some(Instant::now());
    }
    let _ = write_record(root, &utc_timestamp(), event);
}

/// Sanitized oldest-first display lines; malformed or inaccessible journals are ignored.
pub(crate) fn recent(root: &Path) -> Vec<String> {
    let lines = || {
        let (path, _guards) = log_path(root)?;
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .ok()?;
        file_len(&file)?;
        let contents = read_bounded(&mut file)?;
        let mut lines: Vec<_> = records(&contents)
            .rev()
            .take(HISTORY)
            .map(|(stamp, event)| format!("{stamp} | {}", event.message()))
            .collect();
        lines.reverse();
        Some(lines)
    };
    lines().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    const EARLY: &str = "2026-12-20 08:19:00 UTC";
    const LATE: &str = "2026-12-20 08:19:12 UTC";

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            use std::time::{SystemTime, UNIX_EPOCH};
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let base =
                std::env::temp_dir().join(format!("pcb-activity-{}-{unique}", std::process::id()));
            std::fs::create_dir(&base).unwrap();
            let root = base.join("PCBridge4");
            std::fs::create_dir(&root).unwrap();
            std::fs::create_dir(root.join("logs")).unwrap();
            Self(root)
        }
        fn journal(&self) -> PathBuf {
            self.0.join("logs").join(NAME)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.journal());
            let _ = std::fs::remove_file(self.0.join("unrelated.txt"));
            let _ = std::fs::remove_dir(self.0.join("logs"));
            let _ = std::fs::remove_dir(&self.0);
            let _ = std::fs::remove_dir(self.0.parent().unwrap());
        }
    }

    #[test]
    fn only_complete_valid_static_outcomes_are_rendered() {
        let journal = format!(
            "{HEADER}{EARLY}\tLIST_OK\n{LATE}\tunknown text\n2026-99-20 08:00:00 UTC\tREAD_OK\n{LATE}\tDENIED\n{LATE}\tFAILED"
        );
        let parsed: Vec<_> = records(&journal).map(|(t, e)| (t, e.code())).collect();
        assert_eq!(parsed, [(EARLY, "LIST_OK"), (LATE, "DENIED")]);
        assert!(valid_stamp(&utc_timestamp()));
    }

    #[test]
    fn journal_stays_bounded_and_retains_recent_static_outcomes() {
        let fixture = Fixture::new();
        let line = format!("{EARLY}\tLIST_OK\n");
        let chars = (MAX_BYTES - HEADER.len()) / line.len();
        std::fs::write(fixture.journal(), format!("{HEADER}{}", line.repeat(chars))).unwrap();
        assert!(write_record(&fixture.0, LATE, Event::ProjectReadOk).is_some());
        let visible = recent(&fixture.0);
        assert!(!visible.is_empty() && visible.len() <= HISTORY);
        assert_eq!(
            visible.last().unwrap(),
            &format!("{LATE} | Project file read")
        );
        assert!(std::fs::metadata(fixture.journal()).unwrap().len() <= MAX_BYTES as u64);
    }

    #[test]
    fn never_write_unknown_file_or_hard_link() {
        let fixture = Fixture::new();
        let path = fixture.journal();
        let external = fixture.0.join("unrelated.txt");
        std::fs::write(&path, b"not our data").unwrap();
        assert!(write_record(&fixture.0, EARLY, Event::ProjectStageStarted).is_none());
        assert_eq!(std::fs::read(&path).unwrap(), b"not our data");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&external, HEADER).unwrap();
        std::fs::hard_link(&external, &path).unwrap();
        assert!(write_record(&fixture.0, EARLY, Event::ProjectStageStarted).is_none());
        assert!(recent(&fixture.0).is_empty());
        assert_eq!(std::fs::read(&external).unwrap(), HEADER.as_bytes());
    }
}
