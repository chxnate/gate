//! Fixed local programs run as owned children: no shell, no window, bounded output and lifetime.
use std::{
    ffi::OsString,
    io::Read,
    os::windows::{io::AsRawHandle, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    },
};

const NO_WINDOW: u32 = 0x0800_0000;

pub(crate) struct Cmd {
    pub exe: PathBuf,
    pub args: Vec<OsString>,
    pub cwd: PathBuf,
    pub env: Vec<(OsString, OsString)>,
}

impl Cmd {
    pub(crate) fn new(exe: PathBuf, cwd: &Path) -> Self {
        Self {
            exe,
            args: Vec::new(),
            cwd: cwd.to_owned(),
            env: Vec::new(),
        }
    }
    pub(crate) fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }
    pub(crate) fn args<T: Into<OsString>>(mut self, args: impl IntoIterator<Item = T>) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }
    pub(crate) fn env(mut self, key: &str, value: impl Into<OsString>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.exe);
        command
            .args(&self.args)
            .current_dir(&self.cwd)
            .stdin(Stdio::null());
        // Children never need credentials that happen to be in this process environment.
        for (key, _) in std::env::vars_os() {
            let upper = key.to_string_lossy().to_ascii_uppercase();
            if ["TOKEN", "SECRET", "PASSWORD", "API_KEY", "APIKEY", "CREDENTIAL"]
                .iter()
                .any(|s| upper.contains(s))
                || upper.starts_with("GIT_")
            {
                command.env_remove(&key);
            }
        }
        command.envs(self.env.iter().map(|(k, v)| (k, v)));
        command
    }
}

struct JobHandle(HANDLE);
// SAFETY: a job-object handle may be used and closed from any thread.
unsafe impl Send for JobHandle {}
// SAFETY: as above; Windows serializes job-object operations.
unsafe impl Sync for JobHandle {}
impl Drop for JobHandle {
    fn drop(&mut self) {
        // SAFETY: sole owner; closing kills every process still in the job.
        unsafe { CloseHandle(self.0) };
    }
}

impl JobHandle {
    fn new() -> Option<Self> {
        // SAFETY: plain creation plus one correctly sized limit structure.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let job = Self(job);
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            (SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of_val(&info) as u32,
            ) != 0)
                .then_some(job)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Keep {
    Head,
    Tail,
}

struct Capture {
    data: Vec<u8>,
    truncated: bool,
}

/// Bounded output shared with the reader thread.
#[derive(Clone)]
pub(crate) struct Buffer(Arc<Mutex<Capture>>);

impl Buffer {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Capture {
            data: Vec::new(),
            truncated: false,
        })))
    }
    fn push(&self, bytes: &[u8], limit: usize, keep: Keep) {
        let mut c = self.0.lock().unwrap_or_else(|p| p.into_inner());
        match keep {
            Keep::Head => {
                let room = limit.saturating_sub(c.data.len()).min(bytes.len());
                c.data.extend_from_slice(&bytes[..room]);
                c.truncated |= room < bytes.len();
            }
            Keep::Tail => {
                c.data.extend_from_slice(bytes);
                if c.data.len() > limit {
                    let cut = c.data.len() - limit;
                    c.data.drain(..cut);
                    c.truncated = true;
                }
            }
        }
    }
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let c = self.0.lock().unwrap_or_else(|p| p.into_inner());
        c.data.clone()
    }
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes()).into_owned()
    }
    pub(crate) fn truncated(&self) -> bool {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).truncated
    }
}

pub(crate) struct Owned {
    child: Child,
    job: JobHandle,
    readers: Vec<thread::JoinHandle<()>>,
    pub stdout: Buffer,
    pub stderr: Buffer,
}

fn pump(
    mut from: impl Read + Send + 'static,
    to: Buffer,
    limit: usize,
    keep: Keep,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut chunk = [0u8; 16 * 1024];
        while let Ok(n) = from.read(&mut chunk) {
            if n == 0 {
                break;
            }
            to.push(&chunk[..n], limit, keep);
        }
    })
}

impl Owned {
    /// `merge` sends stderr text into the stdout buffer, as a job log does.
    pub(crate) fn spawn(cmd: &Cmd, limit: usize, keep: Keep, merge: bool) -> Result<Self, String> {
        let job = JobHandle::new().ok_or("Could not prepare an owned process.")?;
        let mut child = cmd
            .command()
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(NO_WINDOW)
            .spawn()
            .map_err(|_| "Could not start the local program.".to_owned())?;
        // SAFETY: both handles are live and owned here.
        if unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) } == 0
            && child.try_wait().ok().flatten().is_none()
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Could not take ownership of the local program.".into());
        }
        let stdout = Buffer::new();
        let stderr = if merge { stdout.clone() } else { Buffer::new() };
        let readers = vec![
            pump(child.stdout.take().expect("piped"), stdout.clone(), limit, keep),
            pump(child.stderr.take().expect("piped"), stderr.clone(), limit, keep),
        ];
        Ok(Self {
            child,
            job,
            readers,
            stdout,
            stderr,
        })
    }

    /// `None` while running; otherwise the exit code (or -1 when Windows gave none).
    pub(crate) fn exit(&mut self) -> Option<i32> {
        match self.child.try_wait() {
            Ok(None) => None,
            Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
            Err(_) => Some(-1),
        }
    }

    pub(crate) fn wait(&mut self, limit: Duration) -> Option<i32> {
        let start = Instant::now();
        let mut nap = 5;
        loop {
            if let Some(code) = self.exit() {
                return Some(code);
            }
            if start.elapsed() >= limit {
                return None;
            }
            thread::sleep(Duration::from_millis(nap));
            nap = (nap * 2).min(100);
        }
    }

    /// Stop the program and everything it started, then collect remaining output.
    pub(crate) fn finish(&mut self) {
        // SAFETY: live owned job handle.
        unsafe { TerminateJobObject(self.job.0, 1) };
        let _ = self.child.wait();
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        self.finish();
    }
}

pub(crate) struct Done {
    /// `None` after a timeout.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub truncated: bool,
}

/// Run to completion, or stop the whole process tree at the limit.
pub(crate) fn run(cmd: &Cmd, limit: Duration, bytes: usize, keep: Keep) -> Result<Done, String> {
    let mut owned = Owned::spawn(cmd, bytes, keep, false)?;
    let code = owned.wait(limit);
    owned.finish();
    Ok(Done {
        code,
        stdout: owned.stdout.bytes(),
        stderr: owned.stderr.text(),
        truncated: owned.stdout.truncated(),
    })
}

/// Start a normal desktop program that outlives this request. Returns its process ID.
#[allow(dead_code)]
pub(crate) fn launch(cmd: &Cmd) -> Result<u32, String> {
    cmd.command()
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|child| child.id())
        .map_err(|_| "Could not open the program.".into())
}

/// Find `<name>.exe` in absolute PATH folders. Never looks in the current folder or `avoid`.
pub(crate) fn find_exe(name: &str, avoid: &Path) -> Option<PathBuf> {
    let file = format!("{name}.exe");
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute() && !dir.starts_with(avoid))
        .map(|dir| dir.join(&file))
        .find(|path| path.is_file())
}

pub(crate) fn random_hex(bytes: usize) -> Result<String, String> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut data = vec![0u8; bytes];
    // SAFETY: writable buffer of the given length and the system-preferred generator.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            data.as_mut_ptr(),
            data.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err("Secure randomness is unavailable.".into());
    }
    Ok(data.iter().map(|b| format!("{b:02x}")).collect())
}
