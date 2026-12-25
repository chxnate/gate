//! Optional read-only Roblox Studio MCP helper adapter.
//! No session names, paths, project contents or free-form helper text are returned.
use serde_json::{Value, json};

const TOOL: &str = "list_roblox_studios";
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    InvalidResponse,
    WrongRequestId,
    HelperRejected,
    UnsupportedInputSchema,
    UnsupportedProtocol,
    UnexpectedMessage,
    MissingTool,
    IncompleteDiscovery,
    TimedOut,
    Closed,
    Io,
    Busy,
    HelperUnavailable,
    HelperNotPinned,
    CleanupFailed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Discovery {
    Ready(SessionList),
    Missing,
    /// The capability wasn't in this page. Do not report that it's absent.
    Incomplete,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SessionList {
    // We count only an unambiguous, explicitly declared structured array.
    declared_field: Option<&'static str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ListResult {
    Count(usize),
    /// A successful call does not prove zero sessions. The helper can return
    /// text or a different output shape; never scrape it or invent a count.
    CountUnavailable,
}

pub fn discovery_request(id: u64) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/list","params":{}})
}

fn result(id: u64, frame: &[u8]) -> Result<Value, Error> {
    if frame.len() > MAX_FRAME_BYTES {
        return Err(Error::TooLarge);
    }
    let mut msg: Value = serde_json::from_slice(frame).map_err(|_| Error::InvalidResponse)?;
    if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(Error::InvalidResponse);
    }
    if msg.get("id").and_then(Value::as_u64) != Some(id) {
        return Err(Error::WrongRequestId);
    }
    if msg.get("error").is_some() {
        return if msg.get("result").is_some() || !msg["error"].is_object() {
            Err(Error::InvalidResponse)
        } else {
            Err(Error::HelperRejected)
        };
    }
    let body = msg
        .get_mut("result")
        .filter(|v| v.is_object())
        .ok_or(Error::InvalidResponse)?;
    Ok(body.take())
}

// Restrict advertised inputs to the simple object schema for this no-arg call.
// Unknown top-level constraints may reject {}, so fail closed rather than guess.
fn accepts_empty(schema: &Value) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
    obj.get("type").and_then(Value::as_str) == Some("object")
        && obj.keys().all(|k| {
            matches!(
                k.as_str(),
                "type"
                    | "properties"
                    | "required"
                    | "additionalProperties"
                    | "description"
                    | "title"
                    | "$schema"
                    | "$defs"
                    | "definitions"
            )
        })
        && obj.get("properties").is_none_or(Value::is_object)
        && obj
            .get("required")
            .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
}

fn declared_list(schema: &Value) -> Option<&'static str> {
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return None;
    }
    let props = schema.get("properties")?.as_object()?;
    let required = schema.get("required")?.as_array()?;
    let mut matches = ["studios", "sessions"].into_iter().filter(|key| {
        props
            .get(*key)
            .and_then(|v| v.get("type"))
            .and_then(Value::as_str)
            == Some("array")
            && required.iter().any(|s| s.as_str() == Some(*key))
    });
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

pub fn discover(id: u64, frame: &[u8]) -> Result<Discovery, Error> {
    let r = result(id, frame)?;
    let tools = r
        .get("tools")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)?;
    let mut found = None;
    for t in tools {
        let name = t
            .get("name")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?;
        if name != TOOL {
            continue;
        }
        if found.is_some() {
            return Err(Error::InvalidResponse);
        }
        if !accepts_empty(&t["inputSchema"]) {
            return Err(Error::UnsupportedInputSchema);
        }
        found = Some(SessionList {
            declared_field: declared_list(&t["outputSchema"]),
        });
    }
    if let Some(cap) = found {
        return Ok(Discovery::Ready(cap));
    }
    match r.get("nextCursor") {
        None | Some(Value::Null) => Ok(Discovery::Missing),
        Some(Value::String(s)) if !s.is_empty() => Ok(Discovery::Incomplete),
        _ => Err(Error::InvalidResponse),
    }
}

impl SessionList {
    /// The only permitted tool operation. No caller-controlled name or arguments.
    pub fn request(&self, id: u64) -> Value {
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":TOOL,"arguments":{}}})
    }

    pub fn summarize(&self, id: u64, frame: &[u8]) -> Result<ListResult, Error> {
        let r = result(id, frame)?;
        match r.get("isError") {
            None | Some(Value::Bool(false)) => (),
            Some(Value::Bool(true)) => return Err(Error::HelperRejected),
            _ => return Err(Error::InvalidResponse),
        }
        if !r.get("content").is_some_and(Value::is_array) {
            return Err(Error::InvalidResponse);
        }
        let Some(key) = self.declared_field else {
            return Ok(ListResult::CountUnavailable);
        };
        let body = &r["structuredContent"];
        for obj in [&r, body] {
            if obj.get("nextCursor").is_some_and(|cursor| !cursor.is_null())
                || obj.get("complete").is_some_and(|v| v.as_bool() != Some(true))
            {
                return Ok(ListResult::CountUnavailable);
            }
        }
        let other = if key == "studios" { "sessions" } else { "studios" };
        let rows = body.get(key).and_then(Value::as_array).filter(|rows| {
            body.get(other).is_none() && rows.len() <= 64 && rows.iter().all(Value::is_object)
        });
        Ok(rows.map_or(ListResult::CountUnavailable, |v| ListResult::Count(v.len())))
    }
}

// Roblox documents StudioMCP --stdio as a separate executable from Studio:
// https://devforum.roblox.com/t/early-access-program-headless-roblox-studio-mcp/5038555
// Lifecycle and LF framing (including CRLF tolerance):
// https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle
// https://modelcontextprotocol.io/specification/2025-11-25/basic/transports

use std::{
    io::{BufRead, BufReader, Read, Write},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

const INIT_ID: u64 = 1;
const DISCOVERY_ID: u64 = 2;
const LIST_ID: u64 = 3;
const MAX_FRAMES: usize = 16;
const MAX_TOTAL_BYTES: usize = 4 * MAX_FRAME_BYTES;
const MAX_OUTGOING_FRAME_BYTES: usize = 512;

fn check_time(stop: &AtomicBool, deadline: Instant) -> Result<(), Error> {
    if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
        Err(Error::TimedOut)
    } else {
        Ok(())
    }
}

struct Wire<'a, R, W> {
    input: BufReader<R>,
    output: W,
    deadline: Instant,
    stop: &'a AtomicBool,
    frames: usize,
    bytes: usize,
}

impl<R: Read, W: Write> Wire<'_, R, W> {
    fn send(&mut self, request: Value) -> Result<(), Error> {
        check_time(self.stop, self.deadline)?;
        let mut data = serde_json::to_vec(&request).map_err(|_| Error::InvalidResponse)?;
        if data.len() > MAX_OUTGOING_FRAME_BYTES {
            return Err(Error::TooLarge);
        }
        data.push(b'\n');
        // Fixed messages only. The Windows host interrupts blocked pipe I/O on timeout.
        while !data.is_empty() {
            check_time(self.stop, self.deadline)?;
            match self.output.write(&data) {
                Ok(0) => return Err(Error::Io),
                Ok(n) => {
                    data.drain(..n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(Error::Io),
            }
        }
        Ok(())
    }

    fn frame(&mut self) -> Result<Vec<u8>, Error> {
        if self.frames >= MAX_FRAMES {
            return Err(Error::TooLarge);
        }
        let mut result = Vec::new();
        loop {
            check_time(self.stop, self.deadline)?;
            let buffer = self.input.fill_buf().map_err(|_| Error::Io)?;
            if buffer.is_empty() {
                return Err(if result.is_empty() {
                    Error::Closed
                } else {
                    Error::InvalidResponse
                });
            }
            let lf = buffer.iter().position(|&b| b == b'\n');
            let n = lf.map_or(buffer.len(), |i| i + 1);
            if result.len() + n > MAX_FRAME_BYTES + 1 || self.bytes + n > MAX_TOTAL_BYTES {
                return Err(Error::TooLarge);
            }
            result.extend_from_slice(&buffer[..n]);
            self.bytes += n;
            self.input.consume(n);
            if lf.is_some() {
                self.frames += 1;
                result.pop(); // LF
                if result.last() == Some(&b'\r') {
                    result.pop();
                }
                return Ok(result);
            }
        }
    }

    fn response(&mut self, id: u64) -> Result<Vec<u8>, Error> {
        loop {
            let data = self.frame()?;
            let msg: Value = serde_json::from_slice(&data).map_err(|_| Error::InvalidResponse)?;
            if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                return Err(Error::InvalidResponse);
            }
            if let Some(method) = msg.get("method") {
                // Ignore well-formed notifications within the same fixed budget.
                // A helper cannot ask this client to read a path, run a tool, or do work.
                if method.is_string()
                    && msg.get("id").is_none()
                    && msg.get("result").is_none()
                    && msg.get("error").is_none()
                {
                    continue;
                }
                return Err(Error::UnexpectedMessage);
            }
            if msg.get("id").and_then(Value::as_u64) != Some(id) {
                return Err(Error::WrongRequestId);
            }
            return Ok(data);
        }
    }
}

fn list_once<R: Read, W: Write>(
    input: R,
    output: W,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<ListResult, Error> {
    let mut wire = Wire {
        input: BufReader::with_capacity(4096, input),
        output,
        deadline,
        stop,
        frames: 0,
        bytes: 0,
    };
    wire.send(json!({
        "jsonrpc":"2.0", "id":INIT_ID, "method":"initialize",
        "params":{"protocolVersion":"2025-11-25","capabilities":{},
                  "clientInfo":{"name":"PC Bridge 4 (Studio status only)","version":"4.0.0"}}
    }))?;
    let init = result(INIT_ID, &wire.response(INIT_ID)?)?;
    let version = init.get("protocolVersion").and_then(Value::as_str);
    if !matches!(
        version,
        Some("2025-11-25" | "2025-06-18" | "2025-03-26" | "2024-11-05")
    ) {
        return Err(Error::UnsupportedProtocol);
    }
    if !init
        .get("capabilities")
        .and_then(|v| v.get("tools"))
        .is_some_and(Value::is_object)
    {
        return Err(Error::MissingTool);
    }
    wire.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
    wire.send(discovery_request(DISCOVERY_ID))?;
    let cap = match discover(DISCOVERY_ID, &wire.response(DISCOVERY_ID)?)? {
        Discovery::Ready(cap) => cap,
        Discovery::Missing => return Err(Error::MissingTool),
        Discovery::Incomplete => return Err(Error::IncompleteDiscovery),
    };
    wire.send(cap.request(LIST_ID))?;
    cap.summarize(LIST_ID, &wire.response(LIST_ID)?)
}

#[cfg(windows)]
pub use windows_host::{helper_present, list_installed_studio_status};
#[cfg(windows)]
pub(crate) use windows_host::{latest_roblox_exe, open_verified_local, pin_executable};

#[cfg(windows)]
mod windows_host {
    use super::{Error, ListResult, check_time, list_once};
    use std::{
        env,
        fs::{File, OpenOptions, symlink_metadata},
        io::Read,
        os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawHandle,
            process::CommandExt,
        },
        path::{Component, Path, PathBuf, Prefix},
        process::{Child, Command, Stdio},
        ptr::null,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU8, Ordering},
            mpsc,
        },
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Security::Cryptography::{
            BCRYPT_SHA256_ALGORITHM, BCryptCloseAlgorithmProvider, BCryptHash,
            BCryptOpenAlgorithmProvider,
        },
        Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_SHARE_READ, GetDriveTypeW},
        System::Threading::CREATE_NO_WINDOW,
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CancelSynchronousIo(thread: *mut std::ffi::c_void) -> i32;
    }

    // A release re-pins its validated installed Roblox helper; no PATH lookup,
    // wrapper/batch file, version guessing, arbitrary argument or executable override.
    const PINNED_VERSION: &str = "version-f4c79f07a7ec40d0";
    const PINNED_BYTES: u64 = 10_513_872;
    const PINNED_SHA256: [u8; 32] = [
        0xa3, 0xd9, 0x1b, 0xd2, 0xa0, 0x4f, 0x19, 0x98, 0x08, 0x36, 0xc9, 0x60, 0xa1, 0x1d, 0xa9,
        0x39, 0x13, 0xe3, 0x6e, 0x04, 0x92, 0x3b, 0x9f, 0x14, 0xdb, 0x87, 0x39, 0xa7, 0x66, 0xdc,
        0x50, 0x64,
    ];
    const REQUEST_BUDGET: Duration = Duration::from_secs(22);
    const CLOSE_GRACE: Duration = Duration::from_millis(150);
    const CLEANUP_BUDGET: Duration = Duration::from_secs(1);
    const CLEANUP_POLL: Duration = Duration::from_millis(10);
    const DRIVE_FIXED: u32 = 3;
    // 0 idle, 1 single flight, 2 disabled for this process after a failed cleanup.
    static STATE: AtomicU8 = AtomicU8::new(0);

    struct Flight;
    impl Flight {
        fn take() -> Result<Self, Error> {
            match STATE.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => Ok(Self),
                Err(1) => Err(Error::Busy),
                Err(_) => Err(Error::CleanupFailed),
            }
        }
    }
    impl Drop for Flight {
        fn drop(&mut self) {
            let _ = STATE.compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    fn plain_local_install(path: &Path) -> Result<(), Error> {
        let mut components = path.components();
        // Only native, fixed, drive-rooted paths. Reject UNC, mapped drive,
        // relative/pseudo paths and reparse points, including parent junctions.
        let Some(Component::Prefix(prefix)) = components.next() else {
            return Err(Error::HelperNotPinned);
        };
        let Prefix::Disk(letter) = prefix.kind() else {
            return Err(Error::HelperNotPinned);
        };
        if !matches!(components.next(), Some(Component::RootDir)) {
            return Err(Error::HelperNotPinned);
        }
        let drive = [u16::from(letter), b':' as u16, b'\\' as u16, 0];
        if unsafe { GetDriveTypeW(drive.as_ptr()) } != DRIVE_FIXED {
            return Err(Error::HelperNotPinned);
        }
        let mut partial = PathBuf::from(format!("{}:\\", char::from(letter)));
        for component in components {
            let Component::Normal(name) = component else {
                return Err(Error::HelperNotPinned);
            };
            partial.push(name);
            let meta = symlink_metadata(&partial).map_err(|_| Error::HelperUnavailable)?;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(Error::HelperNotPinned);
            }
        }
        Ok(())
    }

    fn digest(data: &[u8]) -> Result<[u8; 32], Error> {
        let mut provider = std::ptr::null_mut();
        // This uses the OS SHA-256 implementation; the digest only identifies this executable.
        let open = unsafe {
            BCryptOpenAlgorithmProvider(&mut provider, BCRYPT_SHA256_ALGORITHM, null(), 0)
        };
        if open < 0 {
            return Err(Error::Io);
        }
        let mut actual = [0u8; 32];
        let hash = unsafe {
            BCryptHash(
                provider,
                null(),
                0,
                data.as_ptr(),
                data.len() as u32,
                actual.as_mut_ptr(),
                actual.len() as u32,
            )
        };
        let close = unsafe { BCryptCloseAlgorithmProvider(provider, 0) };
        if hash < 0 || close < 0 {
            return Err(Error::Io);
        }
        Ok(actual)
    }

    /// Caller supplies a release constant, never a path from MCP. Hold the read lock through launch.
    pub(crate) fn pin_executable(path: &Path, size: u64, hash: &str) -> Result<File, String> {
        const REJECT: &str = "The local executable is missing or differs from the approved build.";
        if size == 0 || size > 256 * 1024 * 1024 || hash.len() != 64 { return Err(REJECT.into()); }
        plain_local_install(path).map_err(|_| REJECT)?;
        let mut file = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path).map_err(|_| REJECT)?;
        let meta = file.metadata().map_err(|_| REJECT)?;
        if !meta.is_file() || meta.len() != size || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err(REJECT.into()); }
        let mut data = Vec::new();
        data.try_reserve_exact(size as usize).map_err(|_| REJECT)?;
        data.resize(size as usize, 0);
        file.read_exact(&mut data).map_err(|_| REJECT)?;
        let actual = digest(&data).map_err(|_| REJECT)?;
        if !actual.iter().zip(hash.as_bytes().as_chunks::<2>().0).all(|(byte, hex)| {
            std::str::from_utf8(hex).ok().and_then(|s| u8::from_str_radix(s, 16).ok()) == Some(*byte)
        }) { return Err(REJECT.into()); }
        Ok(file)
    }

    /// Open an ordinary non-symlink local executable inside an allowed local install tree,
    /// holding a read-share lock through launch (used when the owner enabled Trust Local Builds).
    pub(crate) fn open_verified_local(path: &Path) -> Result<File, String> {
        const REJECT: &str = "The local executable is missing or not a plain local file.";
        plain_local_install(path).map_err(|_| REJECT)?;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|_| REJECT)?;
        let meta = file.metadata().map_err(|_| REJECT)?;
        if !meta.is_file()
            || meta.len() == 0
            || meta.len() > 512 * 1024 * 1024
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(REJECT.into());
        }
        Ok(file)
    }

    /// Find the newest installed Roblox Studio executable under `%LOCALAPPDATA%\Roblox\Versions\version-*`.
    pub(crate) fn latest_roblox_exe(exe_name: &str) -> Result<PathBuf, String> {
        let local = PathBuf::from(
            env::var_os("LOCALAPPDATA").ok_or("Local app folder unavailable.")?,
        );
        let versions = local.join("Roblox").join("Versions");
        let entries = std::fs::read_dir(&versions)
            .map_err(|_| "Roblox Versions folder was not found on this PC.")?;
        let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with("version-") {
                continue;
            }
            let dir = entry.path();
            if symlink_metadata(&dir)
                .is_err_and(|_| true)
            {
                continue;
            }
            let Ok(dmeta) = symlink_metadata(&dir) else {
                continue;
            };
            if !dmeta.is_dir() || dmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                continue;
            }
            let candidate = dir.join(exe_name);
            let Ok(fmeta) = symlink_metadata(&candidate) else {
                continue;
            };
            if !fmeta.is_file()
                || fmeta.len() == 0
                || fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                continue;
            }
            let stamp = fmeta
                .modified()
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            if best.as_ref().is_none_or(|(prev, _)| stamp > *prev) {
                best = Some((stamp, candidate));
            }
        }
        best.map(|(_, p)| p)
            .ok_or_else(|| format!("{exe_name} was not found under LocalAppData\\Roblox\\Versions."))
    }

    fn owner_trusts_local_builds() -> bool {
        #[cfg(test)]
        {
            false
        }
        #[cfg(not(test))]
        {
            crate::app_root()
                .ok()
                .is_some_and(|root| crate::compat::caps::policy(&root).trust_local_builds)
        }
    }

    fn helper_path() -> Result<PathBuf, Error> {
        if owner_trusts_local_builds()
            && let Ok(latest) = latest_roblox_exe("StudioMCP.exe")
        {
            plain_local_install(&latest)?;
            return Ok(latest);
        }
        let local = PathBuf::from(env::var_os("LOCALAPPDATA").ok_or(Error::HelperUnavailable)?);
        let path = local.join("Roblox").join("Versions").join(PINNED_VERSION).join("StudioMCP.exe");
        plain_local_install(&path)?;
        Ok(path)
    }

    // Visibility hint only. Every actual launch still verifies under a file lock.
    pub fn helper_present() -> bool {
        let trust = owner_trusts_local_builds();
        helper_path().is_ok_and(|path| {
            symlink_metadata(path).is_ok_and(|m| {
                m.is_file()
                    && (trust && m.len() > 0 || m.len() == PINNED_BYTES)
                    && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            })
        })
    }

    fn checked_helper(stop: &AtomicBool, deadline: Instant) -> Result<(PathBuf, File), Error> {
        let trust = owner_trusts_local_builds();
        let path = helper_path()?;
        check_time(stop, deadline)?;
        // Deny write/delete sharing while verifying and starting the exact file.
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .map_err(|_| Error::HelperUnavailable)?;
        let meta = file.metadata().map_err(|_| Error::Io)?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::HelperNotPinned);
        }
        if trust {
            if meta.len() == 0 || meta.len() > 256 * 1024 * 1024 {
                return Err(Error::HelperNotPinned);
            }
            check_time(stop, deadline)?;
            return Ok((path, file));
        }
        if meta.len() != PINNED_BYTES {
            return Err(Error::HelperNotPinned);
        }
        // Never hash an unbounded file. Fixed-size chunks also check the common deadline.
        let mut remaining = PINNED_BYTES as usize;
        let mut data = Vec::with_capacity(remaining);
        let mut buf = [0u8; 16384];
        while remaining > 0 {
            check_time(stop, deadline)?;
            let n = remaining.min(buf.len());
            file.read_exact(&mut buf[..n]).map_err(|_| Error::Io)?;
            data.extend_from_slice(&buf[..n]);
            remaining -= n;
        }
        if digest(&data)? != PINNED_SHA256 {
            return Err(Error::HelperNotPinned);
        }
        check_time(stop, deadline)?;
        Ok((path, file))
    }

    fn launch(path: &Path) -> Result<Child, Error> {
        let mut cmd = Command::new(path);
        cmd.arg("--stdio")
            .current_dir(path.parent().ok_or(Error::HelperNotPinned)?)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        // Never give the child bridge tokens, project paths or the parent's PATH.
        for key in [
            "SystemRoot",
            "WINDIR",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
            "TEMP",
            "TMP",
        ] {
            if let Some(value) = env::var_os(key) {
                cmd.env(key, value);
            }
        }
        cmd.spawn().map_err(|_| Error::HelperUnavailable)
    }

    // Close child stdin via the worker first. Never enumerate a pid, look for
    // other helpers or terminate Studio. Cleanup is verified, not assumed.
    fn cleanup(
        mut child: Child,
        worker: Option<JoinHandle<()>>,
        stop: &AtomicBool,
        graceful: bool,
    ) -> bool {
        let start = Instant::now();
        let grace_end = if graceful { start + CLOSE_GRACE } else { start };
        let kill_end = start + CLEANUP_BUDGET;
        let mut requested_exit = false;
        loop {
            let exited = matches!(child.try_wait(), Ok(Some(_)));
            let worker_done = worker.as_ref().is_none_or(JoinHandle::is_finished);
            if exited && worker_done {
                if let Some(worker) = worker {
                    let _ = worker.join();
                }
                return true;
            }
            if Instant::now() >= kill_end {
                return false;
            }
            if Instant::now() >= grace_end {
                stop.store(true, Ordering::Release);
                if !exited && !requested_exit {
                    requested_exit = child.kill().is_ok();
                }
                if let Some(worker) = worker.as_ref().filter(|w| !w.is_finished()) {
                    // Retry cancellation to cover the check-before-syscall race.
                    // The handle remains owned by JoinHandle throughout this loop.
                    unsafe {
                        CancelSynchronousIo(worker.as_raw_handle());
                    }
                }
            }
            thread::sleep(CLEANUP_POLL);
        }
    }

    /// Called by a local click or the separately gated, locally approved Studio status check.
    /// Returns connected *MCP* sessions when the helper advertises a compatible
    /// output schema, not a count of open Studio windows. Call from a blocking
    /// thread, not a request/event-loop thread. Never starts Roblox Studio.
    pub fn list_installed_studio_status() -> Result<ListResult, Error> {
        let _flight = Flight::take()?;
        let stop = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + REQUEST_BUDGET;
        let (path, _pin_lock) = checked_helper(&stop, deadline)?;
        let mut child = launch(&path)?;
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = match (child.stdout.take(), child.stdin.take()) {
            (Some(stdout), Some(stdin)) => {
                let stop = Arc::clone(&stop);
                thread::Builder::new()
                    .name("studio-status-pipe".into())
                    .spawn(move || {
                        // list_once owns/drops the stdin/stdout handles before publishing.
                        let output = list_once(stdout, stdin, deadline, &stop);
                        let _ = tx.send(output);
                    })
                    .ok()
            }
            _ => None,
        };
        let (answer, worker_returned) = if worker.is_none() {
            (Err(Error::Io), false)
        } else {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(answer) => (answer, true),
                Err(mpsc::RecvTimeoutError::Timeout) => (Err(Error::TimedOut), false),
                Err(mpsc::RecvTimeoutError::Disconnected) => (Err(Error::Io), false),
            }
        };
        if !cleanup(child, worker, &stop, worker_returned) {
            STATE.store(2, Ordering::Release);
            return Err(Error::CleanupFailed);
        }
        answer
    }
    #[cfg(test)]
    mod host_tests {
        use super::*;

        #[test]
        #[ignore = "subprocess fixture, invoked only by the cleanup test"]
        fn fixture_stalls_with_a_pipe() {
            if env::var("BRIDGE_STUDIO_CLEANUP_FIXTURE").as_deref() == Ok("1") {
                println!("bridge-studio-fixture-ready");
                thread::sleep(Duration::from_secs(8));
            }
        }

        #[test]
        fn cleanup_reaps_a_stalled_synthetic_child_and_its_pipe_worker() {
            // Invokes this test executable only, never Studio or StudioMCP.
            let module = module_path!().split_once("::").unwrap().1;
            let test = format!("{module}::fixture_stalls_with_a_pipe");
            let mut child = Command::new(env::current_exe().unwrap())
                .args(["--exact", &test, "--ignored", "--nocapture"])
                .env("BRIDGE_STUDIO_CLEANUP_FIXTURE", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .unwrap();
            let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
            let (entered, started) = mpsc::sync_channel(1);
            let worker = thread::spawn(move || {
                let mut line = String::new();
                use std::io::BufRead;
                while stdout.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if line.contains("bridge-studio-fixture-ready") {
                        let _ = entered.try_send(());
                    }
                    line.clear();
                }
            });
            let launched = started.recv_timeout(Duration::from_secs(2)).is_ok();
            let running = matches!(child.try_wait(), Ok(None));
            let cleaned = cleanup(child, Some(worker), &AtomicBool::new(false), false);
            assert!(launched && running && cleaned);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(id: u64, body: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":body})).unwrap()
    }
    fn cap(output: Value) -> SessionList {
        let frame = reply(
            1,
            json!({"tools":[{"name":TOOL,"inputSchema":{"type":"object"},
                                              "outputSchema":output}]}),
        );
        let Discovery::Ready(c) = discover(1, &frame).unwrap() else {
            panic!("not ready");
        };
        c
    }
    fn fixture_schema() -> Value {
        json!({"type":"object","properties":{"studios":{"type":"array"}},"required":["studios"]})
    }

    #[test]
    fn requests_are_read_only_and_fixed() {
        assert_eq!(
            discovery_request(7),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}})
        );
        assert_eq!(
            cap(Value::Null).request(8),
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call",
                                                     "params":{"name":"list_roblox_studios","arguments":{}}})
        );
    }

    #[test]
    fn missing_is_not_paginated_and_unknown_arguments_are_not_called() {
        let only_other = json!({"name":"other"});
        assert_eq!(
            discover(1, &reply(1, json!({"tools":[only_other.clone()]}))),
            Ok(Discovery::Missing)
        );
        assert_eq!(
            discover(
                1,
                &reply(1, json!({"tools":[only_other],"nextCursor":"more"}))
            ),
            Ok(Discovery::Incomplete)
        );
        for schema in [
            json!({"type":"object","required":["script"]}),
            json!({"type":"object","allOf":[]}),
        ] {
            assert_eq!(
                discover(
                    1,
                    &reply(1, json!({"tools":[{"name":TOOL,"inputSchema":schema}]}))
                ),
                Err(Error::UnsupportedInputSchema)
            );
        }
    }

    #[test]
    fn matching_id_valid_envelope_size_and_unique_tool_required() {
        assert_eq!(
            discover(3, &reply(4, json!({"tools":[]}))),
            Err(Error::WrongRequestId)
        );
        assert_eq!(
            discover(3, &vec![b' '; MAX_FRAME_BYTES + 1]),
            Err(Error::TooLarge)
        );
        assert_eq!(
            discover(3, br#"{"jsonrpc":"2.0","id":3,"result":{},"error":{}}"#),
            Err(Error::InvalidResponse)
        );
        let t = json!({"name":TOOL,"inputSchema":{"type":"object"}});
        assert_eq!(
            discover(3, &reply(3, json!({"tools":[t.clone(),t]}))),
            Err(Error::InvalidResponse)
        );
    }

    #[test]
    fn only_the_declared_structured_array_is_counted() {
        let c = cap(fixture_schema());
        for n in [0usize, 2] {
            let body = json!({"content":[],"structuredContent":{"studios":vec![json!({}); n]}});
            assert_eq!(c.summarize(2, &reply(2, body)), Ok(ListResult::Count(n)));
        }
        let unexpected = json!({"content":[],"structuredContent":{"results":[]}});
        assert_eq!(
            c.summarize(2, &reply(2, unexpected)),
            Ok(ListResult::CountUnavailable)
        );
        let unadvertised = json!({"content":[],"structuredContent":{"studios":[]}});
        assert_eq!(
            cap(Value::Null).summarize(2, &reply(2, unadvertised)),
            Ok(ListResult::CountUnavailable)
        );
    }

    #[test]
    fn partial_or_ambiguous_studio_snapshots_never_report_zero() {
        let c = cap(fixture_schema());
        for body in [
            json!({"studios":[],"complete":false}),
            json!({"studios":[],"nextCursor":"more"}),
            json!({"studios":[],"sessions":[{}]}),
            json!({"studios":[null]}),
            json!({"studios":vec![json!({});65]}),
        ] {
            let frame = reply(2, json!({"content":[],"structuredContent":body}));
            assert_eq!(c.summarize(2, &frame), Ok(ListResult::CountUnavailable));
        }
        let frame = reply(2, json!({"content":[],"nextCursor":"more","structuredContent":{"studios":[]}}));
        assert_eq!(c.summarize(2, &frame), Ok(ListResult::CountUnavailable));
    }

    #[test]
    fn opaque_results_and_errors_never_leak_or_imply_zero() {
        let c = cap(fixture_schema());
        let opaque = json!({"content":[{"type":"text","text":"untrusted synthetic project name"}]});
        assert_eq!(
            c.summarize(2, &reply(2, opaque)),
            Ok(ListResult::CountUnavailable)
        );
        let failed = json!({"content":[],"isError":true,"structuredContent":{"studios":[]}});
        assert_eq!(
            c.summarize(2, &reply(2, failed)),
            Err(Error::HelperRejected)
        );
    }

    fn encode_frame(out: &mut Vec<u8>, bytes: &[u8], ending: &[u8]) {
        out.extend_from_slice(bytes);
        out.extend_from_slice(ending);
    }

    fn initialized(version: &str) -> Vec<u8> {
        reply(
            INIT_ID,
            json!({"protocolVersion":version,"capabilities":{"tools":{}},
                             "serverInfo":{"name":"test fixture","version":"1"}}),
        )
    }

    fn fixture_list() -> Vec<u8> {
        reply(
            DISCOVERY_ID,
            json!({"tools":[
                {"name":"open_place"},
                {"name":TOOL,"inputSchema":{"type":"object","properties":{}},
                 "outputSchema":fixture_schema()}
            ]}),
        )
    }

    fn fake_exchange(
        data: &[u8],
        deadline: Instant,
        stop: bool,
    ) -> (Result<ListResult, Error>, Vec<Value>) {
        let mut output = Vec::new();
        let result = list_once(
            std::io::Cursor::new(data),
            &mut output,
            deadline,
            &AtomicBool::new(stop),
        );
        let messages = output
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        (result, messages)
    }

    #[test]
    fn handshake_uses_fixed_local_read_only_messages_and_crlf() {
        let mut data = Vec::new();
        encode_frame(&mut data, &initialized("2024-11-05"), b"\r\n");
        encode_frame(
            &mut data,
            br#"{"jsonrpc":"2.0","method":"notifications/message","params":{"ignored":"opaque"}}"#,
            b"\n",
        );
        encode_frame(&mut data, &fixture_list(), b"\n");
        encode_frame(
            &mut data,
            &reply(
                LIST_ID,
                json!({"content":[],
            "structuredContent":{"studios":[{"name":"private fixture","id":"opaque"}]}}),
            ),
            b"\n",
        );
        let (result, messages) = fake_exchange(
            &data,
            Instant::now() + std::time::Duration::from_secs(2),
            false,
        );
        assert_eq!(result, Ok(ListResult::Count(1)));
        assert_eq!(messages.len(), 4);
        assert_eq!(messages[0]["method"], "initialize");
        assert_eq!(messages[0]["params"]["capabilities"], json!({}));
        assert_eq!(
            messages[1],
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        );
        assert_eq!(messages[2], discovery_request(DISCOVERY_ID));
        assert_eq!(
            messages[3]["params"],
            json!({"arguments":{},"name":"list_roblox_studios"})
        );
    }

    #[test]
    fn lifecycle_rejects_unknown_versions_and_server_requests() {
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        let mut data = Vec::new();
        encode_frame(&mut data, &initialized("future-version"), b"\n");
        let (result, messages) = fake_exchange(&data, deadline, false);
        assert_eq!(result, Err(Error::UnsupportedProtocol));
        assert_eq!(messages.len(), 1);

        data.clear();
        encode_frame(
            &mut data,
            br#"{"jsonrpc":"2.0","id":91,"method":"roots/list"}"#,
            b"\n",
        );
        let (result, messages) = fake_exchange(&data, deadline, false);
        assert_eq!(result, Err(Error::UnexpectedMessage));
        assert_eq!(messages.len(), 1);
    }

    #[test]
    fn deadline_and_cancellation_prevent_any_io() {
        let (result, messages) = fake_exchange(b"", Instant::now(), false);
        assert_eq!(result, Err(Error::TimedOut));
        assert!(messages.is_empty());
        let (result, messages) = fake_exchange(
            b"",
            Instant::now() + std::time::Duration::from_secs(2),
            true,
        );
        assert_eq!(result, Err(Error::TimedOut));
        assert!(messages.is_empty());
    }

    #[test]
    fn truncation_and_notification_flood_fail_before_any_tool_call() {
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        assert_eq!(
            fake_exchange(b"{", deadline, false).0,
            Err(Error::InvalidResponse)
        );
        assert_eq!(
            fake_exchange(&vec![b' '; MAX_FRAME_BYTES + 2], deadline, false).0,
            Err(Error::TooLarge)
        );

        let mut notifications = Vec::new();
        for _ in 0..=MAX_FRAMES {
            encode_frame(
                &mut notifications,
                br#"{"jsonrpc":"2.0","method":"notifications/message"}"#,
                b"\n",
            );
        }
        let (result, messages) = fake_exchange(&notifications, deadline, false);
        assert_eq!(result, Err(Error::TooLarge));
        assert_eq!(messages.len(), 1);

        notifications.clear();
        let large_notification = serde_json::to_vec(&json!({
            "jsonrpc":"2.0","method":"notifications/message","params":{"padding":" ".repeat(60 * 1024)}
        })).unwrap();
        assert!(large_notification.len() < MAX_FRAME_BYTES);
        for _ in 0..5 {
            encode_frame(&mut notifications, &large_notification, b"\n");
        }
        let (result, messages) = fake_exchange(&notifications, deadline, false);
        assert_eq!(result, Err(Error::TooLarge));
        assert_eq!(messages.len(), 1);
    }

    #[test]
    fn helper_without_a_studio_list_never_gets_a_call() {
        let mut data = Vec::new();
        encode_frame(&mut data, &initialized("2025-11-25"), b"\n");
        encode_frame(
            &mut data,
            &reply(DISCOVERY_ID, json!({"tools":[{"name":"open_place"}]})),
            b"\n",
        );
        let (result, messages) = fake_exchange(
            &data,
            Instant::now() + std::time::Duration::from_secs(2),
            false,
        );
        assert_eq!(result, Err(Error::MissingTool));
        assert_eq!(messages.len(), 3);
    }
}
