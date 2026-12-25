//! Bounded HTTP(S) client shared by the web and account tools. Every hop is resolved here, checked,
//! and pinned to the checked address. No proxy, cookies, stored logins or automatic redirects.
#![allow(dead_code)]
use std::{
    ffi::c_void,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs},
    ptr::{self, NonNull},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, GetLastError},
    Networking::WinHttp::*,
    Security::Credentials::{CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW},
};

pub(crate) const PRIVATE: &str = "That address is on a private or local network and is blocked.";
pub(crate) const BAD_URL: &str =
    "Use a full http:// or https:// URL without a user name or password in it.";
const OWN: &str = "That address belongs to PC Bridge 4 itself and is blocked.";
const NETWORK: &str = "The web request failed before a complete answer arrived.";
const TIMEOUT: &str = "The web request timed out.";
const AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PCBridge/4.0";
/// Bridge 4's own listeners are never a target, also not through a redirect.
const OWN_PORTS: [u16; 2] = [47844, 47853];
const GZIP_AND_DEFLATE: u32 = 3;

pub(crate) struct Request<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: &'a [(&'a str, String)],
    pub body: &'a [u8],
    /// Decoded body bytes to keep; the rest is cut and `truncated` is set.
    pub max_bytes: usize,
    /// For the whole exchange, including redirects.
    pub timeout: Duration,
    /// 0 returns a redirect answer as it is.
    pub redirects: u32,
    /// Also allow `localhost`, 127.x.x.x and [::1] written as such. LAN addresses stay blocked.
    pub loopback: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Response {
    pub status: u16,
    /// Names are lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The final URL.
    pub url: String,
    pub truncated: bool,
}

impl Response {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

// ---------------------------------------------------------------- URLs ----

#[derive(Clone, Debug, PartialEq, Eq)]
struct Url {
    https: bool,
    /// Lower case; IPv6 without brackets.
    host: String,
    port: u16,
    /// Path and query, percent-encoded ASCII.
    target: String,
}

fn encode_target(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Url {
    fn parse(text: &str) -> Result<Self, String> {
        let bad = || BAD_URL.to_owned();
        let text = text.trim();
        if text.len() > 8192 || text.chars().any(char::is_control) {
            return Err(bad());
        }
        let (scheme, rest) = text.split_once("://").ok_or_else(bad)?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return Err("Only http:// and https:// URLs are supported.".into()),
        };
        let rest = rest.split('#').next().unwrap_or("");
        let cut = rest.find(['/', '?', '\\']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(cut);
        if authority.contains('@') || target.starts_with('\\') {
            return Err(bad());
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, tail) = v6.split_once(']').ok_or_else(bad)?;
            host.parse::<Ipv6Addr>().map_err(|_| bad())?;
            let port = match tail {
                "" => None,
                _ => Some(tail.strip_prefix(':').ok_or_else(bad)?),
            };
            (host.to_ascii_lowercase(), port)
        } else {
            let (host, port) = match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            };
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            let labels_ok = !host.is_empty()
                && host.len() <= 253
                && host.split('.').all(|l| {
                    (1..=63).contains(&l.len())
                        && l.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                });
            // "2130706433", "0x7f.1" and "127.1" are other spellings of an IPv4 address.
            let last = host.rsplit('.').next().unwrap_or("");
            let numeric = last.starts_with("0x") || last.bytes().all(|b| b.is_ascii_digit());
            if !labels_ok || numeric && host.parse::<Ipv4Addr>().is_err() {
                return Err(bad());
            }
            (host, port)
        };
        let port = match port {
            None | Some("") => {
                if https {
                    443
                } else {
                    80
                }
            }
            Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse().ok().filter(|p| *p != 0).ok_or_else(bad)?
            }
            Some(_) => return Err(bad()),
        };
        let target = encode_target(target);
        let target = if target.starts_with('/') {
            target
        } else {
            format!("/{target}")
        };
        Ok(Self {
            https,
            host,
            port,
            target,
        })
    }

    fn origin(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let scheme = if self.https { "https" } else { "http" };
        if self.port == if self.https { 443 } else { 80 } {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{}", self.port)
        }
    }

    fn same_origin(&self, other: &Self) -> bool {
        (self.https, &self.host, self.port) == (other.https, &other.host, other.port)
    }

    fn join(&self, location: &str) -> Result<Self, String> {
        let location = location.trim();
        let scheme_end = location.find(':').unwrap_or(usize::MAX);
        let path_start = location.find(['/', '?', '#']).unwrap_or(usize::MAX);
        if scheme_end < path_start {
            return Self::parse(location);
        }
        if location.starts_with("//") {
            let scheme = if self.https { "https:" } else { "http:" };
            return Self::parse(&format!("{scheme}{location}"));
        }
        let path = self.target.split('?').next().unwrap_or("/");
        let joined = if location.starts_with('/') {
            location.to_owned()
        } else if location.starts_with('?') {
            format!("{path}{location}")
        } else if location.is_empty() || location.starts_with('#') {
            self.target.clone()
        } else {
            let dir = &path[..=path.rfind('/').unwrap_or(0)];
            format!("{dir}{location}")
        };
        let (path, query) = match joined.split_once('?') {
            Some((p, q)) => (p.to_owned(), format!("?{q}")),
            None => (joined, String::new()),
        };
        let mut parts: Vec<&str> = Vec::new();
        for part in path.split('/').skip(1) {
            match part {
                "." => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(part),
            }
        }
        Self::parse(&format!("{}/{}{query}", self.origin(), parts.join("/")))
    }
}

// ----------------------------------------------------------- addresses ----

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(
                (a, b, c),
                (0 | 10 | 127 | 224..=255, _, _)
                    | (100, 64..=127, _)
                    | (169, 254, _)
                    | (172, 16..=31, _)
                    | (192, 0, 0 | 2)
                    | (192, 88, 99)
                    | (192, 168, _)
                    | (198, 18 | 19, _)
                    | (198, 51, 100)
                    | (203, 0, 113)
            )
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            // Global unicast only, without Teredo/IETF, documentation and 6to4 ranges.
            a & 0xe000 == 0x2000
                && !(a == 0x2001 && (b < 0x200 || b == 0x0db8))
                && a != 0x2002
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

/// The addresses this hop may use. One blocked address blocks the name.
fn addresses(url: &Url, loopback: bool) -> Result<Vec<IpAddr>, String> {
    let literal = url.host.parse::<IpAddr>().ok();
    let local = if url.host == "localhost" {
        Some(vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ])
    } else {
        literal.filter(IpAddr::is_loopback).map(|ip| vec![ip])
    };
    if let Some(local) = local {
        if OWN_PORTS.contains(&url.port) {
            return Err(OWN.into());
        }
        return if loopback {
            Ok(local)
        } else {
            Err(PRIVATE.into())
        };
    }
    let found: Vec<IpAddr> = match literal {
        Some(ip) => vec![ip],
        None => (url.host.as_str(), url.port)
            .to_socket_addrs()
            .map_err(|_| "That web address could not be found.".to_owned())?
            .map(|a| a.ip())
            .collect(),
    };
    checked(found)
}

fn checked(mut found: Vec<IpAddr>) -> Result<Vec<IpAddr>, String> {
    if found.is_empty() {
        return Err("That web address could not be found.".into());
    }
    if !found.iter().all(|ip| public(*ip)) {
        return Err(PRIVATE.into());
    }
    found.sort_by_key(IpAddr::is_ipv6);
    found.dedup();
    found.truncate(3);
    Ok(found)
}

// ------------------------------------------------------------- headers ----

fn check_headers(headers: &[(&str, String)]) -> Result<(), String> {
    for (name, value) in headers {
        let token = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        let managed = [
            "host",
            "content-length",
            "transfer-encoding",
            "connection",
            "cookie",
        ]
        .iter()
        .any(|m| name.eq_ignore_ascii_case(m))
            || name.to_ascii_lowercase().starts_with("proxy-");
        if !token || managed || value.chars().any(char::is_control) {
            return Err("The web request has an invalid header.".into());
        }
    }
    Ok(())
}

/// Headers that may follow a redirect to another origin; anything else could be a credential.
fn harmless(name: &str) -> bool {
    [
        "accept",
        "accept-language",
        "content-type",
        "range",
        "user-agent",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

// ------------------------------------------------------------- WinHTTP ----

struct Handle(NonNull<c_void>);

impl Handle {
    fn new(raw: *mut c_void) -> Result<Self, String> {
        NonNull::new(raw).map(Self).ok_or_else(last_error)
    }
    fn get(&self) -> *mut c_void {
        self.0.as_ptr()
    }
    fn dword(&self, option: u32, value: u32) -> Result<(), String> {
        // SAFETY: the option value is copied from a valid DWORD during the call.
        let ok = unsafe {
            WinHttpSetOption(
                self.get(),
                option,
                (&raw const value).cast(),
                size_of::<u32>() as u32,
            )
        };
        if ok == 0 { Err(NETWORK.into()) } else { Ok(()) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: sole owner of a synchronous handle.
        unsafe { WinHttpCloseHandle(self.get()) };
    }
}

/// A header block that may hold a key; cleared when dropped.
struct Secret(Vec<u16>);
impl Drop for Secret {
    fn drop(&mut self) {
        for unit in &mut self.0 {
            // SAFETY: exclusive access to an initialized buffer.
            unsafe { ptr::write_volatile(unit, 0) };
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn last_error() -> String {
    // SAFETY: reads this thread's last error only.
    match unsafe { GetLastError() } {
        ERROR_WINHTTP_TIMEOUT => TIMEOUT.into(),
        ERROR_WINHTTP_SECURE_FAILURE => "The secure connection could not be verified.".into(),
        ERROR_WINHTTP_CANNOT_CONNECT => "Could not connect to that address.".into(),
        _ => NETWORK.into(),
    }
}

fn remaining(deadline: Instant) -> Result<i32, String> {
    let left = deadline.saturating_duration_since(Instant::now()).as_millis();
    if left == 0 {
        return Err(TIMEOUT.into());
    }
    Ok(left.min(i32::MAX as u128) as i32)
}

struct Hop {
    // Declared first so the request closes before its connection and session.
    request: Handle,
    _connection: Handle,
    _session: Handle,
}

/// Connect to the one checked address, while the URL's name stays the HTTP host and TLS identity.
/// The error flag says that nothing was sent, so another address may be tried.
fn open(
    url: &Url,
    address: IpAddr,
    method: &str,
    headers: &[(&str, String)],
    body: &[u8],
    deadline: Instant,
) -> Result<Hop, (String, bool)> {
    let soft = |e: String| (e, false);
    let agent = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("user-agent"))
        .map_or(AGENT, |(_, v)| v.as_str());
    let (agent, host, verb, target) =
        (wide(agent), wide(&url.host), wide(method), wide(&url.target));
    // SAFETY: NUL-terminated strings; a direct connection without proxy discovery.
    let session = Handle::new(unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        )
    })
    .map_err(soft)?;
    let left = remaining(deadline).map_err(soft)?;
    // SAFETY: live synchronous session and finite timeouts.
    if unsafe { WinHttpSetTimeouts(session.get(), left, left.min(15_000), left, left) } == 0 {
        return Err(soft(NETWORK.into()));
    }
    for (option, value) in [
        (
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
        ),
        (WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, 64 * 1024),
        (WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, left as u32),
    ] {
        session.dword(option, value).map_err(soft)?;
    }
    // SAFETY: live session and NUL-terminated host.
    let connection =
        Handle::new(unsafe { WinHttpConnect(session.get(), host.as_ptr(), url.port, 0) })
            .map_err(soft)?;
    // SAFETY: live connection and NUL-terminated strings; default accept types and no referrer.
    let request = Handle::new(unsafe {
        WinHttpOpenRequest(
            connection.get(),
            verb.as_ptr(),
            target.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            WINHTTP_FLAG_ESCAPE_DISABLE | if url.https { WINHTTP_FLAG_SECURE } else { 0 },
        )
    })
    .map_err(soft)?;
    for (option, value) in [
        (
            WINHTTP_OPTION_DISABLE_FEATURE,
            WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION,
        ),
        (WINHTTP_OPTION_DECOMPRESSION, GZIP_AND_DEFLATE),
        (
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
        ),
    ] {
        request.dword(option, value).map_err(soft)?;
    }
    if url.host.parse::<IpAddr>().is_err() {
        let pinned = wide(&address.to_string());
        // SAFETY: live request and a NUL-terminated resolution-only host override.
        let ok = unsafe {
            WinHttpSetOption(
                request.get(),
                WINHTTP_OPTION_RESOLUTION_HOSTNAME,
                pinned.as_ptr().cast(),
                size_of_val(pinned.as_slice()) as u32,
            )
        };
        // Without the pin WinHTTP would resolve again, so never continue.
        if ok == 0 {
            return Err(soft(NETWORK.into()));
        }
    }
    let total = u32::try_from(body.len())
        .map_err(|_| soft("The web request body is too large.".into()))?;
    let mut block = Secret(Vec::with_capacity(
        headers.iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>() + 1,
    ));
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("user-agent") {
            for part in [name, ": ", value.as_str(), "\r\n"] {
                block.0.extend(part.encode_utf16());
            }
        }
    }
    let length = block.0.len() as u32;
    block.0.push(0);
    let pointer = if length == 0 {
        ptr::null()
    } else {
        block.0.as_ptr()
    };
    // SAFETY: the header block outlives this synchronous call; the body is written below.
    if unsafe { WinHttpSendRequest(request.get(), pointer, length, ptr::null(), 0, total, 0) } == 0
    {
        // SAFETY: reads this thread's last error only.
        let retry = unsafe { GetLastError() } == ERROR_WINHTTP_CANNOT_CONNECT;
        return Err((last_error(), retry));
    }
    for chunk in body.chunks(64 * 1024) {
        let mut sent = 0;
        while sent < chunk.len() {
            remaining(deadline).map_err(soft)?;
            let mut wrote = 0;
            // SAFETY: pointer and length describe the unsent rest of this chunk.
            let ok = unsafe {
                WinHttpWriteData(
                    request.get(),
                    chunk[sent..].as_ptr().cast(),
                    (chunk.len() - sent) as u32,
                    &mut wrote,
                )
            };
            if ok == 0 || wrote == 0 {
                return Err(soft(last_error()));
            }
            sent += wrote as usize;
        }
    }
    // SAFETY: live request whose complete body has been written.
    if unsafe { WinHttpReceiveResponse(request.get(), ptr::null_mut()) } == 0 {
        return Err(soft(last_error()));
    }
    Ok(Hop {
        request,
        _connection: connection,
        _session: session,
    })
}

impl Hop {
    fn head(&self, url: String) -> Result<Response, String> {
        let (mut status, mut size) = (0u32, size_of::<u32>() as u32);
        // SAFETY: writes one DWORD to `status`.
        let ok = unsafe {
            WinHttpQueryHeaders(
                self.request.get(),
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                (&raw mut status).cast(),
                &mut size,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(NETWORK.into());
        }
        let mut raw = vec![0u16; 70 * 1024];
        let mut size = size_of_val(raw.as_slice()) as u32;
        // SAFETY: the buffer is larger than the configured header limit; its byte size is given.
        let ok = unsafe {
            WinHttpQueryHeaders(
                self.request.get(),
                WINHTTP_QUERY_RAW_HEADERS_CRLF,
                ptr::null(),
                raw.as_mut_ptr().cast(),
                &mut size,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(NETWORK.into());
        }
        let headers = String::from_utf16_lossy(&raw[..size as usize / 2])
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        Ok(Response {
            status: u16::try_from(status).map_err(|_| NETWORK)?,
            headers,
            body: Vec::new(),
            url,
            truncated: false,
        })
    }

    fn read(&self, buffer: &mut [u8], deadline: Instant) -> Result<usize, String> {
        let left = remaining(deadline)?;
        self.request
            .dword(WINHTTP_OPTION_RECEIVE_TIMEOUT, left as u32)?;
        let mut got = 0;
        // SAFETY: the read is bounded by the writable buffer.
        let ok = unsafe {
            WinHttpReadData(
                self.request.get(),
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut got,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok((got as usize).min(buffer.len()))
    }
}

type Sink<'a> = &'a mut dyn FnMut(&Response, &[u8]) -> Result<(), String>;

/// Like `send`, but hands the final answer's body to `sink` in pieces; `body` stays empty.
pub(crate) fn stream(request: &Request, sink: Sink) -> Result<Response, String> {
    check_headers(request.headers)?;
    if request.method.is_empty() || !request.method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err("The web request has an invalid method.".into());
    }
    let deadline = Instant::now() + request.timeout;
    let mut url = Url::parse(request.url)?;
    let mut method = request.method;
    let mut headers = request.headers.to_vec();
    let mut body = request.body;
    let mut loopback = request.loopback;
    let mut hops = 0;
    loop {
        let found = addresses(&url, loopback)?;
        // Once a public server has answered, it cannot send us to this PC.
        loopback &= found[0].is_loopback();
        let mut outcome = Err(NETWORK.to_owned());
        for address in found {
            match open(&url, address, method, &headers, body, deadline) {
                Ok(hop) => outcome = Ok(hop),
                Err((e, true)) => {
                    outcome = Err(e);
                    continue;
                }
                Err((e, false)) => outcome = Err(e),
            }
            break;
        }
        let hop = outcome?;
        let mut head = hop.head(format!("{}{}", url.origin(), url.target))?;
        if request.redirects > 0
            && matches!(head.status, 301 | 302 | 303 | 307 | 308)
            && let Some(location) = head.header("location")
        {
            if hops >= request.redirects {
                return Err("The page redirected too many times.".into());
            }
            hops += 1;
            let next = url.join(location)?;
            if method != "HEAD"
                && (head.status == 303 || method == "POST" && matches!(head.status, 301 | 302))
            {
                method = "GET";
                body = &[];
                headers.retain(|(n, _)| !n.eq_ignore_ascii_case("content-type"));
            }
            if !next.same_origin(&url) {
                if !body.is_empty() {
                    return Err("The server redirected an upload to another site; stopped.".into());
                }
                headers.retain(|(n, _)| harmless(n));
            }
            url = next;
            continue;
        }
        let expected = head
            .header("content-length")
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|_| head.header("content-encoding").is_none());
        let mut buffer = vec![0u8; 64 * 1024];
        let mut total = 0usize;
        loop {
            let got = hop.read(&mut buffer, deadline)?;
            if got == 0 {
                break;
            }
            let keep = got.min(request.max_bytes - total);
            if keep > 0 {
                sink(&head, &buffer[..keep])?;
                total += keep;
            }
            if keep < got {
                head.truncated = true;
                break;
            }
        }
        if method != "HEAD"
            && !head.truncated
            && !matches!(head.status, 204 | 304)
            && expected.is_some_and(|n| n != total as u64)
        {
            return Err(NETWORK.into());
        }
        return Ok(head);
    }
}

pub(crate) fn send(request: &Request) -> Result<Response, String> {
    let mut body = Vec::new();
    let mut response = stream(request, &mut |_, bytes| {
        body.extend_from_slice(bytes);
        Ok(())
    })?;
    response.body = body;
    Ok(response)
}

// --------------------------------------------------------------- vault ----

fn decode_secret(blob: &[u8]) -> Option<String> {
    // Credential Manager's own dialog and cmdkey store UTF-16; programs often store UTF-8.
    let utf16 = blob.len() >= 2
        && blob.len().is_multiple_of(2)
        && blob.iter().skip(1).step_by(2).all(|b| *b == 0);
    let text = if utf16 {
        blob.iter().step_by(2).map(|b| *b as char).collect()
    } else {
        std::str::from_utf8(blob).ok()?.to_owned()
    };
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic())).then_some(text)
}

/// Read one Windows Generic Credential. Never log or return the value to a client.
pub(crate) fn vault_secret(target: &str) -> Result<String, String> {
    let name = wide(target);
    let mut raw: *mut CREDENTIALW = ptr::null_mut();
    // SAFETY: NUL-terminated name and a valid out pointer.
    if unsafe { CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw) } == 0 || raw.is_null() {
        // SAFETY: reads this thread's last error only.
        if unsafe { GetLastError() } == ERROR_NOT_FOUND {
            return Err(format!(
                "No key is saved on this PC. The owner can add it in Windows Credential Manager > Windows Credentials > Add a generic credential, with the address \"{target}\" and the key as the password."
            ));
        }
        return Err("Windows Credential Manager could not read the saved key.".into());
    }
    // SAFETY: a successful call returned one valid record, freed exactly once after the copy.
    let secret = unsafe {
        let record = &*raw;
        let secret = if record.CredentialBlob.is_null() {
            None
        } else {
            decode_secret(std::slice::from_raw_parts(
                record.CredentialBlob,
                record.CredentialBlobSize as usize,
            ))
        };
        CredFree(raw.cast());
        secret
    };
    secret.ok_or_else(|| format!("The saved credential \"{target}\" is empty or not a valid key."))
}

// --------------------------------------------------------------- tests ----

#[cfg(test)]
pub(crate) mod testserver {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread::JoinHandle,
    };

    /// Answer one request per entry on a loopback port, then return the request texts.
    pub(crate) fn serve(answers: Vec<Vec<u8>>) -> (u16, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let thread = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut data = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = stream.read(&mut chunk).unwrap();
                    data.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&data).to_string();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        assert!(n > 0);
                        continue;
                    };
                    let want = head
                        .lines()
                        .filter_map(|l| l.split_once(": "))
                        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
                        .map_or(0, |(_, v)| v.parse::<usize>().unwrap());
                    if body.len() >= want || n == 0 {
                        break;
                    }
                }
                seen.push(String::from_utf8_lossy(&data).to_string());
                let _ = stream.write_all(&answer);
            }
            seen
        });
        (port, thread)
    }

    pub(crate) fn answer(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{testserver::*, *};

    fn get<'a>(url: &'a str, headers: &'a [(&'a str, String)]) -> Request<'a> {
        Request {
            method: "GET",
            url,
            headers,
            body: &[],
            max_bytes: 1000,
            timeout: Duration::from_secs(10),
            redirects: 3,
            loopback: true,
        }
    }

    #[test]
    fn only_public_or_explicit_loopback_targets_are_allowed() {
        for bad in [
            "ftp://example.com/",
            "example.com",
            "http://user:pw@example.com/",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://127.1/",
            "http://a b/",
            "http://example.com\\@127.0.0.1/",
            "http://example.com:99999/",
            "http:///x",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
        for blocked in [
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://172.20.0.1/",
            "http://100.64.0.1/",
            "http://169.254.169.254/latest/meta-data",
            "http://0.0.0.0/",
            "http://[fe80::1]/",
            "http://[fd00:ec2::254]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::a00:1]/",
            "http://127.0.0.1:47844/mcp",
            "http://localhost:47853/mcp",
        ] {
            assert!(addresses(&Url::parse(blocked).unwrap(), true).is_err(), "{blocked}");
        }
        let local = Url::parse("http://LOCALHOST:8791/healthz").unwrap();
        assert!(addresses(&local, true).unwrap()[0].is_loopback());
        assert_eq!(addresses(&local, false).unwrap_err(), PRIVATE);
        // A public name that answers with any inside address is refused as a whole.
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(checked(vec![ip("1.1.1.1"), ip("127.0.0.1")]).is_err());
        assert_eq!(
            checked(vec![ip("2606:4700::1111"), ip("1.1.1.1")]).unwrap()[0],
            ip("1.1.1.1")
        );

        let base = Url::parse("https://a.example/x/y?q=1").unwrap();
        for (location, want) in [
            ("../z", "https://a.example/z"),
            ("/k v", "https://a.example/k%20v"),
            ("?r=2", "https://a.example/x/y?r=2"),
            ("//b.example:8443/", "https://b.example:8443/"),
        ] {
            let url = base.join(location).unwrap();
            assert_eq!(format!("{}{}", url.origin(), url.target), want);
        }
        assert!(base.join("file:///c:/x").is_err());
        assert!(check_headers(&[("X-A", "a\r\nB: c".into())]).is_err());
    }

    #[test]
    fn local_round_trip_pins_limits_and_strips_credentials_on_redirect() {
        // The name does not exist: only the pinned address can make this connect.
        let (port, server) = serve(vec![answer("200 OK", "X-Test: yes\r\n", b"pinned")]);
        let url = Url::parse(&format!("http://pinned.invalid:{port}/a?b")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let hop = open(&url, local, "POST", &[], b"payload", deadline)
            .map_err(|e| e.0)
            .unwrap();
        assert_eq!(hop.head(String::new()).unwrap().header("x-test"), Some("yes"));
        let mut buffer = [0u8; 64];
        assert_eq!(hop.read(&mut buffer, deadline).unwrap(), 6);
        let seen = server.join().unwrap().remove(0);
        assert!(seen.starts_with("POST /a?b HTTP/1.1\r\n") && seen.ends_with("payload"));
        assert!(seen.contains(&format!("Host: pinned.invalid:{port}")));

        // localhost -> 127.0.0.1 is another origin: the key must not follow.
        let (port2, second) = serve(vec![answer("200 OK", "", &[b'x'; 1500])]);
        let location = format!("Location: http://127.0.0.1:{port2}/end\r\n");
        let (port1, first) = serve(vec![answer("302 Found", &location, b"")]);
        let start = format!("http://localhost:{port1}/start");
        let headers = [("x-api-key", "k-123".to_owned()), ("Accept", "text/x".to_owned())];
        let done = send(&get(&start, &headers)).unwrap();
        assert!(done.truncated && done.body.len() == 1000 && done.url.ends_with("/end"));
        assert!(first.join().unwrap()[0].contains("x-api-key: k-123"));
        let seen = second.join().unwrap().remove(0);
        assert!(!seen.contains("k-123") && seen.contains("Accept: text/x"));

        // Redirects to blocked places stop before any connection.
        for target in ["http://192.168.0.1/", "http://127.0.0.1:47844/mcp"] {
            let location = format!("Location: {target}\r\n");
            let (port, server) = serve(vec![answer("302 Found", &location, b"")]);
            assert!(send(&get(&format!("http://127.0.0.1:{port}/"), &[])).is_err());
            server.join().unwrap();
        }
        // A connection cut short is an error, not a short success.
        let (port, _server) = serve(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhi".to_vec()]);
        assert!(send(&get(&format!("http://127.0.0.1:{port}/"), &[])).is_err());
    }

    #[test]
    fn vault_text_is_decoded_without_guessing() {
        assert_eq!(decode_secret(b"a\0b\0").as_deref(), Some("ab"));
        assert_eq!(decode_secret(b"abc=").as_deref(), Some("abc="));
        assert!(decode_secret(b"").is_none() && decode_secret(b"a\nb").is_none());
        let missing = vault_secret("PCBridge4/TestMissingCredential").unwrap_err();
        assert!(missing.contains("PCBridge4/TestMissingCredential"));
    }
}
