//! Run the fixed, read-only HTTPS staging acceptance check. Never log credentials or remote text.
use serde_json::{Value, json};
use std::{
    ffi::c_void,
    mem::{size_of, size_of_val},
    net::Ipv4Addr,
    ptr::{self, NonNull},
    time::{Duration, Instant},
};
use windows_sys::Win32::{Foundation::GetLastError, Networking::WinHttp::*};

const DEFAULT_HOST: &str = "bridge.example.invalid";

fn stage_host() -> String {
    std::env::var("PCBRIDGE_STAGE_HOST")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
        .unwrap_or_else(|| DEFAULT_HOST.to_owned())
}
const PATH: &str = "/mcp";
const PROJECT_PATH: &str = "/project-mcp";
const VERSION: &str = "2025-11-25";
const STAGE_NAME: &str = "pc-bridge-4-token-stage";
const PROJECT_STAGE_NAME: &str = "pc-bridge-4-project-stage";
const RESOLVER_HOST: &str = "cloudflare-dns.com";
const RESOLVER_IP: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const DNS_LIMIT: usize = 4096;
const HEADER_LIMIT: u32 = 16 * 1024;
const BODY_LIMIT: usize = 512 * 1024;
const CHECK_LIMIT: Duration = Duration::from_secs(20);
const NETWORK: &str = "PC Bridge 4 staging HTTPS check could not reach the service";
const NAME_UNRESOLVED: &str = "PC Bridge 4 staging hostname did not resolve";
const DNS_UNAVAILABLE: &str = "PC Bridge 4 staging hostname did not resolve through secure DNS";
const AUTH: &str = "PC Bridge 4 staging HTTPS rejected authentication";
const PROTOCOL: &str =
    "PC Bridge 4 staging HTTPS did not return the expected read-only MCP response";
const EDIT_PROTOCOL: &str =
    "PC Bridge 4 staging HTTPS did not return the expected scoped-edit MCP response";
const TOKEN_FORMAT: &str = "PC Bridge 4 staging credential has the wrong format";
const UNIFIED_READONLY_TOOLS: [&str; 4] = [
    "bridge_status",
    "project_list",
    "project_read_text",
    "project_propose_replace_text",
];
const EDIT_READONLY_TOOLS: [&str; 16] = [
    "bridge_status",
    "project_list",
    "project_read_text",
    "project_propose_replace_text",
    "project_search_text",
    "project_read_lines",
    "project_recovery_status",
    "project_notes_list",
    "project_notes_read",
    "project_notes_search",
    "project_git_head",
    "project_media_metadata",
    "project_glob",
    "project_stat",
    "project_git_branches",
    "project_git_head_activity",
];
const EDIT_WRITERS: [&str; 5] = [
    "project_replace_text",
    "project_create_text",
    "project_restore_text",
    "project_replace_text_multi",
    "project_copy_text",
];
const EDIT_SCOPE: &str = "token-staging-project-scoped-edit";
const WRITE_SCOPE: &str = "scoped-projects-compatibility-and-local-library";

#[derive(Clone, Copy)]
enum Stage {
    Status,
    Project,
    Unified,
    Edit,
}

impl Stage {
    fn path(self) -> &'static str {
        match self {
            Self::Status | Self::Unified | Self::Edit => PATH,
            Self::Project => PROJECT_PATH,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Status => STAGE_NAME,
            Self::Project | Self::Unified | Self::Edit => PROJECT_STAGE_NAME,
        }
    }

    fn scope(self) -> &'static str {
        match self {
            Self::Status => "token-staging",
            Self::Project | Self::Unified => "token-staging-project-readonly",
            Self::Edit => EDIT_SCOPE,
        }
    }
}

struct Handle(NonNull<c_void>);

impl Handle {
    fn new(raw: *mut c_void) -> Result<Self, &'static str> {
        NonNull::new(raw).map(Self).ok_or(NETWORK)
    }

    fn get(&self) -> *mut c_void {
        self.0.as_ptr()
    }

    fn set_dword(&self, option: u32, value: u32) -> Result<(), &'static str> {
        // SAFETY: this synchronous call copies the option value from a valid DWORD.
        if unsafe {
            WinHttpSetOption(
                self.get(),
                option,
                (&raw const value).cast(),
                size_of::<u32>() as u32,
            )
        } == 0
        {
            return Err(NETWORK);
        }
        Ok(())
    }

    fn resolution_address(&self, address: Ipv4Addr) -> Result<(), &'static str> {
        let address = wide(&address.to_string());
        // SAFETY: a live request accepts the NUL-terminated Unicode resolution-only option.
        // The request URL, certificate identity and HTTP host were set by WinHttpConnect.
        if unsafe {
            WinHttpSetOption(
                self.get(),
                WINHTTP_OPTION_RESOLUTION_HOSTNAME,
                address.as_ptr().cast(),
                size_of_val(address.as_slice()) as u32,
            )
        } == 0
        {
            return Err(DNS_UNAVAILABLE);
        }
        Ok(())
    }

    fn status(&self) -> Result<u32, &'static str> {
        let mut status = 0u32;
        let mut len = size_of_val(&status) as u32;
        // SAFETY: WinHTTP writes a DWORD to status and updates its byte size on success.
        if unsafe {
            WinHttpQueryHeaders(
                self.get(),
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                (&raw mut status).cast(),
                &mut len,
                ptr::null_mut(),
            )
        } == 0
            || len != size_of_val(&status) as u32
        {
            return Err(PROTOCOL);
        }
        Ok(status)
    }

    fn header(&self, field: u32) -> Result<String, &'static str> {
        let mut storage = [0u16; 128];
        let mut len = size_of_val(&storage) as u32;
        // SAFETY: buffer can accept the initial byte length; no resize on an oversized header.
        if unsafe {
            WinHttpQueryHeaders(
                self.get(),
                field,
                ptr::null(),
                storage.as_mut_ptr().cast(),
                &mut len,
                ptr::null_mut(),
            )
        } == 0
            || len as usize > size_of_val(&storage)
            || !len.is_multiple_of(2)
        {
            return Err(PROTOCOL);
        }
        let units = &storage[..len as usize / 2];
        let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
        String::from_utf16(&units[..end]).map_err(|_| PROTOCOL)
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned, and the client does not spawn asynchronous work with it.
        unsafe { WinHttpCloseHandle(self.get()) };
    }
}

struct RequestHeaders(Vec<u16>);

impl RequestHeaders {
    fn new(token: &str) -> Result<Self, &'static str> {
        if token.len() != 64
            || !token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(TOKEN_FORMAT);
        }
        // The credential is already ASCII validated. Build one buffer without formatting it into
        // temporary UTF-8 strings or allowing CRLF injection.
        let mut header = Vec::with_capacity(256);
        header.extend("Authorization: Bearer ".encode_utf16());
        header.extend(token.bytes().map(u16::from));
        header.extend("\r\nAccept: application/json, text/event-stream\r\nAccept-Encoding: identity\r\nContent-Type: application/json\r\nMCP-Protocol-Version: ".encode_utf16());
        header.extend(VERSION.encode_utf16());
        header.extend("\r\n".encode_utf16());
        header.push(0);
        Ok(Self(header))
    }
}

impl Drop for RequestHeaders {
    fn drop(&mut self) {
        for unit in &mut self.0 {
            // SAFETY: own the Unicode buffer, with no other Rust access on this thread. Volatile
            // stores keep this caller-owned copy from remaining in its allocation after the check.
            unsafe { ptr::write_volatile(unit, 0) };
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn parse_envelope(body: &[u8], id: u64) -> Result<Value, &'static str> {
    let root: Value = serde_json::from_slice(body).map_err(|_| PROTOCOL)?;
    if root.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || root.get("id").and_then(Value::as_u64) != Some(id)
        || root.get("error").is_some()
    {
        return Err(PROTOCOL);
    }
    root.get("result")
        .filter(|r| r.is_object())
        .cloned()
        .ok_or(PROTOCOL)
}

fn check_identity(result: &Value, stage: Stage) -> Result<(), &'static str> {
    if result.get("protocolVersion").and_then(Value::as_str) != Some(VERSION)
        || result.pointer("/serverInfo/name").and_then(Value::as_str) != Some(stage.name())
        || !result
            .pointer("/capabilities/tools")
            .is_some_and(Value::is_object)
    {
        return Err(PROTOCOL);
    }
    Ok(())
}

fn check_registry(result: &Value) -> Result<(), &'static str> {
    let tools = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or(PROTOCOL)?;
    let [tool] = tools.as_slice() else {
        return Err(PROTOCOL);
    };
    if result.get("nextCursor").is_some()
        || tool.get("name").and_then(Value::as_str) != Some("bridge_status")
        || tool
            .pointer("/annotations/readOnlyHint")
            .and_then(Value::as_bool)
            != Some(true)
        || tool
            .pointer("/annotations/destructiveHint")
            .and_then(Value::as_bool)
            != Some(false)
    {
        return Err(PROTOCOL);
    }
    Ok(())
}

fn check_project_registry(result: &Value) -> Result<(), &'static str> {
    check_exact_readonly_registry(
        result,
        &["bridge_status", "project_list", "project_read_text"],
    )
}

fn check_unified_registry(result: &Value) -> Result<(), &'static str> {
    check_exact_readonly_registry(result, &UNIFIED_READONLY_TOOLS)
}

pub(crate) fn verify_catalogs(
    local: &Value,
    status: &Value,
    project: &Value,
    unified: &Value,
    edit: &Value,
) -> Result<(), String> {
    check_exact_readonly_registry(local, &["bridge_status", "workspace_list"])?;
    check_registry(status)?;
    check_project_registry(project)?;
    check_unified_registry(unified)?;
    check_edit_registry(edit)?;
    let mut names = std::collections::BTreeSet::new();
    for tool in edit["tools"].as_array().ok_or(PROTOCOL)? {
        if !names.insert(tool["name"].as_str().ok_or(PROTOCOL)?)
            || tool["inputSchema"]["type"] != "object"
            || tool["inputSchema"]["additionalProperties"] != false
        {
            return Err("The edit catalog contains a duplicate or invalid schema.".into());
        }
    }
    if edit.to_string().len() + 1024 > BODY_LIMIT {
        return Err("The catalog exceeds the staging client's response budget.".into());
    }
    Ok(())
}

fn check_edit_registry(result: &Value) -> Result<(), &'static str> {
    use crate::compat::{Effect, tools};
    let named = |effect| tools().filter(move |t| t.effect == effect).map(|t| t.name);
    let readers: Vec<_> = EDIT_READONLY_TOOLS
        .into_iter()
        .chain(named(Effect::Read))
        .collect();
    let writers: Vec<_> = EDIT_WRITERS
        .into_iter()
        .chain(named(Effect::Write))
        .collect();
    check_exact_registry(result, &readers, &writers)
}

fn check_exact_readonly_registry(result: &Value, expected: &[&str]) -> Result<(), &'static str> {
    check_exact_registry(result, expected, &[])
}

fn check_exact_registry(
    result: &Value,
    readonly_tools: &[&str],
    expected_writers: &[&str],
) -> Result<(), &'static str> {
    let tools = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or(PROTOCOL)?;
    if tools.len() != readonly_tools.len() + expected_writers.len()
        || result.get("nextCursor").is_some()
        || !readonly_tools
            .iter()
            .copied()
            .chain(expected_writers.iter().copied())
            .all(|name| {
                tools
                    .iter()
                    .any(|tool| tool.get("name").and_then(Value::as_str) == Some(name))
            })
        || !tools.iter().all(|tool| {
            let writer = tool
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| expected_writers.contains(&name));
            tool.pointer("/annotations/readOnlyHint")
                .and_then(Value::as_bool)
                == Some(!writer)
                && tool
                    .pointer("/annotations/destructiveHint")
                    .and_then(Value::as_bool)
                    == Some(writer)
        })
    {
        return Err(PROTOCOL);
    }
    Ok(())
}

fn check_status(result: &Value, stage: Stage) -> Result<(), &'static str> {
    let content = result
        .get("content")
        .and_then(Value::as_array)
        .ok_or(PROTOCOL)?;
    if result.get("isError").and_then(Value::as_bool) != Some(false)
        || content.len() != 1
        || content[0].get("type").and_then(Value::as_str) != Some("text")
    {
        return Err(PROTOCOL);
    }
    let text = content[0]
        .get("text")
        .and_then(Value::as_str)
        .ok_or(PROTOCOL)?;
    let data: Value = serde_json::from_str(text).map_err(|_| PROTOCOL)?;
    let edit = matches!(stage, Stage::Edit);
    let mut expected = json!({
        "scope": stage.scope(),
        "transport": "streamable-http-json",
        "protocolVersion": VERSION,
        "writableTools": edit,
        "readonlyRestriction": !edit,
    });
    if edit {
        expected["writeScope"] = json!(WRITE_SCOPE);
    }
    if data != expected {
        return Err(PROTOCOL);
    }
    Ok(())
}

fn check_in_time(start: Instant) -> Result<(), &'static str> {
    if start.elapsed() > CHECK_LIMIT {
        Err(NETWORK)
    } else {
        Ok(())
    }
}

fn open_request(connection: &Handle, method: &str, path: &str) -> Result<Handle, &'static str> {
    let method = wide(method);
    let path = wide(path);
    // SAFETY: Windows receives the fixed path, secure flag, and a live connection handle.
    let request = Handle::new(unsafe {
        WinHttpOpenRequest(
            connection.get(),
            method.as_ptr(),
            path.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH,
        )
    })?;
    // Do not send the manual bearer header until both redirect protections are enabled.
    request.set_dword(
        WINHTTP_OPTION_REDIRECT_POLICY,
        WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
    )?;
    request.set_dword(
        WINHTTP_OPTION_DISABLE_FEATURE,
        WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS,
    )?;
    request.set_dword(WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, 4000)?;
    Ok(request)
}

fn last_connection_error() -> &'static str {
    if unsafe { GetLastError() } == ERROR_WINHTTP_NAME_NOT_RESOLVED {
        NAME_UNRESOLVED
    } else {
        NETWORK
    }
}

fn post(
    connection: &Handle,
    headers: &RequestHeaders,
    address: Option<Ipv4Addr>,
    stage: Stage,
    body: Value,
    id: Option<u64>,
    start: Instant,
) -> Result<Value, &'static str> {
    check_in_time(start)?;
    let request = open_request(connection, "POST", stage.path())?;
    if let Some(address) = address {
        request.resolution_address(address)?;
    }
    let body = body.to_string();
    let body_len = body.len() as u32;
    // SAFETY: the header/data buffers outlive sending and receiving; lengths are from local data.
    if unsafe {
        WinHttpSendRequest(
            request.get(),
            headers.0.as_ptr(),
            (headers.0.len() - 1) as u32,
            body.as_ptr().cast(),
            body_len,
            body_len,
            0,
        )
    } == 0
        || unsafe { WinHttpReceiveResponse(request.get(), ptr::null_mut()) } == 0
    {
        return Err(last_connection_error());
    }
    check_in_time(start)?;
    match (id, request.status()?) {
        (Some(_), 200) | (None, 202) => {}
        (_, 401 | 403) => return Err(AUTH),
        _ => return Err(PROTOCOL),
    }
    if !request
        .header(WINHTTP_QUERY_CACHE_CONTROL)?
        .split(',')
        .any(|v| v.trim().eq_ignore_ascii_case("no-store"))
    {
        return Err(PROTOCOL);
    }
    if id.is_some()
        && !request
            .header(WINHTTP_QUERY_CONTENT_TYPE)?
            .split(';')
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(PROTOCOL);
    }

    let bytes = read_body(&request, start, if id.is_some() { BODY_LIMIT } else { 0 })?;
    match id {
        Some(id) => parse_envelope(&bytes, id),
        None => Ok(Value::Null), // The notification returned 202 with no bytes.
    }
}

fn read_body(request: &Handle, start: Instant, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        check_in_time(start)?;
        let mut available = 0;
        // SAFETY: request is live and count points to a writable DWORD.
        if unsafe { WinHttpQueryDataAvailable(request.get(), &mut available) } == 0 {
            return Err(NETWORK);
        }
        check_in_time(start)?;
        let requested = (available as usize).clamp(1, buffer.len());
        let mut received = 0;
        // SAFETY: read size is bounded by the buffer length.
        if unsafe {
            WinHttpReadData(
                request.get(),
                buffer.as_mut_ptr().cast(),
                requested as u32,
                &mut received,
            )
        } == 0
        {
            return Err(NETWORK);
        }
        check_in_time(start)?;
        let received = received as usize;
        if received == 0 {
            break;
        }
        if received > requested || bytes.len() + received > limit {
            return Err(PROTOCOL);
        }
        bytes.extend_from_slice(&buffer[..received]);
    }
    Ok(bytes)
}

fn open_session() -> Result<Handle, &'static str> {
    let agent = wide("PCBridge4-stage-check/1.0");
    // SAFETY: validated NUL-terminated input. Use direct connection, no proxy or auto-proxy.
    let session = Handle::new(unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        )
    })?;
    // Let Schannel enforce default trust, date, and hostname verification; no certificate bypass.
    session.set_dword(
        WINHTTP_OPTION_SECURE_PROTOCOLS,
        WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
    )?;
    session.set_dword(WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, HEADER_LIMIT)?;
    session.set_dword(WINHTTP_OPTION_CONNECT_RETRIES, 2)?;
    // SAFETY: live synchronous session. All timeouts are finite milliseconds.
    if unsafe { WinHttpSetTimeouts(session.get(), 4000, 4000, 4000, 4000) } == 0 {
        return Err(NETWORK);
    }
    Ok(session)
}

fn connect(session: &Handle, fixed_host: &str) -> Result<Handle, &'static str> {
    let host = wide(fixed_host);
    // SAFETY: live session and trusted fixed hostname; TLS port and secure request below.
    Handle::new(unsafe { WinHttpConnect(session.get(), host.as_ptr(), 443, 0) })
}

fn public_v4(ip: Ipv4Addr) -> bool {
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

fn is_stage_a(record: &Value) -> bool {
    let host = stage_host();
    record.get("type").and_then(Value::as_u64) == Some(1)
        && record
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|name| {
                name.strip_suffix('.')
                    .unwrap_or(name)
                    .eq_ignore_ascii_case(&host)
            })
}

fn parse_dns_answer(body: &[u8]) -> Result<Ipv4Addr, &'static str> {
    let data: Value = serde_json::from_slice(body).map_err(|_| DNS_UNAVAILABLE)?;
    let question = data
        .get("Question")
        .and_then(Value::as_array)
        .ok_or(DNS_UNAVAILABLE)?;
    let answers = data
        .get("Answer")
        .and_then(Value::as_array)
        .ok_or(DNS_UNAVAILABLE)?;
    let [asked] = question.as_slice() else {
        return Err(DNS_UNAVAILABLE);
    };
    if data.get("Status").and_then(Value::as_u64) != Some(0)
        || data.get("TC").and_then(Value::as_bool) != Some(false)
        || !is_stage_a(asked)
        || answers.len() > 16
    {
        return Err(DNS_UNAVAILABLE);
    }
    answers
        .iter()
        .filter(|a| is_stage_a(a))
        .filter_map(|a| a.get("data")?.as_str()?.parse::<Ipv4Addr>().ok())
        .find(|&ip| public_v4(ip))
        .ok_or(DNS_UNAVAILABLE)
}

fn resolve_stage_publicly(start: Instant) -> Result<Ipv4Addr, &'static str> {
    let lookup = || {
        check_in_time(start)?;
        let session = open_session()?;
        let resolver = connect(&session, RESOLVER_HOST)?;
        let host = stage_host();
        let dns_path = format!("/dns-query?name={host}&type=A");
        let request = open_request(&resolver, "GET", &dns_path)?;
        // Use Cloudflare's fixed bootstrap IP with its documented DoH hostname for SNI/TLS.
        request.resolution_address(RESOLVER_IP)?;
        // This independent request has only public DNS inputs. The bearer is never in scope.
        let headers = wide("Accept: application/dns-json\r\nAccept-Encoding: identity\r\n");
        // SAFETY: live request; header buffer remains valid, and there is no request body.
        if unsafe {
            WinHttpSendRequest(
                request.get(),
                headers.as_ptr(),
                (headers.len() - 1) as u32,
                ptr::null(),
                0,
                0,
                0,
            )
        } == 0
            || unsafe { WinHttpReceiveResponse(request.get(), ptr::null_mut()) } == 0
        {
            return Err(DNS_UNAVAILABLE);
        }
        if request.status()? != 200
            || !request
                .header(WINHTTP_QUERY_CONTENT_TYPE)?
                .split(';')
                .next()
                .is_some_and(|ct| ct.trim().eq_ignore_ascii_case("application/dns-json"))
        {
            return Err(DNS_UNAVAILABLE);
        }
        parse_dns_answer(&read_body(&request, start, DNS_LIMIT)?)
    };
    lookup().map_err(|_| DNS_UNAVAILABLE)
}

fn run_stage(
    headers: &RequestHeaders,
    address: Option<Ipv4Addr>,
    stage: Stage,
    start: Instant,
) -> Result<(), &'static str> {
    let session = open_session()?;
    let host = stage_host();
    let connection = connect(&session, &host)?;
    let identity = post(
        &connection,
        headers,
        address,
        stage,
        json!({
            "jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":VERSION,"clientInfo":{"name":"pc-bridge-4-stage-check","version":"1"},"capabilities":{}
            }
        }),
        Some(1),
        start,
    )?;
    check_identity(&identity, stage)?;
    post(
        &connection,
        headers,
        address,
        stage,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        None,
        start,
    )?;
    let pong = post(
        &connection,
        headers,
        address,
        stage,
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        Some(2),
        start,
    )?;
    if pong != json!({}) {
        return Err(PROTOCOL);
    }
    let registry = post(
        &connection,
        headers,
        address,
        stage,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
        Some(3),
        start,
    )?;
    match stage {
        Stage::Status => check_registry(&registry)?,
        Stage::Project => check_project_registry(&registry)?,
        Stage::Unified => check_unified_registry(&registry)?,
        Stage::Edit => check_edit_registry(&registry)?,
    }
    let status = post(
        &connection,
        headers,
        address,
        stage,
        json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"bridge_status","arguments":{}}
        }),
        Some(4),
        start,
    )?;
    check_status(&status, stage)?;
    let verify = std::env::args().nth(2);
    if matches!(stage, Stage::Edit) && matches!(verify.as_deref(), Some("--verify-collection" | "--verify-env")) {
        let read = |id: u64, name: &str, arguments: Value| -> Result<Value, &'static str> {
            let result = post(&connection, headers, address, stage,
                json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}}),
                Some(id), start)?;
            if result["isError"] != false || result["content"][0]["type"] != "text" { return Err(PROTOCOL); }
            serde_json::from_str(result["content"][0]["text"].as_str().ok_or(PROTOCOL)?).map_err(|_| PROTOCOL)
        };
        let info = read(5, "server_info", json!({}))?;
        if verify.as_deref() == Some("--verify-env") {
            return if info["modules"].as_array().is_some_and(|m| m.iter().any(|v| v == "env")) {
                Ok(())
            } else {
                Err("The live edit server does not report the env permission as enabled.")
            };
        }
        if !crate::compat::check_names(&info) {return Err(PROTOCOL);}
    }
    Ok(())
}

fn run(token: &str, stage: Stage) -> Result<(), &'static str> {
    let headers = RequestHeaders::new(token)?;
    let start = Instant::now();
    match run_stage(&headers, None, stage, start) {
        Err(NAME_UNRESOLVED) => {
            let address = resolve_stage_publicly(start)?;
            run_stage(&headers, Some(address), stage, start)
        }
        result => result,
    }
}

/// Network-only acceptance check; the caller sources the stage credential from its vault.
pub(crate) fn check(token: &str) -> Result<(), String> {
    run(token, Stage::Status).map_err(str::to_owned)
}

/// Accepts the fixed project endpoint only. Uses its registry and status, never project files.
pub(crate) fn check_project(token: &str) -> Result<(), String> {
    run(token, Stage::Project).map_err(str::to_owned)
}

/// Checks project identity and read-only registry on the unified /mcp path.
/// The caller supplies the project-stage credential; no project tool is invoked.
pub(crate) fn check_unified(token: &str) -> Result<(), String> {
    run(token, Stage::Unified).map_err(str::to_owned)
}

/// Checks advertised edit scope on the fixed HTTPS /mcp path. The caller supplies
/// the edit credential. The explicit collection check also reads discovery and lists Astra.
pub(crate) fn check_edit(token: &str) -> Result<(), String> {
    run(token, Stage::Edit)
        .map_err(|err| if err == PROTOCOL { EDIT_PROTOCOL } else { err }.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    const HOST: &str = DEFAULT_HOST;

    #[test]
    fn dns_fallback_requires_a_public_address_for_the_fixed_name() {
        let body = |name: &str, address: &str, tc| {
            json!({
                "Status": 0, "TC": tc,
                "Question": [{"name": HOST, "type": 1}],
                "Answer": [{"name": name, "type": 1, "data": address}],
            })
            .to_string()
        };
        assert_eq!(
            parse_dns_answer(body(&format!("{HOST}."), "8.8.8.8", false).as_bytes()),
            Ok(Ipv4Addr::new(8, 8, 8, 8)),
        );
        for (name, ip, tc) in [
            ("wrong.example", "8.8.8.8", false),
            (HOST, "8.8.8.8", true),
            (HOST, "127.0.0.1", false),
            (HOST, "192.168.1.2", false),
            (HOST, "169.254.169.254", false),
            (HOST, "203.0.113.7", false),
            (HOST, "100.64.0.2", false),
            (HOST, "10.1.1.1", false),
        ] {
            assert!(parse_dns_answer(body(name, ip, tc).as_bytes()).is_err());
        }
    }

    #[test]
    fn bearer_header_accepts_only_exact_hex() {
        assert!(RequestHeaders::new(&"0".repeat(64)).is_ok());
        assert!(RequestHeaders::new("").is_err());
        assert!(RequestHeaders::new(&"A".repeat(64)).is_err());
        let invalid = "0".repeat(62) + "\r\n";
        assert!(RequestHeaders::new(&invalid).is_err());
    }

    #[test]
    fn envelope_requires_response_id_and_success_result() {
        let ok = br#"{"jsonrpc":"2.0","id":2,"result":{}}"#;
        assert!(parse_envelope(ok, 2).is_ok());
        assert!(parse_envelope(ok, 1).is_err());
        assert!(
            parse_envelope(
                br#"{"jsonrpc":"2.0","id":2,"error":{"code":-1},"result":{}}"#,
                2
            )
            .is_err()
        );
    }

    #[test]
    fn registry_must_expose_exactly_one_readonly_status_tool() {
        let tool = json!({
            "name": "bridge_status",
            "annotations": {"readOnlyHint": true, "destructiveHint": false},
        });
        assert!(check_registry(&json!({"tools":[tool.clone()]})).is_ok());
        assert!(check_registry(&json!({"tools":[tool.clone()], "nextCursor":"more"})).is_err());
        assert!(
            check_registry(&json!({"tools":[tool.clone(),{"name":"workspace_list"}]})).is_err()
        );
        let mut writable = tool;
        writable["annotations"]["readOnlyHint"] = json!(false);
        assert!(check_registry(&json!({"tools":[writable]})).is_err());
    }

    #[test]
    fn project_registry_rejects_missing_duplicate_writable_and_paginated_tools() {
        let tool = |name| {
            json!({
                "name": name,
                "annotations": {"readOnlyHint": true, "destructiveHint": false},
            })
        };
        let mut valid = json!({"tools":[
            tool("project_read_text"),
            tool("bridge_status"),
            tool("project_list"),
        ]});
        assert!(check_project_registry(&valid).is_ok());
        assert!(check_registry(&valid).is_err());
        let mut duplicate = valid.clone();
        duplicate["tools"][0]["name"] = json!("project_list");
        assert!(check_project_registry(&duplicate).is_err());
        assert!(check_project_registry(&json!({"tools":[tool("bridge_status")]})).is_err());
        let mut paginated = valid.clone();
        paginated["nextCursor"] = json!(null);
        assert!(check_project_registry(&paginated).is_err());
        valid["tools"][1]["annotations"]["destructiveHint"] = json!(true);
        assert!(check_project_registry(&valid).is_err());
    }

    #[test]
    fn only_unified_registry_requires_the_readonly_preview() {
        let tool = |name| {
            json!({
                "name": name,
                "annotations": {"readOnlyHint": true, "destructiveHint": false},
            })
        };
        let mut registry = json!({"tools":[
            tool("project_propose_replace_text"),
            tool("bridge_status"),
            tool("project_list"),
            tool("project_read_text"),
        ]});
        assert!(check_unified_registry(&registry).is_ok());
        assert!(check_project_registry(&registry).is_err());
        let mut missing_preview = registry.clone();
        missing_preview["tools"].as_array_mut().unwrap().remove(0);
        assert!(check_project_registry(&missing_preview).is_ok());
        assert!(check_unified_registry(&missing_preview).is_err());
        registry["tools"][0]["annotations"]["readOnlyHint"] = json!(false);
        assert!(check_unified_registry(&registry).is_err());
    }

    #[test]
    fn project_identity_scope_and_path_cannot_substitute_for_status() {
        assert_eq!(Stage::Status.path(), "/mcp");
        assert_eq!(Stage::Project.path(), "/project-mcp");
        assert_eq!(Stage::Unified.path(), "/mcp");
        let mut identity = json!({
            "protocolVersion": VERSION, "serverInfo": {"name": PROJECT_STAGE_NAME},
            "capabilities": {"tools": {}}
        });
        assert!(check_identity(&identity, Stage::Project).is_ok());
        assert!(check_identity(&identity, Stage::Unified).is_ok());
        assert!(check_identity(&identity, Stage::Status).is_err());
        identity["serverInfo"]["name"] = json!(STAGE_NAME);
        assert!(check_identity(&identity, Stage::Status).is_ok());
        assert!(check_identity(&identity, Stage::Project).is_err());
        assert!(check_identity(&identity, Stage::Unified).is_err());

        let status = |scope| {
            json!({"isError":false,"content":[{"type":"text","text":json!({
            "scope": scope, "transport": "streamable-http-json", "protocolVersion": VERSION,
            "writableTools": false, "readonlyRestriction": true
        }).to_string()}]})
        };
        assert!(check_status(&status(Stage::Project.scope()), Stage::Project).is_ok());
        assert!(check_status(&status(Stage::Project.scope()), Stage::Status).is_err());
        assert!(check_status(&status(Stage::Status.scope()), Stage::Project).is_err());
        assert!(check_status(&status(Stage::Project.scope()), Stage::Unified).is_ok());
        assert!(check_status(&status(Stage::Status.scope()), Stage::Unified).is_err());
    }

    #[test]
    fn edit_registry_has_exact_named_writers() {
        let tool = |name, writer: bool| {
            json!({
                "name": name,
                "annotations": {"readOnlyHint": !writer, "destructiveHint": writer},
            })
        };
        let mut registry = json!({"tools":[
            tool("project_replace_text", true),
            tool("project_create_text", true),
            tool("project_restore_text", true),
            tool("project_read_text", false),
            tool("project_propose_replace_text", false),
            tool("bridge_status", false),
            tool("project_list", false),
            tool("project_search_text", false),
            tool("project_read_lines", false),
            tool("project_recovery_status", false),
            tool("project_notes_list", false),
            tool("project_notes_read", false),
            tool("project_notes_search", false),
            tool("project_git_head", false),
            tool("project_media_metadata", false),
            tool("project_glob", false),
            tool("project_stat", false),
            tool("read_text_file", false),
            tool("list_files", false),
            tool("search_files", false),
            tool("project_git_branches", false),
            tool("project_git_head_activity", false),
            tool("project_replace_text_multi", true),
            tool("project_copy_text", true),
        ]});
        // The old 24-tool registry must not pass as the expanded build.
        assert!(check_edit_registry(&registry).is_err());
        let entries = registry["tools"].as_array_mut().unwrap();
        for spec in crate::compat::specs() {
            if !entries.iter().any(|entry| entry["name"] == spec["name"]) {
                entries.push(spec);
            }
        }
        assert!(check_edit_registry(&registry).is_ok());
        let mut mislabeled = registry.clone();
        let writer = mislabeled["tools"].as_array_mut().unwrap().iter_mut()
            .find(|t| t["name"] == "todo_write").unwrap();
        *writer = tool("todo_write", false);
        assert!(check_edit_registry(&mislabeled).is_err());
        assert!(check_unified_registry(&registry).is_err());
        let mut missing_recovery = registry.clone();
        missing_recovery["tools"]
            .as_array_mut()
            .unwrap()
            .truncate(7);
        assert!(check_edit_registry(&missing_recovery).is_err());
        let mut extra_writable = registry.clone();
        extra_writable["tools"][9] = tool("project_notes_read", true);
        assert!(check_edit_registry(&extra_writable).is_err());
        let mut wrong_writer = registry.clone();
        wrong_writer["tools"][0] = tool("workspace_replace_text", true);
        assert!(check_edit_registry(&wrong_writer).is_err());
        registry["tools"][0] = tool("project_replace_text", false);
        assert!(check_edit_registry(&registry).is_err());
    }

    #[test]
    fn edit_status_requires_exact_write_scope() {
        assert_eq!(Stage::Edit.path(), "/mcp");
        assert_eq!(Stage::Edit.name(), PROJECT_STAGE_NAME);
        let result = |data: &Value| {
            json!({
                "isError": false, "content": [{"type": "text", "text": data.to_string()}],
            })
        };
        let mut data = json!({
            "scope": "token-staging-project-scoped-edit", "transport": "streamable-http-json",
            "protocolVersion": VERSION, "writableTools": true, "readonlyRestriction": false,
            "writeScope": "scoped-projects-compatibility-and-local-library",
        });
        assert!(check_status(&result(&data), Stage::Edit).is_ok());
        assert!(check_status(&result(&data), Stage::Unified).is_err());
        data["writeScope"] = json!("all-files");
        assert!(check_status(&result(&data), Stage::Edit).is_err());
        data["writeScope"] = json!(WRITE_SCOPE);
        data["readonlyRestriction"] = json!(true);
        assert!(check_status(&result(&data), Stage::Edit).is_err());
    }

    #[test]
    fn only_staging_readonly_status_is_accepted() {
        let mut data = json!({"scope":"token-staging","transport":"streamable-http-json","protocolVersion":VERSION,
            "writableTools":false,"readonlyRestriction":true});
        let result = |data: &Value| json!({"isError":false,"content":[{"type":"text","text":data.to_string()}]});
        assert!(check_status(&result(&data), Stage::Status).is_ok());
        data["writableTools"] = json!(true);
        assert!(check_status(&result(&data), Stage::Status).is_err());
        data["writableTools"] = json!(false);
        data["scope"] = json!("loopback");
        assert!(check_status(&result(&data), Stage::Status).is_err());
    }
}
