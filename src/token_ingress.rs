//! Opt-in staging profiles. Shared-secret bearer auth, no provider or vault reuse.
use super::{EDIT_MAX_BODY, MAX_BODY, ProjectAccess, ProjectStage, Surface, bearer_matches, mcp_for, single};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use std::{net::TcpListener, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

const DEFAULT_HOST: &str = "bridge.example.invalid";

fn stage_host() -> String {
    std::env::var("PCBRIDGE_STAGE_HOST")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':')))
        .unwrap_or_else(|| DEFAULT_HOST.to_owned())
}
const STAGE_ADDR: &str = "127.0.0.1:47845";
const PROJECT_ADDR: &str = "127.0.0.1:47846";

const UNIFIED_ADDR: &str = "127.0.0.1:47847";

const EDIT_ADDR: &str = "127.0.0.1:47853";

#[derive(Clone, Copy)]
enum Profile {
    Status,
    Project,
    Unified,
    Edit { external_read: bool },
}

impl Profile {
    fn project_access(self) -> Option<ProjectAccess> {
        match self {
            Self::Status => None,
            Self::Project => Some(ProjectAccess::ReadOnly),
            Self::Unified => Some(ProjectAccess::Proposal),
            Self::Edit { external_read } => Some(ProjectAccess::ScopedEdit { external_read }),
        }
    }

    fn endpoint(self) -> (&'static str, &'static str) {
        match self {
            Self::Status => (STAGE_ADDR, "/mcp"),
            Self::Project => (PROJECT_ADDR, "/project-mcp"),
            Self::Unified => (UNIFIED_ADDR, "/mcp"),
            Self::Edit { .. } => (EDIT_ADDR, "/mcp"),
        }
    }

    fn challenge(self) -> &'static str {
        match self {
            Self::Status => "Bearer realm=\"PCBridge4-token-stage\"",
            Self::Project | Self::Unified => "Bearer realm=\"PCBridge4-project-stage\"",
            Self::Edit { .. } => "Bearer realm=\"PCBridge4-project-edit-stage\"",
        }
    }
}

struct Ingress {
    profile: Profile,
    token: String,
    slots: Semaphore,
    project: Option<Arc<ProjectStage>>,
}

pub(super) fn run(project_app_root: Option<PathBuf>) -> Result<(), String> {
    let profile = if project_app_root.is_some() {
        Profile::Project
    } else {
        Profile::Status
    };
    serve_profile(profile, project_app_root)
}

pub(super) fn run_unified(app_root: PathBuf) -> Result<(), String> {
    serve_profile(Profile::Unified, Some(app_root))
}

pub(super) fn run_unified_edit(app_root: PathBuf, external_read: bool) -> Result<(), String> {
    serve_profile(Profile::Edit { external_read }, Some(app_root))
}

fn serve_profile(profile: Profile, app_root: Option<PathBuf>) -> Result<(), String> {
    let project = match (profile.project_access(), app_root) {
        (Some(access), Some(root)) if root.is_absolute() => {
            Some(Arc::new(ProjectStage::new(root, access)))
        }
        (None, None) => None,
        _ => return Err("Stage local workspace location is invalid.".into()),
    };

    // Reserve only this profile's fixed loopback port before provisioning a credential.
    let (bind, _) = profile.endpoint();
    let listener = TcpListener::bind(bind)
        .map_err(|_| format!("Cannot bind this bridge profile on {bind}."))?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "Could not configure the stage listener.")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(20)
        .thread_keep_alive(Duration::from_secs(10))
        .enable_all()
        .build()
        .map_err(|_| "Could not create the stage runtime.")?;
    let token = match profile {
        Profile::Status => crate::credential::load_or_create_stage()?,
        Profile::Project => crate::credential::load_or_create_project_stage()?,
        Profile::Unified => crate::credential::read_project_stage()?,
        Profile::Edit { .. } => {
            let edit = crate::credential::load_or_create_project_edit()?;
            if [
                crate::credential::read_stage(),
                crate::credential::read_project_stage(),
            ]
            .into_iter()
            .any(|old| old.is_ok_and(|token| token == edit))
            {
                return Err(
                    "The edit credential must be distinct from read-only credentials.".into(),
                );
            }
            edit
        }
    };

    let log_root = project.as_ref().map(|stage| stage.app_root.clone());
    let app = router(token, project, profile)?;
    let listener = {
        let _enter = runtime.enter();
        tokio::net::TcpListener::from_std(listener)
            .map_err(|_| "Could not use the stage listener.")?
    };
    if let Some(root) = &log_root {
        crate::bridge_activity::record(root, crate::bridge_activity::Event::ProjectStageStarted);
    }
    let result = runtime
        .block_on(async { axum::serve(listener, app).await })
        .map_err(|_| "Stage stopped unexpectedly.".to_owned());
    if let Some(root) = &log_root {
        crate::bridge_activity::record(root, crate::bridge_activity::Event::ProjectStageStopped);
    }
    result
}

fn router(
    token: String,
    project: Option<Arc<ProjectStage>>,
    profile: Profile,
) -> Result<Router, &'static str> {
    if profile.project_access() != project.as_ref().map(|stage| stage.access) {
        return Err("Stage profile is invalid.");
    }

    if token.len() != 64
        || !token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Stage credential is invalid; refusing to start.");
    }
    let (_, path) = profile.endpoint();
    let body_limit = if matches!(profile, Profile::Edit { .. }) {
        EDIT_MAX_BODY
    } else {
        MAX_BODY
    };
    let state = Arc::new(Ingress {
        profile,
        token,
        slots: Semaphore::new(if matches!(profile, Profile::Edit { .. }) { 20 } else { 8 }),
        project,
    });

    Ok(Router::new()
        .route(
            path,
            post(stage_mcp)
                .layer(DefaultBodyLimit::max(body_limit))
                .layer(middleware::from_fn_with_state(state.clone(), stage_gate)),
        )
        .with_state(state))
}

async fn stage_gate(State(stage): State<Arc<Ingress>>, mut req: Request, next: Next) -> Response {
    let headers = req.headers();
    // This is a server-to-server endpoint, not a browser multiplexer. Never
    // derive effective Host/Origin from forwarded headers.
    let expected_host = stage_host();
    let mut response = if headers.contains_key(header::ORIGIN)
        || !single(headers, "host").is_some_and(|host| host.eq_ignore_ascii_case(&expected_host))
    {
        StatusCode::FORBIDDEN.into_response()
    } else if req.uri().query().is_some() {
        StatusCode::BAD_REQUEST.into_response()
    } else if !bearer_matches(headers, &stage.token) {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, stage.profile.challenge())],
        )
            .into_response()
    } else if let Ok(_permit) = stage.slots.try_acquire() {
        req.headers_mut().remove(header::AUTHORIZATION);
        if matches!(stage.profile, Profile::Edit { .. }) {
            // Bound untrusted body reception, but do not issue a server-side timeout
            // after an authenticated local edit has been dispatched: the worker
            // may already be making a verified write and recovery record.
            let (parts, body) = req.into_parts();
            match tokio::time::timeout(Duration::from_secs(60), to_bytes(body, EDIT_MAX_BODY)).await
            {
                Ok(Ok(bytes)) => {
                    next.run(Request::from_parts(parts, Body::from(bytes)))
                        .await
                }
                Ok(Err(_)) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
            }
        } else {
            match tokio::time::timeout(Duration::from_secs(4), next.run(req)).await {
                Ok(response) => response,
                Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
            }
        }
    } else {
        StatusCode::TOO_MANY_REQUESTS.into_response()
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn stage_mcp(State(stage): State<Arc<Ingress>>, headers: HeaderMap, body: Bytes) -> Response {
    mcp_for(Surface::TokenStage(stage.project.clone()), headers, body).await
}

#[cfg(test)]
mod tests {
    use super::super::{CAPABILITIES_META, MODERN_VERSION, PROTOCOL_META, VERSION};
    use super::*;
    const HOST: &str = DEFAULT_HOST;
    use serde_json::{Value, json};
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpStream},
    };

    const FIXTURE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OTHER_FIXTURE: &str = "abcd0123456789efabcd0123456789efabcd0123456789efabcd0123456789ef";

    async fn send(
        addr: SocketAddr,
        verb: &str,
        path: &str,
        host: &str,
        extra: &str,
        body: &str,
    ) -> (u16, String, String) {
        let wire = format!(
            "{verb} {path} HTTP/1.1\r\nHost: {host}\r\n{extra}Accept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream.write_all(wire.as_bytes()).unwrap();
            let mut response = String::new();
            stream
                .take(512 * 1024)
                .read_to_string(&mut response)
                .unwrap();
            let (head, body) = response.split_once("\r\n\r\n").unwrap();
            (
                head.split_whitespace().nth(1).unwrap().parse().unwrap(),
                head.into(),
                body.into(),
            )
        })
        .await
        .unwrap()
    }

    #[test]
    fn malformed_stage_credential_fails_closed_without_vault_access() {
        for token in ["", "not-a-token", &"F".repeat(64), &"1".repeat(63)] {
            assert!(router(token.into(), None, Profile::Status).is_err());
        }
    }

    #[tokio::test]
    async fn token_stage_socket_is_scoped_and_never_exposes_credentials() {
        let router = router(FIXTURE.into(), None, Profile::Status).unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let service = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let good =
            format!("Authorization: Bearer {FIXTURE}\r\nMCP-Protocol-Version: {VERSION}\r\n");
        let (missing, headers, body) = send(addr, "POST", "/mcp", HOST, "", list).await;
        assert_eq!(missing, 401);
        assert!(headers.contains("www-authenticate: Bearer realm=\"PCBridge4-token-stage\""));
        assert!(headers.contains("cache-control: no-store"));
        assert!(!body.contains(FIXTURE));
        let wrong = format!("Authorization: Bearer {OTHER_FIXTURE}\r\n");
        assert_eq!(send(addr, "POST", "/mcp", HOST, &wrong, list).await.0, 401);
        let duplicate = format!("{good}Authorization: Bearer {FIXTURE}\r\n");
        assert_eq!(
            send(addr, "POST", "/mcp", HOST, &duplicate, list).await.0,
            401
        );
        let comma = format!("Authorization: Bearer {FIXTURE}, Bearer {OTHER_FIXTURE}\r\n");
        assert_eq!(send(addr, "POST", "/mcp", HOST, &comma, list).await.0, 401);
        assert_eq!(
            send(addr, "POST", "/mcp", "localhost:47845", &good, list)
                .await
                .0,
            403
        );
        assert_eq!(
            send(
                addr,
                "POST",
                "/mcp",
                "blocked.example",
                &format!("{good}X-Forwarded-Host: {HOST}\r\n"),
                list
            )
            .await
            .0,
            403
        );
        assert_eq!(
            send(
                addr,
                "POST",
                "/mcp",
                HOST,
                &format!("{good}Origin: https://{HOST}\r\n"),
                list
            )
            .await
            .0,
            403
        );
        assert_eq!(
            send(addr, "POST", "/mcp?access_token=fixture", HOST, &good, list)
                .await
                .0,
            400
        );
        assert_eq!(
            send(
                addr,
                "GET",
                "/.well-known/protected-resource",
                HOST,
                &good,
                ""
            )
            .await
            .0,
            404
        );
        assert_eq!(send(addr, "GET", "/mcp", HOST, &good, "").await.0, 405);
        let (code, headers, body) = send(addr, "POST", "/mcp", HOST, &good, list).await;
        assert_eq!(code, 200);
        assert!(headers.contains("cache-control: no-store"));
        let rpc: Value = serde_json::from_str(&body).unwrap();
        let tools = rpc["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "bridge_status");
        assert_eq!(tools[0]["annotations"]["readOnlyHint"], true);
        assert!(!body.contains(FIXTURE) && !body.contains("workspace"));
        let status =
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bridge_status"}}"#;
        let (code, _, body) = send(addr, "POST", "/mcp", HOST, &good, status).await;
        assert_eq!(code, 200);
        let rpc: Value = serde_json::from_str(&body).unwrap();
        let result: Value =
            serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(result["scope"], "token-staging");
        assert_eq!(result["writableTools"], false);
        let disallowed =
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"workspace_list"}}"#;
        let (_, _, blocked) = send(addr, "POST", "/mcp", HOST, &good, disallowed).await;
        let rpc: Value = serde_json::from_str(&blocked).unwrap();
        assert_eq!(rpc["error"]["code"], -32602);
        let modern_list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{
            (PROTOCOL_META): MODERN_VERSION,(CAPABILITIES_META):{}
        }}})
        .to_string();
        let modern = format!(
            "Authorization: Bearer {FIXTURE}\r\nMCP-Protocol-Version: {MODERN_VERSION}\r\nMcp-Method: tools/list\r\n"
        );
        let (code, _, body) = send(addr, "POST", "/mcp", HOST, &modern, &modern_list).await;
        assert_eq!(code, 200);
        let rpc: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(rpc["result"]["resultType"], "complete");
        assert_eq!(rpc["result"]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(
            rpc["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "pc-bridge-4-token-stage"
        );
        service.abort();
    }

    #[tokio::test]
    async fn project_profile_has_separate_endpoint_token_and_tool_registry() {
        // No selected directory is read or created by this fixture. The registry follows
        // the explicit project profile, independent of the local selection.
        let project = Arc::new(ProjectStage::new(
            PathBuf::from("unused-test-profile"),
            ProjectAccess::ReadOnly,
        ));
        let router = router(OTHER_FIXTURE.into(), Some(project), Profile::Project).unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let service = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let old = format!("Authorization: Bearer {FIXTURE}\r\nMCP-Protocol-Version: {VERSION}\r\n");
        let ok =
            format!("Authorization: Bearer {OTHER_FIXTURE}\r\nMCP-Protocol-Version: {VERSION}\r\n");
        assert_eq!(send(addr, "POST", "/mcp", HOST, &ok, list).await.0, 404);
        let (code, headers, _) = send(addr, "POST", "/project-mcp", HOST, &old, list).await;
        assert_eq!(code, 401);
        assert!(headers.contains("www-authenticate: Bearer realm=\"PCBridge4-project-stage\""));
        let (code, headers, body) = send(addr, "POST", "/project-mcp", HOST, &ok, list).await;
        assert_eq!(code, 200);
        assert!(headers.contains("cache-control: no-store"));
        let rpc: Value = serde_json::from_str(&body).unwrap();
        let tools = rpc["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        assert_eq!(
            tools
                .iter()
                .map(|t| t["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["bridge_status", "project_list", "project_read_text"]
        );
        assert!(
            tools
                .iter()
                .all(|t| t["annotations"]["readOnlyHint"] == true
                    && t["annotations"]["destructiveHint"] == false)
        );
        let status =
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bridge_status"}}"#;
        let (code, _, body) = send(addr, "POST", "/project-mcp", HOST, &ok, status).await;
        assert_eq!(code, 200);
        let result: Value = serde_json::from_str(&body).unwrap();
        let status: Value =
            serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(status["scope"], "token-staging-project-readonly");
        assert_eq!(status["writableTools"], false);
        assert!(status.get("path").is_none());
        let forbidden = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"project_read_text","arguments":{"path":"../README.md"}}}"#;
        let (_, _, body) = send(addr, "POST", "/project-mcp", HOST, &ok, forbidden).await;
        let result: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(result["error"]["code"], -32602);
        assert!(!body.contains("README"));
        service.abort();
    }

    struct SyntheticProjects {
        app: PathBuf,
    }

    impl SyntheticProjects {
        fn new() -> Self {
            use std::time::{SystemTime, UNIX_EPOCH};
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let base = std::env::temp_dir().join(format!(
                "pcbridge4-rpc-fixture-{}-{stamp}",
                std::process::id()
            ));
            std::fs::create_dir(&base).unwrap();
            let fixture = Self {
                app: base.join("PCBridge4"),
            };
            std::fs::create_dir(&fixture.app).unwrap();
            std::fs::create_dir(fixture.app.join("settings")).unwrap();
            let file = fixture.app.join("workspace/Projects/Demo/src/main.rs");
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"fn main() { println!(\"synthetic fixture\"); }\n").unwrap();
            fixture
        }

        fn withdraw(&self) {
            std::fs::rename(
                self.app.join("workspace/Projects/Demo"),
                self.app.join("withdrawn"),
            )
            .unwrap();
        }
    }

    impl Drop for SyntheticProjects {
        fn drop(&mut self) {
            // Only touch the exact entries created in this isolated fixture.
            for child in ["workspace/Projects/Demo", "withdrawn"] {
                let base = self.app.join(child);
                let _ = std::fs::remove_file(base.join("src/main.rs"));
                for name in [
                    "fixture-added.txt",
                    "fixture-copy.txt",
                    "multi-edit-fixture.txt",
                    "synthetic-scene.blend",
                    "long-rows.txt",
                ] {
                    let _ = std::fs::remove_file(base.join("src").join(name));
                }
                for file in [".git/logs/HEAD", ".git/refs/heads/main", ".git/HEAD"] {
                    let _ = std::fs::remove_file(base.join(file));
                }
                for dir in [".git/logs", ".git/refs/heads", ".git/refs", ".git"] {
                    let _ = std::fs::remove_dir(base.join(dir));
                }
                let _ = std::fs::remove_dir(base.join("src"));
                let _ = std::fs::remove_dir(base);
            }
            let _ = std::fs::remove_dir(self.app.join("workspace/Projects"));
            let _ = std::fs::remove_dir(self.app.join("workspace"));
            for name in [
                "project-01.recovery",
                "project-02.recovery",
                "project-03.recovery",
                "project-04.recovery",
            ] {
                let _ = std::fs::remove_file(self.app.join("settings/ProjectRecovery").join(name));
            }
            let _ = std::fs::remove_dir(self.app.join("settings/ProjectRecovery"));
            let _ = std::fs::remove_dir(self.app.join("settings"));
            let _ = std::fs::remove_dir(&self.app);
            let _ = std::fs::remove_dir(self.app.parent().unwrap());
        }
    }

    #[tokio::test]
    async fn authenticated_unified_stage_reads_only_current_disposable_workspace() {
        let fixture = SyntheticProjects::new();
        let stage = Arc::new(ProjectStage::new(
            fixture.app.clone(),
            ProjectAccess::Proposal,
        ));
        let router = router(OTHER_FIXTURE.into(), Some(stage), Profile::Unified).unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let service = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let auth =
            format!("Authorization: Bearer {OTHER_FIXTURE}\r\nMCP-Protocol-Version: {VERSION}\r\n");
        let listing =
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"project_list"}}"#;
        let reading = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"project_read_text","arguments":{"path":"Demo/src/main.rs"}}}"#;
        assert_eq!(Profile::Unified.endpoint(), ("127.0.0.1:47847", "/mcp"));
        let retired =
            format!("Authorization: Bearer {FIXTURE}\r\nMCP-Protocol-Version: {VERSION}\r\n");
        assert_eq!(
            send(addr, "POST", "/project-mcp", HOST, &auth, listing)
                .await
                .0,
            404
        );
        assert_eq!(
            send(addr, "POST", "/mcp", HOST, &retired, listing).await.0,
            401
        );

        let call = async |request: &str| -> Value {
            let (code, headers, body) = send(addr, "POST", "/mcp", HOST, &auth, request).await;
            assert_eq!(code, 200);
            assert!(headers.contains("cache-control: no-store"));
            assert!(!body.contains("pcbridge4-rpc-fixture-"));
            let parsed: Value = serde_json::from_str(&body).unwrap();
            parsed["result"].clone()
        };
        let root = call(listing).await;
        assert_eq!(root["isError"], false);
        let data: Value =
            serde_json::from_str(root["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            data,
            json!({"entries":[{"name":"Demo","kind":"directory"}],"truncated":false})
        );
        let read = call(reading).await;
        assert_eq!(read["isError"], false);
        let data: Value =
            serde_json::from_str(read["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(data["path"], "Demo/src/main.rs");
        assert_eq!(
            data["text"],
            "fn main() { println!(\"synthetic fixture\"); }\n"
        );

        let registry = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;
        let tools = call(registry).await;
        let tools = tools["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 4);
        for denied in [
            "project_create_text",
            "project_restore_text",
            "project_replace_text",
            "project_replace_text_multi",
            "project_copy_text",
            "read_text_file",
            "list_files",
            "search_files",
        ] {
            assert!(!tools.iter().any(|tool| tool["name"] == denied));
            let request=json!({"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":denied,"arguments":{}}}).to_string();
            let (_, _, body) = send(addr, "POST", "/mcp", HOST, &auth, &request).await;
            let reply: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(reply["error"]["code"], -32602);
            assert_eq!(reply["error"]["message"], "Unknown tool");
        }
        let proposal_tool = tools
            .iter()
            .find(|t| t["name"] == "project_propose_replace_text")
            .unwrap();
        assert_eq!(proposal_tool["annotations"]["readOnlyHint"], true);
        assert_eq!(proposal_tool["annotations"]["destructiveHint"], false);
        assert_eq!(proposal_tool["inputSchema"]["additionalProperties"], false);

        let propose = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"project_propose_replace_text","arguments":{"path":"Demo/src/main.rs","expected_old":"synthetic fixture","replacement":"hypothetical change"}}}"#;
        let validated = call(propose).await;
        assert_eq!(validated["isError"], false);
        let returned = validated["content"][0]["text"].as_str().unwrap();
        let preview: Value = serde_json::from_str(returned).unwrap();
        assert_eq!(preview["path"], "Demo/src/main.rs");
        assert_eq!(preview["applied"], false);
        assert_eq!(preview["oldBytes"], "synthetic fixture".len());
        assert_eq!(preview["replacementBytes"], "hypothetical change".len());
        assert!(
            !returned.contains("synthetic fixture") && !returned.contains("hypothetical change")
        );
        assert_eq!(
            std::fs::read_to_string(fixture.app.join("workspace/Projects/Demo/src/main.rs"))
                .unwrap(),
            "fn main() { println!(\"synthetic fixture\"); }\n"
        );

        let traversal = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"project_propose_replace_text","arguments":{"path":"../private.txt","expected_old":"old","replacement":"new"}}}"#;
        let (code, _, body) = send(addr, "POST", "/mcp", HOST, &auth, traversal).await;
        assert_eq!(code, 200);
        let result: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(result["error"]["code"], -32602);
        assert!(!body.contains("private.txt"));

        // A local folder removal takes effect for the very next routed request.
        fixture.withdraw();
        let withdrawn = call(reading).await;
        assert_eq!(withdrawn["isError"], true);
        assert!(!withdrawn.to_string().contains("synthetic fixture"));
        let root = call(listing).await;
        assert_eq!(root["isError"], false);
        let data: Value =
            serde_json::from_str(root["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(data["entries"], json!([]));
        service.abort();
    }

    #[tokio::test]
    async fn fifteen_commands_can_overlap_without_holding_the_edit_lock() {
        use crate::compat::{Effect, Tool, Output, check_args};
        use std::sync::atomic::{AtomicUsize, Ordering};
        static STARTED: AtomicUsize = AtomicUsize::new(0);
        static COMMAND: Tool = Tool {
            name: "run_command", description: "test", effect: Effect::Write, group: None,
            open_world: false, schema: || json!({}), required: &[],
            run: |_, _| {
                STARTED.fetch_add(1, Ordering::SeqCst);
                let start = std::time::Instant::now();
                while STARTED.load(Ordering::SeqCst) < 15 {
                    if start.elapsed() > Duration::from_secs(4) { return Err("serialized".into()); }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(Output::Text("done".into()))
            },
        };
        let fixture = SyntheticProjects::new();
        let stage = Arc::new(ProjectStage::new(fixture.app.clone(), ProjectAccess::ScopedEdit { external_read: false }));
        let _hold = stage.write_slot.clone().acquire_many_owned(15).await.unwrap();
        let mut commands = Vec::new();
        for _ in 0..15 {
            let stage = stage.clone();
            commands.push(tokio::spawn(async move {
                stage.run_tool(&COMMAND, check_args(&COMMAND, Some(&json!({}))).unwrap()).await.unwrap();
            }));
        }
        for task in commands { task.await.unwrap(); }
    }

    #[tokio::test]
    async fn edit_profile_only_accepts_its_token_and_writes_the_disposable_shelf() {
        const EDIT_FIXTURE: &str =
            "0f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a6978";
        let fixture = SyntheticProjects::new();
        let mode = Profile::Edit {
            external_read: true,
        };
        let stage = Arc::new(ProjectStage::new(
            fixture.app.clone(),
            mode.project_access().unwrap(),
        ));
        assert_eq!(mode.endpoint(), ("127.0.0.1:47853", "/mcp"));
        assert!(router(EDIT_FIXTURE.into(), Some(stage.clone()), Profile::Unified).is_err());
        let app = router(EDIT_FIXTURE.into(), Some(stage.clone()), mode).unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let auth =
            format!("Authorization: Bearer {EDIT_FIXTURE}\r\nMCP-Protocol-Version: {VERSION}\r\n");
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        for old in [FIXTURE, OTHER_FIXTURE] {
            let other =
                format!("Authorization: Bearer {old}\r\nMCP-Protocol-Version: {VERSION}\r\n");
            let (code, headers, _) = send(addr, "POST", "/mcp", HOST, &other, list).await;
            assert_eq!(code, 401);
            assert!(
                headers.contains("www-authenticate: Bearer realm=\"PCBridge4-project-edit-stage\"")
            );
        }
        let rpc = async |request: &str| -> Value {
            let (code, headers, body) = send(addr, "POST", "/mcp", HOST, &auth, request).await;
            assert_eq!(code, 200);
            assert!(headers.contains("cache-control: no-store"));
            assert!(!body.contains("pcbridge4-rpc-fixture-"));
            serde_json::from_str(&body).unwrap()
        };
        let registry = rpc(list).await;
        let tools = registry["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 21 + crate::compat::tools().count());
        for name in [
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
            "read_text_file",
            "list_files",
            "search_files",
            "project_git_branches",
            "project_git_head_activity",
        ] {
            let tool = tools.iter().find(|tool| tool["name"] == name).unwrap();
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(tool["annotations"]["destructiveHint"], false);
        }

        for name in [
            "project_replace_text",
            "project_create_text",
            "project_restore_text",
            "project_replace_text_multi",
            "project_copy_text",
        ] {
            let edit_tool = tools.iter().find(|tool| tool["name"] == name).unwrap();
            assert_eq!(edit_tool["annotations"]["readOnlyHint"], false);
            assert_eq!(edit_tool["annotations"]["destructiveHint"], true);
            assert_eq!(edit_tool["annotations"]["openWorldHint"], false);
            assert_eq!(edit_tool["inputSchema"]["additionalProperties"], false);
        }
        let replace = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"project_replace_text","arguments":{"path":"Demo/src/main.rs","expected_old":"synthetic fixture","replacement":"updated fixture"}}}"#;
        let edit = rpc(replace).await;
        assert_eq!(edit["result"]["isError"], false);
        let text = edit["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!text.contains("synthetic fixture") && !text.contains("updated fixture"));
        let metadata: Value = serde_json::from_str(text).unwrap();
        assert_eq!(metadata["updated"], true);
        assert_eq!(metadata["recoveryId"], "project-01");
        assert_eq!(
            std::fs::read_to_string(fixture.app.join("workspace/Projects/Demo/src/main.rs"))
                .unwrap(),
            "fn main() { println!(\"updated fixture\"); }\n"
        );
        assert_eq!(rpc(replace).await["result"]["isError"], true);

        let query = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"project_search_text","arguments":{"path":"Demo/src","query":"updated fixture"}}}"#;
        let lines = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"project_read_lines","arguments":{"path":"Demo/src/main.rs","first":1,"count":1}}}"#;
        let recovery = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"project_recovery_status"}}"#;
        let query = rpc(query).await;
        assert_eq!(query["result"]["isError"], false);
        let data: Value =
            serde_json::from_str(query["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            data["matches"],
            json!([{"path":"Demo/src/main.rs","line":1}])
        );
        let lines = rpc(lines).await;
        assert_eq!(lines["result"]["isError"], false);
        let data: Value =
            serde_json::from_str(lines["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            data["lines"],
            json!([{"line":1,"text":"fn main() { println!(\"updated fixture\"); }"}])
        );
        let recovery = rpc(recovery).await;
        assert_eq!(recovery["result"]["isError"], false);
        let metadata = recovery["result"]["content"][0]["text"].as_str().unwrap();
        let data: Value = serde_json::from_str(metadata).unwrap();
        assert_eq!(data["slots"], json!(["project-01"]));
        assert_eq!(data["occupied"], 1);
        assert!(!metadata.contains("main.rs") && !metadata.contains("synthetic fixture"));
        let bad = r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"project_read_lines","arguments":{"path":"Demo/src/main.rs","first":0,"count":1}}}"#;
        assert_eq!(rpc(bad).await["error"]["code"], -32602);

        let outside = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"project_replace_text","arguments":{"path":"../settings/private.txt","expected_old":"old","replacement":"new"}}}"#;
        assert_eq!(rpc(outside).await["error"]["code"], -32602);
        let alias = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"project_replace_text","arguments":{"path":"ApprovedProject/src/main.rs","expected_old":"old","replacement":"new"}}}"#;
        let result = rpc(alias).await;
        assert_eq!(result["result"]["isError"], true);
        assert!(
            result["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("dedicated Bridge Projects workspace")
        );
        let packet = |method: &str, arguments: Value| {
            json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":method,"arguments":arguments}}).to_string()
        };
        let payload = |reply: &Value| {
            serde_json::from_str::<Value>(reply["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap()
        };
        let status = packet("bridge_status", json!({}));
        let healthy = payload(&rpc(&status).await);
        assert_eq!(healthy["writableTools"], true);
        assert_eq!(
            healthy["writeScope"],
            "scoped-projects-compatibility-and-local-library"
        );
        let new_path = "Demo/src/fixture-added.txt";
        let body = "new disposable text\n";
        let create = packet("project_create_text", json!({"path":new_path,"text":body}));
        let created = rpc(&create).await;
        assert_eq!(created["result"]["isError"], false);
        assert_eq!(
            payload(&created),
            json!({"created":true,"bytes":body.len()})
        );
        let colliding = packet(
            "project_create_text",
            json!({"path":new_path,"text":"do not replace"}),
        );
        assert_eq!(rpc(&colliding).await["result"]["isError"], true);
        assert_eq!(
            std::fs::read(fixture.app.join("workspace/Projects").join(new_path)).unwrap(),
            body.as_bytes()
        );

        let target = "Demo/src/main.rs";
        let edited = "fn main() { println!(\"updated fixture\"); }\n";
        let original = "fn main() { println!(\"synthetic fixture\"); }\n";
        let write_args = |id: &str, current: &str| json!({"path":target,"recoveryId":id,"expectedCurrent":current});
        // A refusal must not consume a new recovery slot or mutate the fixture.
        assert_eq!(
            rpc(&packet(
                "project_restore_text",
                write_args("project-01", "old stale full text")
            ))
            .await["result"]["isError"],
            true
        );
        assert_eq!(
            std::fs::read(fixture.app.join("workspace/Projects").join(target)).unwrap(),
            edited.as_bytes()
        );
        let oversized = "é".repeat(4097);
        for (name, arguments) in [
            (
                "project_create_text",
                json!({"path":new_path,"text":&oversized}),
            ),
            (
                "project_create_text",
                json!({"path":new_path,"text":"ok","overwrite":true}),
            ),
            (
                "project_create_text",
                json!({"path":"../outside.txt","text":"ok"}),
            ),
            ("project_restore_text", write_args("project-1", edited)),
            ("project_restore_text", write_args("project-65", edited)),
            ("project_restore_text", write_args("project-01", &oversized)),
            (
                "project_restore_text",
                json!({"path":target,"recoveryId":"project-01","expectedCurrent":edited,"force":true}),
            ),
        ] {
            assert_eq!(rpc(&packet(name, arguments)).await["error"]["code"], -32602);
        }
        for (name, args) in [
            (
                "project_create_text",
                json!({"path":"aPproVedProject/src/fixture-added.txt","text":"ok"}),
            ),
            (
                "project_restore_text",
                json!({"path":"aPproVedProject/src/main.rs","recoveryId":"project-01","expectedCurrent":edited}),
            ),
        ] {
            assert_eq!(rpc(&packet(name, args)).await["result"]["isError"], true);
        }
        let restore = packet("project_restore_text", write_args("project-01", edited));
        let restored = rpc(&restore).await;
        assert_eq!(
            restored["result"]["isError"], false,
            "synthetic restore RPC: {restored}"
        );
        assert_eq!(
            payload(&restored),
            json!({"restored":true,"sourceRecoveryId":"project-01","recoveryId":"project-02","resultingBytes":original.len()})
        );
        assert_eq!(
            std::fs::read(fixture.app.join("workspace/Projects").join(target)).unwrap(),
            original.as_bytes()
        );
        assert_eq!(rpc(&restore).await["result"]["isError"], true);
        let legacy_listing = rpc(&packet(
            "list_files",
            json!({"path": "Demo/src", "glob":"*.rs"}),
        ))
        .await;
        assert_eq!(legacy_listing["result"]["isError"], false);
        assert_eq!(payload(&legacy_listing)["items"][0]["path"], "main.rs");
        assert_eq!(payload(&legacy_listing)["items"][0]["dir"], false);
        assert_eq!(payload(&legacy_listing)["truncated"], false);
        let db = fixture.app.join("workspace/Projects/Demo/.git");
        std::fs::create_dir_all(db.join("refs/heads")).unwrap();
        std::fs::create_dir(db.join("logs")).unwrap();
        let oid = "1234567890123456789012345678901234567890";
        std::fs::write(db.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        std::fs::write(db.join("refs/heads/main"), format!("{oid}\n")).unwrap();
        std::fs::write(
            db.join("logs/HEAD"),
            format!(
                "{} {oid} Fixture <fixture@example.test> 1700000000 +0000\tcommit: fixture text\n",
                "0".repeat(40)
            ),
        )
        .unwrap();
        let branches = rpc(&packet("project_git_branches", json!({"project":"Demo"}))).await;
        assert_eq!(branches["result"]["isError"], false);
        assert_eq!(payload(&branches)["branches"][0]["name"], "main");
        let activity = rpc(&packet(
            "project_git_head_activity",
            json!({"project":"Demo","limit":1}),
        ))
        .await;
        assert_eq!(activity["result"]["isError"], false);
        assert_eq!(payload(&activity)["records"][0]["unixSeconds"], 1700000000);
        assert!(!activity.to_string().contains("fixture@example.test"));
        assert!(!activity.to_string().contains("fixture text"));
        let scene_path = "Demo/src/synthetic-scene.blend";
        std::fs::write(
            fixture.app.join("workspace/Projects").join(scene_path),
            b"BLENDER-v320not an actual Blender scene",
        )
        .unwrap();
        let media = rpc(&packet(
            "project_media_metadata",
            json!({"path":scene_path}),
        ))
        .await;
        assert_eq!(media["result"]["isError"], false);
        assert_eq!(payload(&media)["format"], "blend-classic");
        assert_eq!(payload(&media)["versionCode"], 320);
        assert_eq!(payload(&media)["headerOnly"], true);
        let guide = rpc(&packet("project_guide", json!({}))).await;
        assert_eq!(guide["result"]["isError"], false);
        assert!(guide["result"]["content"][0]["text"].as_str().unwrap().contains("todo_read"));
        let scoped_search = tools.iter().find(|t| t["name"] == "search_files").unwrap();
        assert_eq!(scoped_search["inputSchema"]["properties"]["literal"]["const"], true);
        let refused_regex = packet(
            "search_files",
            json!({"path":target,"pattern":"(?i)fixture"}),
        );
        assert_eq!(rpc(&refused_regex).await["error"]["code"], -32602);
        let legacy_search = packet(
            "search_files",
            json!({"path":target,"pattern":"synthetic fixture", "literal":true}),
        );
        let legacy_hits = rpc(&legacy_search).await;
        assert_eq!(legacy_hits["result"]["isError"], false);
        assert_eq!(
            legacy_hits["result"]["content"][0]["text"],
            "1 match(es) in 1 file(s); scanned 1 file(s) in Demo/src/main.rs; locations only\nDemo/src/main.rs:1"
        );
        assert!(!legacy_hits.to_string().contains("println!"));
        let legacy = packet("read_text_file", json!({"path":target}));
        let read = rpc(&legacy).await;
        assert_eq!(read["result"]["isError"], false);
        assert_eq!(
            read["result"]["content"][0]["text"],
            "[Demo/src/main.rs | lines 1-1 of 1]\n     1\tfn main() { println!(\"synthetic fixture\"); }"
        );
        let long_path = "Demo/src/long-rows.txt";
        std::fs::write(
            fixture.app.join("workspace/Projects").join(long_path),
            "a moderately long synthetic test line\n".repeat(250),
        )
        .unwrap();
        let bounded = rpc(&packet("read_text_file", json!({"path":long_path}))).await;
        assert_eq!(bounded["result"]["isError"], true);
        assert_eq!(
            bounded["result"]["content"][0]["text"],
            crate::project_legacy_routes::OUTPUT_LIMIT_MESSAGE
        );
        let fixtures = "alpha beta\n";
        let fixture_path = "Demo/src/multi-edit-fixture.txt";
        let fixture_file = fixture.app.join("workspace/Projects").join(fixture_path);
        std::fs::write(&fixture_file, fixtures).unwrap();
        let args = |path, expected| {
            json!({
                "path": path, "expectedCurrent": expected,
                "edits":[{"old_string":"alpha","new_string":"one"},{"old_string":"beta","new_string":"two"}]
            })
        };
        let multi = packet("project_replace_text_multi", args(fixture_path, fixtures));
        let stale = packet(
            "project_replace_text_multi",
            args(fixture_path, "alpha beta!\n"),
        );
        assert_eq!(rpc(&stale).await["result"]["isError"], true);
        assert_eq!(std::fs::read(&fixture_file).unwrap(), fixtures.as_bytes());
        let result = rpc(&multi).await;
        assert_eq!(result["result"]["isError"], false, "{result}");
        let response = payload(&result);
        assert_eq!(response["updated"], true);
        assert_eq!(response["appliedEdits"], 2);
        assert_eq!(response["resultingBytes"], 8);
        assert_eq!(std::fs::read(&fixture_file).unwrap(), b"one two\n");
        assert_eq!(rpc(&multi).await["result"]["isError"], true);
        let undo = packet(
            "project_restore_text",
            json!({
                "path": fixture_path, "recoveryId":response["recoveryId"], "expectedCurrent":"one two\n"
            }),
        );
        assert_eq!(rpc(&undo).await["result"]["isError"], false);
        assert_eq!(std::fs::read(&fixture_file).unwrap(), fixtures.as_bytes());
        let copy_path = "Demo/src/fixture-copy.txt";
        let copy = packet(
            "project_copy_text",
            json!({"source":new_path,"destination":copy_path}),
        );
        let copied = rpc(&copy).await;
        assert_eq!(copied["result"]["isError"], false, "{copied}");
        assert_eq!(payload(&copied), json!({"copied":true,"bytes":body.len()}));
        assert_eq!(
            std::fs::read(fixture.app.join("workspace/Projects").join(copy_path)).unwrap(),
            body.as_bytes()
        );
        assert_eq!(rpc(&copy).await["result"]["isError"], true);
        assert_eq!(
            rpc(&packet(
                "project_copy_text",
                json!({"source":new_path,"destination":"Other/src/fixture-copy.txt"})
            ))
            .await["error"]["code"],
            -32602
        );
        // Exclusive changes queue behind a file writer. Reads remain available.
        let holding = stage.write_slot.clone().acquire_owned().await.unwrap();
        let pending = packet("todo_write", json!({"todos":[]}));
        let mut queued = Box::pin(rpc(&pending));
        assert!(tokio::time::timeout(Duration::from_millis(100), &mut queued).await.is_err());
        assert_eq!(rpc(&packet("project_guide", json!({}))).await["result"]["isError"], false);
        drop(holding);
        assert_eq!(queued.await["result"]["isError"], false);
        let mut writes = Vec::new();
        for i in 0..15 {
            let auth = auth.clone();
            let body = packet("write_text_file", json!({"path":format!("Demo/parallel-{i}.txt"),"content":format!("worker-{i}")}));
            writes.push(tokio::spawn(async move {
                let (code, _, response) = send(addr, "POST", "/mcp", HOST, &auth, &body).await;
                assert_eq!(code, 200);
                let result: Value = serde_json::from_str(&response).unwrap();
                assert_eq!(result["result"]["isError"], false, "{response}");
            }));
        }
        for (i, write) in writes.into_iter().enumerate() {
            write.await.unwrap();
            let path = fixture.app.join("workspace/Projects/Demo").join(format!("parallel-{i}.txt"));
            assert_eq!(std::fs::read_to_string(path).unwrap(), format!("worker-{i}"));
        }
        stage
            .write_halt
            .store(u8::MAX, std::sync::atomic::Ordering::Release);
        for request in [
            replace,
            create.as_str(),
            restore.as_str(),
            multi.as_str(),
            copy.as_str(),
        ] {
            let reply = rpc(request).await;
            assert_eq!(reply["result"]["isError"], true);
            let fault = payload(&reply);
            assert_eq!(fault["recoveryRequired"], true);
            assert!(fault["updated"].is_null());
        }
        let refused_plan = rpc(&packet("todo_write", json!({"todos":[]}))).await;
        assert_eq!(refused_plan["result"]["isError"], true);
        assert!(refused_plan["result"]["content"][0]["text"].as_str().unwrap().contains("recovery"));
        let halted = payload(&rpc(&status).await);
        assert_eq!(halted["writableTools"], false);
        assert_eq!(halted["recoveryRequired"], true);
        assert!(halted.get("writeScope").is_none());
        assert_eq!(rpc(&legacy).await["result"]["isError"], false);
        server.abort();
    }
}
