//! Bounded development jobs (subset of bash, bash_output, bash_kill, bash_close, kill_process).
//! Only compiled-in recipes run: `pwd`, `echo <simple text>`, `git --version`, `cargo --version`
//! and `rustc --version`. Nothing the client sends is ever parsed by a shell: echo text travels as
//! one argument of a fixed script. No env overrides, no scripts, no other processes. Every job is
//! created by this module, owned by a job object, time-limited, and the only thing it can stop.
use super::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool, approval,
    history::same,
    proc::{self, Cmd, Keep, Owned},
    redact::redact,
    shelf::Shelf,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

const LOG_BYTES: usize = 64 * 1024;
const MAX_JOBS: usize = 12;
const MAX_SESSIONS: usize = 4;
const LIFETIME: Duration = Duration::from_secs(120);
const RECIPES: &str = "pwd, echo <text>, git --version, cargo --version, rustc --version";
const BASH_ARGS: [&str; 3] = ["--noprofile", "--norc", "-c"];
const ECHO: &str = "printf '%s\\n' \"$1\"";
const UNKNOWN_JOB: &str = "Unknown job_id. Only development jobs started by bash in this bridge run can be read.";
const UNKNOWN_SESSION: &str = "Unknown session_id. Leave it empty to open a session.";

struct Job {
    number: u64,
    session: String,
    label: String,
    cwd: PathBuf,
    started: Instant,
    ended: Option<(Instant, Option<i32>)>,
    timed_out: bool,
    owned: Owned,
}

impl Job {
    fn poll(&mut self) -> Option<Option<i32>> {
        if self.ended.is_none()
            && let Some(code) = self.owned.exit()
        {
            self.owned.finish();
            self.ended = Some((Instant::now(), Some(code)));
        }
        self.ended.map(|(_, code)| code)
    }
    fn stop(&mut self) -> bool {
        if self.poll().is_some() {
            return false;
        }
        self.owned.finish();
        self.ended = Some((Instant::now(), None));
        true
    }
    fn seconds(&self) -> u64 {
        self.ended.map_or_else(Instant::now, |(at, _)| at).duration_since(self.started).as_secs()
    }
}

struct State {
    sessions: BTreeMap<String, PathBuf>,
    jobs: BTreeMap<String, Arc<Mutex<Job>>>,
    count: u64,
}

/// Lock order: STATE first, then a job. The watcher threads only ever take a job.
static STATE: Mutex<State> = Mutex::new(State { sessions: BTreeMap::new(), jobs: BTreeMap::new(), count: 0 });

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn find(id: &str) -> Result<Arc<Mutex<Job>>, String> {
    guard(&STATE).jobs.get(id.trim()).cloned().ok_or_else(|| UNKNOWN_JOB.to_owned())
}

/// Start an owned job that is stopped at `limit`. Returns its job_id.
fn spawn_job(session: &str, label: &str, cwd: &Path, cmd: &Cmd, limit: Duration) -> Result<String, String> {
    let id = proc::random_hex(4)?;
    let mut st = guard(&STATE);
    if st.jobs.len() >= MAX_JOBS {
        let oldest = st
            .jobs
            .iter()
            .filter(|(_, j)| guard(j).poll().is_some())
            .min_by_key(|(_, j)| guard(j).number)
            .map(|(id, _)| id.clone())
            .ok_or("Too many development jobs are running. Stop one with bash_kill.")?;
        st.jobs.remove(&oldest);
    }
    st.count += 1;
    let job = Arc::new(Mutex::new(Job {
        number: st.count,
        session: session.to_owned(),
        label: label.to_owned(),
        cwd: cwd.to_owned(),
        started: Instant::now(),
        ended: None,
        timed_out: false,
        owned: Owned::spawn(cmd, LOG_BYTES, Keep::Head, true)?,
    }));
    st.jobs.insert(id.clone(), job.clone());
    drop(st);
    thread::spawn(move || {
        let start = Instant::now();
        loop {
            thread::sleep(Duration::from_millis(200));
            let mut job = guard(&job);
            if job.poll().is_some() {
                return;
            }
            if start.elapsed() >= limit {
                job.timed_out = job.stop();
                return;
            }
        }
    });
    Ok(id)
}

/// A project folder strictly below a workspace root.
fn project_dir(shelf: &Shelf, raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("cwd must name a project folder inside a workspace root.".into());
    }
    let dir = shelf.folder(raw.trim())?;
    if shelf.roots().iter().any(|r| same(r, &dir)) {
        return Err("cwd must be a project folder below a workspace root, not the root itself.".into());
    }
    Ok(dir)
}

/// Validate the folder for a call without changing anything.
fn scope(shelf: &Shelf, sid: &str, cwd: &str) -> Result<PathBuf, String> {
    let sid = sid.trim();
    if sid.is_empty() {
        if guard(&STATE).sessions.len() >= MAX_SESSIONS {
            return Err("Too many open sessions. Close one with bash_close.".into());
        }
        return project_dir(shelf, cwd);
    }
    let kept = guard(&STATE).sessions.get(sid).cloned().ok_or_else(|| UNKNOWN_SESSION.to_owned())?;
    let dir = project_dir(shelf, &kept.to_string_lossy())?;
    if !cwd.trim().is_empty() && !same(&project_dir(shelf, cwd)?, &dir) {
        return Err("A session stays in the folder it was opened in. Leave cwd empty or open a new session.".into());
    }
    Ok(dir)
}

fn open(sid: &str, dir: &Path) -> Result<String, String> {
    let mut st = guard(&STATE);
    let sid = sid.trim();
    if !sid.is_empty() {
        return st.sessions.contains_key(sid).then(|| sid.to_owned()).ok_or_else(|| UNKNOWN_SESSION.to_owned());
    }
    if st.sessions.len() >= MAX_SESSIONS {
        return Err("Too many open sessions. Close one with bash_close.".into());
    }
    let id = proc::random_hex(4)?;
    st.sessions.insert(id.clone(), dir.to_owned());
    Ok(id)
}

fn outside(ctx: &Ctx, shelf: &Shelf, path: PathBuf) -> Result<PathBuf, String> {
    if path.starts_with(&ctx.app_root) || shelf.roots().iter().any(|r| path.starts_with(r)) {
        return Err("That program was found inside a workspace or the bridge folder, so it was not run.".into());
    }
    Ok(path)
}

fn git_bash(ctx: &Ctx, shelf: &Shelf) -> Result<PathBuf, String> {
    for var in ["ProgramW6432", "ProgramFiles"] {
        if let Some(base) = std::env::var_os(var) {
            let exe = PathBuf::from(base).join(r"Git\bin\bash.exe");
            if exe.is_file() {
                return outside(ctx, shelf, exe);
            }
        }
    }
    Err("Git for Windows bash was not found in Program Files; pwd and echo need it.".into())
}

fn echo_text(text: &str) -> Result<&str, String> {
    let ok = !text.is_empty()
        && text.len() <= 80
        && text.as_bytes()[0].is_ascii_alphanumeric()
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._,=+@-".contains(&b));
    if ok { Ok(text) } else { Err("echo text is 1-80 letters, digits, spaces or . _ , = + @ -, starting with a letter or digit.".into()) }
}

/// Map a recipe name to a fixed program and arguments. Version probes run in the bridge folder:
/// a project's own rust-toolchain file must never make rustup fetch or run anything.
fn plan(ctx: &Ctx, shelf: &Shelf, command: &str, cwd: &Path) -> Result<(String, Cmd), String> {
    let command = command.trim();
    let shell = |script: &str, text: Option<&str>| -> Result<Cmd, String> {
        let mut cmd = Cmd::new(git_bash(ctx, shelf)?, cwd).args(BASH_ARGS).arg(script);
        if let Some(text) = text {
            cmd = cmd.arg("dev-job").arg(text);
        }
        Ok(cmd.env("BASH_ENV", "").env("ENV", "").env("MSYS2_ARG_CONV_EXCL", "*"))
    };
    match command {
        "pwd" => Ok(("pwd".into(), shell("pwd", None)?)),
        "git --version" | "cargo --version" | "rustc --version" => {
            let name = command.split(' ').next().unwrap_or("");
            let exe = proc::find_exe(name, &ctx.app_root).ok_or_else(|| format!("{name} was not found on PATH."))?;
            let cmd = Cmd::new(outside(ctx, shelf, exe)?, &ctx.app_root).arg("--version").env("RUSTUP_AUTO_INSTALL", "0");
            Ok((command.to_owned(), cmd))
        }
        _ => {
            let text = command.strip_prefix("echo ").ok_or_else(|| format!("Unsupported command. Allowed recipes: {RECIPES}."))?;
            let text = echo_text(text)?;
            Ok((format!("echo {text}"), shell(ECHO, Some(text))?))
        }
    }
}

/// Withhold credential-like lines, hide the project's real path, drop control characters.
fn clean(text: &str, cwd: &Path) -> (String, bool) {
    let (safe, hidden) = redact(text);
    let win = cwd.to_string_lossy().trim_start_matches(r"\\?\").to_owned();
    let fwd = win.replace('\\', "/");
    let msys = match fwd.split_once(':') {
        Some((d, rest)) if d.len() == 1 => format!("/{}{rest}", d.to_ascii_lowercase()),
        _ => fwd.clone(),
    };
    let mut out = safe.into_owned();
    for p in [&win, &fwd, &msys] {
        if !p.is_empty() {
            out = out.replace(p.as_str(), "<project>");
        }
    }
    (out.chars().filter(|c| *c == '\n' || *c == '\t' || !c.is_control()).collect(), hidden)
}

fn window(text: &str, offset: usize, limit: usize) -> (&str, usize) {
    let mut start = offset.min(text.len());
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let mut end = (start + limit).min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[start..end], end)
}

fn report(id: &str, offset: usize, limit: usize) -> Result<Value, String> {
    let job = find(id)?;
    let mut job = guard(&job);
    let done = job.poll();
    let (log, hidden) = clean(&job.owned.stdout.text(), &job.cwd);
    let (text, next) = window(&log, offset, limit);
    let mut out = json!({"job_id":id.trim(),"session_id":job.session,"kill_id":job.number,"label":job.label,
        "running":done.is_none(),"exit_code":done.flatten(),"seconds":job.seconds(),"offset":offset,
        "next_offset":next,"output":text,"output_truncated":job.owned.stdout.truncated()});
    if job.timed_out {
        out["timed_out"] = json!(true);
    }
    if hidden {
        out["note"] = json!("Credential-like output lines were withheld.");
    }
    Ok(out)
}

fn run_bash(ctx: &Ctx, args: &Args) -> Outcome {
    if args.raw("env").is_some_and(|v| *v != json!({})) {
        return Err("Environment overrides are not supported; recipes run with a fixed environment.".into());
    }
    let shelf = ctx.shelf()?;
    let (sid, cwd, command) = (args.str("session_id", ""), args.str("cwd", ""), args.str("command", ""));
    let dir = scope(&shelf, sid, cwd)?;
    let (label, cmd) = plan(ctx, &shelf, command, &dir)?;
    let background = args.flag("background", false);
    let limit = if background { LIFETIME } else { Duration::from_secs(args.int("timeout", 30).clamp(1, 60) as u64) };
    let detail = format!("{label}\nFolder: {}\nOnly this fixed recipe runs; nothing typed by the client is interpreted. It is stopped after {} s.", dir.display(), limit.as_secs());
    approval::ask("Run this fixed development recipe on this PC:", &detail)?;
    let (dir2, (_, cmd2)) = (scope(&shelf, sid, cwd)?, plan(ctx, &shelf, command, &dir)?);
    if !same(&dir, &dir2) || cmd.exe != cmd2.exe || cmd.args != cmd2.args {
        return Err("The folder or program changed during approval; nothing ran.".into());
    }
    let session = open(sid, &dir)?;
    let id = spawn_job(&session, &label, &dir, &cmd2, limit)?;
    if !background {
        let job = find(&id)?;
        let begin = Instant::now();
        while guard(&job).poll().is_none() && begin.elapsed() < limit + Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(20));
        }
    }
    let mut out = report(&id, 0, 20_000)?;
    out["status"] = json!(if background { "started" } else { "finished" });
    Ok(Output::Json(out))
}

fn run_output(_: &Ctx, args: &Args) -> Outcome {
    let id = args.str("job_id", "").trim();
    if id.is_empty() {
        let rows: Vec<_> = guard(&STATE)
            .jobs
            .iter()
            .map(|(id, j)| {
                let mut j = guard(j);
                let done = j.poll();
                json!({"job_id":id,"session_id":j.session,"kill_id":j.number,"label":j.label,"running":done.is_none(),"exit_code":done.flatten()})
            })
            .collect();
        return Ok(Output::Json(json!({"jobs":rows})));
    }
    let (offset, limit) = (args.int("offset", 0).max(0) as usize, args.int("limit", 20_000).clamp(1, 20_000) as usize);
    report(id, offset, limit).map(Output::Json)
}

fn stopped(id: &str, job: &Arc<Mutex<Job>>) -> Outcome {
    let mut job = guard(job);
    let was_running = job.stop();
    Ok(Output::Json(json!({"job_id":id,"stopped":was_running,"exit_code":job.poll().flatten()})))
}

fn run_kill(_: &Ctx, args: &Args) -> Outcome {
    let id = args.str("job_id", "").trim();
    stopped(id, &find(id)?)
}

fn run_close(_: &Ctx, args: &Args) -> Outcome {
    let sid = args.str("session_id", "").trim();
    let mut st = guard(&STATE);
    let ids: Vec<String> = st.sessions.keys().filter(|k| sid.is_empty() || k.as_str() == sid).cloned().collect();
    if ids.is_empty() && !sid.is_empty() {
        return Err(UNKNOWN_SESSION.into());
    }
    for id in &ids {
        st.sessions.remove(id);
    }
    let doomed: Vec<String> = st.jobs.iter().filter(|(_, j)| ids.contains(&guard(j).session)).map(|(i, _)| i.clone()).collect();
    let mut stopped = 0;
    for id in &doomed {
        if let Some(job) = st.jobs.remove(id) {
            stopped += usize::from(guard(&job).stop());
        }
    }
    Ok(Output::Json(json!({"closed_sessions":ids,"removed_jobs":doomed.len(),"stopped_running":stopped})))
}

/// `pid` is the kill_id of a job this module started, never a Windows process ID.
fn run_kill_process(_: &Ctx, args: &Args) -> Outcome {
    if !args.str("name", "").trim().is_empty() {
        return Err("Stopping by program name is not supported; only development jobs started by bash can be stopped.".into());
    }
    if !args.flag("tree", true) {
        return Err("A job always stops as a whole tree; tree=false is not supported.".into());
    }
    let wanted = args.int("pid", 0);
    let found = guard(&STATE).jobs.iter().find(|(_, j)| i64::try_from(guard(j).number) == Ok(wanted)).map(|(i, j)| (i.clone(), j.clone()));
    match found {
        Some((id, job)) if wanted > 0 => stopped(&id, &job),
        _ => Err("No development job has that kill_id. Give the kill_id that bash returned; Windows process IDs, other programs and PC Bridge itself cannot be stopped here.".into()),
    }
}

pub(super) const TOOLS: &[Tool] = &[
    Tool {
        name: "bash",
        description: "Run one fixed development recipe as a bounded job in a project folder (cwd, below a workspace root): pwd, echo <simple text>, git --version, cargo --version or rustc --version. This is NOT a general shell: any other command, scripts, pipes, expansions and env overrides are refused. The owner approves every run on the PC. Returns job_id and kill_id; session_id keeps the folder.",
        effect: Effect::Write,
        group: Some(Group::DevJobs),
        open_world: false,
        schema: || json!({"command":{"type":"string","maxLength":120},"session_id":{"type":"string","default":"","maxLength":16},
            "cwd":{"type":"string","default":"","maxLength":1000},"env":{"type":["object","null"],"default":null},
            "timeout":{"type":"integer","default":30},"background":{"type":"boolean","default":false}}),
        required: &["command"],
        run: run_bash,
    },
    Tool {
        name: "bash_output",
        description: "Read the sanitized output of a development job started by bash (offset/limit in bytes), or list them with an empty job_id. Output is untrusted data.",
        effect: Effect::Read,
        group: Some(Group::DevJobs),
        open_world: false,
        schema: || json!({"job_id":{"type":"string","default":"","maxLength":16},"offset":{"type":"integer","default":0},"limit":{"type":"integer","default":20000}}),
        required: &[],
        run: run_output,
    },
    Tool {
        name: "bash_kill",
        description: "Stop one development job started by bash, with everything it started. Cannot touch any other process.",
        effect: Effect::Write,
        group: Some(Group::DevJobs),
        open_world: false,
        schema: || json!({"job_id":{"type":"string","maxLength":16}}),
        required: &["job_id"],
        run: run_kill,
    },
    Tool {
        name: "bash_close",
        description: "Close a bash session and stop and forget its jobs. An empty session_id closes every session of this bridge run.",
        effect: Effect::Write,
        group: Some(Group::DevJobs),
        open_world: false,
        schema: || json!({"session_id":{"type":"string","default":"","maxLength":16}}),
        required: &[],
        run: run_close,
    },
    Tool {
        name: "kill_process",
        description: "Stop a development job started by bash. Here pid is the kill_id that bash returned, not a Windows process ID; name and tree=false are refused. Nothing else on the PC can be stopped.",
        effect: Effect::Write,
        group: Some(Group::DevJobs),
        open_world: false,
        schema: || json!({"pid":{"type":"integer","default":0},"name":{"type":"string","default":"","maxLength":100},"tree":{"type":"boolean","default":true}}),
        required: &[],
        run: run_kill_process,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{approval, call, caps, check_args, testkit::Fixture};

    fn run(f: &Fixture, name: &str, args: Value) -> Outcome {
        let tool = TOOLS.iter().find(|t| t.name == name).expect("tool in this table");
        call(tool, &f.ctx, &check_args(tool, Some(&args))?)
    }
    fn ok(f: &Fixture, name: &str, args: Value) -> Value {
        match run(f, name, args).unwrap() {
            Output::Json(v) => v,
            _ => panic!("expected JSON"),
        }
    }
    fn refused(f: &Fixture, name: &str, args: Value) -> String {
        run(f, name, args).err().expect("refused")
    }
    fn enabled() -> Fixture {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::DevJobs, true).unwrap();
        f.write("Demo/a.txt", b"a");
        f
    }

    #[test]
    fn table_is_five_dev_job_tools_and_all_off_by_default() {
        let names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(names, ["bash", "bash_output", "bash_kill", "bash_close", "kill_process"]);
        let f = Fixture::new();
        for tool in TOOLS {
            assert_eq!(tool.group, Some(Group::DevJobs));
            assert!(!tool.open_world);
            for key in tool.required {
                assert!((tool.schema)().get(*key).is_some(), "{} {key}", tool.name);
            }
        }
        for (name, args) in [
            ("bash", json!({"command":"pwd","cwd":"Demo"})),
            ("bash_output", json!({})),
            ("bash_kill", json!({"job_id":"x"})),
            ("bash_close", json!({})),
            ("kill_process", json!({"pid":1})),
        ] {
            assert!(refused(&f, name, args).contains("turned off"), "{name}");
        }
    }

    #[test]
    fn only_fixed_recipes_plan_and_client_text_is_never_shell_text() {
        let f = enabled();
        let shelf = f.ctx.shelf().unwrap();
        let dir = f.path("Demo");
        for bad in [
            "", "ls", "whoami", "pwd; ls", "pwd && x", "git status", "git --version --exec-path", "cargo build",
            "rustc --version | x", "echo", "echo ", "echo  hi", "echo -n hi", "echo hi; whoami", "echo $HOME",
            "echo `id`", "echo a|b", "echo a/b", "echo a\\b", "echo \"x\"", "echo 'x'", "echo a:b", "echo a\nb",
            "bash -c id", "powershell", "cmd /c dir",
        ] {
            assert!(plan(&f.ctx, &shelf, bad, &dir).is_err(), "{bad:?}");
        }
        assert!(echo_text("hello world-1.2_x=y,z+q@w").is_ok());
        assert!(echo_text(&"a".repeat(81)).is_err());
        match plan(&f.ctx, &shelf, "pwd", &dir) {
            Ok((label, cmd)) => {
                assert_eq!(label, "pwd");
                let args: Vec<_> = cmd.args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
                assert_eq!(args, ["--noprofile", "--norc", "-c", "pwd"]);
                assert!(cmd.env.iter().any(|(k, v)| k == "BASH_ENV" && v.is_empty()));
                assert_eq!(cmd.cwd, dir);
            }
            Err(e) => assert!(e.contains("Git for Windows"), "{e}"),
        }
        if let Ok((_, cmd)) = plan(&f.ctx, &shelf, "echo hi there", &dir) {
            let args: Vec<_> = cmd.args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
            assert_eq!(args, ["--noprofile", "--norc", "-c", ECHO, "dev-job", "hi there"]);
        }
        if let Ok((_, cmd)) = plan(&f.ctx, &shelf, "cargo --version", &dir) {
            assert_eq!(cmd.cwd, f.ctx.app_root);
        }
    }

    #[test]
    fn bash_refuses_bad_scope_env_and_unapproved_runs_before_starting_anything() {
        let f = enabled();
        let jobs_before = guard(&STATE).jobs.len();
        for args in [
            json!({"command":"pwd"}),
            json!({"command":"pwd","cwd":"."}),
            json!({"command":"pwd","cwd":"Missing"}),
            json!({"command":"pwd","cwd":"C:\\Windows"}),
            json!({"command":"pwd","cwd":"Demo/a.txt"}),
            json!({"command":"pwd","cwd":"Demo","env":{"PATH":"x"}}),
            json!({"command":"pwd","cwd":"Demo","session_id":"nope"}),
            json!({"command":"ls","cwd":"Demo"}),
        ] {
            assert!(run(&f, "bash", args.clone()).is_err(), "{args}");
        }
        approval::test_answer(false);
        let no = refused(&f, "bash", json!({"command":"git --version","cwd":"Demo"}));
        assert!(no.contains("did not approve") || no.contains("not found"), "{no}");
        assert!(guard(&STATE).jobs.len() >= jobs_before);
    }

    #[test]
    fn owned_jobs_are_read_stopped_closed_and_time_out_and_nothing_else_can_be_killed() {
        let f = enabled();
        let dir = f.path("Demo");
        let ping = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\ping.exe");
        let cmd = Cmd::new(ping, &dir).args(["-n", "60", "127.0.0.1"]);
        let sid = open("", &dir).unwrap();
        let long = spawn_job(&sid, "ping fixture", &dir, &cmd, Duration::from_secs(60)).unwrap();
        let short = spawn_job(&sid, "ping timeout", &dir, &cmd, Duration::from_secs(1)).unwrap();

        let r = ok(&f, "bash_output", json!({"job_id":long}));
        assert_eq!((r["running"].as_bool(), r["session_id"].as_str()), (Some(true), Some(sid.as_str())));
        assert!(!r["output"].as_str().unwrap().contains(&*dir.to_string_lossy()));
        assert!(ok(&f, "bash_output", json!({}))["jobs"].to_string().contains(&long));
        let kill_id = r["kill_id"].as_i64().unwrap();

        assert!(run(&f, "kill_process", json!({"pid":kill_id,"name":"x.exe"})).is_err());
        assert!(run(&f, "kill_process", json!({"pid":kill_id,"tree":false})).is_err());
        for pid in [0, -1, i64::from(std::process::id()), 4] {
            assert!(run(&f, "kill_process", json!({"pid":pid})).is_err(), "{pid}");
        }
        assert_eq!(ok(&f, "bash_output", json!({"job_id":long}))["running"], true);
        let k = ok(&f, "kill_process", json!({"pid":kill_id}));
        assert_eq!(k["stopped"], true);
        assert_eq!(ok(&f, "bash_output", json!({"job_id":long}))["running"], false);
        assert_eq!(ok(&f, "bash_kill", json!({"job_id":long}))["stopped"], false);
        assert!(run(&f, "bash_kill", json!({"job_id":"nope"})).is_err());

        thread::sleep(Duration::from_millis(2500));
        let t = ok(&f, "bash_output", json!({"job_id":short}));
        assert_eq!((t["running"].as_bool(), t["timed_out"].as_bool()), (Some(false), Some(true)));

        let c = ok(&f, "bash_close", json!({"session_id":sid}));
        assert_eq!(c["removed_jobs"], 2);
        assert!(run(&f, "bash_output", json!({"job_id":long})).is_err());
        assert!(run(&f, "bash_close", json!({"session_id":sid})).is_err());
    }

    #[test]
    fn output_is_sanitized_and_windowed() {
        let dir = PathBuf::from(r"C:\Users\x\Projects\Demo");
        let (text, hidden) = clean("at C:\\Users\\x\\Projects\\Demo ok\n/c/Users/x/Projects/Demo\x07\nAPI_TOKEN=abcdefgh12345678\n", &dir);
        assert!(hidden && !text.contains("Users") && !text.contains('\x07') && !text.contains("abcdefgh"), "{text}");
        assert_eq!(window("héllo", 2, 3), ("llo", 6));
        assert_eq!(window("abc", 9, 5), ("", 3));
    }
}
