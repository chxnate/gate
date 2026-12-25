//! PowerShell commands as the signed-in user. Ordinary development commands run without asking;
//! critical ones need a yes on this PC. The checks read command text: they are not a sandbox.
use super::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool, approval, jobs,
    proc::Cmd,
    redact::redact,
    shelf::Shelf,
    tail,
};
use regex::Regex;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};

const NO_RETRY: &str = "The command did not run. Do not retry it or work around the refusal; tell the user what you wanted to do.";

fn rules(list: &[(&'static str, &str)]) -> Vec<(&'static str, Regex)> {
    list.iter()
        .map(|(why, rx)| (*why, Regex::new(rx).expect("fixed pattern")))
        .collect()
}

/// Matched against lower-case text with \ separators and without ` and ^ escapes.
static CRITICAL: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    rules(&[
        ("formatting or wiping a disk", r"\b(format-volume|clear-disk|initialize-disk|remove-partition|diskpart|bcdedit|bootrec|bcdboot)\b|\bformat(\.com)?\s+[a-z]:|\bcipher(\.exe)?\s+\\w|\bvssadmin\b.*\b(delete|resize)\b|\bwbadmin\b.*\bdelete\b|\bshadowcopy\b.*\bdelete\b"),
        ("editing the registry", r"\breg(\.exe)?\s+(add|delete|import|restore|load|unload|copy|save)\b|\b(hklm|hkcu|hkcr|hku|hkcc):|\bregistry::|\bregedit\b|microsoft\.win32\.registry|\bwinreg\b"),
        ("disabling security", r"\bset-mppreference\b|\badd-mppreference\b|\bnetsh\b.*\bfirewall\b|\b(set|new|remove|disable)-netfirewall|\b(stop-service|set-service|sc(\.exe)?|net(\.exe)?\s+stop)\b.*\b(windefend|wscsvc|mpssvc|sense|wdnissvc)\b|\bset-executionpolicy\b.*\b(localmachine|currentuser)\b|\benablelua\b|\bdisable-windowsoptionalfeature\b"),
        ("force-pushing or deleting remote git history", r"\bgit\b.*\bpush\b.*(\s--force|\s--mirror|\s--delete|\s-[a-z]*[fd][a-z]*\b|\s\+\S|\s:\S)"),
        ("stopping a tunnel, a bridge or a Windows system process", r"\b(taskkill|stop-process|spps|kill|pskill|stop-service|restart-service|terminateprocess)\b.*(cloudflared|pc.?bridge|pythonw|python\*|csrss|winlogon|wininit|smss|services\b|svchost|explorer|lsass|dwm|\\im\s+\*)|(cloudflared|pc.?bridge|pythonw|python\*).*\b(stop-process|spps|kill\(|kill\b|terminate)|\bcloudflared(\.exe)?\b.*\b(delete|cleanup|uninstall)\b"),
        ("services, scheduled tasks or autostart", r"\bschtasks(\.exe)?\b.*\\(create|change|delete|end)\b|\b(un)?register-scheduledtask\b|\b(set|disable|stop)-scheduledtask\b|\b(new|remove)-service\b|\bsc(\.exe)?\s+(create|delete|config|stop)\b|start menu\\programs\\startup|shell:startup"),
        ("user accounts or system folder permissions", r"\bnet(\.exe)?\s+(user|localgroup)\s+\S+\s+\S+|\b(new|remove|set|enable|disable)-localuser\b|-localgroupmember\b|\b(takeown|icacls)\b.*[a-z]:\\(windows|program files|programdata|users)?([\\\s'\x22]|$)"),
        ("shutting the PC down", r"\b(shutdown(\.exe)?|restart-computer|stop-computer|logoff)\b"),
        ("a hidden or downloaded command", r"\s-(e|en|enc\w*|ec)\s+[a-z0-9+\\=]{16,}|\b(iex|invoke-expression)\b.*\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|webclient|curl|wget|frombase64string)\b|\b(iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget|downloadstring)\b.*\|\s*(iex|invoke-expression|sh|bash|powershell|pwsh|cmd)\b|\bmshta\b|\bcertutil\b.*-urlcache"),
    ])
});

/// Never run, not even with a yes: these only serve to expose credentials or escape the account.
static REFUSED: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    rules(&[
        ("it would read stored credentials", r"\b(cmdkey|vaultcmd|mimikatz|sekurlsa|credread\w*|credenumerate\w*|get-storedcredential)\b|\bntds\.dit\b|\\login data\b|\\cookies\b|\bkey4\.db\b|\blogins\.json\b|\\\.ssh\\|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws\\credentials|\\\.cloudflared\\|\bgit\b.*\bcredential\b.*\bfill\b|\bgh\b.*\bauth\b.*\btoken\b|\btoken\.txt\b|firefox-pairing"),
        ("it would show the content of a .env file", r"(^|[\s'\x22\\;|(=,])\.env(\.(local|production|prod|development|dev|staging|test|secret)\w*)?($|[\s'\x22;|),])"),
        ("it asks for administrator rights", r"\brunas\b|\bsudo\b|\bgsudo\b"),
    ])
});

static DELETE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|[\s;|&({])(remove-item|rm|del|erase|rd|rmdir|ri|rimraf)\s|::delete\(|\brmtree\(|\brobocopy\b.*\\(mir|purge)\b|\bremove-item\b").expect("fixed pattern")
});
static MASS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\s-r(f|ecurse|ec|e)?\b|\s-fr\b|\s\\s\b|\*|\brmtree\(|\brimraf\b|\\(mir|purge)\b|,\s*(\$true|true)\s*\)").expect("fixed pattern")
});
static PATHS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"'([a-z]:[^'\n]*)'|"([a-z]:[^"\n]*)"|(?:^|[\s=,(])([a-z]:[^\s'";|),]*)|((?:^|[\s'"=,(])(?:~|\$home|\$env:\w+|\$\{env:\w+\}|%\w+%|\\)[^\s'";|),]*)|((?:^|[\s'"\\])\.\.(?:[\\\s'"]|$))"#).expect("fixed pattern")
});
static HERE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|\s)(\.|\.\\|\.\\\*|\*|\*\.\*)($|[\s;|])").expect("fixed pattern"));
static SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)['"]([^'"\n]+\.(?:ps1|psm1|bat|cmd|vbs|js|sh|py))['"]|([^\s'"&|;<>()]+\.(?:ps1|psm1|bat|cmd|vbs|js|sh|py))\b"#).expect("fixed pattern")
});

fn normal(text: &str) -> String {
    text.to_lowercase().replace(['`', '^'], "").replace('/', "\\")
}

fn outside(text: &str, roots: &[String]) -> bool {
    PATHS.captures_iter(text).any(|c| {
        let path = (1..=5).find_map(|i| c.get(i)).map_or("", |m| m.as_str());
        let path = path.trim_matches([' ', '\'', '"', '=', ',', '(', '\\']);
        // A root itself counts as outside: deleting all of it is never routine.
        path.contains("..") || !roots.iter().any(|r| path.starts_with(&format!("{r}\\")) && path.len() > r.len() + 2)
    })
}

struct Scope {
    roots: Vec<String>,
    /// Bridge folders that are not a workspace.
    own: Vec<String>,
}

impl Scope {
    fn new(shelf: &Shelf, app_root: &Path) -> Self {
        let low = |p: &Path| normal(&p.to_string_lossy());
        let mut own = vec![low(app_root), "\\pcbridge4\\settings".into(), "\\pc bridge 4\\".into()];
        for root in shelf.roots() {
            // The Bridge 2 workspace lies inside its installation folder.
            if let Some(up) = root.parent().filter(|u| u.join("server").is_dir()) {
                for name in ["server", "logs", "history", "tools", ".venv", "backups", "config.json"] {
                    own.push(low(&up.join(name)));
                }
            }
        }
        Self { roots: shelf.roots().iter().map(|r| low(r)).collect(), own }
    }

    fn reasons(&self, text: &str, whole: bool) -> Vec<&'static str> {
        let text = normal(text);
        let parts: Vec<&str> = text.split(['\n', ';']).collect();
        let mut found: Vec<_> = CRITICAL
            .iter()
            .filter(|(_, rx)| parts.iter().any(|p| rx.is_match(p)))
            .map(|(why, _)| *why)
            .collect();
        // In a typed command an earlier `cd` can aim the delete, so paths anywhere count.
        if parts.iter().any(|p| {
            DELETE.is_match(p)
                && MASS.is_match(p)
                && (outside(if whole { &text } else { p }, &self.roots))
        }) {
            found.push("deleting many files outside the workspace");
        }
        if self.own.iter().any(|own| {
            text.match_indices(own.as_str()).any(|(at, _)| {
                !self.roots.iter().any(|r| text[at..].starts_with(r.as_str()))
            })
        }) {
            found.push("touching a bridge's own program, settings or data");
        }
        found
    }
}

fn refused(command: &str) -> Option<&'static str> {
    let text = normal(command);
    REFUSED
        .iter()
        .find(|(_, rx)| text.split('\n').any(|l| rx.is_match(l)))
        .map(|(why, _)| *why)
}

/// Reasons this command needs a yes on the PC, including those in small scripts it names.
fn critical(shelf: &Shelf, app_root: &Path, cwd: &Path, command: &str) -> Vec<String> {
    let scope = Scope::new(shelf, app_root);
    let mut found: Vec<String> =
        scope.reasons(command, true).into_iter().map(str::to_owned).collect();
    let text = normal(command);
    if scope.roots.contains(&normal(&cwd.to_string_lossy()))
        && text
            .split(['\n', ';'])
            .any(|p| DELETE.is_match(p) && MASS.is_match(p) && HERE.is_match(p))
    {
        found.push("deleting everything in a workspace root".into());
    }
    for m in SCRIPT.captures_iter(command) {
        let name = m.get(1).or(m.get(2)).map_or("", |m| m.as_str());
        let path = cwd.join(name);
        let small = std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() <= 1_000_000);
        if small && let Ok(data) = std::fs::read(&path) {
            let body = String::from_utf8_lossy(&data);
            let file = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
            found.extend(scope.reasons(&body, false).into_iter().map(|w| format!("{file}: {w}")));
        }
    }
    if let Some(name) = kills_protected(&text) {
        found.push(format!("stopping {name}"));
    }
    found.dedup();
    found
}

/// A kill by process ID hides its target, so look the ID up.
fn kills_protected(text: &str) -> Option<String> {
    static KILL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(taskkill|stop-process|spps|kill)\b([^\n;|]*)").expect("fixed pattern")
    });
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d{1,7}\b").expect("fixed"));
    KILL.captures_iter(text)
        .flat_map(|c| {
            NUMBER
                .find_iter(c.get(2).map_or("", |m| m.as_str()))
                .filter_map(|n| n.as_str().parse().ok())
                .collect::<Vec<u32>>()
        })
        .filter_map(program_of)
        .find(|name| {
            let low = name.to_lowercase();
            ["cloudflared", "pc bridge", "pcbridge", "pc-bridge", "pythonw"].iter().any(|p| low.contains(p))
        })
}

fn program_of(pid: u32) -> Option<String> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
    };
    let mut name = [0u16; 1024];
    let mut len = name.len() as u32;
    // SAFETY: the handle is closed once; the buffer length is given and updated by the call.
    let ok = unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let ok = QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut len);
        CloseHandle(process);
        ok
    };
    let path = PathBuf::from(String::from_utf16_lossy(&name[..len as usize]));
    (ok != 0).then(|| path.file_name().unwrap_or_default().to_string_lossy().into_owned())
}

/// True when this bridge itself runs with administrator rights, which commands would inherit.
fn elevated() -> bool {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    // SAFETY: the token is closed once; the output structure has the stated size.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return true;
        }
        let mut info = TOKEN_ELEVATION { TokenIsElevated: 1 };
        let mut size = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut info).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        );
        CloseHandle(token);
        ok == 0 || info.TokenIsElevated != 0
    }
}

fn not_run(error: String, reasons: Vec<String>) -> Outcome {
    Ok(Output::Json(json!({"exit_code":null,"ran":false,"reasons":reasons,
        "error":format!("{error} {NO_RETRY}")})))
}

fn run_command(ctx: &Ctx, args: &Args) -> Outcome {
    let command = args.str("command", "").trim();
    if command.is_empty() {
        return Err("command is empty.".into());
    }
    let shelf = ctx.shelf()?;
    let cwd = shelf.folder(args.str("cwd", ""))?;
    if elevated() && !cfg!(test) {
        return not_run("PC Bridge 4 is running as administrator, and commands may only run as the normal user.".into(), vec![]);
    }
    if let Some(why) = refused(command) {
        return not_run(format!("Refused: {why}."), vec![why.into()]);
    }
    let reasons = critical(&shelf, &ctx.app_root, &cwd, command);
    if !reasons.is_empty() {
        if command.chars().count() > 1000 {
            return not_run("This command needs confirmation but is too long to show in full on the PC.".into(), reasons);
        }
        let detail = format!("{command}\n\nFolder: {}\nWhy: {}", cwd.display(), reasons.join("; "));
        if let Err(e) = approval::ask("Run this PowerShell command:", &detail) {
            return not_run(e, reasons);
        }
    }
    let windows = std::env::var_os("SystemRoot").map(PathBuf::from).ok_or("Windows was not found.")?;
    let exe = windows.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = format!(
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; {command}"
    );
    let cmd = Cmd::new(exe, &cwd)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"])
        .arg(script)
        .env("PYTHONIOENCODING", "utf-8")
        .env("GIT_TERMINAL_PROMPT", "0");
    let background = args.flag("background", false);
    let limit = if background { 86_400 } else { args.int("timeout", 120).clamp(1, 86_400) as u64 };
    let mut out = jobs::run_or_job("shell command", &cmd, Duration::from_secs(limit), background, vec![])?;
    out["ran"] = json!(true);
    if background {
        return Ok(Output::Json(out));
    }
    let id = out["job_id"].as_str().unwrap_or("").to_owned();
    let (log, cut) = jobs::log(&id)?;
    let (log, hidden) = redact(&log);
    if let Some(map) = out.as_object_mut() {
        map.remove("log_tail");
        map.remove("output_files");
        map.remove("label");
        if map["running"] == false {
            map.remove("job_id");
        }
    }
    let shown = tail(log.trim_end(), 30_000);
    out["output"] = if shown.is_empty() { json!("(no output)") } else { json!(shown) };
    if cut {
        out["output_truncated"] = json!(true);
    }
    if hidden {
        out["note"] = json!("Credential-like output lines were withheld.");
    }
    if out["timed_out"] == true {
        out["error"] = json!(format!("Stopped after {limit} s together with the programs it started (use background=true for long tasks)."));
    }
    Ok(Output::Json(out))
}

pub(crate) const TOOLS: &[Tool] = &[Tool {
    name: "run_command",
    description: "Run a Windows PowerShell command as the signed-in user, never elevated, with cwd inside a workspace root ('' = the first root). Output is stdout and stderr together. A command still running after 75 s continues as a job: poll job_status. Use background=true for servers and long tasks. Development commands run without asking; critical ones (formatting, mass deletes outside the workspace, registry, security, services, stopping cloudflared or a bridge, git push --force) need a yes on the PC. With ran=false, do not retry or work around it. The checks read command text and are not a sandbox.",
    effect: Effect::Write,
    group: Some(Group::Shell),
    open_world: true,
    schema: || -> Value {
        json!({"command":{"type":"string","maxLength":20000},"cwd":{"type":"string","maxLength":1000,"default":""},
            "timeout":{"type":"integer","default":120},"background":{"type":"boolean","default":false}})
    },
    required: &["command"],
    run: run_command,
}];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{caps, testkit::Fixture};

    #[test]
    fn only_critical_commands_need_a_yes() {
        let f = Fixture::new();
        f.write("Demo/a.txt", b"a");
        f.write("Demo/wipe.ps1", b"Remove-Item -Recurse C:\\Users\\x\n");
        let shelf = f.ctx.shelf().unwrap();
        let cwd = f.path("Demo");
        let check = |c: &str| critical(&shelf, &f.ctx.app_root, &cwd, c);
        let inside = format!("Remove-Item -Recurse -Force '{}'", f.path("Demo\\build").display());
        for ok in [
            "python -m pytest --co -q", "pip install requests", "git push origin main", "git status; git diff",
            "cargo build --release", "npm run format", "Get-Process python", "rm -Recurse build", "Remove-Item a.txt",
            "Invoke-WebRequest http://127.0.0.1:8791/healthz -UseBasicParsing", "git commit -m 'fix --force flag'",
            "Stop-Process -Name node", "Get-Content C:\\Windows\\win.ini", &inside,
        ] {
            assert!(check(ok).is_empty() && refused(ok).is_none(), "{ok}: {:?}", check(ok));
        }
        let root = format!("rm -r '{}'", f.path("").display());
        for bad in [
            "format d:", "Format-Volume -DriveLetter D", "reg add HKCU\\Software\\X /v a", "Set-ItemProperty HKCU:\\x a 1",
            "Remove-Item -Recurse C:\\Users\\example\\Documents", "cd C:\\; rm -r *", "rm -rf ~/x", "rm -r ..\\*", "rm -r $env:APPDATA\\x",
            "git push --force", "git push -f origin main", "git push origin +main", "taskkill /f /im cloudflared.exe",
            "Get-Process cloudflared | Stop-Process", "Stop-Process -Name pythonw", "Set-MpPreference -DisableRealtimeMonitoring $true",
            "schtasks /create /tn x", "Re`move-Item -Rec`urse C:\\x", "powershell -enc aQBlAHgAIAAoAGkAdwByAA==", "./wipe.ps1", &root,
            &format!("type '{}\\settings\\preferences.json'", f.ctx.app_root.display()),
        ] {
            assert!(!check(bad).is_empty(), "{bad}");
        }
        for no in ["cat .env", "Get-Content app/.env.local", "cmdkey /list", "Start-Process cmd -Verb RunAs", "type ..\\TOKEN.txt"] {
            assert!(refused(no).is_some(), "{no}");
        }
        assert!(refused("cp .env.example x").is_none());
    }

    #[test]
    fn command_output_exit_code_and_refusal() {
        let f = Fixture::new();
        f.write("Demo/a.txt", b"a");
        caps::set(&f.ctx.app_root, Group::Shell, true).unwrap();
        let run = |c: &str| f.json("run_command", json!({"command":c,"cwd":"Demo","timeout":30}));
        let ok = run("(Get-ChildItem).Name; Write-Output 'quo\"ted é'; exit 3");
        assert_eq!((&ok["exit_code"], &ok["ran"]), (&json!(3), &json!(true)), "{ok}");
        assert!(ok["output"].as_str().unwrap().contains("a.txt\r\nquo\"ted é"), "{ok}");
        let no = run("git push --force");
        assert!(no["ran"] == false && no["error"].as_str().unwrap().contains("Do not retry"), "{no}");
        let slow = f.json("run_command", json!({"command":"Start-Sleep 20","timeout":1}));
        assert!(slow["timed_out"] == true && slow["exit_code"].is_null(), "{slow}");
        assert!(f.call("run_command", json!({"command":"dir","cwd":"C:/Windows"})).is_err());
    }
}
