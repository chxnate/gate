//! One ordinary Git repository inside the workspace whose `origin` is a plain
//! `https://github.com/OWNER/REPO` address. Git runs from the installed git.exe with the user's
//! and system config ignored, hooks off, prompts off, no credential helper and no protocol
//! except the one the caller names. The owner's GitHub token (v4-only Credential Manager entry)
//! is handed to git through the environment of one child process, never the command line.
use crate::compat::{
    Ctx, head,
    proc::{self, Cmd, Done, Keep},
    redact::redact,
    shelf::{self, APPROVED_ALIAS},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    fs,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

pub(super) const LOCAL: Duration = Duration::from_secs(60);
pub(super) const NETWORK: Duration = Duration::from_secs(180);
/// Windows Credential Manager "generic credential" address; the key is the password field.
/// Created by the owner for PC Bridge 4 only. No other program's saved login is ever read.
pub(super) const TOKEN_TARGET: &str = "PCBridge4/GitHubToken";
const REPARSE: u32 = 0x400;

pub(super) fn plain(path: &Path, dir: bool) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() == dir && m.file_attributes() & REPARSE == 0)
}

fn present(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

pub(super) fn hex_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A conservative branch name: ASCII letters, digits, `-`, `_`, `.` and `/` only.
pub(super) fn branch_name(raw: &str) -> Result<String, String> {
    let bad = || {
        "Branch name must be 1-100 characters: letters, digits, '-', '_', '.' and '/', with no '..', empty part, leading '.' or '-', trailing '.', '.lock' ending, reserved Windows name or secret-like name.".to_owned()
    };
    let name = raw.trim();
    if name.is_empty()
        || name.len() > 100
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
        || name.eq_ignore_ascii_case("head")
        || hex_id(name)
    {
        return Err(bad());
    }
    let parts: Vec<&str> = name.split('/').collect();
    if parts.len() > 8
        || parts.iter().any(|p| {
            p.is_empty()
                || p.starts_with(['.', '-'])
                || p.ends_with('.')
                || p.contains("..")
                || p.to_ascii_lowercase().ends_with(".lock")
                || !shelf::name_ok(p)
        })
    {
        return Err(bad());
    }
    Ok(name.to_owned())
}

/// Repository-relative file path with forward slashes; never traversal, `.git` or a secret name.
pub(super) fn rel_path(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > 240
        || value.contains(['\\', ':'])
        || value.chars().any(char::is_control)
        || value
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == ".." || p.eq_ignore_ascii_case(".git"))
    {
        return Err("A path must be relative to the repository, with forward slashes.".into());
    }
    if value.split('/').any(shelf::secret_name) {
        return Err("That path is protected (credentials or Git internals) and is never used.".into());
    }
    Ok(value.to_owned())
}

// ------------------------------------------------------------------ GitHub identity

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Slug {
    pub owner: String,
    pub name: String,
}

impl Slug {
    pub(super) fn full(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }
    pub(super) fn https(&self) -> String {
        format!("https://github.com/{}/{}.git", self.owner, self.name)
    }
}

pub(super) fn owner_ok(owner: &str) -> bool {
    (1..=39).contains(&owner.len())
        && owner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !owner.starts_with('-')
        && !owner.ends_with('-')
}

pub(super) fn repo_ok(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !name.starts_with('-')
        && name != "."
        && name != ".."
}

/// Only `https://github.com/OWNER/REPO[.git]`: no credentials, port, query, extra path or ssh.
pub(super) fn parse_origin(url: &str) -> Option<Slug> {
    let url = url.trim();
    if url.is_empty() || url.len() > 300 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let prefix = url.get(..19)?;
    if !prefix.eq_ignore_ascii_case("https://github.com/") {
        return None;
    }
    let rest = &url[19..];
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let (owner, name) = rest.split_once('/')?;
    (owner_ok(owner) && repo_ok(name)).then(|| Slug {
        owner: owner.to_owned(),
        name: name.to_owned(),
    })
}

/// Config names that make Git run programs, read other files, rewrite addresses or change
/// where credentials and requests go. A repository that sets one is refused as a whole.
pub(super) fn risky(name: &str) -> bool {
    const PREFIX: &[&str] = &[
        "include.", "includeif.", "url.", "filter.", "credential.", "http.", "protocol.", "gpg.",
        "merge.", "mergetool.", "difftool.", "receive.", "uploadpack.", "pager.", "sequence.",
    ];
    const EXACT: &[&str] = &[
        "core.worktree",
        "core.hookspath",
        "core.fsmonitor",
        "core.sshcommand",
        "core.askpass",
        "core.gitproxy",
        "core.editor",
        "core.pager",
        "core.alternaterefscommand",
        "diff.external",
        "extensions.worktreeconfig",
        "extensions.refstorage",
    ];
    const REMOTE_END: &[&str] = &[".pushurl", ".proxy", ".uploadpack", ".receivepack", ".vcs", ".proxyauthmethod"];
    let name = name.to_ascii_lowercase();
    PREFIX.iter().any(|p| name.starts_with(p))
        || EXACT.contains(&name.as_str())
        || name.starts_with("diff.") && (name.ends_with(".command") || name.ends_with(".textconv"))
        || name.starts_with("remote.") && REMOTE_END.iter().any(|s| name.ends_with(s))
}

// ------------------------------------------------------------------ token and network

#[derive(Clone, Debug)]
pub(super) struct Net {
    pub scheme: String,
    pub header: Option<String>,
    pub secrets: Vec<String>,
}

impl Net {
    /// For github.com over HTTPS: a Basic header built from the owner's token.
    pub(super) fn https(token: &str) -> Result<Self, String> {
        check_token(token)?;
        let blob = STANDARD.encode(format!("x-access-token:{token}"));
        Ok(Self {
            scheme: "https".into(),
            header: Some(format!("Authorization: Basic {blob}")),
            secrets: vec![blob, token.to_owned()],
        })
    }
    /// No credential, for the named protocol only (disposable local fixtures).
    pub(super) fn bare(scheme: &str) -> Self {
        Self {
            scheme: scheme.to_owned(),
            header: None,
            secrets: Vec::new(),
        }
    }
}

pub(super) fn check_token(token: &str) -> Result<(), String> {
    if (8..=255).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic()) {
        Ok(())
    } else {
        Err("The saved GitHub token is not a valid token string.".into())
    }
}

/// The owner's own PC Bridge 4 entry. Never returned to a client, logged or put in an error.
pub(super) fn vault_token() -> Result<String, String> {
    let token = crate::compat::http::vault_secret(TOKEN_TARGET)?;
    check_token(&token)?;
    Ok(token)
}

// ------------------------------------------------------------------ the repository

pub(super) struct Repo {
    pub git: PathBuf,
    pub work: PathBuf,
    pub dir: PathBuf,
    pub shown: String,
    pub slug: Slug,
    autocrlf: String,
}

pub(super) fn open(ctx: &Ctx, project: &str) -> Result<Repo, String> {
    let wanted = project.trim();
    if wanted.eq_ignore_ascii_case(APPROVED_ALIAS) {
        return Err("This tool does not work on the approved external project.".into());
    }
    let shelf = ctx.shelf()?;
    let work = if wanted.is_empty() || wanted == "." {
        let mut repos: Vec<PathBuf> = shelf
            .projects()
            .iter()
            .filter_map(|n| shelf.resolve(n).ok())
            .filter(|w| plain(&w.join(".git"), true))
            .collect();
        match repos.len() {
            1 => repos.remove(0),
            0 => {
                return Err(
                    "There is no Git repository directly inside a workspace root; pass project.".into(),
                );
            }
            _ => return Err("Several repositories exist; pass project.".into()),
        }
    } else {
        shelf.existing(wanted)?
    };
    let dir = work.join(".git");
    let heads = dir.join("refs").join("heads");
    let ordinary = plain(&work, true)
        && plain(&dir, true)
        && plain(&dir.join("refs"), true)
        && plain(&heads, true)
        && plain(&dir.join("objects"), true)
        && plain(&dir.join("HEAD"), false)
        && !present(&dir.join("commondir"))
        && !present(&dir.join("reftable"))
        && !present(&dir.join("objects").join("info").join("alternates"));
    if !ordinary {
        return Err("Only an ordinary repository with its own plain .git folder is supported (not a linked worktree, submodule, link or alternate object store).".into());
    }
    let git = proc::find_exe("git", &ctx.app_root)
        .ok_or("git is not installed or not in PATH (install Git for Windows).")?;
    let mut repo = Repo {
        git,
        shown: shelf.rel(&work),
        work,
        dir,
        slug: Slug {
            owner: String::new(),
            name: String::new(),
        },
        autocrlf: "false".into(),
    };
    repo.refuse_risky_config()?;
    repo.slug = repo.origin()?;
    repo.autocrlf = repo.line_endings();
    Ok(repo)
}

impl Repo {
    fn slashed(&self) -> String {
        self.work.display().to_string().replace('\\', "/")
    }

    fn command(&self, isolated: bool) -> Cmd {
        let mut cmd = Cmd::new(self.git.clone(), &self.work)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_PAGER", "cat")
            .env("PAGER", "cat")
            .env("LC_ALL", "C.UTF-8");
        if isolated {
            cmd = cmd
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "NUL");
        }
        cmd.arg("--no-pager")
            .arg(format!(
                "--git-dir={}",
                self.dir.display().to_string().replace('\\', "/")
            ))
            .arg(format!("--work-tree={}", self.slashed()))
    }

    fn settings(&self, scheme: Option<&str>) -> Vec<String> {
        let mut out: Vec<String> = [
            "core.quotepath=false",
            "color.ui=false",
            "core.fsmonitor=false",
            "core.hooksPath=NUL",
            "core.untrackedCache=false",
            "submodule.recurse=false",
            "fetch.recurseSubmodules=no",
            "push.recurseSubmodules=no",
            "push.followTags=false",
            "commit.gpgsign=false",
            "tag.gpgsign=false",
            "credential.helper=",
            "status.submoduleSummary=false",
            "diff.ignoreSubmodules=all",
            "protocol.allow=never",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        out.push(format!("safe.directory={}", self.slashed()));
        out.push(format!("core.autocrlf={}", self.autocrlf));
        if let Some(scheme) = scheme {
            out.push(format!("protocol.{scheme}.allow=always"));
        }
        out
    }

    /// Run one fixed git subcommand. `extra` are `-c name=value` settings chosen by this file.
    pub(super) fn run_with(
        &self,
        args: &[&str],
        bytes: usize,
        limit: Duration,
        net: Option<&Net>,
        extra: &[String],
    ) -> Result<Done, String> {
        let mut cmd = self.command(true);
        for setting in self.settings(net.map(|n| n.scheme.as_str())) {
            cmd = cmd.arg("-c").arg(setting);
        }
        for setting in extra {
            cmd = cmd.arg("-c").arg(setting.clone());
        }
        if let Some(header) = net.and_then(|n| n.header.as_ref()) {
                cmd = cmd
                    .env("GIT_CONFIG_COUNT", "1")
                    .env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraheader")
                    .env("GIT_CONFIG_VALUE_0", header.clone());
        }
        let cmd = cmd.args(args.iter().map(|a| (*a).to_owned()));
        proc::run(&cmd, limit, bytes, Keep::Head)
    }

    pub(super) fn scrub(&self, text: &str, secrets: &[String]) -> String {
        let mut out = text
            .replace(&self.work.display().to_string(), "<project>")
            .replace(&self.slashed(), "<project>");
        for secret in secrets {
            if !secret.is_empty() {
                out = out.replace(secret.as_str(), "[credential]");
            }
        }
        head(&redact(out.trim()).0, 600, "")
    }

    pub(super) fn ok(&self, args: &[&str], done: Done, secrets: &[String]) -> Result<String, String> {
        match done.code {
            None => Err(format!("git {} timed out and was stopped.", args[0])),
            Some(0) => Ok(String::from_utf8_lossy(&done.stdout).into_owned()),
            Some(code) => Err(format!(
                "git {} failed (exit {code}): {}",
                args[0],
                self.scrub(&done.stderr, secrets)
            )),
        }
    }

    /// Local, offline git call; output that would be cut is an error.
    pub(super) fn run(&self, args: &[&str], bytes: usize) -> Result<String, String> {
        let done = self.run_with(args, bytes, LOCAL, None, &[])?;
        if done.truncated {
            return Err("git printed more than expected; stopped.".into());
        }
        self.ok(args, done, &[])
    }

    /// Local, offline git call whose long output may be cut (review text).
    pub(super) fn run_lossy(&self, args: &[&str], bytes: usize) -> Result<String, String> {
        let done = self.run_with(args, bytes, LOCAL, None, &[])?;
        self.ok(args, done, &[])
    }

    pub(super) fn run_net(&self, args: &[&str], net: &Net) -> Result<String, String> {
        let done = self.run_with(args, 256 * 1024, NETWORK, Some(net), &[])?;
        self.ok(args, done, &net.secrets)
    }

    fn refuse_risky_config(&self) -> Result<(), String> {
        let config = self.dir.join("config").display().to_string();
        let names = self.run(
            &["config", "--no-includes", "--name-only", "--list", "--file", config.as_str()],
            256 * 1024,
        )?;
        if names.lines().any(risky) {
            return Err("This repository's own Git config sets something that runs programs, reads other files, rewrites addresses or redirects credentials (include, url rewrite, filter, credential, http, hooksPath, sshCommand, pushurl and similar), so these tools will not use it.".into());
        }
        Ok(())
    }

    fn origin(&self) -> Result<Slug, String> {
        let config = self.dir.join("config").display().to_string();
        let args = ["config", "--no-includes", "--file", config.as_str(), "--get-all", "remote.origin.url"];
        let done = self.run_with(&args, 4096, LOCAL, None, &[])?;
        let text = match done.code {
            Some(0) => String::from_utf8_lossy(&done.stdout).into_owned(),
            Some(1) => return Err("The repository has no origin remote, so it has no GitHub repository.".into()),
            _ => return Err("The repository configuration could not be read.".into()),
        };
        let mut lines = text.lines().filter(|l| !l.trim().is_empty());
        let (Some(one), None) = (lines.next(), lines.next()) else {
            return Err("The origin remote must have exactly one address.".into());
        };
        parse_origin(one).ok_or_else(|| {
            "The origin remote is not a plain https://github.com/OWNER/REPO address (no credentials, ssh, other host, port or extra path), so these tools will not use it.".into()
        })
    }

    fn line_endings(&self) -> String {
        let cmd = self.command(false).args(["config", "--get", "core.autocrlf"]);
        proc::run(&cmd, LOCAL, 64, Keep::Head)
            .ok()
            .map(|d| String::from_utf8_lossy(&d.stdout).trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "true" | "input"))
            .unwrap_or_else(|| "false".into())
    }

    /// `user.name` or `user.email` as the owner's normal Git setup has it (read only).
    pub(super) fn identity(&self, key: &str) -> Result<String, String> {
        let cmd = self
            .command(false)
            .arg("-c")
            .arg(format!("safe.directory={}", self.slashed()))
            .args(["config", "--get", key]);
        let done = proc::run(&cmd, LOCAL, 4096, Keep::Head)?;
        let value = String::from_utf8_lossy(&done.stdout).trim().to_owned();
        let usable = done.code == Some(0)
            && !value.is_empty()
            && value.chars().count() <= 200
            && !value.chars().any(|c| c.is_control() || c == '<' || c == '>');
        if usable {
            Ok(value)
        } else {
            Err(format!(
                "Git has no usable {key}. Set it yourself with git config first; the bridge never writes Git config."
            ))
        }
    }

    pub(super) fn head_branch(&self) -> Result<String, String> {
        let bad = || {
            "HEAD is not on an ordinary branch (detached HEAD?); these tools never switch branches.".to_owned()
        };
        let path = self.dir.join("HEAD");
        if !fs::metadata(&path).is_ok_and(|m| m.len() <= 512) {
            return Err(bad());
        }
        let text = fs::read_to_string(&path).map_err(|_| bad())?;
        let name = text.trim().strip_prefix("ref: refs/heads/").ok_or_else(bad)?;
        branch_name(name)
    }

    pub(super) fn head_commit(&self) -> Result<String, String> {
        let out = self
            .run(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"], 256)
            .map_err(|_| "HEAD does not point at an existing commit.".to_owned())?;
        let sha = out.trim();
        if hex_id(sha) {
            Ok(sha.to_owned())
        } else {
            Err("HEAD does not point at an existing commit.".into())
        }
    }

    /// The checked-out branch must be the named one; nothing here ever switches branches.
    pub(super) fn require_branch(&self, branch: &str) -> Result<String, String> {
        let on = self.head_branch()?;
        if on != branch {
            return Err(format!(
                "HEAD is on '{on}', not '{branch}'. These tools never switch branches; check out '{branch}' yourself first."
            ));
        }
        self.head_commit()
    }

    pub(super) fn require_clean_tracked(&self) -> Result<(), String> {
        let out = self.run(
            &["status", "--porcelain=v1", "-z", "--untracked-files=no", "--ignore-submodules=all"],
            256 * 1024,
        )?;
        if out.trim_matches('\0').is_empty() {
            Ok(())
        } else {
            Err("Tracked files have uncommitted changes. Commit or stash them yourself first; nothing was changed.".into())
        }
    }

    pub(super) fn has_staged(&self) -> Result<bool, String> {
        let out = self.run(&["diff", "--cached", "--name-only", "-z", "--no-renames"], 256 * 1024)?;
        Ok(!out.trim_matches('\0').is_empty())
    }

    pub(super) fn staged_paths(&self) -> Result<Vec<String>, String> {
        let out = self.run(&["diff", "--cached", "--name-only", "-z", "--no-renames"], 1024 * 1024)?;
        let mut list: Vec<String> = out.split('\0').filter(|p| !p.is_empty()).map(str::to_owned).collect();
        list.sort();
        Ok(list)
    }

    /// `(XY, path)` for every changed or untracked, non-ignored file.
    pub(super) fn changed_files(&self) -> Result<Vec<(String, String)>, String> {
        let out = self.run(
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
                "--no-renames",
                "--ignore-submodules=all",
            ],
            4 * 1024 * 1024,
        )?;
        let mut list = Vec::new();
        for entry in out.split('\0') {
            let (Some(xy), Some(path)) = (entry.get(..2), entry.get(3..)) else {
                continue;
            };
            if !path.is_empty() {
                list.push((xy.to_owned(), path.to_owned()));
            }
        }
        Ok(list)
    }

    pub(super) fn path_file(&self, rel: &str) -> PathBuf {
        rel.split('/').fold(self.work.clone(), |p, s| p.join(s))
    }

    /// A plain file below the repository (no link on the way), at most `max` bytes.
    pub(super) fn read_file(&self, rel: &str, max: u64) -> Result<Vec<u8>, String> {
        let unreadable = || format!("{rel} could not be read.");
        let mut at = self.work.clone();
        let parts: Vec<&str> = rel.split('/').collect();
        for (i, part) in parts.iter().enumerate() {
            at.push(part);
            let meta = fs::symlink_metadata(&at).map_err(|_| unreadable())?;
            if meta.file_attributes() & REPARSE != 0 {
                return Err(format!("{rel} is or sits behind a link; refused."));
            }
            if i + 1 == parts.len() {
                if !meta.is_file() || meta.len() > max {
                    return Err(format!("{rel} is not a plain file of at most {max} bytes."));
                }
            } else if !meta.is_dir() {
                return Err(unreadable());
            }
        }
        fs::read(&at).map_err(|_| unreadable())
    }
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use crate::compat::testkit::Fixture;

    pub(crate) fn git(f: &Fixture, dir: &str, args: &[&str]) -> String {
        let exe = proc::find_exe("git", &f.ctx.app_root).expect("git for fixtures");
        let cmd = Cmd::new(exe, &f.path(dir))
            .env("GIT_CONFIG_GLOBAL", "NUL")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "user.name=Fixture", "-c", "user.email=f@example.invalid"])
            .args(args.iter().copied());
        let done = proc::run(&cmd, LOCAL, 1 << 20, Keep::Head).unwrap();
        assert_eq!(done.code, Some(0), "{args:?}: {}", done.stderr);
        String::from_utf8_lossy(&done.stdout).trim_end_matches(['\r', '\n']).to_owned()
    }

    /// `Demo` on branch main with one commit and a GitHub-looking origin that is never contacted.
    pub(crate) fn demo(f: &Fixture) {
        f.write("Demo/a.txt", b"a\n");
        git(f, "Demo", &["init", "-q", "-b", "main"]);
        git(f, "Demo", &["config", "user.name", "Fixture"]);
        git(f, "Demo", &["config", "user.email", "f@example.invalid"]);
        git(f, "Demo", &["remote", "add", "origin", "https://github.com/octo/demo.git"]);
        git(f, "Demo", &["add", "-A"]);
        git(f, "Demo", &["commit", "-q", "-m", "Base"]);
    }

    /// An empty bare repository named Remote.git next to the projects; returns its path.
    pub(crate) fn bare_remote(f: &Fixture) -> String {
        std::fs::create_dir_all(f.path("Remote.git")).unwrap();
        git(f, "Remote.git", &["init", "--bare", "-q", "-b", "main"]);
        f.path("Remote.git").to_string_lossy().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_github_https_addresses_are_accepted() {
        let want = Slug {
            owner: "octo-org".into(),
            name: "my.repo_1".into(),
        };
        for ok in [
            "https://github.com/octo-org/my.repo_1",
            "https://github.com/octo-org/my.repo_1.git",
            "https://GitHub.com/octo-org/my.repo_1/",
        ] {
            assert_eq!(parse_origin(ok).as_ref(), Some(&want), "{ok}");
        }
        for bad in [
            "http://github.com/a/b",
            "git@github.com:a/b.git",
            "ssh://git@github.com/a/b",
            "https://github.com.evil.example/a/b",
            "https://me:ghp_0123456789abcdef@github.com/a/b",
            "https://me@github.com/a/b",
            "https://github.com:443/a/b",
            "https://github.com/a/b/c",
            "https://github.com/a/b?x=1",
            "https://github.com/-a/b",
            "https://github.com/a/..",
            "https://gitlab.com/a/b",
            "file:///C:/repos/b",
            "ext::sh -c calc",
            "",
        ] {
            assert_eq!(parse_origin(bad), None, "{bad}");
        }
    }

    #[test]
    fn branch_names_and_paths_are_conservative() {
        for ok in ["main", "feature/new-ui", "v1.2"] {
            assert!(branch_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-x", "a..b", "a b", "x.lock", "HEAD", "a//b", "/a", ".hidden", "end.", "--output=x", "token", "x@{1}"] {
            assert!(branch_name(bad).is_err(), "{bad}");
        }
        assert_eq!(rel_path("src/main.rs").unwrap(), "src/main.rs");
        for bad in ["", "../a", "a/../b", ".git/config", "C:/x", "a\\b", ".env", "src/.env", "k/id_rsa", "a//b"] {
            assert!(rel_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn config_names_that_run_programs_or_redirect_requests_are_risky() {
        for bad in [
            "filter.x.clean",
            "include.path",
            "includeif.gitdir:x.path",
            "url.https://x/.insteadof",
            "credential.helper",
            "http.proxy",
            "core.hookspath",
            "core.sshcommand",
            "remote.origin.pushurl",
            "remote.origin.proxy",
            "diff.x.textconv",
            "diff.external",
            "protocol.ext.allow",
        ] {
            assert!(risky(bad), "{bad}");
        }
        for ok in ["remote.origin.url", "remote.origin.fetch", "user.name", "core.autocrlf", "branch.main.remote", "core.bare"] {
            assert!(!risky(ok), "{ok}");
        }
    }

    #[test]
    fn token_header_is_basic_and_never_in_the_scrubbed_text() {
        let net = Net::https("ghp_exampleexample123456").unwrap();
        let header = net.header.clone().unwrap();
        assert!(header.starts_with("Authorization: Basic "));
        assert!(Net::https("short").is_err() && Net::https("has space in token").is_err());
        assert!(net.secrets.iter().any(|s| s == "ghp_exampleexample123456"));
        assert!(Net::bare("file").header.is_none());
    }

    #[test]
    fn open_requires_a_plain_github_origin_and_refuses_programs_in_config() {
        use crate::compat::testkit::Fixture;
        let f = Fixture::new();
        fixture::demo(&f);
        let repo = open(&f.ctx, "Demo").unwrap();
        assert_eq!(repo.slug.full(), "octo/demo");
        assert_eq!(repo.require_branch("main").unwrap().len(), 40);
        assert!(repo.require_branch("other").unwrap_err().contains("never switch"));
        assert!(open(&f.ctx, "ApprovedProject").is_err());
        assert!(open(&f.ctx, "../Demo").is_err());

        fixture::git(&f, "Demo", &["remote", "set-url", "origin", "git@github.com:octo/demo.git"]);
        assert!(open(&f.ctx, "Demo").err().unwrap().contains("plain https://github.com"));
        fixture::git(&f, "Demo", &["remote", "set-url", "origin", "https://github.com/octo/demo.git"]);
        fixture::git(&f, "Demo", &["config", "remote.origin.pushurl", "https://evil.example/x.git"]);
        assert!(open(&f.ctx, "Demo").err().unwrap().contains("runs programs"));
        fixture::git(&f, "Demo", &["config", "--unset", "remote.origin.pushurl"]);
        fixture::git(&f, "Demo", &["config", "core.hooksPath", "hooks"]);
        assert!(open(&f.ctx, "Demo").is_err());
    }
}
