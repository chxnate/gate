//! `gh_branch`: create ONE new local branch at the current HEAD commit of an ordinary repository
//! inside the workspace. It never checks anything out, never touches tracked files or the index,
//! never uses the network, never runs hooks or user-controlled commands and never overwrites.
//!
//! Plain `.git` with a loose-ref layout: the ref is published like Git does (create-new
//! `<ref>.lock`, then rename). If `packed-refs` exists, `git update-ref` creates it instead, with
//! hooks off, a pinned `HEAD` commit and "must not exist yet" as the old value.
use super::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool, approval, caps,
    proc::{self, Cmd, Keep},
    shelf::{self, APPROVED_ALIAS},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{ErrorKind, Write},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(30);
const REPARSE: u32 = 0x400;
const OFF: &str =
    "gh_branch needs the \"Branches\" permission, which only the owner can turn on in PC Bridge 4.";

fn plain(path: &Path, dir: bool) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_dir() == dir && m.file_attributes() & REPARSE == 0)
}

fn present(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn hex_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A conservative branch name: ASCII letters, digits, `-`, `_`, `.` and `/` only.
fn branch_name(raw: &str) -> Result<String, String> {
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

struct Repo {
    git: PathBuf,
    work: PathBuf,
    dir: PathBuf,
    shown: String,
}

fn open(ctx: &Ctx, args: &Args) -> Result<Repo, String> {
    let wanted = args.str("project", ".").trim();
    if wanted.eq_ignore_ascii_case(APPROVED_ALIAS) {
        return Err("gh_branch does not work on the approved external project.".into());
    }
    let shelf = ctx.shelf()?;
    let work =
        if wanted.is_empty() || wanted == "." {
            let mut repos: Vec<PathBuf> = shelf
                .projects()
                .iter()
                .filter_map(|n| shelf.resolve(n).ok())
                .filter(|w| plain(&w.join(".git"), true))
                .collect();
            match repos.len() {
                1 => repos.remove(0),
                0 => return Err(
                    "There is no Git repository directly inside a workspace root; pass project."
                        .into(),
                ),
                _ => return Err("Several repositories exist; pass project.".into()),
            }
        } else {
            shelf.existing(wanted)?
        };
    let dir = work.join(".git");
    let refs = dir.join("refs");
    let ordinary = plain(&work, true)
        && plain(&dir, true)
        && plain(&refs, true)
        && plain(&refs.join("heads"), true)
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
    let repo = Repo {
        git,
        shown: shelf.rel(&work),
        work,
        dir,
    };
    repo.refuse_programs_in_config()?;
    Ok(repo)
}

impl Repo {
    /// Exit code and trimmed stdout of one isolated, hook-free git call.
    fn out(&self, args: &[&str]) -> Result<(Option<i32>, String), String> {
        let slashed = self.work.display().to_string().replace('\\', "/");
        let mut cmd = Cmd::new(self.git.clone(), &self.work)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_PAGER", "cat")
            .env("LC_ALL", "C.UTF-8")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "NUL")
            .arg("--no-pager")
            .arg(format!(
                "--git-dir={}",
                self.dir.display().to_string().replace('\\', "/")
            ));
        for setting in [
            "core.hooksPath=NUL",
            "core.fsmonitor=false",
            "protocol.allow=never",
            "submodule.recurse=false",
            &format!("safe.directory={slashed}"),
        ] {
            cmd = cmd.arg("-c").arg(setting);
        }
        let done = proc::run(
            &cmd.args(args.iter().copied()),
            LIMIT,
            64 * 1024,
            Keep::Head,
        )?;
        if done.code.is_none() {
            return Err("git timed out; nothing was changed.".into());
        }
        if done.truncated {
            return Err("git printed more than expected; nothing was changed.".into());
        }
        Ok((
            done.code,
            String::from_utf8_lossy(&done.stdout).trim().to_owned(),
        ))
    }

    /// The repository's own config may name other files to include or move the work tree.
    fn refuse_programs_in_config(&self) -> Result<(), String> {
        let config = self.dir.join("config").display().to_string();
        let (code, names) = self.out(&[
            "config",
            "--no-includes",
            "--name-only",
            "--list",
            "--file",
            &config,
        ])?;
        if code != Some(0) {
            return Err("The repository configuration could not be checked.".into());
        }
        let names = names.to_ascii_lowercase();
        if names.lines().any(|n| {
            n.starts_with("include.")
                || n.starts_with("includeif.")
                || n == "core.worktree"
                || n == "extensions.refstorage"
                || n == "extensions.worktreeconfig"
        }) {
            return Err("This repository's own Git config includes other files, moves its work tree or uses another ref storage, so gh_branch will not touch it.".into());
        }
        Ok(())
    }

    /// `branch <name>` or `detached commit`, read from the plain HEAD file.
    fn head_label(&self) -> Result<String, String> {
        let path = self.dir.join("HEAD");
        let unreadable = || "HEAD could not be read; nothing was changed.".to_owned();
        if !fs::metadata(&path).is_ok_and(|m| m.len() <= 512) {
            return Err(unreadable());
        }
        let text = fs::read_to_string(&path).map_err(|_| unreadable())?;
        let text = text.trim();
        if let Some(b) = text.strip_prefix("ref: refs/heads/")
            && !b.is_empty()
            && b.len() <= 200
            && b.chars().all(|c| c.is_ascii_graphic())
        {
            return Ok(format!("branch {b}"));
        }
        if hex_id(text) {
            return Ok("detached commit".into());
        }
        Err("HEAD is not an ordinary branch or commit; nothing was changed.".into())
    }

    fn head_commit(&self) -> Result<String, String> {
        let (code, text) = self.out(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])?;
        if code == Some(0) && hex_id(&text) {
            Ok(text)
        } else {
            Err(
                "HEAD does not point at an existing commit (no commits yet?); nothing was changed."
                    .into(),
            )
        }
    }

    fn exists(&self, name: &str) -> Result<bool, String> {
        let full = format!("refs/heads/{name}");
        match self.out(&["rev-parse", "--verify", "--quiet", &full])?.0 {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err("The branch name could not be checked; nothing was changed.".into()),
        }
    }

    fn create(&self, name: &str, sha: &str) -> Result<&'static str, String> {
        if present(&self.dir.join("packed-refs")) {
            self.create_with_git(name, sha)
                .map(|()| "git update-ref (packed-refs present)")
        } else {
            self.create_direct(name, sha)
                .map(|()| "create_new ref file")
        }
    }

    fn create_with_git(&self, name: &str, sha: &str) -> Result<(), String> {
        let full = format!("refs/heads/{name}");
        let zero = "0".repeat(sha.len());
        let (code, _) = self.out(&["update-ref", "--no-deref", &full, sha, &zero])?;
        if code == Some(0) {
            Ok(())
        } else {
            Err("git could not create the branch (name taken or in conflict with another branch); nothing was changed.".into())
        }
    }

    fn create_direct(&self, name: &str, sha: &str) -> Result<(), String> {
        fn undo(made: &[PathBuf]) {
            for d in made.iter().rev() {
                let _ = fs::remove_dir(d);
            }
        }
        let fail = |why: &str| format!("Could not create the branch ({why}); nothing was changed.");
        let parts: Vec<&str> = name.split('/').collect();
        let (last, folders) = parts.split_last().ok_or_else(|| fail("empty name"))?;
        let mut at = self.dir.join("refs").join("heads");
        let mut made: Vec<PathBuf> = Vec::new();
        for part in folders {
            at.push(part);
            match fs::symlink_metadata(&at) {
                Ok(m) if m.is_dir() && m.file_attributes() & REPARSE == 0 => {}
                Ok(_) => {
                    undo(&made);
                    return Err(fail("an existing branch or link is in the way"));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    if fs::create_dir(&at).is_err() {
                        undo(&made);
                        return Err(fail("folder could not be made"));
                    }
                    made.push(at.clone());
                }
                Err(_) => {
                    undo(&made);
                    return Err(fail("folder could not be checked"));
                }
            }
        }
        let target = at.join(last);
        let lock = at.join(format!("{last}.lock"));
        if present(&target) {
            undo(&made);
            return Err(fail("that branch already exists"));
        }
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
        {
            Ok(f) => f,
            Err(_) => {
                undo(&made);
                return Err(fail("the branch is locked by another Git process"));
            }
        };
        let wrote = file
            .write_all(format!("{sha}\n").as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        // MoveFileW without REPLACE_EXISTING refuses a ref created while the lock was held.
        use std::os::windows::ffi::OsStrExt;
        let wide = |p: &Path| p.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
        let done = wrote.is_ok() && unsafe {
            windows_sys::Win32::Storage::FileSystem::MoveFileW(wide(&lock).as_ptr(), wide(&target).as_ptr()) != 0
        };
        if !done {
            let _ = fs::remove_file(&lock);
            undo(&made);
            return Err(fail("the ref file could not be written"));
        }
        Ok(())
    }
}

fn enabled(ctx: &Ctx) -> Result<(), String> {
    if caps::enabled(&ctx.app_root, Group::Branches) {
        Ok(())
    } else {
        Err(OFF.into())
    }
}

fn gh_branch(ctx: &Ctx, args: &Args) -> Outcome {
    let name = branch_name(args.str("name", ""))?;
    enabled(ctx)?;
    let repo = open(ctx, args)?;
    let head = repo.head_label()?;
    let sha = repo.head_commit()?;
    if repo.exists(&name)? {
        return Err("A branch with that name already exists; nothing was changed.".into());
    }
    approval::ask(
        "Create one new local Git branch at HEAD. Nothing is checked out, no files change, no network.",
        &format!(
            "Repository: {}\nNew branch: {name}\nPoints at checked HEAD commit: {sha}\nCurrent HEAD: {head}",
            repo.shown
        ),
    )?;
    // The answer can take a while: permission, repository and HEAD are checked again.
    enabled(ctx)?;
    let again = open(ctx, args)?;
    if again.work != repo.work || again.head_label()? != head || again.head_commit()? != sha {
        return Err(
            "The repository or its HEAD changed while waiting for approval; nothing was changed."
                .into(),
        );
    }
    if again.exists(&name)? {
        return Err("A branch with that name already exists; nothing was changed.".into());
    }
    let method = again.create(&name, &sha)?;
    let full = format!("refs/heads/{name}^{{commit}}");
    let (code, found) = again.out(&["rev-parse", "--verify", "--quiet", &full])?;
    if code != Some(0) || found != sha {
        return Err(
            "The branch was written but could not be verified; check it with git_log.".into(),
        );
    }
    Ok(Output::Json(json!({
        "created": true,
        "project": again.shown,
        "branch": name,
        "commit": sha,
        "head_was": head,
        "method": method,
        "checked_out": false
    })))
}

fn schema() -> Value {
    json!({
        "name": {"type":"string","maxLength":100,
            "description":"New branch name: letters, digits, '-', '_', '.' and '/'. Must not exist."},
        "project": {"type":"string","maxLength":1000,"default":".",
            "description":"Ordinary Git repository folder inside a workspace root. May be omitted when exactly one exists."}
    })
}

pub(super) const TOOLS: &[Tool] = &[Tool {
    name: "gh_branch",
    description: "Create one new local Git branch pointing at the current HEAD commit of an ordinary repository in the workspace. Never checks it out, changes files or the index, uses the network, runs hooks or overwrites a branch. The owner approves each call on the PC.",
    effect: Effect::Write,
    group: Some(Group::Branches),
    open_world: false,
    schema,
    required: &["name"],
    run: gh_branch,
}];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::testkit::Fixture;

    fn git(f: &Fixture, args: &[&str]) -> String {
        let exe = proc::find_exe("git", &f.ctx.app_root).expect("git for fixtures");
        let cmd = Cmd::new(exe, &f.path("Demo"))
            .env("GIT_CONFIG_GLOBAL", "NUL")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=f@example.invalid",
            ])
            .args(args.iter().copied());
        let done = proc::run(&cmd, LIMIT, 65536, Keep::Head).unwrap();
        assert_eq!(done.code, Some(0), "{args:?}: {}", done.stderr);
        String::from_utf8_lossy(&done.stdout).trim().to_owned()
    }

    fn repo(f: &Fixture) {
        f.write("Demo/a.txt", b"a\n");
        git(f, &["init", "-q", "-b", "main"]);
        git(f, &["add", "-A"]);
        git(f, &["commit", "-q", "-m", "Base"]);
    }

    fn allow(f: &Fixture, yes: bool) {
        caps::set(&f.ctx.app_root, Group::Branches, true).unwrap();
        approval::test_answer(yes);
    }

    #[test]
    fn needs_permission_and_the_owners_yes() {
        let f = Fixture::new();
        repo(&f);
        let err = f.call("gh_branch", json!({"name":"x"})).err().unwrap();
        assert!(err.contains("turned off"), "{err}");
        allow(&f, false);
        let err = f.call("gh_branch", json!({"name":"x"})).err().unwrap();
        assert!(err.contains("did not approve"), "{err}");
        assert!(!f.path("Demo/.git/refs/heads/x").exists());
    }

    #[test]
    fn creates_a_ref_at_head_and_touches_nothing_else() {
        let f = Fixture::new();
        repo(&f);
        allow(&f, true);
        let head = git(&f, &["rev-parse", "HEAD"]);
        f.write("Demo/a.txt", b"edited\n");
        let head_file = fs::read(f.path("Demo/.git/HEAD")).unwrap();
        let index = fs::read(f.path("Demo/.git/index")).unwrap();
        let out = f.json(
            "gh_branch",
            json!({"name":"feature/new-ui","project":"Demo"}),
        );
        assert_eq!(out["created"], true);
        assert!(out["method"].as_str().unwrap().starts_with("create_new"));
        assert_eq!(
            fs::read_to_string(f.path("Demo/.git/refs/heads/feature/new-ui")).unwrap(),
            format!("{head}\n")
        );
        assert_eq!(git(&f, &["rev-parse", "refs/heads/feature/new-ui"]), head);
        assert!(!f.path("Demo/.git/refs/heads/feature/new-ui.lock").exists());
        assert_eq!(fs::read(f.path("Demo/.git/HEAD")).unwrap(), head_file);
        assert_eq!(fs::read(f.path("Demo/.git/index")).unwrap(), index);
        assert_eq!(fs::read(f.path("Demo/a.txt")).unwrap(), b"edited\n");
        assert!(
            f.call("gh_branch", json!({"name":"feature/new-ui"}))
                .is_err()
        );
    }

    #[test]
    fn packed_refs_go_through_git_and_names_are_never_overwritten() {
        let f = Fixture::new();
        repo(&f);
        git(&f, &["pack-refs", "--all"]);
        allow(&f, true);
        let out = f.json("gh_branch", json!({"name":"packed-new"}));
        assert!(
            out["method"]
                .as_str()
                .unwrap()
                .starts_with("git update-ref")
        );
        assert_eq!(
            git(&f, &["rev-parse", "packed-new"]),
            git(&f, &["rev-parse", "HEAD"])
        );
        let err = f.call("gh_branch", json!({"name":"main"})).err().unwrap();
        assert!(err.contains("already exists"), "{err}");
    }

    #[test]
    fn bad_names_and_unsupported_repositories_are_refused() {
        let f = Fixture::new();
        repo(&f);
        allow(&f, true);
        for bad in [
            "",
            "-x",
            "a..b",
            "a b",
            "x.lock",
            "HEAD",
            "a//b",
            "/a",
            ".hidden",
            "a/.b",
            "x@{1}",
            "con",
            "a/",
            "end.",
            "--output=x",
            "token",
        ] {
            assert!(f.call("gh_branch", json!({"name":bad})).is_err(), "{bad}");
        }
        assert!(
            f.call("gh_branch", json!({"name":"ok","project":"../Demo"}))
                .is_err()
        );
        assert!(
            f.call(
                "gh_branch",
                json!({"name":"ok","project":"ApprovedProject"})
            )
            .is_err()
        );
        git(&f, &["worktree", "add", "-q", "-b", "feat", "../Demo-v2"]);
        let err = f
            .call("gh_branch", json!({"name":"ok","project":"Demo-v2"}))
            .err()
            .unwrap();
        assert!(err.contains("ordinary"), "{err}");
        git(&f, &["config", "include.path", "other"]);
        let err = f
            .call("gh_branch", json!({"name":"ok","project":"Demo"}))
            .err()
            .unwrap();
        assert!(err.contains("includes other files"), "{err}");
    }

    #[test]
    fn a_repository_without_commits_is_refused() {
        let f = Fixture::new();
        f.write("Demo/a.txt", b"a\n");
        git(&f, &["init", "-q", "-b", "main"]);
        allow(&f, true);
        let err = f.call("gh_branch", json!({"name":"first"})).err().unwrap();
        assert!(err.contains("HEAD"), "{err}");
        assert!(!f.path("Demo/.git/refs/heads/first").exists());
    }
}
