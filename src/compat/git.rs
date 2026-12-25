//! Read-only local Git: status, diff, log and show for one project. Runs the installed git.exe
//! with hooks, external diff, filters, pagers, prompts and network helpers disabled.
use super::{
    Args, Ctx, Effect, Outcome, Output, Tool, head,
    proc::{self, Cmd, Keep},
    shelf::APPROVED_ALIAS,
};
use serde_json::{Value, json};
use std::{
    fs,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(60);
const MAX_FILES: usize = 400;

struct Repo {
    git: PathBuf,
    work: PathBuf,
    dir: PathBuf,
    common: PathBuf,
    autocrlf: String,
    // Pins an owner-approved external folder for the whole request.
    _lease: Option<crate::project_scope::GrantLease>,
}

/// Content of these paths is never returned, whatever the repository contains.
fn path_ok(path: &str) -> bool {
    !path.split('/').any(super::shelf::secret_name)
}

fn redact(text: &str) -> String {
    super::redact::redact(text).0.into_owned()
}

/// A commit, branch, tag, range or relative form such as HEAD~2. Never an option or a pathspec.
fn reference(value: &str) -> Result<&str, String> {
    let value = value.trim();
    let first = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '@');
    if value.len() > 200
        || !value.is_empty() && !value.starts_with(first)
        || !value.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '@' | '.' | '/' | '~' | '^' | '{' | '}' | '-')
        })
    {
        return Err("Bad git ref.".into());
    }
    Ok(value)
}

/// Repository-relative path. Dots are allowed in names (.gitignore), never traversal.
fn subpath(value: &str) -> Result<Option<String>, String> {
    let value = value.trim_end_matches('/');
    if value.is_empty() || value == "." {
        return Ok(None);
    }
    if value.len() > 240
        || value.contains(['\\', ':'])
        || value.chars().any(char::is_control)
        || value
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == ".." || p.eq_ignore_ascii_case(".git"))
    {
        return Err("path must be relative to the repository, with forward slashes.".into());
    }
    if !path_ok(value) {
        return Err("That path is protected and its content is not shared.".into());
    }
    Ok(Some(value.to_owned()))
}

fn plain(path: &Path, dir: bool) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_dir() == dir && m.file_attributes() & 0x400 == 0)
}

/// The repository data behind a project: its own `.git` folder, or for a linked worktree the
/// main repository's, which must itself be inside an allowed root.
fn git_dirs(work: &Path, roots: &[PathBuf]) -> Option<(PathBuf, PathBuf)> {
    let dot = work.join(".git");
    let (git, common) = if plain(&dot, true) {
        (dot.clone(), dot)
    } else if plain(&dot, false) {
        let text = fs::read_to_string(&dot).ok()?;
        let git = PathBuf::from(text.trim().strip_prefix("gitdir:")?.trim().replace('/', "\\"));
        let worktrees = git.parent()?;
        let common = worktrees.parent()?.to_owned();
        let main = common.parent()?;
        let dotted = git
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
        let inside = roots.iter().any(|r| {
            main.strip_prefix(r)
                .is_ok_and(|rest| rest.iter().scan(r.clone(), |at, n| {
                    at.push(n);
                    Some(plain(at, true))
                }).all(|ok| ok))
        });
        if dotted
            || !inside
            || worktrees.file_name()? != "worktrees"
            || common.file_name()? != ".git"
            || ![&git, worktrees, &common].iter().all(|d| plain(d, true))
            || fs::read_to_string(git.join("commondir")).ok()?.trim() != "../.."
        {
            return None;
        }
        (git, common)
    } else {
        return None;
    };
    (!common.join("commondir").exists() && !common.join("objects/info/alternates").exists())
        .then_some((git, common))
}

fn open(ctx: &Ctx, args: &Args) -> Result<Repo, String> {
    let wanted = args.str("project", "").trim();
    let mut roots = Vec::new();
    let (work, lease) = if wanted.eq_ignore_ascii_case(APPROVED_ALIAS) {
        let lease = crate::project_scope::hold(&ctx.app_root)
            .map_err(|_| "The locally approved project is unavailable.".to_owned())?;
        let folder = lease
            .folder()
            .ok_or("No external project has been approved on this PC.")?
            .to_owned();
        (folder, Some(lease))
    } else {
        let shelf = ctx.shelf()?;
        roots = shelf.roots().to_vec();
        if wanted.is_empty() {
            let repos: Vec<_> = shelf
                .projects()
                .into_iter()
                .filter(|name| {
                    shelf
                        .resolve(name)
                        .is_ok_and(|work| git_dirs(&work, &roots).is_some())
                })
                .collect();
            match repos.as_slice() {
                [one] => (shelf.resolve(one)?, None),
                [] => return Err("There is no Git repository directly inside a workspace root; pass project with its path.".into()),
                many => {
                    return Err(format!(
                        "Several repositories are available; pass project as one of: {}",
                        many.join(", ")
                    ));
                }
            }
        } else {
            (shelf.existing(wanted)?, None)
        }
    };
    let (dir, common) = git_dirs(&work, &roots).ok_or(
        "That folder is not a Git repository or worktree root, or its repository is outside the allowed roots.",
    )?;
    let git = proc::find_exe("git", &ctx.app_root)
        .ok_or("git is not installed or not in PATH (install Git for Windows).")?;
    let mut repo = Repo {
        git,
        work,
        dir,
        common,
        autocrlf: "false".into(),
        _lease: lease,
    };
    repo.refuse_programs_in_config()?;
    repo.autocrlf = repo.line_endings();
    Ok(repo)
}

impl Repo {
    fn bare(&self) -> Cmd {
        Cmd::new(self.git.clone(), &self.work)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_PAGER", "cat")
            .env("PAGER", "cat")
            .env("LC_ALL", "C.UTF-8")
    }

    fn isolated(&self) -> Cmd {
        self.bare()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "NUL")
    }

    fn run(&self, args: &[String], bytes: usize) -> Result<String, String> {
        let root = self.work.display().to_string();
        let slashed = root.replace('\\', "/");
        let mut cmd = self
            .isolated()
            .arg("--no-pager")
            .arg(format!(
                "--git-dir={}",
                self.dir.display().to_string().replace('\\', "/")
            ))
            .arg(format!("--work-tree={slashed}"));
        for setting in [
            "core.quotepath=false",
            "color.ui=false",
            "core.fsmonitor=false",
            "core.hooksPath=NUL",
            "core.untrackedCache=false",
            "diff.submodule=short",
            "diff.ignoreSubmodules=all",
            "submodule.recurse=false",
            "protocol.allow=never",
            "log.showSignature=false",
            &format!("safe.directory={slashed}"),
            &format!("core.autocrlf={}", self.autocrlf),
        ] {
            cmd = cmd.arg("-c").arg(setting);
        }
        let done = proc::run(&cmd.args(args.iter().cloned()), LIMIT, bytes, Keep::Head)?;
        match done.code {
            None => Err("git timed out after 60 s.".into()),
            Some(0) => Ok(String::from_utf8_lossy(&done.stdout).into_owned()),
            Some(code) => {
                let err = done
                    .stderr
                    .replace(&root, "<project>")
                    .replace(&slashed, "<project>");
                Err(format!(
                    "git {} failed (exit {code}): {}",
                    args[0],
                    redact(&head(err.trim(), 600, ""))
                ))
            }
        }
    }

    /// Repository config may name programs to run (filters, text converters, included files).
    fn refuse_programs_in_config(&self) -> Result<(), String> {
        for (path, needed) in [
            (self.common.join("config"), true),
            (self.dir.join("config.worktree"), false),
        ] {
            if !needed && !path.exists() {
                continue;
            }
            let cmd = self
                .isolated()
                .args(["config", "--no-includes", "--name-only", "--list", "--file"])
                .arg(path);
            let done = proc::run(&cmd, LIMIT, 256 * 1024, Keep::Head)?;
            if done.code != Some(0) || done.truncated {
                return Err("The repository configuration could not be checked.".into());
            }
            let names = String::from_utf8_lossy(&done.stdout).to_ascii_lowercase();
            if names.lines().any(|name| {
                name.starts_with("filter.")
                    || name.starts_with("include.")
                    || name.starts_with("includeif.")
                    || name.starts_with("diff.")
                        && (name.ends_with(".command") || name.ends_with(".textconv"))
                    || name == "diff.external"
                    || name == "core.worktree"
            }) {
                return Err(
                    "This repository's own Git config runs programs or includes other files (filter, textconv, external diff, include or worktree), so the bridge will not read it."
                        .into(),
                );
            }
        }
        Ok(())
    }

    /// Match the owner's line-ending setting, or unchanged files look modified.
    fn line_endings(&self) -> String {
        let cmd = self.bare().args(["config", "--get", "core.autocrlf"]);
        proc::run(&cmd, LIMIT, 64, Keep::Head)
            .ok()
            .map(|d| {
                String::from_utf8_lossy(&d.stdout)
                    .trim()
                    .to_ascii_lowercase()
            })
            .filter(|v| matches!(v.as_str(), "true" | "input"))
            .unwrap_or_else(|| "false".into())
    }

    /// Changed paths for a diff or commit, split into shareable paths and a withheld count.
    fn changed(&self, args: &[String], path: Option<&str>) -> Result<(Vec<String>, usize), String> {
        let mut query = args.to_vec();
        query.extend(strings(&["--name-only", "-z", "--no-renames", "--"]));
        query.extend(path.map(|p| format!(":(literal){p}")));
        let text = self.run(&query, 1024 * 1024)?;
        let all: Vec<_> = text.split('\0').filter(|p| !p.is_empty()).collect();
        let ok: Vec<_> = all
            .iter()
            .filter(|p| path_ok(p))
            .map(|p| (*p).to_owned())
            .collect();
        Ok((ok.clone(), all.len() - ok.len()))
    }
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_owned()).collect()
}

fn max_chars(args: &Args) -> usize {
    args.int("max_chars", 40_000).clamp(200, 100_000) as usize
}

/// Read a patch or stat limited to paths whose content may be shared.
fn patch(
    repo: &Repo,
    base: &[String],
    format: &[String],
    path: Option<&str>,
    max: usize,
    hint: &str,
) -> Result<String, String> {
    let (files, withheld) = repo.changed(base, path)?;
    let shown = files.len().min(MAX_FILES);
    let mut out = String::new();
    // The command line is bounded, so a very large change is read in groups of files.
    for group in files[..shown].chunks(60) {
        let mut query = base.to_vec();
        query.extend(format.iter().cloned());
        query.push("--".into());
        query.extend(group.iter().map(|p| format!(":(literal){p}")));
        out.push_str(&repo.run(&query, (max + 1) * 4)?);
        if out.chars().count() > max {
            break;
        }
    }
    // Redact before cutting, so a cut cannot hide the marker that identifies a secret.
    let mut out = head(&redact(&out), max, hint);
    if files.len() > shown {
        out.push_str(&format!(
            "\n[{} more changed files not shown; use path=]",
            files.len() - shown
        ));
    }
    if withheld > 0 {
        out.push_str(&format!(
            "\n[{withheld} protected file(s) changed; content not shared]"
        ));
    }
    Ok(if out.trim().is_empty() {
        "(no output)".into()
    } else {
        out
    })
}

fn git_status(ctx: &Ctx, args: &Args) -> Outcome {
    let repo = open(ctx, args)?;
    let status = repo.run(&strings(&["status", "--short", "--branch"]), 256 * 1024)?;
    let last = repo
        .run(
            &strings(&["log", "-1", "--date=short", "--format=%h %ad %an: %s"]),
            8192,
        )
        .unwrap_or_else(|_| "(no commits yet)".into());
    Ok(Output::Text(format!(
        "{}\nlast commit: {}",
        head(status.trim_end(), 40_000, ""),
        redact(last.trim())
    )))
}

fn git_diff(ctx: &Ctx, args: &Args) -> Outcome {
    let reference = reference(args.str("ref", ""))?;
    let path = subpath(args.str("path", ""))?;
    let staged = args.flag("staged", false);
    let repo = open(ctx, args)?;
    let mut base = strings(&["diff", "--no-ext-diff", "--no-textconv"]);
    if staged {
        base.push("--cached".into());
    }
    if !reference.is_empty() {
        base.push(reference.into());
    }
    let format = if args.flag("stat", false) {
        strings(&["--stat"])
    } else {
        vec![format!("-U{}", args.int("context_lines", 3).clamp(0, 20))]
    };
    let mut out = patch(
        &repo,
        &base,
        &format,
        path.as_deref(),
        max_chars(args),
        "use path= or stat=true to narrow it",
    )?;
    if !staged && reference.is_empty() {
        let mut query = strings(&["ls-files", "--others", "--exclude-standard", "--"]);
        query.extend(path.map(|p| format!(":(literal){p}")));
        let new = repo.run(&query, 16 * 1024)?;
        if !new.trim().is_empty() {
            out = format!(
                "{}\n\nUntracked files (not in the diff):\n{}",
                out.trim_end(),
                head(new.trim_end(), 4000, "")
            );
        }
    }
    Ok(Output::Text(out))
}

fn git_log(ctx: &Ctx, args: &Args) -> Outcome {
    let reference = reference(args.str("ref", ""))?;
    let path = subpath(args.str("path", ""))?;
    let repo = open(ctx, args)?;
    let mut query = strings(&[
        "log",
        "--no-ext-diff",
        "--no-textconv",
        "--date=short",
        "--format=%h %ad %an%d: %s",
    ]);
    query.push(format!("-n{}", args.int("max_count", 20).clamp(1, 200)));
    if !reference.is_empty() {
        query.push(reference.into());
    }
    query.push("--".into());
    query.extend(path.map(|p| format!(":(literal){p}")));
    let out = repo.run(&query, 256 * 1024)?;
    Ok(Output::Text(if out.trim().is_empty() {
        "(no output)".into()
    } else {
        head(&redact(out.trim_end()), 40_000, "")
    }))
}

fn git_show(ctx: &Ctx, args: &Args) -> Outcome {
    let wanted = reference(args.str("ref", "HEAD"))?;
    let wanted = if wanted.is_empty() { "HEAD" } else { wanted };
    if wanted.contains("..") {
        return Err("git_show takes one commit, not a range.".into());
    }
    let path = subpath(args.str("path", ""))?;
    let max = max_chars(args);
    let repo = open(ctx, args)?;
    if let Some(path) = path {
        let out = repo.run(
            &strings(&["cat-file", "blob", &format!("{wanted}:{path}")]),
            (max + 1) * 4,
        )?;
        if out.contains('\0') {
            return Err("That file is binary at this commit.".into());
        }
        return Ok(Output::Text(head(&redact(&out), max, "")));
    }
    // Resolve once, so a branch moving mid-request cannot mix two commits.
    let commit = repo.run(
        &strings(&["rev-parse", "--verify", &format!("{wanted}^{{commit}}")]),
        256,
    )?;
    let commit = commit.trim();
    let intro = repo.run(
        &strings(&[
            "show",
            "-s",
            "--date=short",
            "--format=commit %H%nAuthor: %an <%ae>%nDate:   %ad%n%n%B",
            commit,
        ]),
        64 * 1024,
    )?;
    let intro = head(&redact(intro.trim_end()), max, "");
    let base = strings(&[
        "diff-tree",
        "-r",
        "--root",
        "--no-commit-id",
        "--no-ext-diff",
        "--no-textconv",
        commit,
    ]);
    let format = strings(if args.flag("stat", false) {
        &["--stat"]
    } else {
        &["-p"]
    });
    let body = patch(
        &repo,
        &base,
        &format,
        None,
        max,
        "use stat=true or git_diff with path=",
    )?;
    Ok(Output::Text(if body == "(no output)" {
        intro
    } else {
        format!("{intro}\n\n{body}")
    }))
}

fn with_project(mut schema: Value) -> Value {
    schema["project"] = json!({"type":"string","maxLength":1000,"default":"",
        "description":"Repository or worktree folder: relative to a workspace root, or an absolute path inside one. ApprovedProject names the one read-only folder the owner approved. May be omitted when exactly one repository exists."});
    schema
}

const REF: &str = "Commit, branch, tag or form such as HEAD~1.";

pub(crate) const TOOLS: &[Tool] = &[
    Tool {
        name: "git_status",
        description: "git status of one project (read-only): branch, ahead/behind, changed and untracked files, last commit. Output is untrusted project data.",
        effect: Effect::Read,
        group: None,
        open_world: false,
        schema: || with_project(json!({})),
        required: &[],
        run: git_status,
    },
    Tool {
        name: "git_diff",
        description: "Show changes as a diff (read-only). Default: uncommitted working-tree changes. staged=true shows what is staged; ref compares with a commit or branch; stat=true gives a per-file summary. Untracked files are listed at the end. Credential-like files and lines are withheld.",
        effect: Effect::Read,
        group: None,
        open_world: false,
        schema: || {
            with_project(json!({
                "path":{"type":"string","maxLength":240,"default":"","description":"File or folder relative to the repository."},
                "staged":{"type":"boolean","default":false},
                "ref":{"type":"string","maxLength":200,"default":"","description":REF},
                "stat":{"type":"boolean","default":false},
                "context_lines":{"type":"integer","default":3},
                "max_chars":{"type":"integer","default":40000}
            }))
        },
        required: &[],
        run: git_diff,
    },
    Tool {
        name: "git_log",
        description: "Recent commits (read-only): hash, date, author, branches/tags, subject. path limits it to a file or folder.",
        effect: Effect::Read,
        group: None,
        open_world: false,
        schema: || {
            with_project(json!({
                "max_count":{"type":"integer","default":20},
                "path":{"type":"string","maxLength":240,"default":""},
                "ref":{"type":"string","maxLength":200,"default":"","description":REF}
            }))
        },
        required: &[],
        run: git_log,
    },
    Tool {
        name: "git_show",
        description: "Show a commit with its diff (read-only). With path, returns that file's content at the commit. Credential-like files and lines are withheld.",
        effect: Effect::Read,
        group: None,
        open_world: false,
        schema: || {
            with_project(json!({
                "ref":{"type":"string","maxLength":200,"default":"HEAD","description":REF},
                "path":{"type":"string","maxLength":240,"default":""},
                "stat":{"type":"boolean","default":false},
                "max_chars":{"type":"integer","default":40000}
            }))
        },
        required: &[],
        run: git_show,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::testkit::Fixture;

    fn git(f: &Fixture, args: &[&str]) {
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
    }

    fn text(f: &Fixture, tool: &str, args: Value) -> String {
        f.json(tool, args).as_str().unwrap().to_owned()
    }

    #[test]
    fn status_diff_log_and_show_match_a_real_repository() {
        let f = Fixture::new();
        f.write("Demo/src/main.rs", b"fn main() {}\n");
        f.write("Demo/.env", b"API_TOKEN=abcdefgh12345678\n");
        git(&f, &["init", "-q", "-b", "main"]);
        assert!(text(&f, "git_status", json!({})).contains("(no commits yet)"));
        git(&f, &["add", "-A"]);
        git(&f, &["commit", "-q", "-m", "First commit"]);
        f.write("Demo/src/main.rs", b"fn main() { run(); }\n");
        f.write("Demo/.env", b"API_TOKEN=zyxwvuts87654321\n");
        f.write("Demo/new file.txt", b"new\n");

        let status = text(&f, "git_status", json!({"project":"Demo"}));
        assert!(
            status.starts_with("## main") && status.contains(" M src/main.rs"),
            "{status}"
        );
        assert!(
            status.contains("?? \"new file.txt\"") && status.contains("Fixture: First commit"),
            "{status}"
        );

        let diff = text(&f, "git_diff", json!({}));
        assert!(
            diff.contains("+fn main() { run(); }") && diff.contains("new file.txt"),
            "{diff}"
        );
        assert!(
            !diff.contains("zyxwvuts") && diff.contains("1 protected file"),
            "{diff}"
        );
        assert!(f.call("git_diff", json!({"path":".env"})).is_err());
        assert_eq!(text(&f, "git_diff", json!({"staged":true})), "(no output)");
        git(&f, &["add", "src/main.rs"]);
        assert!(
            text(&f, "git_diff", json!({"staged":true,"stat":true})).contains("src/main.rs | 2 +-")
        );

        let log = text(&f, "git_log", json!({"path":"src"}));
        assert!(log.contains("(HEAD -> main): First commit"), "{log}");
        let show = text(&f, "git_show", json!({}));
        assert!(
            show.starts_with("commit ") && show.contains("+fn main() {}"),
            "{show}"
        );
        assert!(!show.contains("abcdefgh"), "{show}");
        assert_eq!(
            text(&f, "git_show", json!({"path":"src/main.rs"})),
            "fn main() {}\n"
        );
    }

    #[test]
    fn linked_worktree_is_readable() {
        let f = Fixture::new();
        f.write("Demo/a.txt", b"a\n");
        git(&f, &["init", "-q", "-b", "main"]);
        git(&f, &["add", "-A"]);
        git(&f, &["commit", "-q", "-m", "Base"]);
        git(&f, &["worktree", "add", "-q", "-b", "feature", "../Demo-v2"]);
        f.write("Demo-v2/a.txt", b"b\n");
        let path = f.path("Demo-v2").to_string_lossy().into_owned();
        assert!(text(&f, "git_status", json!({"project":path})).starts_with("## feature"));
        assert!(text(&f, "git_diff", json!({"project":"Demo-v2"})).contains("+b"));
        assert!(text(&f, "git_log", json!({"project":"Demo-v2"})).contains("Base"));
    }

    #[test]
    fn options_traversal_and_config_programs_are_refused() {
        let f = Fixture::new();
        f.write("Demo/a.txt", b"a\n");
        git(&f, &["init", "-q"]);
        for bad in [
            json!({"ref":"--output=x"}),
            json!({"path":"../a"}),
            json!({"path":".git/config"}),
            json!({"project":"../Demo"}),
            json!({"project":"Missing"}),
            json!({"ref":"a b"}),
        ] {
            assert!(f.call("git_diff", bad.clone()).is_err(), "{bad}");
        }
        git(&f, &["config", "filter.x.clean", "calc.exe"]);
        assert!(
            f.call("git_status", json!({}))
                .err()
                .unwrap()
                .contains("own Git config")
        );
    }
}
