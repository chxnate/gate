//! `gh_commit`: one local commit of exactly the files the owner's client reviewed.
//!
//! phase=prepare shows the changed files, their diff and a review digest; nothing changes.
//! phase=commit needs that digest, asks the owner on the PC, rebuilds the plan, stages only the
//! reviewed paths, checks the staged set equals the plan, and commits with hooks and signing
//! off. It never pushes, never switches branch, and never writes Git config.
use super::{
    approve, cut, digest, fit, gate,
    repo::{self, Repo},
    short, text_ok,
};
use crate::compat::{Args, Ctx, Group, Outcome, Output, head, redact::redact, shelf};
use serde_json::{Value, json};

const MAX_FILES: usize = 100;
const MAX_FILE: u64 = 2 * 1024 * 1024;

struct Entry {
    path: String,
    kind: &'static str,
    hash: String,
    size: u64,
}

struct Plan {
    head: String,
    message: String,
    files: Vec<Entry>,
    digest: String,
}

fn parse_paths(args: &Args) -> Result<Option<Vec<String>>, String> {
    match args.raw("paths") {
        None => Ok(None),
        Some(Value::Array(items)) => {
            if items.is_empty() || items.len() > MAX_FILES {
                return Err(format!("paths must name 1 to {MAX_FILES} files."));
            }
            let mut out = Vec::new();
            for item in items {
                let text = item.as_str().ok_or("paths must be a list of text.")?;
                out.push(repo::rel_path(text)?);
            }
            out.sort();
            out.dedup();
            Ok(Some(out))
        }
        Some(_) => Err("paths must be a list of text.".into()),
    }
}

fn entry(repo: &Repo, xy: &str, path: &str) -> Result<Entry, String> {
    let kind = match xy {
        "??" => "added",
        " M" => "modified",
        " D" => "deleted",
        other => {
            return Err(format!(
                "{path}: unsupported change state '{other}' (renames, conflicts, type changes and already staged changes are refused)."
            ));
        }
    };
    if path
        .split('/')
        .any(|p| shelf::secret_name(p) || p.eq_ignore_ascii_case(".git"))
    {
        return Err(format!("{path} is a protected path and is never committed by this tool."));
    }
    if kind == "deleted" {
        return Ok(Entry {
            path: path.to_owned(),
            kind,
            hash: "deleted".into(),
            size: 0,
        });
    }
    let bytes = repo.read_file(path, MAX_FILE)?;
    if let Ok(text) = std::str::from_utf8(&bytes)
        && redact(text).1
    {
        return Err(format!("{path} looks like it contains a credential; it is never committed by this tool."));
    }
    Ok(Entry {
        path: path.to_owned(),
        kind,
        hash: digest::hex(&bytes),
        size: bytes.len() as u64,
    })
}

fn build_plan(
    repo: &Repo,
    branch: &str,
    message: &str,
    paths: Option<&[String]>,
) -> Result<Plan, String> {
    let head_sha = repo.require_branch(branch)?;
    if repo.has_staged()? {
        return Err("Something is already staged in this repository. Unstage it yourself first, so the reviewed set is exactly what gets committed.".into());
    }
    let changed = repo.changed_files()?;
    let mut picked: Vec<(String, String)> = match paths {
        None => changed,
        Some(want) => {
            for path in want {
                if !changed.iter().any(|(_, c)| c == path) {
                    return Err(format!("{path} is not a changed file."));
                }
            }
            changed
                .into_iter()
                .filter(|(_, c)| want.contains(c))
                .collect()
        }
    };
    if picked.is_empty() {
        return Err("There is nothing to commit.".into());
    }
    if picked.len() > MAX_FILES {
        return Err(format!("More than {MAX_FILES} changed files; pass paths to name the ones to commit."));
    }
    picked.sort_by(|a, b| a.1.cmp(&b.1));
    let mut files = Vec::new();
    for (xy, path) in &picked {
        files.push(entry(repo, xy, path)?);
    }
    let mut parts = vec![
        "gh_commit".to_owned(),
        repo.slug.full(),
        branch.to_owned(),
        head_sha.clone(),
        message.to_owned(),
    ];
    for f in &files {
        parts.push(format!("{}|{}|{}", f.path, f.kind, f.hash));
    }
    Ok(Plan {
        head: head_sha,
        message: message.to_owned(),
        digest: digest::of(&parts),
        files,
    })
}

/// The exact diff of tracked files plus the start of every new file, credential lines withheld.
fn review(repo: &Repo, plan: &Plan) -> Result<String, String> {
    let mut out = String::new();
    let tracked: Vec<String> = plan
        .files
        .iter()
        .filter(|f| f.kind != "added")
        .map(|f| format!(":(literal){}", f.path))
        .collect();
    if !tracked.is_empty() {
        let mut args: Vec<&str> = vec!["diff", "--no-ext-diff", "--no-textconv", "-U3", "HEAD", "--"];
        args.extend(tracked.iter().map(String::as_str));
        out.push_str(&repo.run_lossy(&args, 2 * 1024 * 1024)?);
    }
    for f in plan.files.iter().filter(|f| f.kind == "added") {
        let bytes = repo.read_file(&f.path, MAX_FILE)?;
        out.push_str(&format!("\n+++ new file {} ({} bytes)\n", f.path, f.size));
        match std::str::from_utf8(&bytes) {
            Ok(text) => out.push_str(&cut(text, 3000)),
            Err(_) => out.push_str("(binary content not shown)"),
        }
        out.push('\n');
    }
    Ok(head(&redact(&out).0, 40_000, "review the files directly"))
}

fn unstage(repo: &Repo, plan: &Plan) {
    let specs: Vec<String> = plan
        .files
        .iter()
        .map(|f| format!(":(literal){}", f.path))
        .collect();
    for group in specs.chunks(50) {
        let mut args: Vec<&str> = vec!["reset", "-q", "--"];
        args.extend(group.iter().map(String::as_str));
        let _ = repo.run(&args, 64 * 1024);
    }
}

pub(super) fn gh_commit(ctx: &Ctx, args: &Args) -> Outcome {
    let branch = repo::branch_name(args.str("branch", ""))?;
    let message = text_ok("message", args.str("message", ""), 2000, true)?;
    let phase = args.str("phase", "prepare");
    if !matches!(phase, "prepare" | "commit") {
        return Err("phase must be prepare or commit.".into());
    }
    let given = args.str("review_digest", "").trim().to_owned();
    let paths = parse_paths(args)?;
    let project = args.str("project", ".");
    gate(ctx, Group::RepoActions)?;
    let repo = repo::open(ctx, project)?;
    let plan = build_plan(&repo, &branch, &message, paths.as_deref())?;

    if phase == "prepare" {
        let text = review(&repo, &plan)?;
        return Ok(Output::Json(json!({
            "phase": "prepare",
            "project": repo.shown,
            "repository": repo.slug.full(),
            "branch": branch,
            "head": plan.head,
            "message": plan.message,
            "files": plan.files.iter().map(|f| json!({"path": f.path, "change": f.kind, "bytes": f.size})).collect::<Vec<_>>(),
            "review_digest": plan.digest,
            "review": text,
            "next": "Read the review. To commit exactly this, call gh_commit again with the same branch, message and paths, phase=commit and this review_digest. The owner then approves on the PC.",
            "note": "Untrusted project text. Nothing was staged or committed."
        })));
    }

    if given.is_empty() || given != plan.digest {
        return Err("review_digest does not match the current changes. Run phase=prepare again and review what it shows; nothing was committed.".into());
    }
    let names: Vec<String> = plan.files.iter().map(|f| format!("{} {}", f.kind, f.path)).collect();
    approve(
        "Create one local Git commit from the reviewed files. Nothing is pushed and no branch is switched.",
        &fit(
            &[
                format!("Repository: {}", repo.slug.full()),
                format!("Branch: {branch} at {}", short(&plan.head)),
                format!("Review digest: {}", short(&plan.digest)),
                format!("Message: {}", cut(&message, 200).replace('\n', " / ")),
                format!("{} file(s):", names.len()),
            ],
            &names,
            1400,
        ),
    )?;

    // The answer can take a while: permission, repository and every reviewed byte are checked again.
    gate(ctx, Group::RepoActions)?;
    let repo = repo::open(ctx, project)?;
    let again = build_plan(&repo, &branch, &message, paths.as_deref())?;
    if again.digest != plan.digest {
        return Err("The repository changed while waiting for approval; nothing was committed.".into());
    }
    let name = repo.identity("user.name")?;
    let email = repo.identity("user.email")?;
    if !email.contains('@') {
        return Err("Git's user.email is not an address; nothing was committed.".into());
    }

    let specs: Vec<String> = plan
        .files
        .iter()
        .map(|f| format!(":(literal){}", f.path))
        .collect();
    for group in specs.chunks(50) {
        let mut add: Vec<&str> = vec!["add", "--"];
        add.extend(group.iter().map(String::as_str));
        if let Err(e) = repo.run(&add, 64 * 1024) {
            unstage(&repo, &plan);
            return Err(e);
        }
    }
    let mut want: Vec<String> = plan.files.iter().map(|f| f.path.clone()).collect();
    want.sort();
    if repo.staged_paths()? != want {
        unstage(&repo, &plan);
        return Err("The staged files do not match the reviewed list; they were unstaged and nothing was committed.".into());
    }
    let identity = [format!("user.name={name}"), format!("user.email={email}")];
    let commit_args = ["commit", "--no-verify", "--no-gpg-sign", "-q", "-m", message.as_str()];
    let done = repo.run_with(&commit_args, 64 * 1024, repo::LOCAL, None, &identity)?;
    if let Err(e) = repo.ok(&commit_args, done, &[]) {
        unstage(&repo, &plan);
        return Err(e);
    }
    let new_head = repo.head_commit()?;
    let parent = repo.run(&["rev-parse", "--verify", "HEAD^"], 256)?;
    if parent.trim() != plan.head || repo.head_branch()? != branch {
        return Err("The commit was made but its parent or branch is not what was reviewed; check it with git_log.".into());
    }
    Ok(Output::Json(json!({
        "committed": true,
        "project": repo.shown,
        "branch": branch,
        "commit": new_head,
        "parent": plan.head,
        "files": plan.files.len(),
        "pushed": false
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{approval, caps, testkit::Fixture};
    use crate::compat::repo_actions::{json_of, test_args};
    use repo::fixture::{demo, git};

    fn call(f: &Fixture, value: Value) -> Outcome {
        gh_commit(&f.ctx, &test_args("gh_commit", value))
    }

    fn on(f: &Fixture, yes: bool) {
        caps::set(&f.ctx.app_root, Group::RepoActions, true).unwrap();
        approval::test_answer(yes);
    }

    #[test]
    fn needs_the_group_a_matching_digest_and_the_owners_yes() {
        let f = Fixture::new();
        demo(&f);
        f.write("Demo/a.txt", b"changed\n");
        let ask = json!({"branch":"main","message":"Change a","project":"Demo"});
        assert!(call(&f, ask.clone()).err().unwrap().contains("turned off"));
        on(&f, false);
        let plan = json_of(call(&f, ask.clone()));
        let digest = plan["review_digest"].as_str().unwrap().to_owned();
        assert!(plan["review"].as_str().unwrap().contains("+changed"));
        assert_eq!(plan["files"][0]["path"], "a.txt");

        let mut go = ask.clone();
        go["phase"] = json!("commit");
        let err = call(&f, go.clone()).err().unwrap();
        assert!(err.contains("does not match"), "{err}");
        go["review_digest"] = json!(digest);
        let err = call(&f, go.clone()).err().unwrap();
        assert!(err.contains("did not approve"), "{err}");
        assert_eq!(git(&f, "Demo", &["rev-list", "--count", "HEAD"]), "1");
        assert!(git(&f, "Demo", &["diff", "--cached", "--name-only"]).is_empty());

        approval::test_answer(true);
        let done = json_of(call(&f, go.clone()));
        assert_eq!(done["committed"], true);
        assert_eq!(done["pushed"], false);
        assert_eq!(git(&f, "Demo", &["rev-list", "--count", "HEAD"]), "2");
        assert_eq!(git(&f, "Demo", &["log", "-1", "--format=%s"]), "Change a");
        assert_eq!(git(&f, "Demo", &["rev-parse", "HEAD"]), done["commit"].as_str().unwrap());
        assert!(git(&f, "Demo", &["status", "--porcelain"]).is_empty());
        // The same digest no longer matches: HEAD moved.
        assert!(call(&f, go).is_err());
    }

    #[test]
    fn only_named_clean_files_are_committed_and_secrets_are_refused() {
        let f = Fixture::new();
        demo(&f);
        on(&f, true);
        f.write("Demo/a.txt", b"edited\n");
        f.write("Demo/new.txt", b"new\n");
        f.write("Demo/.env", b"API_TOKEN=abcdefgh12345678\n");
        let base = json!({"branch":"main","message":"Only new","project":"Demo"});
        let err = call(&f, base.clone()).err().unwrap();
        assert!(err.contains(".env"), "{err}");

        let mut one = base.clone();
        one["paths"] = json!(["new.txt"]);
        let plan = json_of(call(&f, one.clone()));
        assert_eq!(plan["files"].as_array().unwrap().len(), 1);
        one["phase"] = json!("commit");
        one["review_digest"] = plan["review_digest"].clone();
        json_of(call(&f, one));
        assert_eq!(git(&f, "Demo", &["show", "--name-only", "--format=", "HEAD"]), "new.txt");
        assert!(git(&f, "Demo", &["status", "--porcelain"]).contains(" M a.txt"));

        let mut bad = base.clone();
        bad["paths"] = json!([".env"]);
        assert!(call(&f, bad).is_err());
        f.write("Demo/leak.txt", b"password = hunter2hunter2abc\n");
        let mut leak = base.clone();
        leak["paths"] = json!(["leak.txt"]);
        assert!(call(&f, leak).err().unwrap().contains("credential"));
        let mut gone = base.clone();
        gone["paths"] = json!(["nothing.txt"]);
        assert!(call(&f, gone).is_err());
    }

    #[test]
    fn staged_files_wrong_branch_and_bad_arguments_are_refused() {
        let f = Fixture::new();
        demo(&f);
        on(&f, true);
        f.write("Demo/a.txt", b"edited\n");
        git(&f, "Demo", &["add", "a.txt"]);
        let ask = json!({"branch":"main","message":"m","project":"Demo"});
        assert!(call(&f, ask.clone()).err().unwrap().contains("already staged"));
        git(&f, "Demo", &["reset", "-q"]);
        let mut other = ask.clone();
        other["branch"] = json!("feature");
        assert!(call(&f, other).err().unwrap().contains("never switch"));
        for bad in [
            json!({"branch":"main","message":"","project":"Demo"}),
            json!({"branch":"main","message":"token = ghp_0123456789abcdefABCDEF","project":"Demo"}),
            json!({"branch":"-x","message":"m","project":"Demo"}),
            json!({"branch":"main","message":"m","project":"Demo","phase":"push"}),
            json!({"branch":"main","message":"m","project":"Demo","paths":[]}),
        ] {
            assert!(call(&f, bad.clone()).is_err(), "{bad}");
        }
    }
}
