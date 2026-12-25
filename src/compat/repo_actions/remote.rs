//! `gh_pull`, `gh_push`, `gh_pr_create`: the three actions that talk to github.com.
//!
//! * Only the repository's own `https://github.com/OWNER/REPO` origin; the URL is rebuilt from
//!   the checked slug, so no config, rewrite or helper decides where data goes.
//! * The owner's token comes from the PC Bridge 4 Credential Manager entry, after the owner's
//!   approval, and reaches git through one child's environment; it is never printed.
//! * Pull is fetch + fast-forward only. Push is one plain refspec of the checked-out branch:
//!   never forced, never other refs, hooks off. The checked-out branch is never switched.
//! * Each action asks the owner on the PC with the exact plan, then re-checks permission,
//!   repository and HEAD before it acts.
use super::{
    approve, cut, fit, gate,
    repo::{self, Net, Repo},
    short, text_ok,
};
use crate::compat::{Args, Ctx, Group, Outcome, Output, http, redact::redact, shelf};
use serde_json::{Value, json};
use std::time::Duration;

/// Where requests go. `live()` is the only value production code builds.
pub(super) struct Wire {
    /// Disposable local fixtures replace the git remote address; never set in production.
    pub url: Option<String>,
    pub scheme: String,
    /// Fixture token, used only when `vault` is false.
    pub token: Option<String>,
    pub vault: bool,
    pub api: String,
    pub loopback: bool,
}

impl Wire {
    pub(super) fn live() -> Self {
        Self {
            url: None,
            scheme: "https".into(),
            token: None,
            vault: true,
            api: "https://api.github.com".into(),
            loopback: false,
        }
    }
    fn token(&self) -> Result<Option<String>, String> {
        if self.vault {
            repo::vault_token().map(Some)
        } else {
            Ok(self.token.clone())
        }
    }
    fn net(&self) -> Result<Net, String> {
        match self.token()? {
            Some(token) if self.scheme == "https" => Net::https(&token),
            _ => Ok(Net::bare(&self.scheme)),
        }
    }
    fn remote(&self, repo: &Repo) -> String {
        self.url.clone().unwrap_or_else(|| repo.slug.https())
    }
}

fn args_of(args: &Args) -> Result<(String, &str), String> {
    Ok((repo::branch_name(args.str("branch", ""))?, args.str("project", ".")))
}

// ------------------------------------------------------------------ pull

pub(super) fn gh_pull(ctx: &Ctx, args: &Args) -> Outcome {
    let (branch, project) = args_of(args)?;
    pull_core(ctx, project, &branch, &Wire::live())
}

pub(super) fn pull_core(ctx: &Ctx, project: &str, branch: &str, wire: &Wire) -> Outcome {
    gate(ctx, Group::RepoActions)?;
    let repo = repo::open(ctx, project)?;
    let head = repo.require_branch(branch)?;
    repo.require_clean_tracked()?;
    approve(
        "Fetch one branch from GitHub and fast-forward the checked-out branch to it.",
        &fit(
            &[
                format!("Repository: {}", repo.slug.https()),
                format!("Branch: {branch} (stays checked out), local commit {}", short(&head)),
                "Fast-forward only: no merge commit, no rebase, no branch switch.".to_owned(),
                "Hooks, filters and Git config programs are off. Uses the saved PC Bridge 4 GitHub token.".to_owned(),
            ],
            &[],
            1400,
        ),
    )?;

    gate(ctx, Group::RepoActions)?;
    let repo = repo::open(ctx, project)?;
    if repo.require_branch(branch)? != head {
        return Err("HEAD changed while waiting for approval; nothing was changed.".into());
    }
    repo.require_clean_tracked()?;
    let net = wire.net()?;
    let url = wire.remote(&repo);
    let spec = format!("refs/heads/{branch}");
    repo.run_net(&["fetch", "--no-tags", "--no-recurse-submodules", url.as_str(), spec.as_str()], &net)?;
    let fetched = repo.run(&["rev-parse", "--verify", "FETCH_HEAD^{commit}"], 256)?;
    let fetched = fetched.trim().to_owned();
    if !repo::hex_id(&fetched) {
        return Err("GitHub did not return a commit for that branch; nothing was merged.".into());
    }
    let is_ancestor = |old: &str, new: &str| -> Result<bool, String> {
        let args = ["merge-base", "--is-ancestor", old, new];
        let done = repo.run_with(&args, 256, repo::LOCAL, None, &[])?;
        match done.code {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err("git could not compare the two commits; nothing was merged.".into()),
        }
    };
    if fetched == head || is_ancestor(&fetched, &head)? {
        return Ok(Output::Json(json!({
            "updated": false,
            "branch": branch,
            "commit": head,
            "note": "Already up to date (your branch contains the remote branch)."
        })));
    }
    if !is_ancestor(&head, &fetched)? {
        return Err("The remote branch has diverged from your local branch, so a fast-forward is impossible. Nothing was merged; fetched objects stay in the repository. Resolve it yourself.".into());
    }
    let span = format!("{head}..{fetched}");
    let count = repo.run(&["rev-list", "--count", span.as_str()], 64)?;
    repo.run(&["merge", "--ff-only", "--no-edit", "-q", fetched.as_str()], 256 * 1024)?;
    if repo.head_commit()? != fetched || repo.head_branch()? != branch {
        return Err("The merge finished but HEAD is not the fetched commit; check it with git_status.".into());
    }
    Ok(Output::Json(json!({
        "updated": true,
        "project": repo.shown,
        "branch": branch,
        "from": head,
        "to": fetched,
        "commits": count.trim().parse::<u64>().unwrap_or(0),
        "method": "fetch + merge --ff-only"
    })))
}

// ------------------------------------------------------------------ push

struct Outgoing {
    base: Option<String>,
    count: u64,
    subjects: Vec<String>,
}

fn outgoing(repo: &Repo, head: &str, branch: &str) -> Result<Outgoing, String> {
    let tracking = format!("refs/remotes/origin/{branch}^{{commit}}");
    let done = repo.run_with(&["rev-parse", "--verify", "--quiet", tracking.as_str()], 256, repo::LOCAL, None, &[])?;
    let base = match done.code {
        Some(0) => {
            let sha = String::from_utf8_lossy(&done.stdout).trim().to_owned();
            repo::hex_id(&sha).then_some(sha)
        }
        Some(1) => None,
        _ => return Err("git could not check the remote-tracking branch; nothing was pushed.".into()),
    };
    if base.as_deref() == Some(head) {
        return Ok(Outgoing {
            base,
            count: 0,
            subjects: Vec::new(),
        });
    }
    let range = match &base {
        Some(b) => format!("{b}..{head}"),
        None => head.to_owned(),
    };
    let count = repo
        .run(&["rev-list", "--count", range.as_str()], 64)?
        .trim()
        .parse::<u64>()
        .map_err(|_| "git returned an unexpected commit count.".to_owned())?;
    let log = repo.run(
        &["log", "--no-decorate", "--format=%h %s", "-n", "20", range.as_str()],
        64 * 1024,
    )?;
    let subjects: Vec<String> = log
        .lines()
        .map(|l| cut(&redact(l.trim()).0, 120))
        .collect();
    // Protected names may never leave this PC, whatever they contain.
    let names = match &base {
        Some(b) => repo.run(&["diff", "--name-only", "-z", "--no-renames", b.as_str(), head], 1024 * 1024)?,
        None => repo.run(&["ls-tree", "-r", "--name-only", "-z", head], 4 * 1024 * 1024)?,
    };
    if let Some(bad) = names
        .split('\0')
        .filter(|p| !p.is_empty())
        .find(|p| p.split('/').any(|s| shelf::secret_name(s) || s.eq_ignore_ascii_case(".git")))
    {
        return Err(format!("The outgoing commits contain the protected path {}; refused, nothing was pushed.", cut(bad, 120)));
    }
    // Added or changed lines are scanned when there is a base to compare with.
    if let Some(b) = &base {
        let patch = repo.run_lossy(
            &["diff", "--no-ext-diff", "--no-textconv", "-U0", b.as_str(), head],
            4 * 1024 * 1024,
        )?;
        if redact(&patch).1 {
            return Err("Changed lines in the outgoing commits look like credentials; refused, nothing was pushed.".into());
        }
    }
    Ok(Outgoing {
        base,
        count,
        subjects,
    })
}

pub(super) fn gh_push(ctx: &Ctx, args: &Args) -> Outcome {
    let (branch, project) = args_of(args)?;
    push_core(ctx, project, &branch, &Wire::live())
}

pub(super) fn push_core(ctx: &Ctx, project: &str, branch: &str, wire: &Wire) -> Outcome {
    gate(ctx, Group::RepoActions)?;
    let repo = repo::open(ctx, project)?;
    let head = repo.require_branch(branch)?;
    let plan = outgoing(&repo, &head, branch)?;
    if plan.count == 0 {
        return Err("Nothing to push: the remote-tracking branch already points at HEAD.".into());
    }
    let basis = match &plan.base {
        Some(b) => format!("{} commit(s) since the last fetched {}", plan.count, short(b)),
        None => format!("new branch on GitHub: {} commit(s) reachable from HEAD", plan.count),
    };
    approve(
        "Push the checked-out branch to GitHub. This publishes commits.",
        &fit(
            &[
                format!("Repository: {}", repo.slug.https()),
                format!("Branch: {branch} at {}", short(&head)),
                basis.clone(),
                "One plain refspec; never forced, no tags, no other branch; hooks off.".to_owned(),
                "Uses the saved PC Bridge 4 GitHub token. Commits:".to_owned(),
            ],
            &plan.subjects,
            1400,
        ),
    )?;

    gate(ctx, Group::RepoActions)?;
    let repo = repo::open(ctx, project)?;
    if repo.require_branch(branch)? != head {
        return Err("HEAD changed while waiting for approval; nothing was pushed.".into());
    }
    let again = outgoing(&repo, &head, branch)?;
    if again.base != plan.base || again.count != plan.count {
        return Err("The outgoing commits changed while waiting for approval; nothing was pushed.".into());
    }
    let net = wire.net()?;
    let url = wire.remote(&repo);
    let refspec = format!("refs/heads/{branch}:refs/heads/{branch}");
    let out = repo.run_net(
        &["push", "--no-verify", "--no-recurse-submodules", "--porcelain", url.as_str(), refspec.as_str()],
        &net,
    )?;
    if out.lines().any(|l| l.starts_with('!')) {
        return Err(format!("GitHub rejected the push: {}", repo.scrub(&out, &net.secrets)));
    }
    Ok(Output::Json(json!({
        "pushed": true,
        "project": repo.shown,
        "repository": repo.slug.full(),
        "branch": branch,
        "commit": head,
        "commits": plan.count,
        "forced": false,
        "result": repo.scrub(&out, &net.secrets)
    })))
}

// ------------------------------------------------------------------ pull request

fn call_api(
    wire: &Wire,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, Value), String> {
    let url = format!("{}{}", wire.api, path);
    let payload = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let mut headers = vec![
        ("Accept", "application/vnd.github+json".to_owned()),
        ("Authorization", format!("Bearer {token}")),
        ("X-GitHub-Api-Version", "2022-11-28".to_owned()),
        ("User-Agent", "PCBridge4".to_owned()),
    ];
    if body.is_some() {
        headers.push(("Content-Type", "application/json".to_owned()));
    }
    let response = http::send(&http::Request {
        method,
        url: &url,
        headers: &headers,
        body: &payload,
        max_bytes: 1024 * 1024,
        timeout: Duration::from_secs(30),
        redirects: 0,
        loopback: wire.loopback,
    })
    .map_err(|e| e.replace(token, "[credential]"))?;
    let value = serde_json::from_slice::<Value>(&response.body).unwrap_or(Value::Null);
    Ok((response.status, value))
}

fn api_error(status: u16, value: &Value) -> String {
    let message = value["message"].as_str().unwrap_or("");
    let message = cut(&redact(message).0, 200);
    match status {
        401 | 403 => format!("GitHub refused the saved token (status {status}): it may be expired or lack access to this repository. {message}"),
        404 => "GitHub did not find the repository, or the saved token cannot see it.".to_owned(),
        422 => format!("GitHub could not create the pull request (status 422): {message}"),
        _ => format!("GitHub answered with status {status}. {message}"),
    }
}

pub(super) fn gh_pr_create(ctx: &Ctx, args: &Args) -> Outcome {
    pr_core(ctx, args, &Wire::live())
}

pub(super) fn pr_core(ctx: &Ctx, args: &Args, wire: &Wire) -> Outcome {
    let branch = repo::branch_name(args.str("branch", ""))?;
    let title = text_ok("title", args.str("title", ""), 256, false)?;
    let body_text = args.str("body", "");
    let body_text = if body_text.trim().is_empty() {
        String::new()
    } else {
        text_ok("body", body_text, 10_000, true)?
    };
    let project = args.str("project", ".");
    gate(ctx, Group::RepoActions)?;
    let repo = repo::open(ctx, project)?;
    repo.require_branch(&branch)?;
    let token = wire
        .token()?
        .ok_or("No GitHub token is configured for this action.")?;
    repo::check_token(&token)?;
    let slug = repo.slug.clone();
    let repo_path = format!("/repos/{}/{}", slug.owner, slug.name);
    let (status, info) = call_api(wire, &token, "GET", &repo_path, None)?;
    if status != 200 {
        return Err(api_error(status, &info));
    }
    let base = info["default_branch"]
        .as_str()
        .and_then(|b| repo::branch_name(b).ok())
        .ok_or("GitHub did not name a usable default branch.")?;
    if base == branch {
        return Err("The branch is the repository's default branch, so there is nothing to compare it with.".into());
    }
    approve(
        "Open one pull request on GitHub. This publishes text under your account.",
        &fit(
            &[
                format!("Repository: https://github.com/{}", slug.full()),
                format!("From branch: {branch}   Into: {base}"),
                format!("Title: {}", cut(&title, 200)),
                format!("Body ({} chars): {}", body_text.chars().count(), cut(&body_text, 300).replace('\n', " / ")),
                "The branch must already be pushed (gh_push does not run here).".to_owned(),
            ],
            &[],
            1400,
        ),
    )?;

    gate(ctx, Group::RepoActions)?;
    let repo = repo::open(ctx, project)?;
    repo.require_branch(&branch)?;
    if repo.slug != slug {
        return Err("The repository's origin changed while waiting for approval; nothing was created.".into());
    }
    let request = json!({"title": title, "head": branch, "base": base, "body": body_text});
    let (status, created) = call_api(wire, &token, "POST", &format!("{repo_path}/pulls"), Some(&request))?;
    if status != 201 {
        return Err(api_error(status, &created));
    }
    let prefix = format!("https://github.com/{}/pull/", slug.full());
    let link = created["html_url"]
        .as_str()
        .filter(|u| u.starts_with(&prefix) && u.len() <= 300 && u.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or("GitHub created the pull request but returned an unexpected link; check the repository on GitHub.")?;
    Ok(Output::Json(json!({
        "created": true,
        "repository": slug.full(),
        "number": created["number"].as_u64(),
        "from": branch,
        "into": base,
        "url": link
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::http::testserver::{answer, serve};
    use crate::compat::repo_actions::{json_of, test_args};
    use crate::compat::{approval, caps, testkit::Fixture};
    use repo::fixture::{bare_remote, demo, git};

    fn on(f: &Fixture, yes: bool) {
        caps::set(&f.ctx.app_root, Group::RepoActions, true).unwrap();
        approval::test_answer(yes);
    }

    fn local(url: &str) -> Wire {
        Wire {
            url: Some(url.to_owned()),
            scheme: "file".into(),
            token: None,
            vault: false,
            api: String::new(),
            loopback: false,
        }
    }

    #[test]
    fn push_sends_one_plain_branch_after_approval_and_never_forces() {
        let f = Fixture::new();
        demo(&f);
        let bare = bare_remote(&f);
        let wire = local(&bare);
        assert!(push_core(&f.ctx, "Demo", "main", &wire).err().unwrap().contains("turned off"));
        on(&f, false);
        let err = push_core(&f.ctx, "Demo", "main", &wire).err().unwrap();
        assert!(err.contains("did not approve"), "{err}");
        assert!(git(&f, "Remote.git", &["for-each-ref"]).is_empty());

        approval::test_answer(true);
        let out = json_of(push_core(&f.ctx, "Demo", "main", &wire));
        assert_eq!(out["pushed"], true);
        assert_eq!(out["forced"], false);
        let head = git(&f, "Demo", &["rev-parse", "HEAD"]);
        assert_eq!(git(&f, "Remote.git", &["rev-parse", "refs/heads/main"]), head);
        assert!(push_core(&f.ctx, "Demo", "other", &wire).err().unwrap().contains("never switch"));

        // A diverged branch is rejected by Git itself, because the push is never forced.
        f.write("Demo/b.txt", b"b\n");
        git(&f, "Demo", &["add", "b.txt"]);
        git(&f, "Demo", &["commit", "-q", "-m", "Second"]);
        git(&f, "Demo", &["push", "-q", bare.as_str(), "main"]);
        let remote_head = git(&f, "Remote.git", &["rev-parse", "refs/heads/main"]);
        git(&f, "Demo", &["reset", "-q", "--hard", "HEAD~1"]);
        f.write("Demo/c.txt", b"c\n");
        git(&f, "Demo", &["add", "c.txt"]);
        git(&f, "Demo", &["commit", "-q", "-m", "Other"]);
        assert!(push_core(&f.ctx, "Demo", "main", &wire).is_err());
        assert_eq!(git(&f, "Remote.git", &["rev-parse", "refs/heads/main"]), remote_head);
    }

    #[test]
    fn push_refuses_protected_paths_and_credential_lines() {
        let f = Fixture::new();
        demo(&f);
        on(&f, true);
        let bare = bare_remote(&f);
        let head = git(&f, "Demo", &["rev-parse", "HEAD"]);
        git(&f, "Demo", &["update-ref", "refs/remotes/origin/main", head.as_str()]);
        f.write("Demo/.env", b"X=1\n");
        git(&f, "Demo", &["add", "-f", ".env"]);
        git(&f, "Demo", &["commit", "-q", "-m", "oops"]);
        let err = push_core(&f.ctx, "Demo", "main", &local(&bare)).err().unwrap();
        assert!(err.contains("protected path"), "{err}");
        git(&f, "Demo", &["reset", "-q", "--hard", head.as_str()]);
        f.write("Demo/notes.txt", b"password = hunter2hunter2abc\n");
        git(&f, "Demo", &["add", "notes.txt"]);
        git(&f, "Demo", &["commit", "-q", "-m", "notes"]);
        let err = push_core(&f.ctx, "Demo", "main", &local(&bare)).err().unwrap();
        assert!(err.contains("look like credentials"), "{err}");
        assert!(git(&f, "Remote.git", &["for-each-ref"]).is_empty());
    }

    #[test]
    fn pull_only_fast_forwards_the_checked_out_branch() {
        let f = Fixture::new();
        demo(&f);
        on(&f, true);
        let bare = bare_remote(&f);
        git(&f, "Demo", &["push", "-q", bare.as_str(), "main"]);
        git(&f, ".", &["clone", "-q", "-c", "core.autocrlf=false", bare.as_str(), "Clone"]);
        git(&f, "Clone", &["remote", "set-url", "origin", "https://github.com/octo/demo.git"]);
        let wire = local(&bare);

        let same = json_of(pull_core(&f.ctx, "Clone", "main", &wire));
        assert_eq!(same["updated"], false);

        f.write("Demo/b.txt", b"b\n");
        git(&f, "Demo", &["add", "b.txt"]);
        git(&f, "Demo", &["commit", "-q", "-m", "Second"]);
        git(&f, "Demo", &["push", "-q", bare.as_str(), "main"]);
        approval::test_answer(false);
        assert!(pull_core(&f.ctx, "Clone", "main", &wire).err().unwrap().contains("did not approve"));
        approval::test_answer(true);
        let out = json_of(pull_core(&f.ctx, "Clone", "main", &wire));
        assert_eq!(out["updated"], true);
        assert_eq!(out["commits"], 1);
        assert_eq!(git(&f, "Clone", &["rev-parse", "HEAD"]), git(&f, "Demo", &["rev-parse", "HEAD"]));
        assert_eq!(std::fs::read(f.path("Clone/b.txt")).unwrap(), b"b\n");

        // Diverged: local commit plus a new remote commit cannot be fast-forwarded.
        f.write("Clone/local.txt", b"l\n");
        git(&f, "Clone", &["add", "local.txt"]);
        git(&f, "Clone", &["commit", "-q", "-m", "Local"]);
        f.write("Demo/c.txt", b"c\n");
        git(&f, "Demo", &["add", "c.txt"]);
        git(&f, "Demo", &["commit", "-q", "-m", "Third"]);
        git(&f, "Demo", &["push", "-q", bare.as_str(), "main"]);
        let err = pull_core(&f.ctx, "Clone", "main", &wire).err().unwrap();
        assert!(err.contains("diverged"), "{err}");

        // Dirty tracked files and another branch are refused before anything is fetched.
        f.write("Clone/a.txt", b"dirty\n");
        assert!(pull_core(&f.ctx, "Clone", "main", &wire).err().unwrap().contains("uncommitted"));
        assert!(pull_core(&f.ctx, "Clone", "feature", &wire).err().unwrap().contains("never switch"));
    }

    #[test]
    fn pull_request_goes_to_the_default_branch_with_the_token_in_one_header() {
        let f = Fixture::new();
        demo(&f);
        on(&f, true);
        git(&f, "Demo", &["checkout", "-q", "-b", "feature"]);
        let (port, server) = serve(vec![
            answer("200 OK", "Content-Type: application/json\r\n", br#"{"default_branch":"main"}"#),
            answer(
                "201 Created",
                "Content-Type: application/json\r\n",
                br#"{"number":7,"html_url":"https://github.com/octo/demo/pull/7"}"#,
            ),
        ]);
        let wire = Wire {
            url: None,
            scheme: "https".into(),
            token: Some("test-token-1234abcd".into()),
            vault: false,
            api: format!("http://127.0.0.1:{port}"),
            loopback: true,
        };
        let ask = json!({"branch":"feature","title":"Add feature","body":"Why\nbecause","project":"Demo"});
        let out = json_of(pr_core(&f.ctx, &test_args("gh_pr_create", ask), &wire));
        assert_eq!(out["created"], true);
        assert_eq!(out["into"], "main");
        assert_eq!(out["url"], "https://github.com/octo/demo/pull/7");
        let seen = server.join().unwrap();
        assert!(seen[0].starts_with("GET /repos/octo/demo HTTP/1.1"));
        assert!(seen[1].starts_with("POST /repos/octo/demo/pulls HTTP/1.1"));
        assert!(seen[1].to_ascii_lowercase().contains("authorization: bearer test-token-1234abcd"));
        assert!(seen[1].contains(r#""head":"feature""#) && seen[1].contains(r#""base":"main""#));
        assert!(!out.to_string().contains("test-token"));
    }

    #[test]
    fn pull_request_refusals_make_no_request_after_a_no() {
        let f = Fixture::new();
        demo(&f);
        on(&f, false);
        git(&f, "Demo", &["checkout", "-q", "-b", "feature"]);
        let (port, server) = serve(vec![answer(
            "200 OK",
            "Content-Type: application/json\r\n",
            br#"{"default_branch":"main"}"#,
        )]);
        let wire = Wire {
            url: None,
            scheme: "https".into(),
            token: Some("test-token-1234abcd".into()),
            vault: false,
            api: format!("http://127.0.0.1:{port}"),
            loopback: true,
        };
        let ask = json!({"branch":"feature","title":"T","project":"Demo"});
        let err = pr_core(&f.ctx, &test_args("gh_pr_create", ask), &wire).err().unwrap();
        assert!(err.contains("did not approve"), "{err}");
        assert_eq!(server.join().unwrap().len(), 1);
        for bad in [
            json!({"branch":"feature","title":"","project":"Demo"}),
            json!({"branch":"feature","title":"a\nb","project":"Demo"}),
            json!({"branch":"main","title":"T","project":"Demo","body":"token = ghp_0123456789abcdefABCDEF"}),
        ] {
            assert!(pr_core(&f.ctx, &test_args("gh_pr_create", bad.clone()), &wire).is_err(), "{bad}");
        }
    }
}
