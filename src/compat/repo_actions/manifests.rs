//! `gh_deps_update`: reviewed version-requirement bumps in the repository's own `package.json`
//! and `Cargo.toml`, nothing else.
//!
//! * phase=prepare asks the public npm and crates.io registries for the newest stable version of
//!   each direct dependency (package names only, no credentials, no project data) and shows the
//!   exact edits with two digests.
//! * phase=apply needs both digests, asks the owner on the PC, re-checks everything, and writes
//!   only those two files, one requirement string per change.
//! * No package manager, build script or install step is ever run, lock files are not touched,
//!   nothing is staged or committed, and the checked-out branch is never switched.
//! * Only a same-major bump of a plain `1.2.3`, `^1.2` or `~1.2.3` style requirement is edited
//!   (for 0.x, only within the same minor). Git, path, registry-renamed and multi-line table
//!   dependencies are reported and left alone.
use super::{
    approve, cut, digest, fit, gate,
    repo::{self, Repo},
    short,
};
use crate::compat::{Args, Ctx, Group, Outcome, Output, http, shelf::write_atomic};
use regex::Regex;
use serde_json::{Value, json};
use std::{fs, time::Duration};

const FILES: [&str; 2] = ["package.json", "Cargo.toml"];
const MAX_MANIFEST: u64 = 1024 * 1024;
const MAX_LOOKUPS: usize = 60;

pub(super) struct Change {
    pub file: &'static str,
    pub name: String,
    pub from: String,
    pub to: String,
    pub latest: String,
}

pub(super) struct Edited {
    pub file: &'static str,
    pub original: String,
    pub updated: String,
    pub changes: Vec<Change>,
}

type Latest<'a> = &'a mut dyn FnMut(&str, &str) -> Result<Option<String>, String>;

fn nums(text: &str) -> Option<Vec<u64>> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    parts
        .iter()
        .map(|p| {
            if !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()) {
                p.parse::<u64>().ok()
            } else {
                None
            }
        })
        .collect()
}

/// The edited requirement, or `None` when the requirement is not a plain version or the newest
/// stable version is not a newer same-major (0.x: same-minor) release.
pub(super) fn bump(req: &str, latest: &str) -> Option<String> {
    let (prefix, core) = match req.as_bytes().first()? {
        b'^' => ("^", &req[1..]),
        b'~' => ("~", &req[1..]),
        _ => ("", req),
    };
    let current = nums(core)?;
    let newest = nums(latest)?;
    if newest.len() != 3 || current[0] != newest[0] {
        return None;
    }
    if current[0] == 0 && current.get(1).copied().unwrap_or(0) != newest[1] {
        return None;
    }
    let mut padded = current.clone();
    while padded.len() < 3 {
        padded.push(0);
    }
    if newest <= padded {
        return None;
    }
    let to = newest[..current.len()]
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".");
    if to == core {
        return None;
    }
    Some(format!("{prefix}{to}"))
}

fn npm_ok(name: &str) -> bool {
    let (scope, pkg) = match name.strip_prefix('@') {
        Some(rest) => match rest.split_once('/') {
            Some((s, p)) => (Some(s), p),
            None => return false,
        },
        None => (None, name),
    };
    let part = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && !s.starts_with(['.', '_'])
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_'))
    };
    part(pkg) && scope.is_none_or(part)
}

fn crate_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn pattern(text: &str) -> Result<Regex, String> {
    Regex::new(text).map_err(|_| "Internal pattern error.".to_owned())
}

fn plan_json(text: &str, latest: Latest, notes: &mut Vec<String>) -> Result<(String, Vec<Change>), String> {
    let value: Value =
        serde_json::from_str(text).map_err(|_| "package.json is not valid JSON.".to_owned())?;
    let mut updated = text.to_owned();
    let mut changes = Vec::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(map) = value.get(section).and_then(Value::as_object) else {
            continue;
        };
        for (name, req) in map {
            let Some(req) = req.as_str() else { continue };
            if nums(req.trim_start_matches(['^', '~'])).is_none() || !npm_ok(name) {
                continue;
            }
            let newest = match latest("npm", name) {
                Ok(Some(v)) => v,
                Ok(None) => {
                    notes.push(format!("package.json: {name} was not found on npm."));
                    continue;
                }
                Err(e) => {
                    notes.push(format!("package.json: {name}: {e}"));
                    continue;
                }
            };
            let Some(to) = bump(req, &newest) else { continue };
            let re = pattern(&format!(
                r#""{}"\s*:\s*"{}""#,
                regex::escape(name),
                regex::escape(req)
            ))?;
            let found = re.find_iter(&updated).count();
            if found != 1 {
                notes.push(format!("package.json: {name} {req} appears {found} times; not edited."));
                continue;
            }
            updated = re
                .replace(&updated, |c: &regex::Captures| {
                    let m = &c[0];
                    format!("{}\"{}\"", &m[..m.len() - req.len() - 2], to)
                })
                .into_owned();
            changes.push(Change {
                file: "package.json",
                name: name.clone(),
                from: req.to_owned(),
                to,
                latest: newest,
            });
        }
    }
    Ok((updated, changes))
}

fn plan_cargo(text: &str, latest: Latest, notes: &mut Vec<String>) -> Result<(String, Vec<Change>), String> {
    let value: toml::Value =
        toml::from_str(text).map_err(|_| "Cargo.toml is not valid TOML.".to_owned())?;
    let mut updated = text.to_owned();
    let mut changes = Vec::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let Some(table) = value.get(section).and_then(|s| s.as_table()) else {
            continue;
        };
        for (name, dep) in table {
            let req = match dep {
                toml::Value::String(s) => Some(s.as_str()),
                toml::Value::Table(t) => {
                    let plain = ["git", "path", "registry", "package", "workspace", "branch", "tag", "rev"]
                        .iter()
                        .all(|k| !t.contains_key(*k));
                    if plain {
                        t.get("version").and_then(|v| v.as_str())
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let Some(req) = req else { continue };
            if nums(req.trim_start_matches(['^', '~'])).is_none() || !crate_ok(name) {
                continue;
            }
            let newest = match latest("crates", name) {
                Ok(Some(v)) => v,
                Ok(None) => {
                    notes.push(format!("Cargo.toml: {name} was not found on crates.io."));
                    continue;
                }
                Err(e) => {
                    notes.push(format!("Cargo.toml: {name}: {e}"));
                    continue;
                }
            };
            let Some(to) = bump(req, &newest) else { continue };
            let esc = regex::escape(name);
            let old = regex::escape(req);
            let simple = pattern(&format!(r#"(?m)^([ \t]*"?{esc}"?[ \t]*=[ \t]*)"{old}""#))?;
            let inline = pattern(&format!(
                r#"(?m)^([ \t]*"?{esc}"?[ \t]*=[ \t]*\{{[^}}\n]*?\bversion[ \t]*=[ \t]*)"{old}""#
            ))?;
            let (re, found) = {
                let n = simple.find_iter(&updated).count();
                if n > 0 {
                    (simple, n)
                } else {
                    let n = inline.find_iter(&updated).count();
                    (inline, n)
                }
            };
            if found != 1 {
                notes.push(format!(
                    "Cargo.toml: {name} {req} is not a single editable line ({found} matches); not edited."
                ));
                continue;
            }
            updated = re
                .replace(&updated, |c: &regex::Captures| format!("{}\"{}\"", &c[1], to))
                .into_owned();
            changes.push(Change {
                file: "Cargo.toml",
                name: name.clone(),
                from: req.to_owned(),
                to,
                latest: newest,
            });
        }
    }
    Ok((updated, changes))
}

/// Public registries by fixed address. `live()` is the only value production code builds.
pub(super) struct Registries {
    pub npm: String,
    pub crates: String,
    pub loopback: bool,
}

impl Registries {
    pub(super) fn live() -> Self {
        Self {
            npm: "https://registry.npmjs.org".into(),
            crates: "https://crates.io".into(),
            loopback: false,
        }
    }

    fn latest(&self, ecosystem: &str, name: &str) -> Result<Option<String>, String> {
        let url = if ecosystem == "npm" {
            format!("{}/{}/latest", self.npm, name)
        } else {
            format!("{}/api/v1/crates/{}", self.crates, name)
        };
        let headers = [
            ("Accept", "application/json".to_owned()),
            ("User-Agent", "PCBridge4".to_owned()),
        ];
        let response = http::send(&http::Request {
            method: "GET",
            url: &url,
            headers: &headers,
            body: &[],
            max_bytes: 2 * 1024 * 1024,
            timeout: Duration::from_secs(20),
            redirects: 0,
            loopback: self.loopback,
        })?;
        match response.status {
            404 => return Ok(None),
            200 if !response.truncated => {}
            status => return Err(format!("the registry answered with status {status}.")),
        }
        let value: Value = serde_json::from_slice(&response.body)
            .map_err(|_| "the registry answer could not be read.".to_owned())?;
        let version = if ecosystem == "npm" {
            value["version"].as_str()
        } else {
            value["crate"]["max_stable_version"].as_str()
        };
        Ok(version.map(str::to_owned))
    }
}

pub(super) struct Plan {
    pub head: String,
    pub edits: Vec<Edited>,
    pub notes: Vec<String>,
    pub plan_digest: String,
    pub review_digest: String,
}

impl Plan {
    fn changes(&self) -> impl Iterator<Item = &Change> {
        self.edits.iter().flat_map(|e| e.changes.iter())
    }
}

fn read_manifest(repo: &Repo, file: &str) -> Result<Option<String>, String> {
    if fs::symlink_metadata(repo.path_file(file)).is_err() {
        return Ok(None);
    }
    let bytes = repo.read_file(file, MAX_MANIFEST)?;
    let text = String::from_utf8(bytes).map_err(|_| format!("{file} is not UTF-8 text."))?;
    if text.starts_with('\u{feff}') {
        return Err(format!("{file} starts with a byte-order mark; remove it yourself first."));
    }
    Ok(Some(text))
}

pub(super) fn build(repo: &Repo, branch: &str, regs: &Registries) -> Result<Plan, String> {
    let head = repo.require_branch(branch)?;
    let status = repo.run(
        &["status", "--porcelain=v1", "-z", "--untracked-files=no", "--", "package.json", "Cargo.toml"],
        64 * 1024,
    )?;
    if !status.trim_matches('\0').is_empty() {
        return Err("package.json or Cargo.toml has uncommitted changes. Commit or stash them yourself first.".into());
    }
    let mut calls = 0usize;
    let mut look = |eco: &str, name: &str| -> Result<Option<String>, String> {
        if calls >= MAX_LOOKUPS {
            return Err(format!("not checked (limit of {MAX_LOOKUPS} registry lookups per run)"));
        }
        calls += 1;
        regs.latest(eco, name)
    };
    let mut edits = Vec::new();
    let mut notes = Vec::new();
    for file in FILES {
        let Some(text) = read_manifest(repo, file)? else { continue };
        let (updated, changes) = if file == "package.json" {
            plan_json(&text, &mut look, &mut notes)?
        } else {
            plan_cargo(&text, &mut look, &mut notes)?
        };
        edits.push(Edited {
            file,
            original: text,
            updated,
            changes,
        });
    }
    if edits.is_empty() {
        return Err("The repository root has no package.json or Cargo.toml.".into());
    }
    let mut parts = vec![
        "gh_deps_update".to_owned(),
        repo.slug.full(),
        branch.to_owned(),
        head.clone(),
    ];
    for e in &edits {
        parts.push(format!("{}|{}", e.file, digest::hex(e.original.as_bytes())));
        for c in &e.changes {
            parts.push(format!("{}|{}|{}|{}", c.file, c.name, c.from, c.to));
        }
    }
    let plan_digest = digest::of(&parts);
    let mut review = vec!["review".to_owned(), plan_digest.clone()];
    for e in &edits {
        review.push(format!("{}|{}", e.file, digest::hex(e.updated.as_bytes())));
    }
    Ok(Plan {
        head,
        review_digest: digest::of(&review),
        plan_digest,
        edits,
        notes,
    })
}

/// Write the planned files. A failure restores the files already written.
fn apply(repo: &Repo, plan: &Plan) -> Result<usize, String> {
    let todo: Vec<&Edited> = plan.edits.iter().filter(|e| !e.changes.is_empty()).collect();
    for e in &todo {
        let now = repo.read_file(e.file, MAX_MANIFEST)?;
        if digest::hex(&now) != digest::hex(e.original.as_bytes()) {
            return Err(format!("{} changed while waiting for approval; nothing was written.", e.file));
        }
    }
    let mut written: Vec<&Edited> = Vec::new();
    for e in &todo {
        if let Err(err) = write_atomic(&repo.path_file(e.file), e.updated.as_bytes()) {
            for done in &written {
                let _ = write_atomic(&repo.path_file(done.file), done.original.as_bytes());
            }
            return Err(format!("{err} Earlier files were restored; nothing was changed."));
        }
        written.push(*e);
    }
    for e in &todo {
        let back = repo.read_file(e.file, MAX_MANIFEST)?;
        if digest::hex(&back) != digest::hex(e.updated.as_bytes()) {
            return Err(format!("{} could not be verified after writing; check it with git_diff.", e.file));
        }
    }
    Ok(todo.len())
}

pub(super) fn gh_deps_update(ctx: &Ctx, args: &Args) -> Outcome {
    core(ctx, args, &Registries::live())
}

pub(super) fn core(ctx: &Ctx, args: &Args, regs: &Registries) -> Outcome {
    let branch = repo::branch_name(args.str("branch", ""))?;
    let phase = args.str("phase", "prepare");
    if !matches!(phase, "prepare" | "apply") {
        return Err("phase must be prepare or apply.".into());
    }
    let (given_plan, given_review) = (
        args.str("plan_digest", "").trim().to_owned(),
        args.str("review_digest", "").trim().to_owned(),
    );
    let project = args.str("project", ".");
    gate(ctx, Group::RepoActions)?;
    let repo = repo::open(ctx, project)?;
    let plan = build(&repo, &branch, regs)?;

    if phase == "prepare" {
        let changes: Vec<Value> = plan
            .changes()
            .map(|c| json!({"file": c.file, "dependency": c.name, "from": c.from, "to": c.to, "newest_stable": c.latest}))
            .collect();
        return Ok(Output::Json(json!({
            "phase": "prepare",
            "project": repo.shown,
            "branch": branch,
            "head": plan.head,
            "changes": changes,
            "skipped_notes": plan.notes.iter().take(40).map(|n| cut(n, 200)).collect::<Vec<_>>(),
            "plan_digest": plan.plan_digest,
            "review_digest": plan.review_digest,
            "next": "Review the changes. To apply exactly these, call gh_deps_update again with the same branch and project, phase=apply and both digests. The owner then approves on the PC.",
            "note": "Manifests only: no lock file is updated and nothing is installed, built, staged or committed. Registry data is untrusted."
        })));
    }

    if plan.changes().next().is_none() {
        return Err("There is nothing to update.".into());
    }
    if given_plan.is_empty()
        || given_review.is_empty()
        || given_plan != plan.plan_digest
        || given_review != plan.review_digest
    {
        return Err("The digests do not match the current plan (files or newest versions changed). Run phase=prepare again and review it; nothing was written.".into());
    }
    let lines: Vec<String> = plan
        .changes()
        .map(|c| format!("{} {}: {} -> {}", c.file, c.name, c.from, c.to))
        .collect();
    approve(
        "Edit the version requirements in this repository's manifest files. Nothing is installed, run, staged or committed.",
        &fit(
            &[
                format!("Repository: {}", repo.slug.full()),
                format!("Branch: {branch} at {}", short(&plan.head)),
                format!("Plan {} / review {}", short(&plan.plan_digest), short(&plan.review_digest)),
                format!("{} change(s); lock files are not updated:", lines.len()),
            ],
            &lines,
            1400,
        ),
    )?;

    gate(ctx, Group::RepoActions)?;
    let repo = repo::open(ctx, project)?;
    if repo.require_branch(&branch)? != plan.head {
        return Err("HEAD changed while waiting for approval; nothing was written.".into());
    }
    let status = repo.run(
        &["status", "--porcelain=v1", "-z", "--untracked-files=no", "--", "package.json", "Cargo.toml"],
        64 * 1024,
    )?;
    if !status.trim_matches('\0').is_empty() {
        return Err("A manifest changed while waiting for approval; nothing was written.".into());
    }
    let files = apply(&repo, &plan)?;
    Ok(Output::Json(json!({
        "applied": true,
        "project": repo.shown,
        "files_written": files,
        "changes": lines.len(),
        "note": "Only version requirements in the manifests changed. Review with git_diff, update lock files yourself, then use gh_commit."
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::http::testserver::{answer, serve};
    use crate::compat::repo_actions::{json_of, test_args};
    use crate::compat::{approval, caps, testkit::Fixture};
    use repo::fixture::{demo, git};

    #[test]
    fn only_newer_same_major_plain_requirements_are_bumped() {
        assert_eq!(bump("^1.1.0", "1.3.0").as_deref(), Some("^1.3.0"));
        assert_eq!(bump("~1.2.3", "1.2.9").as_deref(), Some("~1.2.9"));
        assert_eq!(bump("1.0.100", "1.0.200").as_deref(), Some("1.0.200"));
        assert_eq!(bump("1.2", "1.3.4").as_deref(), Some("1.3"));
        assert_eq!(bump("^1.2", "1.2.9"), None);
        assert_eq!(bump("^1", "1.9.0"), None);
        assert_eq!(bump("^1.4.0", "1.3.0"), None);
        assert_eq!(bump("^1.4.0", "1.4.0"), None);
        assert_eq!(bump("^1.0.0", "2.0.0"), None);
        assert_eq!(bump("0.2.1", "0.3.0"), None);
        assert_eq!(bump("0.2.1", "0.2.7").as_deref(), Some("0.2.7"));
        for odd in ["*", "latest", ">=1.0.0", "1.x", "git+https://x", "^1.0.0-beta.1", "", "1..2"] {
            assert_eq!(bump(odd, "1.9.9"), None, "{odd}");
        }
        assert_eq!(bump("^1.0.0", "1.9.9-rc.1"), None);
    }

    #[test]
    fn package_json_edits_one_requirement_string_and_keeps_the_rest_byte_for_byte() {
        let text = "{\r\n  \"name\": \"x\",\r\n  \"scripts\": {\"build\": \"rm -rf nothing\"},\r\n  \"dependencies\": {\"left-pad\": \"^1.1.0\", \"@s/pkg\": \"~2.0.0\", \"same\": \"1.0.0\"},\r\n  \"devDependencies\": {\"dup\": \"^1.0.0\", \"local\": \"file:../x\"},\r\n  \"overrides\": {\"dup\": \"^1.0.0\"}\r\n}\r\n";
        let mut seen = Vec::new();
        let mut latest = |eco: &str, name: &str| -> Result<Option<String>, String> {
            seen.push(format!("{eco}:{name}"));
            Ok(Some(match name {
                "left-pad" => "1.3.0",
                "@s/pkg" => "3.0.0",
                "same" => "1.0.0",
                _ => "1.5.0",
            }.to_owned()))
        };
        let mut notes = Vec::new();
        let (updated, changes) = plan_json(text, &mut latest, &mut notes).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!((changes[0].name.as_str(), changes[0].from.as_str(), changes[0].to.as_str()), ("left-pad", "^1.1.0", "^1.3.0"));
        assert_eq!(updated, text.replace("\"^1.1.0\"", "\"^1.3.0\""));
        assert!(notes.iter().any(|n| n.contains("dup") && n.contains("2 times")), "{notes:?}");
        assert!(!seen.iter().any(|s| s.contains("local")), "{seen:?}");
    }

    #[test]
    fn cargo_toml_edits_string_and_inline_table_versions_only() {
        let text = "[package]\nname = \"x\"\n\n[dependencies]\nserde = \"1.0.100\"\nfoo = { version = \"0.2.1\", features = [\"a\"] }\nbar = { git = \"https://example.org/bar\", version = \"1.0.0\" }\nbaz = \"1\"\nlocal = { path = \"../local\" }\n\n[dependencies.multi]\nversion = \"1.0.0\"\n";
        let mut latest = |_: &str, name: &str| -> Result<Option<String>, String> {
            Ok(Some(match name {
                "serde" => "1.0.200",
                "foo" => "0.2.9",
                "baz" => "1.5.0",
                _ => "1.9.0",
            }.to_owned()))
        };
        let mut notes = Vec::new();
        let (updated, changes) = plan_cargo(text, &mut latest, &mut notes).unwrap();
        let names: Vec<&str> = changes.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["foo", "serde"]);
        assert!(notes.iter().any(|n| n.contains("multi")), "{notes:?}");
        assert!(updated.contains("serde = \"1.0.200\""));
        assert!(updated.contains("foo = { version = \"0.2.9\", features = [\"a\"] }"));
        assert!(updated.contains("bar = { git = \"https://example.org/bar\", version = \"1.0.0\" }"));
        assert!(updated.contains("baz = \"1\"\n"));
        assert!(updated.contains("[dependencies.multi]\nversion = \"1.0.0\""));
        assert_eq!(updated.lines().count(), text.lines().count());
    }

    fn registry(f: &Fixture) -> (Registries, std::thread::JoinHandle<Vec<String>>) {
        let _ = f;
        let (port, server) = serve(vec![
            answer("200 OK", "Content-Type: application/json\r\n", br#"{"version":"1.3.0"}"#),
            answer("200 OK", "Content-Type: application/json\r\n", br#"{"crate":{"max_stable_version":"1.0.200"}}"#),
        ]);
        let base = format!("http://127.0.0.1:{port}");
        (
            Registries {
                npm: base.clone(),
                crates: base,
                loopback: true,
            },
            server,
        )
    }

    #[test]
    fn prepare_then_apply_writes_only_the_reviewed_manifest_lines() {
        let f = Fixture::new();
        f.write("Demo/package.json", b"{\"dependencies\": {\"left-pad\": \"^1.1.0\"}}\n");
        f.write("Demo/Cargo.toml", b"[dependencies]\nserde = \"1.0.100\"\n");
        f.write("Demo/Cargo.lock", b"lock\n");
        demo(&f);
        caps::set(&f.ctx.app_root, Group::RepoActions, true).unwrap();
        approval::test_answer(true);
        let ask = json!({"branch":"main","project":"Demo"});
        let (regs, server) = registry(&f);
        let plan = json_of(core(&f.ctx, &test_args("gh_deps_update", ask.clone()), &regs));
        server.join().unwrap();
        assert_eq!(plan["changes"].as_array().unwrap().len(), 2);
        assert_eq!(std::fs::read(f.path("Demo/Cargo.toml")).unwrap(), b"[dependencies]\nserde = \"1.0.100\"\n");

        let mut go = ask.clone();
        go["phase"] = json!("apply");
        go["plan_digest"] = plan["plan_digest"].clone();
        go["review_digest"] = plan["review_digest"].clone();
        // Newest versions differ now: the old digests no longer match.
        let (other, server) = serve_changed();
        let err = core(&f.ctx, &test_args("gh_deps_update", go.clone()), &other).err().unwrap();
        server.join().unwrap();
        assert!(err.contains("digests do not match"), "{err}");

        approval::test_answer(false);
        let (regs, server) = registry(&f);
        let err = core(&f.ctx, &test_args("gh_deps_update", go.clone()), &regs).err().unwrap();
        server.join().unwrap();
        assert!(err.contains("did not approve"), "{err}");
        assert!(git(&f, "Demo", &["status", "--porcelain"]).is_empty());

        approval::test_answer(true);
        let (regs, server) = registry(&f);
        let done = json_of(core(&f.ctx, &test_args("gh_deps_update", go), &regs));
        server.join().unwrap();
        assert_eq!(done["files_written"], 2);
        assert_eq!(std::fs::read(f.path("Demo/package.json")).unwrap(), b"{\"dependencies\": {\"left-pad\": \"^1.3.0\"}}\n");
        assert_eq!(std::fs::read(f.path("Demo/Cargo.toml")).unwrap(), b"[dependencies]\nserde = \"1.0.200\"\n");
        assert_eq!(std::fs::read(f.path("Demo/Cargo.lock")).unwrap(), b"lock\n");
        assert_eq!(git(&f, "Demo", &["rev-list", "--count", "HEAD"]), "1");
        assert!(git(&f, "Demo", &["diff", "--cached", "--name-only"]).is_empty());
    }

    fn serve_changed() -> (Registries, std::thread::JoinHandle<Vec<String>>) {
        let (port, server) = serve(vec![
            answer("200 OK", "Content-Type: application/json\r\n", br#"{"version":"1.4.0"}"#),
            answer("200 OK", "Content-Type: application/json\r\n", br#"{"crate":{"max_stable_version":"1.0.200"}}"#),
        ]);
        let base = format!("http://127.0.0.1:{port}");
        (
            Registries {
                npm: base.clone(),
                crates: base,
                loopback: true,
            },
            server,
        )
    }

    #[test]
    fn dirty_manifests_wrong_branch_and_bad_phase_are_refused() {
        let f = Fixture::new();
        f.write("Demo/package.json", b"{\"dependencies\": {}}\n");
        demo(&f);
        caps::set(&f.ctx.app_root, Group::RepoActions, true).unwrap();
        let regs = Registries {
            npm: "http://127.0.0.1:9".into(),
            crates: "http://127.0.0.1:9".into(),
            loopback: true,
        };
        f.write("Demo/package.json", b"{\"dependencies\": {\"a\": \"1.0.0\"}}\n");
        let ask = |v: Value| core(&f.ctx, &test_args("gh_deps_update", v), &regs);
        assert!(ask(json!({"branch":"main","project":"Demo"})).err().unwrap().contains("uncommitted"));
        assert!(ask(json!({"branch":"feature","project":"Demo"})).err().unwrap().contains("never switch"));
        assert!(ask(json!({"branch":"main","project":"Demo","phase":"install"})).is_err());
    }
}
