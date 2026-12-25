//! `skill_install_from_github` and `skill_update_check`: text-only skills from public GitHub.
//!
//! * Fixed hosts only: `api.github.com` (directory listing) and `raw.githubusercontent.com`
//!   (one `SKILL.md` per skill). No credentials, no redirects, no other host, no clone.
//! * Only `SKILL.md` is imported: bounded, UTF-8, control and direction-override characters
//!   removed, line endings normalised. The library's own rules then run on it (no credentials,
//!   size, name) through its normal `skill_create` tool; nothing is executed, installed or
//!   loaded, and an existing skill is never overwritten.
//! * A small `SOURCE.md` records where the text came from and its SHA-256, so
//!   `skill_update_check` can later tell whether upstream changed. It never updates anything.
use super::{approve, cut, digest, fit, gate, repo::{owner_ok, repo_ok}};
use crate::compat::{Args, Ctx, Group, Outcome, Output, check_args, find, http};
use serde_json::{Value, json};
use std::time::Duration;

const MAX_MD: usize = 60_000;
const MAX_LISTING: usize = 1024 * 1024;
const MAX_CANDIDATES: usize = 30;
const MAX_INSTALL: usize = 20;
const MAX_CHECK: usize = 20;
const SOURCE_FILE: &str = "SOURCE.md";

/// Fixed hosts. `live()` is the only value production code builds.
pub(super) struct Hosts {
    pub api: String,
    pub raw: String,
    pub loopback: bool,
}

impl Hosts {
    pub(super) fn live() -> Self {
        Self {
            api: "https://api.github.com".into(),
            raw: "https://raw.githubusercontent.com".into(),
            loopback: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Source {
    pub owner: String,
    pub repo: String,
    pub git_ref: Option<String>,
    pub path: Vec<String>,
}

impl Source {
    fn url(&self) -> String {
        format!("https://github.com/{}/{}", self.owner, self.repo)
    }
}

fn seg_ok(s: &str) -> bool {
    (1..=100).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(super) fn parse_source(url: &str) -> Result<Source, String> {
    const BAD: &str = "Use a public GitHub address such as https://github.com/OWNER/REPO or https://github.com/OWNER/REPO/tree/BRANCH/path/to/skills (https only, no credentials, no query).";
    let url = url.trim();
    let prefix = url.get(..19).ok_or(BAD)?;
    if !prefix.eq_ignore_ascii_case("https://github.com/") {
        return Err(BAD.into());
    }
    let rest = &url[19..];
    if rest.contains(['?', '#', '\\', '%']) || rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BAD.into());
    }
    let rest = rest.trim_end_matches('/');
    let mut parts = rest.split('/');
    let owner = parts.next().unwrap_or("");
    let raw_repo = parts.next().unwrap_or("");
    let repo = raw_repo.strip_suffix(".git").unwrap_or(raw_repo);
    if !owner_ok(owner) || !repo_ok(repo) {
        return Err(BAD.into());
    }
    let tail: Vec<&str> = parts.collect();
    let (git_ref, path): (Option<String>, Vec<String>) = match tail.as_slice() {
        [] => (None, Vec::new()),
        ["tree", r, rest @ ..] if seg_ok(r) => (
            Some((*r).to_owned()),
            rest.iter().map(|s| (*s).to_owned()).collect(),
        ),
        _ => return Err(BAD.into()),
    };
    if path.len() > 6 || !path.iter().all(|s| seg_ok(s)) {
        return Err(BAD.into());
    }
    Ok(Source {
        owner: owner.to_owned(),
        repo: repo.to_owned(),
        git_ref,
        path,
    })
}

/// The library's own skill-name rule: lowercase letters, digits and single hyphens.
fn skill_name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
}

// ------------------------------------------------------------------ fetching

fn get(hosts: &Hosts, url: &str, accept: &str, max: usize) -> Result<http::Response, String> {
    let headers = [
        ("Accept", accept.to_owned()),
        ("User-Agent", "PCBridge4".to_owned()),
        ("X-GitHub-Api-Version", "2022-11-28".to_owned()),
    ];
    let response = http::send(&http::Request {
        method: "GET",
        url,
        headers: &headers,
        body: &[],
        max_bytes: max,
        timeout: Duration::from_secs(30),
        redirects: 0,
        loopback: hosts.loopback,
    })?;
    match response.status {
        200 | 404 => Ok(response),
        403 | 429 => Err("GitHub's anonymous rate limit was reached; try again later.".into()),
        status => Err(format!("GitHub answered with status {status}.")),
    }
}

/// Entries of one directory as `(name, is_dir)`.
fn list_dir(hosts: &Hosts, src: &Source, dir: &[String]) -> Result<Vec<(String, bool)>, String> {
    let mut url = format!(
        "{}/repos/{}/{}/contents/{}",
        hosts.api,
        src.owner,
        src.repo,
        dir.join("/")
    );
    if let Some(r) = &src.git_ref {
        url.push_str(&format!("?ref={r}"));
    }
    let response = get(hosts, &url, "application/vnd.github+json", MAX_LISTING)?;
    if response.status == 404 {
        return Err("That repository, branch or folder was not found (only public repositories work).".into());
    }
    if response.truncated {
        return Err("The folder listing is too large.".into());
    }
    let value: Value = serde_json::from_slice(&response.body)
        .map_err(|_| "GitHub's folder listing could not be read.".to_owned())?;
    let Some(items) = value.as_array() else {
        return Err("That address is a file, not a folder.".into());
    };
    Ok(items
        .iter()
        .take(300)
        .filter_map(|item| {
            let name = item["name"].as_str().filter(|n| seg_ok(n))?;
            Some((name.to_owned(), item["type"].as_str() == Some("dir")))
        })
        .collect())
}

/// Raw `SKILL.md` bytes of one folder; `None` when the folder has none.
fn fetch_md(hosts: &Hosts, src: &Source, dir: &[String]) -> Result<Option<Vec<u8>>, String> {
    let mut url = format!(
        "{}/{}/{}/{}",
        hosts.raw,
        src.owner,
        src.repo,
        src.git_ref.as_deref().unwrap_or("HEAD")
    );
    for part in dir {
        url.push('/');
        url.push_str(part);
    }
    url.push_str("/SKILL.md");
    let response = get(hosts, &url, "text/plain", MAX_MD + 1)?;
    if response.status == 404 {
        return Ok(None);
    }
    if response.truncated || response.body.len() > MAX_MD {
        return Err(format!("SKILL.md is larger than {MAX_MD} bytes."));
    }
    Ok(Some(response.body))
}

/// Plain UTF-8 text: BOM, control (except tab and newline) and direction-override characters
/// removed, CRLF and lone CR turned into LF.
pub(super) fn sanitize(bytes: &[u8]) -> Result<String, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "SKILL.md is not UTF-8 text.".to_owned())?;
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let clean: String = text
        .chars()
        .filter(|c| {
            !((c.is_control() && !matches!(c, '\n' | '\t'))
                || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'))
        })
        .collect();
    if clean.trim().is_empty() {
        return Err("SKILL.md is empty.".into());
    }
    Ok(clean)
}

/// `key: value` from the leading `---` block, if any.
fn front(text: &str, key: &str) -> Option<String> {
    let mut lines = text.lines();
    if lines.next()?.trim() != "---" {
        return None;
    }
    for line in lines {
        if line.trim() == "---" {
            break;
        }
        if let Some(v) = line.strip_prefix(key).and_then(|r| r.strip_prefix(':')) {
            return Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
        }
    }
    None
}

pub(super) struct Candidate {
    pub name: String,
    pub dir: Vec<String>,
    pub text: String,
    pub sha256: String,
    pub about: String,
}

fn candidate(name: String, dir: Vec<String>, bytes: &[u8]) -> Result<Candidate, String> {
    if !skill_name_ok(&name) {
        return Err(format!(
            "{}: not a valid skill name (lowercase letters, digits and single hyphens).",
            cut(&name, 60)
        ));
    }
    let text = sanitize(bytes).map_err(|e| format!("{name}: {e}"))?;
    if let Some(declared) = front(&text, "name")
        && declared != name
    {
        return Err(format!("{name}: SKILL.md declares a different name ({}).", cut(&declared, 60)));
    }
    Ok(Candidate {
        about: cut(&front(&text, "description").unwrap_or_default(), 160),
        sha256: digest::hex(text.as_bytes()),
        name,
        dir,
        text,
    })
}

fn discover(hosts: &Hosts, src: &Source) -> Result<(Vec<Candidate>, Vec<String>), String> {
    let mut found = Vec::new();
    let mut skipped = Vec::new();
    if let Some(bytes) = fetch_md(hosts, src, &src.path)? {
        let name = src.path.last().cloned().unwrap_or_else(|| src.repo.to_ascii_lowercase());
        match candidate(name, src.path.clone(), &bytes) {
            Ok(c) => found.push(c),
            Err(why) => skipped.push(why),
        }
        return Ok((found, skipped));
    }
    let mut base = src.path.clone();
    let mut listing = list_dir(hosts, src, &base)?;
    if base.is_empty() && listing.iter().any(|(n, d)| *d && n == "skills") {
        base.push("skills".to_owned());
        listing = list_dir(hosts, src, &base)?;
    }
    for (name, is_dir) in listing.into_iter().take(MAX_CANDIDATES * 2) {
        if !is_dir {
            continue;
        }
        if found.len() + skipped.len() >= MAX_CANDIDATES {
            skipped.push(format!("More than {MAX_CANDIDATES} folders; the rest were not checked."));
            break;
        }
        let mut dir = base.clone();
        dir.push(name.clone());
        let Some(bytes) = fetch_md(hosts, src, &dir)? else {
            continue;
        };
        match candidate(name, dir, &bytes) {
            Ok(c) => found.push(c),
            Err(why) => skipped.push(why),
        }
    }
    Ok((found, skipped))
}

fn source_text(src: &Source, c: &Candidate) -> String {
    format!(
        "source: {}\npath: {}\nref: {}\nsha256: {}\n\nImported as text only from public GitHub. Nothing in this skill is installed or run automatically.\n",
        src.url(),
        if c.dir.is_empty() { ".".to_owned() } else { c.dir.join("/") },
        src.git_ref.as_deref().unwrap_or("HEAD"),
        c.sha256
    )
}

// ------------------------------------------------------------------ library access

fn lib(ctx: &Ctx, tool: &str, args: Value) -> Result<Output, String> {
    let t = find(tool).ok_or_else(|| "The skill library is not available in this build.".to_owned())?;
    let checked = check_args(t, Some(&args))?;
    (t.run)(ctx, &checked)
}

fn stored_names(ctx: &Ctx) -> Result<Vec<String>, String> {
    match lib(ctx, "skill_list", json!({}))? {
        Output::Json(v) => Ok(v["skills"]
            .as_array()
            .map(|a| a.iter().filter_map(|s| s["name"].as_str().map(str::to_owned)).collect())
            .unwrap_or_default()),
        _ => Err("The skill library answered unexpectedly.".into()),
    }
}

// ------------------------------------------------------------------ tools

pub(super) fn skill_install_from_github(ctx: &Ctx, args: &Args) -> Outcome {
    install_core(ctx, args, &Hosts::live())
}

pub(super) fn install_core(ctx: &Ctx, args: &Args, hosts: &Hosts) -> Outcome {
    let src = parse_source(args.str("url", ""))?;
    let wanted: Vec<String> = match args.raw("names") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > MAX_INSTALL {
                return Err(format!("Name at most {MAX_INSTALL} skills per call."));
            }
            let mut names = Vec::new();
            for item in items {
                let name = item.as_str().ok_or("names must be a list of text.")?.trim();
                if !skill_name_ok(name) {
                    return Err(format!("'{}' is not a valid skill name.", cut(name, 60)));
                }
                names.push(name.to_owned());
            }
            names
        }
        Some(_) => return Err("names must be a list of text.".into()),
    };
    let all = args.flag("install_all", false);
    gate(ctx, Group::SkillImports)?;
    let (found, skipped) = discover(hosts, &src)?;
    let stored = stored_names(ctx)?;

    if wanted.is_empty() && !all {
        return Ok(Output::Json(json!({
            "installed": false,
            "source": src.url(),
            "available": found.iter().map(|c| json!({
                "name": c.name, "bytes": c.text.len(), "sha256": c.sha256,
                "description": c.about, "already_stored": stored.contains(&c.name)
            })).collect::<Vec<_>>(),
            "skipped": skipped,
            "next": "Call again with names=[...] or install_all=true to store the chosen skills as text. The owner approves on the PC first.",
            "note": "Untrusted GitHub text. Nothing was stored."
        })));
    }

    let mut picked: Vec<&Candidate> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    for name in &wanted {
        if !found.iter().any(|c| &c.name == name) {
            return Err(format!(
                "No skill named {name} at that address. Available: {}",
                found.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", ")
            ));
        }
    }
    for c in &found {
        if !all && !wanted.contains(&c.name) {
            continue;
        }
        if stored.contains(&c.name) {
            notes.push(format!("{}: a skill with this name is already stored; not overwritten.", c.name));
            continue;
        }
        picked.push(c);
    }
    picked.truncate(MAX_INSTALL);
    if picked.is_empty() {
        return Ok(Output::Json(json!({"installed": false, "stored": [], "notes": notes, "skipped": skipped})));
    }

    let lines: Vec<String> = picked
        .iter()
        .map(|c| format!("{} ({} bytes, sha256 {})", c.name, c.text.len(), &c.sha256[..12]))
        .collect();
    approve(
        "Store GitHub text as skills in the PC Bridge 4 library. Text only; nothing is run or installed.",
        &fit(
            &[
                format!("Source: {}", src.url()),
                format!("Reference: {}", src.git_ref.as_deref().unwrap_or("HEAD")),
                "Stores SKILL.md plus a small SOURCE.md; no other file is fetched.".to_owned(),
                format!("{} skill(s):", lines.len()),
            ],
            &lines,
            1400,
        ),
    )?;

    gate(ctx, Group::SkillImports)?;
    let mut results = Vec::new();
    for c in picked {
        let outcome = lib(
            ctx,
            "skill_create",
            json!({"name": c.name, "content": c.text, "files": {"SOURCE.md": source_text(&src, c)}}),
        );
        results.push(match outcome {
            Ok(_) => json!({"name": c.name, "stored": true, "sha256": c.sha256}),
            Err(why) => json!({"name": c.name, "stored": false, "reason": cut(&why, 300)}),
        });
    }
    Ok(Output::Json(json!({
        "installed": true,
        "source": src.url(),
        "results": results,
        "notes": notes,
        "skipped": skipped,
        "note": "Stored as inert text. Read it with skill_read before following anything in it."
    })))
}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix(key).and_then(|r| r.strip_prefix(": ")))
        .map(str::trim)
}

pub(super) fn skill_update_check(ctx: &Ctx, args: &Args) -> Outcome {
    update_core(ctx, args, &Hosts::live())
}

pub(super) fn update_core(ctx: &Ctx, _args: &Args, hosts: &Hosts) -> Outcome {
    gate(ctx, Group::SkillImports)?;
    let names = stored_names(ctx)?;
    let mut rows = Vec::new();
    let mut checked = 0usize;
    let mut not_checked = 0usize;
    for name in names {
        let Ok(Output::Text(text)) = lib(ctx, "skill_read", json!({"name": name, "path": SOURCE_FILE})) else {
            continue;
        };
        let (Some(source), Some(path), Some(git_ref), Some(old)) = (
            field(&text, "source"),
            field(&text, "path"),
            field(&text, "ref"),
            field(&text, "sha256"),
        ) else {
            continue;
        };
        if checked >= MAX_CHECK {
            not_checked += 1;
            continue;
        }
        let mut src = match parse_source(source) {
            Ok(s) if s.path.is_empty() && s.git_ref.is_none() => s,
            _ => {
                rows.push(json!({"name": name, "status": "unknown source in SOURCE.md"}));
                continue;
            }
        };
        if !seg_ok(git_ref) {
            rows.push(json!({"name": name, "status": "unknown ref in SOURCE.md"}));
            continue;
        }
        src.git_ref = Some(git_ref.to_owned());
        let dir: Vec<String> = if path == "." {
            Vec::new()
        } else {
            path.split('/').map(str::to_owned).collect()
        };
        if dir.len() > 6 || !dir.iter().all(|s| seg_ok(s)) {
            rows.push(json!({"name": name, "status": "unknown path in SOURCE.md"}));
            continue;
        }
        checked += 1;
        let status = match fetch_md(hosts, &src, &dir) {
            Ok(None) => "removed upstream".to_owned(),
            Ok(Some(bytes)) => match sanitize(&bytes) {
                Ok(new) if digest::hex(new.as_bytes()) == old => "unchanged".to_owned(),
                Ok(_) => "update available: review it upstream, then change the stored skill with skill_update".to_owned(),
                Err(why) => format!("upstream text refused: {why}"),
            },
            Err(why) => format!("could not check: {}", cut(&why, 120)),
        };
        rows.push(json!({"name": name, "source": src.url(), "path": path, "ref": git_ref, "status": status}));
    }
    Ok(Output::Json(json!({
        "checked": checked,
        "not_checked": not_checked,
        "skills": rows,
        "note": "Read-only: nothing was downloaded into the library or changed. Only skills imported from GitHub by this bridge have a SOURCE.md."
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::http::testserver::{answer, serve};
    use crate::compat::repo_actions::{json_of, test_args};
    use crate::compat::{approval, caps, testkit::Fixture};

    const SKILL: &str = "---\nname: alpha\ndescription: \"Does alpha things\"\n---\n\n# Alpha\nSteps.\n";

    fn hosts(port: u16) -> Hosts {
        let base = format!("http://127.0.0.1:{port}");
        Hosts {
            api: base.clone(),
            raw: base,
            loopback: true,
        }
    }

    fn json_ok(body: &str) -> Vec<u8> {
        answer("200 OK", "Content-Type: application/json\r\n", body.as_bytes())
    }

    fn text_ok(body: &[u8]) -> Vec<u8> {
        answer("200 OK", "Content-Type: text/plain\r\n", body)
    }

    fn missing() -> Vec<u8> {
        answer("404 Not Found", "", b"Not Found")
    }

    fn on(f: &Fixture, yes: bool) {
        caps::set(&f.ctx.app_root, Group::SkillImports, true).unwrap();
        approval::test_answer(yes);
    }

    #[test]
    fn only_plain_public_github_addresses_parse() {
        let s = parse_source("https://github.com/octo/skills").unwrap();
        assert_eq!((s.owner.as_str(), s.repo.as_str(), s.git_ref.clone(), s.path.len()), ("octo", "skills", None, 0));
        let s = parse_source("https://github.com/octo/skills.git/tree/v1.0/skills/pack/").unwrap();
        assert_eq!(s.git_ref.as_deref(), Some("v1.0"));
        assert_eq!(s.path, ["skills", "pack"]);
        for bad in [
            "http://github.com/octo/skills",
            "https://evil.example/octo/skills",
            "https://github.com.evil.example/octo/skills",
            "https://me:pw@github.com/octo/skills",
            "https://github.com/octo/skills?x=1",
            "https://github.com/octo/skills/blob/main/a.md",
            "https://github.com/octo/skills/tree/main/../x",
            "https://github.com/octo/skills/tree/main/.git",
            "https://github.com/octo/skills/tree/ma%69n",
            "https://github.com/-octo/skills",
            "git@github.com:octo/skills.git",
            "",
        ] {
            assert!(parse_source(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn skill_text_is_sanitized_and_bounded() {
        assert_eq!(sanitize(b"\xef\xbb\xbfA\r\nB\rC\x00\x07\xe2\x80\xaeD").unwrap(), "A\nB\nCD");
        assert!(sanitize(b"\xff\xfe").is_err() && sanitize(b" \n ").is_err());
        assert!(candidate("Bad_Name".into(), vec![], SKILL.as_bytes()).is_err());
        assert!(candidate("beta".into(), vec![], SKILL.as_bytes()).err().unwrap().contains("different name"));
        let c = candidate("alpha".into(), vec!["alpha".into()], SKILL.as_bytes()).unwrap();
        assert_eq!(c.about, "Does alpha things");
        assert_eq!(c.sha256.len(), 64);
    }

    #[test]
    fn installs_chosen_skills_as_text_after_approval_and_never_overwrites() {
        let f = Fixture::new();
        let ask = json!({"url":"https://github.com/octo/skills/tree/main/skills","names":["alpha"]});
        let sequence = || {
            vec![
                missing(),
                json_ok(r#"[{"name":"alpha","type":"dir"},{"name":"README.md","type":"file"},{"name":"beta","type":"dir"}]"#),
                text_ok(SKILL.as_bytes()),
                missing(),
            ]
        };
        let (port, server) = serve(sequence());
        assert!(install_core(&f.ctx, &test_args("skill_install_from_github", ask.clone()), &hosts(port))
            .err()
            .unwrap()
            .contains("turned off"));
        on(&f, false);
        let err = install_core(&f.ctx, &test_args("skill_install_from_github", ask.clone()), &hosts(port)).err().unwrap();
        assert!(err.contains("did not approve"), "{err}");
        let seen = server.join().unwrap();
        assert!(seen[1].starts_with("GET /repos/octo/skills/contents/skills?ref=main HTTP/1.1"), "{}", seen[1]);
        assert!(seen[2].starts_with("GET /octo/skills/main/skills/alpha/SKILL.md HTTP/1.1"), "{}", seen[2]);
        let listed = f.json("skill_list", json!({}));
        assert_eq!(listed["count"], 0);

        approval::test_answer(true);
        let (port, server) = serve(sequence());
        let done = json_of(install_core(&f.ctx, &test_args("skill_install_from_github", ask.clone()), &hosts(port)));
        server.join().unwrap();
        assert_eq!(done["installed"], true);
        assert_eq!(done["results"][0]["stored"], true);
        let md = f.json("skill_read", json!({"name":"alpha"}));
        assert!(md.as_str().unwrap().contains("# Alpha"));
        let source = f.json("skill_read", json!({"name":"alpha","path":"SOURCE.md"}));
        let source = source.as_str().unwrap();
        assert!(source.contains("source: https://github.com/octo/skills") && source.contains("path: skills/alpha"), "{source}");

        // Same name again: reported, not overwritten, and no approval is asked for.
        approval::test_answer(false);
        let (port, server) = serve(sequence());
        let again = json_of(install_core(&f.ctx, &test_args("skill_install_from_github", ask), &hosts(port)));
        server.join().unwrap();
        assert_eq!(again["installed"], false);
        assert!(again["notes"][0].as_str().unwrap().contains("already stored"));
    }

    #[test]
    fn without_names_it_only_lists_and_credential_text_is_refused_by_the_library() {
        let f = Fixture::new();
        on(&f, true);
        let leaky = "---\nname: leaky\ndescription: x\n---\npassword = hunter2hunter2abc\n";
        let (port, server) = serve(vec![
            missing(),
            json_ok(r#"[{"name":"leaky","type":"dir"}]"#),
            text_ok(leaky.as_bytes()),
        ]);
        let list = json_of(install_core(
            &f.ctx,
            &test_args("skill_install_from_github", json!({"url":"https://github.com/octo/skills"})),
            &hosts(port),
        ));
        server.join().unwrap();
        assert_eq!(list["installed"], false);
        assert_eq!(list["available"][0]["name"], "leaky");

        let (port, server) = serve(vec![
            missing(),
            json_ok(r#"[{"name":"leaky","type":"dir"}]"#),
            text_ok(leaky.as_bytes()),
        ]);
        let done = json_of(install_core(
            &f.ctx,
            &test_args("skill_install_from_github", json!({"url":"https://github.com/octo/skills","install_all":true})),
            &hosts(port),
        ));
        server.join().unwrap();
        assert_eq!(done["results"][0]["stored"], false);
        assert_eq!(f.json("skill_list", json!({}))["count"], 0);
    }

    #[test]
    fn update_check_compares_digests_and_changes_nothing() {
        let f = Fixture::new();
        on(&f, true);
        let (port, server) = serve(vec![text_ok(SKILL.as_bytes())]);
        json_of(install_core(
            &f.ctx,
            &test_args(
                "skill_install_from_github",
                json!({"url":"https://github.com/octo/alpha","names":["alpha"]}),
            ),
            &hosts(port),
        ));
        server.join().unwrap();

        let check = |body: Vec<u8>| {
            let (port, server) = serve(vec![body]);
            let out = json_of(update_core(&f.ctx, &test_args("skill_update_check", json!({})), &hosts(port)));
            server.join().unwrap();
            out["skills"][0]["status"].as_str().unwrap().to_owned()
        };
        assert_eq!(check(text_ok(SKILL.as_bytes())), "unchanged");
        assert!(check(text_ok(b"---\nname: alpha\n---\nnew text\n")).starts_with("update available"));
        assert_eq!(check(missing()), "removed upstream");
        assert!(f.json("skill_read", json!({"name":"alpha"})).as_str().unwrap().contains("# Alpha"));
    }
}
