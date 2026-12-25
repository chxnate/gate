//! Approved repository actions and text-only GitHub skill imports.
//!
//! Five repository tools (`Group::RepoActions`) and two skill tools (`Group::SkillImports`) share
//! one table. Every writer asks the owner on the PC with the exact plan, then re-checks the
//! permission group, the repository and HEAD before it acts. Details live in the children:
//! `commit`, `remote` (pull, push, pull request), `manifests` (dependency requirement edits),
//! `skills` (text-only imports), `repo` (the hardened repository and token handling) and
//! `digest` (SHA-256 review digests).
//!
//! Setup on this PC, done by the owner and never by a client:
//! * turn on "Repository actions" and/or "GitHub skill imports" in the PC Bridge 4 window;
//! * for push, pull, pull requests and for registry-free GitHub access, save a GitHub token as a
//!   Windows Credential Manager *generic credential* with the address `PCBridge4/GitHubToken`
//!   (the token is the password field). Skill imports use no token at all.
mod commit;
mod digest;
mod manifests;
mod remote;
mod repo;
mod skills;

use super::{Ctx, Effect, Group, Tool, approval, caps, redact::redact};
use serde_json::{Value, json};

fn gate(ctx: &Ctx, group: Group) -> Result<(), String> {
    if caps::enabled(&ctx.app_root, group) {
        Ok(())
    } else {
        Err(format!(
            "\"{}\" is turned off on this PC. The owner can turn it on in PC Bridge 4 > Modules > Tool permissions.",
            group.label()
        ))
    }
}

fn approve(action: &str, detail: &str) -> Result<(), String> {
    approval::ask(action, detail)
}

fn short(digest: &str) -> &str {
    &digest[..digest.len().min(12)]
}

fn cut(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// The approval box shows 1500 characters: head lines first, then as many list items as fit.
fn fit(head: &[String], items: &[String], max: usize) -> String {
    let mut out = head.join("\n");
    let mut shown = 0;
    for item in items {
        let line = format!("\n  - {}", cut(item, 160));
        if out.chars().count() + line.chars().count() > max.saturating_sub(40) {
            break;
        }
        out.push_str(&line);
        shown += 1;
    }
    if shown < items.len() {
        out.push_str(&format!("\n  ...and {} more", items.len() - shown));
    }
    out
}

/// Text that will be published or committed in the owner's name: bounded, no control or
/// direction-override characters, nothing that looks like a credential.
fn text_ok(label: &str, raw: &str, max: usize, multiline: bool) -> Result<String, String> {
    let text = raw.replace("\r\n", "\n");
    let text = text.trim().to_owned();
    if text.is_empty() {
        return Err(format!("{label} is empty."));
    }
    if text.chars().count() > max {
        return Err(format!("{label} is longer than {max} characters."));
    }
    let odd = |c: char| {
        (c.is_control() && !matches!(c, '\n' | '\t'))
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
    };
    if text.chars().any(odd) || (!multiline && text.contains('\n')) {
        return Err(format!("{label} has control characters or line breaks that are not allowed."));
    }
    if redact(&text).1 {
        return Err(format!("{label} looks like it contains a credential, so it is not used."));
    }
    Ok(text)
}

// ------------------------------------------------------------------ schemas

fn project() -> Value {
    json!({"type":"string","maxLength":1000,"default":".",
        "description":"Ordinary Git repository folder inside a workspace root. Its origin must be a plain https://github.com/OWNER/REPO address. May be omitted when exactly one repository exists."})
}

fn branch() -> Value {
    json!({"type":"string","maxLength":100,
        "description":"The branch that is currently checked out. These tools never switch branches."})
}

fn phase(second: &str) -> Value {
    json!({"type":"string","maxLength":10,"default":"prepare","enum":["prepare", second],
        "description":"prepare shows the exact plan and a digest and changes nothing; the second phase needs the digest and the owner's approval on the PC."})
}

fn digest_arg(what: &str) -> Value {
    json!({"type":"string","maxLength":64,"default":"","description":what})
}

pub(super) const TOOLS: &[Tool] = &[
    Tool {
        name: "gh_commit",
        description: "Commit exactly the reviewed changed files to the checked-out branch of a workspace repository, locally. phase=prepare lists the files, their diff and a review_digest; phase=commit needs that digest and the owner's approval on the PC, stages only the reviewed paths and commits with hooks and signing off. Never pushes, never switches branch, never writes Git config. Credential-like files and lines are refused.",
        effect: Effect::Write,
        group: Some(Group::RepoActions),
        open_world: false,
        schema: || {
            json!({
                "branch": branch(),
                "message": {"type":"string","maxLength":2000,"description":"Commit message."},
                "project": project(),
                "phase": phase("commit"),
                "review_digest": digest_arg("The review_digest returned by phase=prepare."),
                "paths": {"type":"array","items":{"type":"string"},"maxItems":100,
                    "description":"Changed files to commit, relative to the repository. Omit to commit every changed file (at most 100)."}
            })
        },
        required: &["branch", "message"],
        run: commit::gh_commit,
    },
    Tool {
        name: "gh_deps_update",
        description: "Bump version requirements of direct dependencies in the repository's package.json and Cargo.toml to the newest stable same-major release (package names go to the public npm and crates.io registries). phase=prepare shows the exact edits and two digests; phase=apply needs both and the owner's approval on the PC, then edits only those requirement strings. Runs no package manager or script, leaves lock files alone, stages and commits nothing.",
        effect: Effect::Write,
        group: Some(Group::RepoActions),
        open_world: true,
        schema: || {
            json!({
                "branch": branch(),
                "project": project(),
                "phase": phase("apply"),
                "plan_digest": digest_arg("The plan_digest returned by phase=prepare."),
                "review_digest": digest_arg("The review_digest returned by phase=prepare.")
            })
        },
        required: &["branch"],
        run: manifests::gh_deps_update,
    },
    Tool {
        name: "gh_pr_create",
        description: "Open one pull request on GitHub from the checked-out branch (already pushed) into the repository's default branch, using the owner's saved GitHub token. The owner approves the exact repository, branches, title and body on the PC first.",
        effect: Effect::Write,
        group: Some(Group::RepoActions),
        open_world: true,
        schema: || {
            json!({
                "branch": branch(),
                "title": {"type":"string","maxLength":256,"description":"Pull request title (one line)."},
                "body": {"type":"string","maxLength":10000,"default":"","description":"Pull request description."},
                "project": project()
            })
        },
        required: &["branch", "title"],
        run: remote::gh_pr_create,
    },
    Tool {
        name: "gh_pull",
        description: "Fetch the named branch from the repository's own GitHub origin and fast-forward the checked-out branch to it. Fast-forward only, tracked files must be clean, hooks off, no branch switch. The owner approves on the PC first and the saved GitHub token is used.",
        effect: Effect::Write,
        group: Some(Group::RepoActions),
        open_world: true,
        schema: || json!({"branch": branch(), "project": project()}),
        required: &["branch"],
        run: remote::gh_pull,
    },
    Tool {
        name: "gh_push",
        description: "Push the checked-out branch to the repository's own GitHub origin as one plain refspec: never forced, no tags, no other refs, hooks off. Outgoing commits are checked for protected files and credential lines. The owner approves the exact plan on the PC first and the saved GitHub token is used.",
        effect: Effect::Write,
        group: Some(Group::RepoActions),
        open_world: true,
        schema: || json!({"branch": branch(), "project": project()}),
        required: &["branch"],
        run: remote::gh_push,
    },
    Tool {
        name: "skill_install_from_github",
        description: "Import skills as inert text from a public GitHub repository (https://github.com/OWNER/REPO or .../tree/BRANCH/path). Only each folder's SKILL.md is fetched, from api.github.com and raw.githubusercontent.com, sanitized and bounded, and stored through the skill library; a small SOURCE.md records its origin. Without names or install_all it only lists what is available. The owner approves the exact list on the PC. Nothing is executed, installed or overwritten.",
        effect: Effect::Write,
        group: Some(Group::SkillImports),
        open_world: true,
        schema: || {
            json!({
                "url": {"type":"string","maxLength":300,"description":"Public GitHub repository or folder address."},
                "names": {"type":"array","items":{"type":"string"},"maxItems":20,
                    "description":"Skill folder names to import (lowercase letters, digits and hyphens)."},
                "install_all": {"type":"boolean","default":false,"description":"Import every skill found (at most 20)."}
            })
        },
        required: &["url"],
        run: skills::skill_install_from_github,
    },
    Tool {
        name: "skill_update_check",
        description: "Check whether skills imported from GitHub by this bridge changed upstream (read-only): compares the stored SHA-256 with the current public SKILL.md. Downloads nothing into the library and changes nothing.",
        effect: Effect::Read,
        group: Some(Group::SkillImports),
        open_world: true,
        schema: || json!({}),
        required: &[],
        run: skills::skill_update_check,
    },
];

#[cfg(test)]
fn test_args(name: &str, value: Value) -> super::Args {
    let tool = TOOLS.iter().find(|t| t.name == name).expect("tool in this table");
    super::check_args(tool, Some(&value)).expect("valid arguments")
}

#[cfg(test)]
fn json_of(outcome: super::Outcome) -> Value {
    match outcome.expect("successful call") {
        super::Output::Json(v) => v,
        _ => panic!("expected JSON"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{Args, testkit::Fixture};
    use serde_json::Map;

    #[test]
    fn table_names_groups_and_schemas_match_the_contract() {
        let names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(
            names,
            ["gh_commit", "gh_deps_update", "gh_pr_create", "gh_pull", "gh_push", "skill_install_from_github", "skill_update_check"]
        );
        for tool in TOOLS {
            let want = if tool.name.starts_with("skill_") { Group::SkillImports } else { Group::RepoActions };
            assert_eq!(tool.group, Some(want), "{}", tool.name);
            let schema = (tool.schema)();
            for key in tool.required {
                assert!(schema.get(*key).is_some(), "{} {key}", tool.name);
            }
            for (_, rule) in schema.as_object().unwrap() {
                assert!(rule["type"].is_string(), "{}", tool.name);
            }
            let writer = tool.effect == Effect::Write;
            assert_eq!(writer, tool.name != "skill_update_check", "{}", tool.name);
            assert_eq!(tool.open_world, tool.name != "gh_commit", "{}", tool.name);
        }
        // No tool takes a raw address, command, remote, ref spec or force flag.
        for tool in TOOLS {
            let schema = (tool.schema)();
            for key in schema.as_object().unwrap().keys() {
                assert!(
                    !["remote", "refspec", "force", "args", "command", "config", "token", "host"].contains(&key.as_str()),
                    "{} {key}",
                    tool.name
                );
            }
        }
    }

    #[test]
    fn every_tool_is_off_until_the_owner_enables_its_group() {
        let f = Fixture::new();
        for tool in TOOLS {
            let err = crate::compat::call(tool, &f.ctx, &Args(Map::new())).err().unwrap();
            assert!(err.contains("turned off"), "{}: {err}", tool.name);
        }
    }

    #[test]
    fn text_and_approval_helpers_are_bounded() {
        assert_eq!(text_ok("t", "  Hello\r\nworld ", 50, true).unwrap(), "Hello\nworld");
        assert!(text_ok("t", "a\nb", 50, false).is_err());
        assert!(text_ok("t", "", 50, true).is_err());
        assert!(text_ok("t", &"x".repeat(51), 50, true).is_err());
        assert!(text_ok("t", "a\u{202e}b", 50, true).is_err());
        assert!(text_ok("t", "token = ghp_0123456789abcdefABCDEF", 80, true).is_err());
        let items: Vec<String> = (0..200).map(|i| format!("file-{i}.txt")).collect();
        let shown = fit(&["head".to_owned()], &items, 1400);
        assert!(shown.chars().count() <= 1400 && shown.contains("more"), "{shown}");
        assert_eq!(short("0123456789abcdef"), "0123456789ab");
    }
}
