//! Explicit read-only project notes, not assistant memory. Never follows links embedded in a note.
use crate::project_files::ProjectFiles;
use serde_json::{Value, json};

const MAX_COMPONENT: usize = 72;
const MAX_LIST_ENTRIES: usize = 64;
const MAX_NOTES: usize = 24;
const MAX_SEARCH_FILES: usize = 12;
const MAX_NOTE_BYTES: usize = 8 * 1024;
const MAX_QUERY_BYTES: usize = 96;
const MAX_HITS: usize = 32;
const UNAVAILABLE: &str = "That project note or notes folder is unavailable.";
const BAD_PROJECT: &str = "Use one project name, not a path.";
const BAD_NOTE: &str =
    "Use one regular Markdown or plain-text filename from the project's notes folder.";
const BAD_QUERY: &str = "Use one nonempty literal search string of at most 96 UTF-8 bytes.";

fn plain_component(s: &str) -> bool {
    if s.is_empty()
        || s.len() > MAX_COMPONENT
        || s.trim() != s
        || !s.as_bytes()[0].is_ascii_alphanumeric()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-'))
    {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    // Single-component names, no hidden/special folders, dotted extensions within stems,
    // instruction/skill files, or credential-like selectors. ProjectFiles applies its own
    // stricter path, handle, and content checks after this.
    let compact: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    !(matches!(lower.as_str(), "con" | "prn" | "aux" | "nul")
        || lower
            .strip_prefix("com")
            .or_else(|| lower.strip_prefix("lpt"))
            .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
        || [
            "agent",
            "assistant",
            "skill",
            "instruction",
            "prompt",
            "claude",
            "gemini",
            "copilot",
            "codex",
            "cursor",
            "credential",
            "secret",
            "token",
            "password",
            "apikey",
            "privatekey",
            "webhook",
            "keyring",
            "authorization",
            "oauth",
            "private",
            "recovery",
            "settings",
            "backup",
            "connector",
        ]
        .iter()
        .any(|marker| compact.contains(marker))
        || lower.split([' ', '_', '-']).any(|part| {
            matches!(
                part,
                "key" | "keys" | "env" | "auth" | "log" | "logs" | "config" | "memory" | "rules"
            )
        })
        || lower
            .split([' ', '_', '-'])
            .any(|part| part.len() >= 32 && part.bytes().all(|b| b.is_ascii_hexdigit())))
}

fn note_name(s: &str) -> bool {
    s.rsplit_once('.').is_some_and(|(stem, ext)| {
        plain_component(stem) && (ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("txt"))
    })
}

fn folder(project: &str) -> Result<String, String> {
    plain_component(project)
        .then(|| format!("{project}/notes"))
        .ok_or_else(|| BAD_PROJECT.into())
}

fn forbidden_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

// Narrow supplemental screening for accidental bearer headers, well-known credential labels
// and long opaque words. Not an authority boundary: ProjectFiles is still the only I/O path.
// Note authors should only place intentionally shareable project text in this collection.
fn safe_body(s: &str) -> bool {
    if s.len() > MAX_NOTE_BYTES || s.chars().any(forbidden_char) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if [
        "-----begin ",
        "authorization:",
        "bearer ",
        "client_secret",
        "client-secret",
        "x-api-key",
        "access_token",
        "refresh_token",
        "://discord.com/api/webhooks/",
        "://hooks.slack.com/services/",
    ]
    .iter()
    .any(|m| lower.contains(m))
    {
        return false;
    }
    !s.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
        .any(|part| {
            part.len() >= 32
                && (part.bytes().all(|b| b.is_ascii_hexdigit())
                    || (part.bytes().any(|b| b.is_ascii_digit())
                        && part.bytes().any(|b| b.is_ascii_alphabetic())))
        })
}

fn inventory(
    dir: &str,
    list: impl FnOnce(&str) -> Result<Value, String>,
) -> Result<(Vec<String>, bool), String> {
    let listing = list(dir).map_err(|_| UNAVAILABLE.to_owned())?;
    let entries = listing["entries"]
        .as_array()
        .ok_or_else(|| UNAVAILABLE.to_owned())?;
    let mut truncated = listing["truncated"]
        .as_bool()
        .ok_or_else(|| UNAVAILABLE.to_owned())?
        || entries.len() > MAX_LIST_ENTRIES;
    let mut names = Vec::new();
    for row in entries.iter().take(MAX_LIST_ENTRIES) {
        // No recursion, no reads during inventory, and no following names supplied as paths.
        if row["kind"] == "file"
            && let Some(name) = row["name"].as_str().filter(|n| note_name(n))
        {
            names.push(name.to_owned());
        }
    }
    names.sort_by_cached_key(|n| n.to_ascii_lowercase());
    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    truncated |= names.len() > MAX_NOTES;
    names.truncate(MAX_NOTES);
    Ok((names, truncated))
}

fn body(
    dir: &str,
    name: &str,
    read: impl FnOnce(&str) -> Result<Value, String>,
) -> Result<String, String> {
    if !note_name(name) {
        return Err(BAD_NOTE.into());
    }
    let path = format!("{dir}/{name}");
    let mut row = read(&path).map_err(|_| UNAVAILABLE.to_owned())?;
    if row["path"].as_str() != Some(path.as_str()) {
        return Err(UNAVAILABLE.into());
    }
    match row.get_mut("text").map(Value::take) {
        Some(Value::String(s)) if safe_body(&s) => Ok(s),
        _ => Err(UNAVAILABLE.into()),
    }
}

/// Metadata only. Flat collection under the selected project's notes/ directory.
pub(crate) fn list(files: &ProjectFiles, project: &str) -> Result<Value, String> {
    let (names, truncated) = inventory(&folder(project)?, |p| files.list(p))?;
    Ok(json!({"notes":names,"truncated":truncated}))
}

/// Exact read as untrusted plain text, never privileged instructions. No links are opened.
pub(crate) fn read(files: &ProjectFiles, project: &str, name: &str) -> Result<Value, String> {
    read_note(project, name, |p| files.read(p))
}

fn read_note(
    project: &str,
    name: &str,
    read: impl FnOnce(&str) -> Result<Value, String>,
) -> Result<Value, String> {
    let text = body(&folder(project)?, name, read)?;
    Ok(json!({"name":name,"text":text,"contentType":"text/plain","untrusted":true}))
}

/// Case-sensitive literal search. Only names and one-based line numbers leave the scanner.
pub(crate) fn search(files: &ProjectFiles, project: &str, query: &str) -> Result<Value, String> {
    search_with(project, query, |p| files.list(p), |p| files.read(p))
}

fn search_with(
    project: &str,
    query: &str,
    list: impl FnOnce(&str) -> Result<Value, String>,
    mut read: impl FnMut(&str) -> Result<Value, String>,
) -> Result<Value, String> {
    let dir = folder(project)?;
    if query.trim().is_empty()
        || query.len() > MAX_QUERY_BYTES
        || query
            .chars()
            .any(|c| c.is_control() || forbidden_char(c) || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(BAD_QUERY.into());
    }
    let (names, mut truncated) = inventory(&dir, list)?;
    truncated |= names.len() > MAX_SEARCH_FILES;
    let mut scanned = 0;
    let mut skipped = 0;
    let mut hits = Vec::new();
    'files: for name in names.iter().take(MAX_SEARCH_FILES) {
        let Ok(text) = body(&dir, name, &mut read) else {
            skipped += 1;
            continue;
        };
        scanned += 1;
        for (i, line) in text.lines().enumerate() {
            if line.contains(query) {
                if hits.len() == MAX_HITS {
                    truncated = true;
                    break 'files;
                }
                hits.push(json!({"name":name,"line":i+1}));
            }
        }
    }
    Ok(json!({"matches":hits,"notesScanned":scanned,"notesSkipped":skipped,"truncated":truncated}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listing(files: &[&str]) -> Value {
        let entries: Vec<_> = files
            .iter()
            .map(|n| json!({"kind":"file","name":n}))
            .collect();
        json!({"entries":entries,"truncated":false})
    }

    #[test]
    fn scope_is_flat_and_protected_names_never_reach_io() {
        for project in [
            "../docs",
            r"C:\vault",
            "notes/alpha",
            ".agents",
            "skills",
            "con",
            "project:ads",
        ] {
            assert!(folder(project).is_err());
        }
        for name in [
            "../draft.md",
            ".env.txt",
            "AGENTS.md",
            "a/notes.md",
            "SKILL.md",
            "prompt-v2.md",
            "API-Key.txt",
            "Claude.md",
            "readme.md:ads",
            "private.txt",
            "a.tar.md",
            "nul.md",
            "child\\open.txt",
        ] {
            assert!(
                read_note("Harbor", name, |_| panic!("unexpected read")).is_err(),
                "{name}"
            );
        }
        assert_eq!(folder("Pier 07").unwrap(), "Pier 07/notes");
    }

    #[test]
    fn inventory_returns_only_flat_safe_names_and_reports_limits() {
        let (names, truncated) = inventory("Harbor/notes", |p| {
            assert_eq!(p, "Harbor/notes");
            Ok(json!({"entries":[{"kind":"file","name":"zeta.txt"},
                {"kind":"directory","name":"hidden.md"},{"kind":"file","name":"Alpha.MD"},
                {"kind":"file","name":"alpha.md"},{"kind":"file","name":"skills.md"},
                {"kind":"file","name":"../escape.md"},{"kind":"file","name":"source.rs"}],"truncated":false}))
        }).unwrap();
        assert_eq!(names.len(), 2);
        assert!(names[0].eq_ignore_ascii_case("alpha.md"));
        assert_eq!(names[1], "zeta.txt");
        assert!(!truncated);

        let many: Vec<_> = (0..80)
            .map(|n| json!({"kind":"file","name":format!("n{n}.md")}))
            .collect();
        let (names, capped) = inventory("Harbor/notes", |_| {
            Ok(json!({"entries":many,"truncated":false}))
        })
        .unwrap();
        assert!(capped);
        assert_eq!(names.len(), MAX_NOTES);
        assert!(inventory("x", |_| Ok(json!({"entries": []}))).is_err());
    }

    #[test]
    fn read_validates_identity_content_limits_and_reports_untrusted_text() {
        let val = read_note("Harbor", "plan.md", |p| {
            assert_eq!(p, "Harbor/notes/plan.md");
            Ok(json!({"path":p,"text":"Decide the dock layout.\n"}))
        })
        .unwrap();
        assert_eq!(val["untrusted"], true);
        assert_eq!(val["contentType"], "text/plain");
        assert!(
            read_note("Harbor", "plan.md", |_| Ok(
                json!({"path":"other","text":"off-scope"})
            ))
            .is_err()
        );
        for denied in [
            "x".repeat(MAX_NOTE_BYTES + 1),
            "Bearer synthetic".into(),
            "a0".repeat(32),
            "a\u{202e}b".into(),
        ] {
            assert_eq!(
                read_note("Harbor", "plan.md", |p| Ok(json!({"path":p,"text":denied})))
                    .unwrap_err(),
                UNAVAILABLE
            );
        }
    }

    #[test]
    fn searches_literal_lines_without_snippets_or_provider_errors() {
        let val = search_with(
            "Harbor",
            "a.b",
            |_| Ok(listing(&["denied.md", "plan.txt", "AGENTS.md"])),
            |p| {
                if p.ends_with("denied.md") {
                    return Err("private provider detail".into());
                }
                assert_eq!(p, "Harbor/notes/plan.txt");
                Ok(json!({"path":p,"text":"aXb\r\nSee a.b later\r\na.b a.b."}))
            },
        )
        .unwrap();
        assert_eq!(
            val["matches"],
            json!([{"name":"plan.txt","line":2},{"name":"plan.txt","line":3}])
        );
        assert_eq!(val["notesScanned"], 1);
        assert_eq!(val["notesSkipped"], 1);
        let serialized = val.to_string();
        assert!(
            !serialized.contains("provider")
                && !serialized.contains("a.b")
                && !serialized.contains("denied")
        );
    }

    #[test]
    fn work_and_match_limits_are_explicit() {
        for query in ["", "  ", "bad\nquery", "a\u{2067}b"] {
            assert!(search_with("Harbor", query, |_| panic!("list"), |_| panic!("read")).is_err());
        }
        let big: Vec<_> = (0..40)
            .map(|n| json!({"kind":"file","name":format!("n{n}.md")}))
            .collect();
        let mut calls = 0;
        let val = search_with(
            "Harbor",
            "word",
            |_| Ok(json!({"entries":big,"truncated":false})),
            |p| {
                calls += 1;
                Ok(json!({"path":p,"text":"no match"}))
            },
        )
        .unwrap();
        assert_eq!(calls, MAX_SEARCH_FILES);
        assert_eq!(val["truncated"], true);
        let val = search_with(
            "Harbor",
            "x",
            |_| Ok(listing(&["sample.md"])),
            |p| Ok(json!({"path":p,"text":"x\n".repeat(MAX_HITS+1)})),
        )
        .unwrap();
        assert_eq!(val["matches"].as_array().unwrap().len(), MAX_HITS);
        assert_eq!(val["truncated"], true);
    }
}
