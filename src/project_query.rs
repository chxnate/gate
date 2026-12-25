//! Bounded, literal, read-only project search through the owner-approved ProjectFiles provider.
use crate::project_files::ProjectFiles;
use serde_json::{Value, json};
use std::collections::VecDeque;

pub(crate) const MAX_NEEDLE_BYTES: usize = 256;
const MAX_PATH_BYTES: usize = 240;
const MAX_FILE_BYTES: usize = 64 * 1024;
pub(crate) const MAX_FIRST_LINE: u64 = MAX_FILE_BYTES as u64 + 1;
pub(crate) const MAX_LINE_COUNT: u64 = 200;
const MAX_LINE_RESPONSE_BYTES: usize = 8 * 1024;
const MAX_DEPTH: usize = 4;
const MAX_DIRECTORIES: usize = 16;
const MAX_ENTRIES: usize = 192;
const MAX_FILES: usize = 32;
const MAX_MATCHES: usize = 80;
const INVALID_FOLDER: &str = "Use a bounded project-relative folder with forward slashes.";
const BAD_NEEDLE: &str = "Search text must be a single nonempty literal of up to 256 UTF-8 bytes.";
const UNAVAILABLE: &str = "The requested search folder is unavailable.";

fn component(s: &str) -> bool {
    !s.is_empty()
        && !matches!(s, "." | "..")
        && s.trim() == s
        && !s.ends_with('.')
        && !s.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
}

fn valid_needle(needle: &str) -> bool {
    !needle.is_empty()
        && needle.len() <= MAX_NEEDLE_BYTES
        && !needle
            .chars()
            .any(|c| (c.is_control() && c != '\t') || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// Search one explicitly selected folder; an empty selector denotes Bridge Projects itself.
/// Results contain only the file's relative path and one-based line number per matching line.
pub(crate) fn search_text(files: &ProjectFiles, folder: &str, needle: &str) -> Result<Value, String> {
    search_bounded(folder, needle, |p| files.list(p), |p| files.read(p))
}

fn search_bounded(
    folder: &str,
    needle: &str,
    mut list: impl FnMut(&str) -> Result<Value, String>,
    mut read: impl FnMut(&str) -> Result<Value, String>,
) -> Result<Value, String> {
    if folder.len() > MAX_PATH_BYTES || (!folder.is_empty() && !folder.split('/').all(component)) {
        return Err(INVALID_FOLDER.into());
    }
    if !valid_needle(needle) {
        return Err(BAD_NEEDLE.into());
    }

    let mut queue = VecDeque::from([(folder.to_owned(), 0)]);
    let mut matches = Vec::new();
    let mut directories = 0;
    let mut entries_seen = 0;
    let mut files_seen = 0;
    let mut files_scanned = 0;
    let mut files_skipped = 0;
    let mut truncated = false;

    'walk: while let Some((dir, depth)) = queue.pop_front() {
        if directories == MAX_DIRECTORIES {
            truncated = true;
            break;
        }
        directories += 1;
        let listing = match list(&dir) {
            Ok(v) => v,
            Err(_) if depth == 0 => return Err(UNAVAILABLE.into()),
            Err(_) => {
                // The provider could no longer traverse part of the tree.
                truncated = true;
                continue;
            }
        };
        let (Some(entries), Some(list_truncated)) = (
            listing.get("entries").and_then(Value::as_array),
            listing.get("truncated").and_then(Value::as_bool),
        ) else {
            if depth == 0 {
                return Err(UNAVAILABLE.into());
            }
            truncated = true;
            continue;
        };
        truncated |= list_truncated;
        for entry in entries {
            if entries_seen == MAX_ENTRIES {
                truncated = true;
                break 'walk;
            }
            entries_seen += 1;
            let (Some(name), Some(kind)) = (
                entry.get("name").and_then(Value::as_str),
                entry.get("kind").and_then(Value::as_str),
            ) else {
                truncated = true;
                continue;
            };
            // Do not trust a returned name as a path selector; use exactly one safe component.
            let separator = usize::from(!dir.is_empty());
            if !component(name) || dir.len() + separator + name.len() > MAX_PATH_BYTES {
                truncated = true;
                continue;
            }
            let path = if dir.is_empty() {
                name.to_owned()
            } else {
                format!("{dir}/{name}")
            };
            match kind {
                "directory" if depth < MAX_DEPTH => queue.push_back((path, depth + 1)),
                "directory" => truncated = true,
                "file" => {
                    if files_seen == MAX_FILES {
                        truncated = true;
                        break 'walk;
                    }
                    files_seen += 1;
                    let Ok(file) = read(&path) else {
                        // Policy-denied, oversized, or unavailable files are skipped. Never echo
                        // path, error, or text for files the provider declined to read.
                        files_skipped += 1;
                        continue;
                    };
                    let Some(text) = file
                        .get("text")
                        .and_then(Value::as_str)
                        .filter(|s| s.len() <= MAX_FILE_BYTES)
                    else {
                        files_skipped += 1;
                        continue;
                    };
                    files_scanned += 1;
                    for (index, line) in text.lines().enumerate() {
                        if line.contains(needle) {
                            if matches.len() == MAX_MATCHES {
                                truncated = true;
                                break 'walk;
                            }
                            matches.push(json!({"path":path,"line":index + 1}));
                        }
                    }
                }
                _ => truncated = true,
            }
        }
    }

    // "truncated" covers skipped traversal and result limits. Denied files are counted
    // separately, not exposed by name, and never turned into matches or attempted snippets.
    Ok(json!({
        "matches": matches,
        "filesScanned": files_scanned,
        "filesSkipped": files_skipped,
        "truncated": truncated
    }))
}

/// Read a bounded line window from an exact path through the same project provider as full reads.
/// A page stops before an over-budget line rather than displaying a partial line as if complete.
pub(crate) fn read_lines(
    files: &ProjectFiles,
    path: &str,
    first: u64,
    count: u64,
) -> Result<Value, String> {
    read_lines_bounded(path, first, count, |p| files.read(p))
}

fn read_lines_bounded(
    path: &str,
    first: u64,
    count: u64,
    read: impl FnOnce(&str) -> Result<Value, String>,
) -> Result<Value, String> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES || !path.split('/').all(component) {
        return Err("Use an exact bounded project-relative file path with forward slashes.".into());
    }
    if !(1..=MAX_FIRST_LINE).contains(&first) || !(1..=MAX_LINE_COUNT).contains(&count) {
        return Err("Specify a one-based first line of at most 65537 and a count from 1 to 200.".into());
    }

    let unavailable = || "The requested project file is unavailable for line reads.".to_owned();
    let file = read(path).map_err(|_| unavailable())?;
    if file.get("path").and_then(Value::as_str) != Some(path) {
        return Err(unavailable());
    }
    let text = file
        .get("text")
        .and_then(Value::as_str)
        .filter(|s| s.len() <= MAX_FILE_BYTES)
        .ok_or_else(unavailable)?;
    let total_lines = text.lines().count();
    let mut result = json!({
        "path": path,
        "first": first,
        "lines": [],
        "totalLines": total_lines,
        "truncated": false
    });
    // Account for escaped bytes too, not just raw source text. The final true flag is
    // one byte shorter than false; budgeting for the latter is conservative.
    let mut bytes_used = serde_json::to_vec(&result)
        .map_err(|_| "The project line response is unavailable.".to_owned())?
        .len();
    let mut rows = Vec::new();
    let mut truncated = false;
    for (offset, text) in text
        .lines()
        .skip((first - 1) as usize)
        .take(count as usize)
        .enumerate()
    {
        let row = json!({"line": first + offset as u64, "text": text});
        let row_bytes = serde_json::to_vec(&row)
            .map_err(|_| "The project line response is unavailable.".to_owned())?
            .len()
            + usize::from(!rows.is_empty()); // Comma separating rows.
        if bytes_used + row_bytes > MAX_LINE_RESPONSE_BYTES {
            truncated = true;
            break;
        }
        bytes_used += row_bytes;
        rows.push(row);
    }
    result["lines"] = Value::Array(rows);
    result["truncated"] = Value::Bool(truncated);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_page_uses_exact_path_one_based_lines_and_handles_crlf_and_utf8() {
        let path = "Demo/src/lib.rs";
        let fixture = |selected: &str| {
            assert_eq!(selected, path);
            Ok(json!({"path":path,"text":"one\r\nβ line\n\nlast\n"}))
        };
        let result = read_lines_bounded(path, 2, 2, fixture).unwrap();
        assert_eq!(result, json!({
            "path":path,"first":2,"lines":[{"line":2,"text":"β line"},{"line":3,"text":""}],
            "totalLines":4,"truncated":false
        }));
        let eof = read_lines_bounded(path, 5, 2, fixture).unwrap();
        assert_eq!(eof["lines"], json!([]));
        assert_eq!(eof["totalLines"], 4);
        assert_eq!(eof["truncated"], false);
    }

    #[test]
    fn line_page_rejects_invalid_scope_or_bounds_before_access() {
        for (path, first, count) in [
            ("", 1, 1), ("Demo/../private.txt", 1, 1), (r"C:\Demo.cs", 1, 1),
            ("Demo/file.txt", 0, 1), ("Demo/file.txt", 1, 0),
            ("Demo/file.txt", MAX_FIRST_LINE + 1, 1), ("Demo/file.txt", 1, MAX_LINE_COUNT + 1),
        ] {
            assert!(read_lines_bounded(path, first, count, |_| panic!("unexpected read")).is_err());
        }
        let err = read_lines_bounded("Demo/denied.txt", 1, 1, |_| Err("internal detail".into()))
            .unwrap_err();
        assert!(!err.contains("internal detail"));
        assert!(read_lines_bounded(
            "Demo/file.txt", 1, 1, |_| Ok(json!({"path":"Demo/other.txt","text":"not the requested file"}))
        ).is_err());
    }

    #[test]
    fn line_page_counts_json_escapes_and_does_not_split_rows() {
        let path = "Demo/doc.txt";
        let text = format!("first\n{}\nlast\n", "\\\"".repeat(MAX_LINE_RESPONSE_BYTES / 2));
        let page = read_lines_bounded(path, 1, 3, |_| Ok(json!({"path":path,"text":text}))).unwrap();
        assert_eq!(page["lines"], json!([{"line":1,"text":"first"}]));
        assert_eq!(page["totalLines"], 3);
        assert_eq!(page["truncated"], true);
        let text = format!("{}\n", "\\\"β".repeat(70)).repeat(200);
        assert!(text.len() <= MAX_FILE_BYTES);
        let page = read_lines_bounded(path, 1, 200, |_| Ok(json!({"path":path,"text":text}))).unwrap();
        let rows = page["lines"].as_array().unwrap();
        assert!(!rows.is_empty() && rows.len() < 200);
        assert!(serde_json::to_vec(&page).unwrap().len() <= MAX_LINE_RESPONSE_BYTES);
        assert_eq!(page["truncated"], true);
    }

    #[test]
    fn searches_bounded_relative_files_and_returns_only_locations() {
        let result = search_bounded(
            "Demo",
            "Needle",
            |folder| match folder {
                "Demo" => Ok(json!({"entries":[
                    {"name":"src","kind":"directory"},
                    {"name":"README.md","kind":"file"}
                ],"truncated":false})),
                "Demo/src" => Ok(json!({"entries":[
                    {"name":"a.rs","kind":"file"},
                    {"name":"denied.rs","kind":"file"}
                ],"truncated":false})),
                _ => panic!("unexpected folder"),
            },
            |file| match file {
                "Demo/README.md" => Ok(json!({"text":"needle\r\nNeedle Needle\r\nno"})),
                "Demo/src/a.rs" => Ok(json!({"text":"Needle"})),
                "Demo/src/denied.rs" => Err("not allowed".into()),
                _ => panic!("unexpected file"),
            },
        )
        .unwrap();
        assert_eq!(result, json!({
            "matches":[{"path":"Demo/README.md","line":2},{"path":"Demo/src/a.rs","line":1}],
            "filesScanned":2,"filesSkipped":1,"truncated":false
        }));
    }

    #[test]
    fn reports_overflow_but_not_exactly_full_results() {
        for extra in [0, 1] {
            let text = "Literal\n".repeat(MAX_MATCHES + extra);
            let result = search_bounded(
                "",
                "Literal",
                |_| Ok(json!({"entries":[{"name":"README.md","kind":"file"}],"truncated":false})),
                |_| Ok(json!({"text":text})),
            )
            .unwrap();
            assert_eq!(result["matches"].as_array().unwrap().len(), MAX_MATCHES);
            assert_eq!(result["truncated"], extra == 1);
        }
    }

    #[test]
    fn reports_provider_and_depth_limits_and_never_reads_unsafe_children() {
        let mut visits = 0;
        let result = search_bounded(
            "Demo",
            "Literal",
            |_| {
                visits += 1;
                Ok(json!({"entries":[
                    {"name":"next","kind":"directory"},
                    {"name":"../unrelated.txt","kind":"file"}
                ],"truncated":true}))
            },
            |_| panic!("unsafe child must not reach reader"),
        )
        .unwrap();
        assert_eq!(visits, MAX_DEPTH + 1);
        assert_eq!(result["matches"], json!([]));
        assert_eq!(result["truncated"], true);
    }

    #[test]
    fn rejects_broad_path_aliases_and_invalid_literals_before_access() {
        let reject = |folder, needle| {
            search_bounded(folder, needle, |_| panic!("unexpected traversal"), |_| panic!("unexpected read")).is_err()
        };
        assert!(reject(".", "x"));
        assert!(reject("../Demo", "x"));
        assert!(reject(r"C:\Users", "x"));
        assert!(reject("Demo", ""));
        assert!(reject("Demo", "line\nbreak"));
        assert!(reject("Demo", &"x".repeat(MAX_NEEDLE_BYTES + 1)));
    }
}
