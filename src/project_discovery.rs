//! Name-based discovery over the existing, pinned Projects provider. No native
//! pathname is constructed or opened here. A listing is only a candidate set:
//! verify every result through the same approved list/read operation before
//! returning its name. No file contents, local paths or provider errors escape.
use super::{
    MAX_DEPTH, MAX_PATH_BYTES, MAX_TEXT, ProjectFiles, path_parts, safe_component, safe_dir_name,
    safe_file_name,
};
use serde_json::{Value, json};
use std::collections::VecDeque;

pub(crate) const MAX_PATTERN_BYTES: usize = 160;
pub(crate) const MAX_PATTERN_SEGMENTS: usize = 5;
const MAX_COMPONENT_BYTES: usize = 100;
const MAX_PROBES: usize = 96;
const MAX_ENTRIES: usize = 256;
const MAX_PENDING: usize = 32;
const MAX_RESULTS: usize = 64;
const MAX_OUTPUT: usize = 8192;
const INVALID_FOLDER: &str = "Use an approved, relative project folder with forward slashes.";
const INVALID_PATTERN: &str = "Use one to five relative ASCII glob segments. Only * and ? are wildcards; ** is not supported.";
const UNAVAILABLE: &str = "The requested project entry is unavailable.";

// Do not advertise instruction or skill files, or their containers, even when the
// underlying read-only provider can inspect them.
fn ordinary_segment(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or_default().trim_end();
    !lower.contains("instruction")
        && !matches!(
            stem,
            "agents"
                | "assistant"
                | "claude"
                | "gemini"
                | "skill"
                | "skills"
                | "prompt"
                | "prompts"
        )
}

fn directory_segment(s: &str) -> bool {
    safe_dir_name(s) && ordinary_segment(s) && !s.eq_ignore_ascii_case("ApprovedProject")
}

fn file_segment(s: &str) -> bool {
    safe_file_name(s) && ordinary_segment(s)
}

// "" is the sole spelling for the selected Projects root. The lower-level provider also
// accepts ".", but allowing two spellings would make result paths and cache keys ambiguous.
fn folder_depth(folder: &str) -> Option<usize> {
    if folder == "." {
        return None;
    }
    let parts = path_parts(folder).ok()?;
    parts
        .iter()
        .all(|s| directory_segment(s))
        .then_some(parts.len())
}

fn segments(pattern: &str) -> Result<Vec<&str>, String> {
    if pattern.is_empty() || pattern.len() > MAX_PATTERN_BYTES {
        return Err(INVALID_PATTERN.into());
    }
    let parts: Vec<_> = pattern.split('/').collect();
    if parts.len() > MAX_PATTERN_SEGMENTS
        || !parts.iter().all(|s| {
            !s.is_empty()
                && s.len() <= MAX_COMPONENT_BYTES
                && !s.starts_with(['.', ' '])
                && !s.ends_with(['.', ' '])
                && !s.contains("**")
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b' ' | b'-' | b'.' | b'_' | b'*' | b'?')
                })
                && (s.contains(['*', '?']) || (safe_component(s) && ordinary_segment(s)))
        })
    {
        return Err(INVALID_PATTERN.into());
    }
    Ok(parts)
}

/// Both arguments are bounded ASCII components. '?' matches exactly one byte; '*' matches
/// zero or more. Literal letters fold in ASCII only, independent of the machine's locale.
/// No regex, filesystem wildcard expansion, globstar, backtracking recursion or allocation.
fn matches_segment(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let (mut p, mut n) = (0, 0);
    let (mut last_star, mut retry_from) = (None, 0);
    while n < name.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            last_star = Some(p);
            p += 1;
            retry_from = n;
        } else if p < pattern.len()
            && (pattern[p] == b'?' || pattern[p].eq_ignore_ascii_case(&name[n]))
        {
            p += 1;
            n += 1;
        } else if let Some(star) = last_star {
            retry_from += 1;
            n = retry_from;
            p = star + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|b| *b == b'*')
}

fn listing_parts(value: &Value) -> Option<(&[Value], bool)> {
    Some((
        value.get("entries")?.as_array()?.as_slice(),
        value.get("truncated")?.as_bool()?,
    ))
}

fn verified_text<'a>(value: &'a Value, path: &str) -> Option<&'a str> {
    if value.get("path")?.as_str()? != path {
        return None;
    }
    value.get("text")?.as_str().filter(|s| s.len() <= MAX_TEXT)
}

/// Glob immediate names or explicitly matched path segments (e.g. "src/*.rs"). Returns
/// sorted, project-relative {path,kind} rows. An inaccessible or sensitive entry is invisible.
/// The result marks incomplete traversal/output, not the presence of confidential entries.
pub(crate) fn glob(files: &ProjectFiles, folder: &str, pattern: &str) -> Result<Value, String> {
    glob_impl(folder, pattern, |p| files.list(p), |p| files.read(p))
}

fn glob_impl(
    folder: &str,
    pattern: &str,
    mut list: impl FnMut(&str) -> Result<Value, String>,
    mut read: impl FnMut(&str) -> Result<Value, String>,
) -> Result<Value, String> {
    let depth = folder_depth(folder).ok_or_else(|| INVALID_FOLDER.to_owned())?;
    let parts = segments(pattern)?;
    if depth + parts.len() > MAX_DEPTH {
        return Err(INVALID_PATTERN.into());
    }

    let mut pending = VecDeque::from([(folder.to_owned(), 0)]);
    let (mut probes, mut entries, mut truncated) = (0, 0, false);
    let mut rows: Vec<(String, &'static str)> = Vec::new();
    let mut output_bytes = br#"{"matches":[],"truncated":false}"#.len();

    'walk: while let Some((dir, level)) = pending.pop_front() {
        if probes == MAX_PROBES {
            truncated = true;
            break;
        }
        probes += 1;
        let value = list(&dir).ok();
        let Some((children, partial)) = value.as_ref().and_then(listing_parts) else {
            if level == 0 {
                return Err(UNAVAILABLE.into());
            }
            // Denied, renamed and absent descendants are indistinguishable to the caller.
            continue;
        };
        truncated |= partial;
        for child in children {
            if entries == MAX_ENTRIES {
                truncated = true;
                break 'walk;
            }
            entries += 1;
            let (Some(name), Some(kind)) = (child["name"].as_str(), child["kind"].as_str()) else {
                continue;
            };
            let kind = match kind {
                "directory" if directory_segment(name) => "directory",
                "file" if file_segment(name) => "file",
                _ => continue,
            };
            if !matches_segment(parts[level], name)
                || dir.len() + usize::from(!dir.is_empty()) + name.len() > MAX_PATH_BYTES
            {
                continue;
            }
            let path = if dir.is_empty() {
                name.to_owned()
            } else {
                format!("{dir}/{name}")
            };
            if level + 1 < parts.len() {
                if kind == "directory" {
                    if pending.len() < MAX_PENDING {
                        pending.push_back((path, level + 1));
                    } else {
                        truncated = true;
                    }
                }
                continue;
            }

            if probes == MAX_PROBES {
                truncated = true;
                break 'walk;
            }
            probes += 1;
            let approved = if kind == "directory" {
                list(&path).is_ok_and(|v| listing_parts(&v).is_some())
            } else {
                read(&path).is_ok_and(|v| verified_text(&v, &path).is_some())
            };
            if !approved {
                continue;
            }
            // Only policy-approved ASCII components and '/' can occur, so neither the
            // path nor the fixed kind needs a JSON escape. Measure the actual row anyway.
            let bytes = serde_json::to_vec(&json!({"path":path,"kind":kind}))
                .map_err(|_| UNAVAILABLE.to_owned())?
                .len()
                + usize::from(!rows.is_empty());
            if rows.len() == MAX_RESULTS || output_bytes + bytes > MAX_OUTPUT {
                truncated = true;
                break 'walk;
            }
            output_bytes += bytes;
            rows.push((path, kind));
        }
    }
    rows.sort_unstable();
    rows.dedup();
    let matches: Vec<_> = rows
        .into_iter()
        .map(|(path, kind)| json!({"path":path,"kind":kind}))
        .collect();
    Ok(json!({"matches":matches,"truncated":truncated}))
}

/// Descriptive metadata, not a raw OS stat. For approved UTF-8 text, "bytes" is the UTF-8
/// byte length and "lines" counts Rust lines (LF or CRLF, no phantom line after final LF).
/// For directories return only kind. Missing, forbidden, linked and binary files share one
/// error; neither content, ACLs, host paths, timestamps nor unapproved-child counts escape.
pub(crate) fn stat(files: &ProjectFiles, path: &str) -> Result<Value, String> {
    stat_impl(path, |p| files.list(p), |p| files.read(p))
}

fn stat_impl(
    path: &str,
    mut list: impl FnMut(&str) -> Result<Value, String>,
    mut read: impl FnMut(&str) -> Result<Value, String>,
) -> Result<Value, String> {
    let unavailable = || UNAVAILABLE.to_owned();
    if path == "." {
        return Err(unavailable());
    }
    let parts = path_parts(path).map_err(|_| unavailable())?;
    if let Some((&name, dirs)) = parts.split_last() {
        if !dirs.iter().all(|s| directory_segment(s)) || !ordinary_segment(name) {
            return Err(unavailable());
        }
        if file_segment(name)
            && let Ok(value) = read(path)
            && let Some(text) = verified_text(&value, path)
        {
            return Ok(
                json!({"path":path,"kind":"file","bytes":text.len(),"lines":text.lines().count()}),
            );
        }
        if !directory_segment(name) {
            return Err(unavailable());
        }
    }
    let directory = list(path).map_err(|_| unavailable())?;
    listing_parts(&directory).ok_or_else(unavailable)?;
    Ok(json!({"path":path,"kind":"directory"}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project_files::Allowlist;
    use std::{
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn segment_matching_is_ascii_case_insensitive_and_nonrecursive() {
        for (p, n, yes) in [
            ("*.RS", "lib.rs", true),
            ("*.RS", "lib.rs.md", false),
            ("?", "a", true),
            ("?", "ab", false),
            ("?", "", false),
            ("a*z", "AZ", true),
            ("*b*cd?", "aBBBcdX", true),
            ("a*b?b", "abbbb", true),
            ("a*b?b", "ab", false),
            ("alpha", "alpha2", false),
            ("a?.*", "A2.MD", true),
            ("*-b", "a-b-c", false),
            ("*.txt", "hello world.TXT", true),
            ("*", "", true),
            ("*?*", "", false),
            ("*?*", "file", true),
        ] {
            assert_eq!(matches_segment(p, n), yes, "{p} / {n}");
        }
    }

    #[test]
    fn rejects_nonselectable_paths_before_any_provider_call() {
        for (folder, pattern) in [
            (".", "*"),
            ("..", "*"),
            ("/Demo", "*"),
            ("Demo/", "*"),
            ("Demo//src", "*"),
            (r"C:\Demo", "*"),
            ("NUL", "*"),
            ("Demo/.git", "*"),
            ("Demo/prompts", "*"),
            ("Demo", ""),
            ("Demo", "**/*.rs"),
            ("Demo", "a**z"),
            ("Demo", "a//b"),
            ("Demo", r"a\b.rs"),
            ("Demo", "a.txt:stream"),
            ("Demo", "../*.rs"),
            ("Demo", "a.[rs]"),
            ("Demo", "{a,b}"),
            ("Demo", "a.b "),
            ("Demo", "a/"),
            ("Demo", "/a"),
            ("Demo", "a/b/c/d/e/f"),
            ("Demo", "é?.txt"),
            ("Demo", "CON"),
            ("Demo", "AGENTS.md"),
            ("Demo", "s?c/\0.rs"),
        ] {
            let result = glob_impl(
                folder,
                pattern,
                |_| panic!("unexpected list"),
                |_| panic!("unexpected read"),
            );
            assert!(result.is_err(), "{folder} / {pattern}");
        }
        let deep = ["a"; MAX_DEPTH].join("/");
        assert!(glob_impl(&deep, "*", |_| panic!(), |_| panic!()).is_err());
        let long = "a".repeat(MAX_PATTERN_BYTES + 1);
        assert!(glob_impl("Demo", &long, |_| panic!(), |_| panic!()).is_err());
        for path in [
            "../x.rs",
            ".",
            "Demo/AGENTS.md",
            "Demo/Skills/M.md",
            "Demo/Guide.instructions.md",
        ] {
            assert_eq!(
                stat_impl(path, |_| panic!(), |_| panic!()).unwrap_err(),
                UNAVAILABLE
            );
        }
    }

    #[test]
    fn only_selects_matching_parents_and_verified_files() {
        let matches = glob_impl(
            "Demo",
            "s?c/*.rs",
            |p| match p {
                "Demo" => Ok(json!({"entries":[
                {"name":"Docs","kind":"directory"}, {"name":"Src","kind":"directory"},
                {"name":"Sac","kind":"file"}, {"name":"../Src","kind":"directory"},
                {"name":"Svc","kind":"link"}], "truncated":false})),
                "Demo/Src" => Ok(json!({"entries":[
                {"name":"z.rs","kind":"file"}, {"name":"a.RS","kind":"file"},
                {"name":"missing.rs","kind":"file"}, {"name":"swapped.rs","kind":"file"},
                {"name":"AGENTS.rs","kind":"file"}, {"name":"passwords.rs","kind":"file"},
                {"name":"readme.md","kind":"file"}, {"name":"../outside.rs","kind":"file"}],
                "truncated":false})),
                _ => panic!("unexpected directory"),
            },
            |p| match p {
                "Demo/Src/a.RS" | "Demo/Src/z.rs" => {
                    Ok(json!({"path":p,"text":"never return this"}))
                }
                "Demo/Src/missing.rs" => Err("never return this failure".into()),
                "Demo/Src/swapped.rs" => {
                    Ok(json!({"path":"Demo/other.rs","text":"not this entry"}))
                }
                _ => panic!("unexpected file"),
            },
        )
        .unwrap();
        assert_eq!(
            matches,
            json!({"matches":[
            {"path":"Demo/Src/a.RS","kind":"file"},{"path":"Demo/Src/z.rs","kind":"file"}],
            "truncated":false})
        );
    }

    #[test]
    fn validates_directory_and_root_errors_without_exposing_denials() {
        let empty = json!({"entries":[],"truncated":false});
        let page = glob_impl("Demo", "*", |p| match p {
            "Demo" => Ok(json!({"entries":[
                {"name":"Docs","kind":"directory"}, {"name":"Missing","kind":"directory"},
                {"name":"Alias","kind":"directory"}, {"name":"prompts","kind":"directory"}],"truncated":true})),
            "Demo/Docs" => Ok(empty.clone()),
            "Demo/Missing" => Err("absolute internal filepath".into()),
            "Demo/Alias" => Ok(json!({"internal":"not a listing"})),
            _ => panic!("unapproved folder"),
        }, |_| panic!()).unwrap();
        assert_eq!(
            page,
            json!({"matches":[{"path":"Demo/Docs","kind":"directory"}],"truncated":true})
        );
        assert_eq!(
            glob_impl(
                "Demo",
                "*",
                |_| Err("detailed failure".into()),
                |_| panic!()
            )
            .unwrap_err(),
            UNAVAILABLE
        );
        assert_eq!(
            glob_impl("Demo", "*", |_| Ok(json!({"entries":[]})), |_| panic!()).unwrap_err(),
            UNAVAILABLE
        );
        assert_eq!(
            stat_impl(
                "Demo/Absent.txt",
                |_| panic!(),
                |_| Err("never echo".into())
            )
            .unwrap_err(),
            UNAVAILABLE
        );
    }

    #[test]
    fn bounding_counts_output_bytes_and_inherited_listing_limits() {
        let folder = "D".repeat(90);
        let files: Vec<_> = (0..64)
            .map(|n| json!({"name":format!("{}-{n}.rs","a".repeat(86)),"kind":"file"}))
            .collect();
        let page = glob_impl(
            &folder,
            "*.rs",
            |_| Ok(json!({"entries":files,"truncated":false})),
            |p| Ok(json!({"path":p,"text":"allowed"})),
        )
        .unwrap();
        let count = page["matches"].as_array().unwrap().len();
        assert!(count > 0 && count < 64);
        assert_eq!(page["truncated"], true);
        assert!(serde_json::to_vec(&page).unwrap().len() <= MAX_OUTPUT);

        let files = vec![json!({"name":"no.txt","kind":"file"}); MAX_ENTRIES + 1];
        let page = glob_impl(
            "",
            "*.rs",
            |_| Ok(json!({"entries":files,"truncated":false})),
            |_| panic!(),
        )
        .unwrap();
        assert_eq!(page, json!({"matches":[],"truncated":true}));
    }

    #[test]
    fn pending_and_open_limits_are_bounded_without_unlimited_probes() {
        use std::cell::Cell;
        let calls = Cell::new(0);
        let dirs: Vec<_> = (0..MAX_PENDING + 1)
            .map(|n| json!({"name":format!("D{n}"),"kind":"directory"}))
            .collect();
        let page = glob_impl(
            "Demo",
            "*/*.rs",
            |p| {
                calls.set(calls.get() + 1);
                if p == "Demo" {
                    Ok(json!({"entries":dirs,"truncated":false}))
                } else {
                    Ok(json!({"entries":[],"truncated":false}))
                }
            },
            |_| panic!(),
        )
        .unwrap();
        assert_eq!(calls.get(), MAX_PENDING + 1);
        assert_eq!(page, json!({"matches":[],"truncated":true}));

        calls.set(0);
        let dirs: Vec<_> = (0..6)
            .map(|n| json!({"name":format!("D{n}"),"kind":"directory"}))
            .collect();
        let candidates: Vec<_> = (0..30)
            .map(|n| json!({"name":format!("f{n}.rs"),"kind":"file"}))
            .collect();
        let page = glob_impl(
            "Demo",
            "*/*.rs",
            |p| {
                calls.set(calls.get() + 1);
                let entries = if p == "Demo" { &dirs } else { &candidates };
                Ok(json!({"entries":entries,"truncated":false}))
            },
            |_| {
                calls.set(calls.get() + 1);
                Err("not readable".into())
            },
        )
        .unwrap();
        assert_eq!(calls.get(), MAX_PROBES);
        assert_eq!(page, json!({"matches":[],"truncated":true}));
    }

    // Real provider integration on a uniquely claimed test directory. Drop removes only
    // the known fixture files/directories; no recursive delete or production path is used.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "pcbridge4-discovery-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            for rel in [
                "Demo/Src/Render.rs",
                "Demo/guide.md",
                "Demo/AGENTS.md",
                "Demo/blocked.md",
                "Demo/link-a.txt",
                "Demo/link-b.txt",
                "Demo/prompts/item.rs",
            ] {
                let _ = fs::remove_file(self.0.join(rel));
            }
            for rel in ["Demo/Src", "Demo/prompts", "Demo"] {
                let _ = fs::remove_dir(self.0.join(rel));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn scratch_project_metadata_and_glob_through_real_provider() {
        let tmp = Scratch::new();
        for rel in ["Demo", "Demo/Src", "Demo/prompts"] {
            fs::create_dir(tmp.0.join(rel)).unwrap();
        }
        for (rel, text) in [
            ("Demo/Src/Render.rs", "fn main() {}"),
            ("Demo/guide.md", "one\r\ntwo\r\n"),
            ("Demo/AGENTS.md", "fixture"),
            ("Demo/blocked.md", "password=synthetic-test-marker"),
            ("Demo/prompts/item.rs", "fixture"),
        ] {
            fs::write(tmp.0.join(rel), text).unwrap();
        }
        fs::write(tmp.0.join("Demo/link-a.txt"), "fixture").unwrap();
        // Hard-link support is optional for Windows fixed-volume filesystems. When present,
        // even innocuous alias names must remain invisible; the approved read detects them.
        let linked =
            fs::hard_link(tmp.0.join("Demo/link-a.txt"), tmp.0.join("Demo/link-b.txt")).is_ok();
        let files = ProjectFiles::new(
            &tmp.0,
            Allowlist {
                source_dirs: &["Demo"],
                root_docs: &[],
            },
        )
        .unwrap();

        assert_eq!(
            glob(&files, "Demo", "*.md").unwrap(),
            json!({
            "matches":[{"path":"Demo/guide.md","kind":"file"}],"truncated":false})
        );
        assert_eq!(
            glob(&files, "Demo", "*/*.RS").unwrap(),
            json!({
            "matches":[{"path":"Demo/Src/Render.rs","kind":"file"}],"truncated":false})
        );
        assert_eq!(
            stat(&files, "Demo/guide.md").unwrap(),
            json!({"path":"Demo/guide.md","kind":"file","bytes":10,"lines":2})
        );
        assert_eq!(
            stat(&files, "Demo/Src").unwrap(),
            json!({"path":"Demo/Src","kind":"directory"})
        );
        assert_eq!(
            stat(&files, "").unwrap(),
            json!({"path":"","kind":"directory"})
        );
        for hidden in [
            "Demo/AGENTS.md",
            "Demo/blocked.md",
            "Demo/missing.md",
            "Demo/prompts/item.rs",
        ] {
            assert_eq!(stat(&files, hidden).unwrap_err(), UNAVAILABLE);
        }
        if linked {
            assert_eq!(
                glob(&files, "Demo", "*.txt").unwrap(),
                json!({"matches":[],"truncated":false})
            );
            assert_eq!(stat(&files, "Demo/link-b.txt").unwrap_err(), UNAVAILABLE);
        }
    }
}
