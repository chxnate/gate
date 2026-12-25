//! Bridge 2-style `glob` and `grep`: the guarded walk of `files` plus Rust regex, no subprocesses.
use super::{Coding, Entry, Globs, MAX_WALK, props, tool, walk};
use crate::compat::{
    Args, Ctx, Effect, Outcome, Output, Tool, head,
    redact::{WITHHELD, redact},
    shelf::{Shelf, is_link, secret_name},
};
use regex::{Regex, RegexBuilder};
use serde_json::json;
use std::{
    cmp::Reverse,
    fs,
    time::{Duration, Instant},
};

const MAX_FILE: u64 = 10 * 1024 * 1024;
const MAX_BYTES: u64 = 512 * 1024 * 1024;
const MAX_LINE: usize = 500;
const MAX_LIST_CHARS: usize = 200_000;
const SECONDS: u64 = 45;

/// `type` names (separated by |) and the extensions they stand for.
const TYPES: &[(&str, &str)] = &[
    ("rust|rs", "rs"),
    ("py|python", "py pyi pyw"),
    ("js|javascript", "js mjs cjs jsx"),
    ("ts|typescript", "ts tsx mts cts"),
    ("go", "go"),
    ("java", "java"),
    ("kotlin|kt", "kt kts"),
    ("c", "c h"),
    ("cpp|cxx", "cpp cc cxx hpp hh hxx h inl"),
    ("cs|csharp", "cs csx"),
    ("swift", "swift"),
    ("ruby|rb", "rb"),
    ("php", "php"),
    ("lua", "lua"),
    ("sh|shell|bash", "sh bash zsh"),
    ("ps|powershell|ps1", "ps1 psm1 psd1"),
    ("bat|cmd|batch", "bat cmd"),
    ("md|markdown", "md markdown mdx"),
    ("txt|text", "txt"),
    ("json", "json jsonc json5"),
    ("yaml|yml", "yaml yml"),
    ("toml", "toml"),
    ("xml", "xml xsd xsl xslt csproj vcxproj props targets"),
    ("html|htm", "html htm xhtml"),
    ("css", "css scss sass less"),
    ("sql", "sql"),
    ("ini|cfg|config", "ini cfg conf"),
    ("csv", "csv tsv"),
    ("vue", "vue"),
    ("svelte", "svelte"),
    ("dart", "dart"),
    ("scala", "scala sc"),
    ("zig", "zig"),
    ("r", "r"),
];

/// Expand `{a,b}` groups, nested ones included, into the comma list `Globs` takes.
fn braces(text: &str) -> Result<String, String> {
    let (mut todo, mut done) = (vec![text.to_owned()], Vec::new());
    while let Some(p) = todo.pop() {
        let group = p.find('}').and_then(|c| p[..c].rfind('{').map(|o| (o, c)));
        let Some((o, c)) = group else {
            done.push(p);
            continue;
        };
        todo.extend(p[o + 1..c].split(',').map(|alt| format!("{}{alt}{}", &p[..o], &p[c + 1..])));
        if todo.len() + done.len() > 256 {
            return Err("The glob expands to more than 256 patterns.".into());
        }
    }
    done.sort();
    done.dedup();
    Ok(done.join(","))
}

fn extensions(spec: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for word in spec.split([',', ';', ' ']).map(str::trim).filter(|w| !w.is_empty()) {
        let word = word.to_ascii_lowercase();
        let plain = |e: &&str| {
            !e.is_empty() && e.len() <= 16 && e.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        if let Some(ext) = word.strip_prefix('.').filter(plain) {
            out.push(ext.to_owned());
        } else if let Some((_, exts)) = TYPES.iter().find(|(names, _)| names.split('|').any(|n| n == word)) {
            out.extend(exts.split(' ').map(str::to_owned));
        } else {
            let known: Vec<_> = TYPES.iter().map(|(n, _)| n.split('|').next().unwrap_or_default()).collect();
            return Err(format!(
                "Unknown type '{word}'. Use one of {} or '.ext' for any extension.",
                known.join(", ")
            ));
        }
    }
    Ok(out)
}

fn has_ext(rel: &str, exts: &[String]) -> bool {
    exts.is_empty()
        || rel
            .rsplit_once('.')
            .is_some_and(|(_, e)| !e.contains('/') && exts.iter().any(|x| x.eq_ignore_ascii_case(e)))
}

/// Credentials or Git internals anywhere on the way, or a path the shelf refuses.
/// Below the walked folder no resolve() has run, so every folder name counts.
fn guarded(shelf: &Shelf, e: &Entry) -> bool {
    e.rel.split('/').any(|n| secret_name(n) || n.eq_ignore_ascii_case(".git"))
        || shelf.resolve(&e.path.to_string_lossy()).is_err()
}

// ---------------------------------------------------------------- glob ----

fn glob(ctx: &Ctx, args: &Args) -> Outcome {
    let shelf = ctx.shelf()?;
    let pattern = args.str("pattern", "").trim();
    if pattern.is_empty() {
        return Err("pattern is required, e.g. '**/*.rs' or 'src/*.{ts,tsx}'.".into());
    }
    let globs = Globs::new(&braces(pattern)?)?;
    let base = shelf.folder(args.str("path", "."))?;
    let limit = args.int("limit", 1000).clamp(1, 5000) as usize;
    let deadline = Instant::now() + Duration::from_secs(SECONDS);
    let (mut found, mut total, mut protected, mut late) = (Vec::new(), 0usize, 0usize, false);
    let (unreadable, capped) = walk(&base, true, false, &mut |e| {
        if Instant::now() > deadline {
            late = true;
            return false;
        }
        if e.dir || is_link(&e.path) || !globs.matches(&e.rel) {
            return true;
        }
        if guarded(&shelf, &e) {
            protected += 1;
            return true;
        }
        total += 1;
        let time = fs::symlink_metadata(&e.path).and_then(|m| m.modified()).ok();
        found.push((Reverse(time), e.path));
        // Only the newest `limit` are shown, so memory stays bounded.
        if found.len() >= 2 * limit + 1024 {
            found.sort_unstable();
            found.truncate(limit);
        }
        true
    });
    found.sort_unstable();
    found.truncate(limit);
    let mut chars = 0;
    let files: Vec<String> = found
        .iter()
        .map(|(_, p)| shelf.rel(p))
        .take_while(|p| {
            chars += p.len() + 3;
            chars <= MAX_LIST_CHARS
        })
        .collect();
    let count = files.len();
    let mut out = json!({"base":shelf.rel(&base),"count":count,"total":total,
        "truncated":count < total || capped || late,"files":files});
    if late {
        out["stopped"] = json!(format!("time limit {SECONDS} s"));
    } else if capped {
        out["stopped"] = json!(format!("{MAX_WALK} entries checked"));
    }
    if protected > 0 {
        out["protected"] = json!(protected);
    }
    if unreadable > 0 {
        out["unreadable"] = json!(unreadable);
    }
    if total == 0 {
        out["note"] = json!("No file matched. A pattern without / matches names at any depth; one with / matches the path below `path`, e.g. 'src/**/*.rs'.");
    }
    Ok(Output::Json(out))
}

// ---------------------------------------------------------------- grep ----

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Content,
    Files,
    Count,
}

struct Query {
    rx: Regex,
    mode: Mode,
    before: usize,
    after: usize,
    /// Matching lines for `content`, files otherwise.
    limit: usize,
    max_chars: usize,
}

#[derive(Default)]
struct Scan {
    out: String,
    chars: usize,
    files: usize,
    lines: usize,
    results: usize,
    scanned: usize,
    bytes: u64,
    big: usize,
    protected: usize,
    unread: usize,
    stop: Option<String>,
}

impl Scan {
    /// Add one output line; false once max_chars is reached.
    fn emit(&mut self, line: &str, max: usize) -> bool {
        let n = line.chars().count() + 1;
        if self.chars + n > max {
            self.stop.get_or_insert_with(|| format!("max_chars={max}"));
            return false;
        }
        self.chars += n;
        self.out.push_str(line);
        self.out.push('\n');
        true
    }

    /// Search one decoded file; false stops the walk.
    fn file(&mut self, q: &Query, name: impl FnOnce() -> String, text: &str) -> bool {
        let text = text.replace("\r\n", "\n");
        let mut raw: Vec<&str> = text.split('\n').collect();
        if raw.last() == Some(&"") {
            raw.pop();
        }
        if !raw.iter().any(|l| q.rx.is_match(l)) {
            return true;
        }
        let (shown, _) = redact(&text);
        let lines: Vec<&str> = shown.split('\n').take(raw.len()).collect();
        let room = q.limit.saturating_sub(self.results);
        let mut hits = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            // A withheld line never matches, so no search reveals anything about its content.
            if (*line == WITHHELD && raw[i] != WITHHELD) || !q.rx.is_match(line) {
                continue;
            }
            hits.push(i);
            if q.mode == Mode::Files || (q.mode == Mode::Content && hits.len() > room) {
                break;
            }
        }
        if hits.is_empty() {
            return true;
        }
        if room == 0 || (q.mode == Mode::Content && hits.len() > room) {
            self.stop = Some(format!("max_results={}", q.limit));
            hits.truncate(room);
            if hits.is_empty() {
                return false;
            }
        }
        let name = name();
        self.files += 1;
        self.lines += hits.len();
        let ok = match q.mode {
            Mode::Files => self.emit(&name, q.max_chars),
            Mode::Count => self.emit(&format!("{name}:{}", hits.len()), q.max_chars),
            Mode::Content => self.content(q, &name, &lines, &hits),
        };
        self.results += if q.mode == Mode::Content { hits.len() } else { 1 };
        ok && self.stop.is_none()
    }

    fn content(&mut self, q: &Query, name: &str, lines: &[&str], hits: &[usize]) -> bool {
        let mut next: Option<usize> = None;
        for &h in hits {
            let (a, b) = (h.saturating_sub(q.before), (h + q.after).min(lines.len() - 1));
            let gap = next.is_none_or(|n| a > n);
            let a = next.map_or(a, |n| a.max(n));
            if a > b {
                continue;
            }
            if q.before + q.after > 0 && self.chars > 0 && gap && !self.emit("--", q.max_chars) {
                return false;
            }
            for (i, line) in lines.iter().enumerate().take(b + 1).skip(a) {
                let sep = if hits.binary_search(&i).is_ok() { ':' } else { '-' };
                let cut: String = line.chars().take(MAX_LINE).collect();
                let more = if cut.len() < line.len() { " ..." } else { "" };
                if !self.emit(&format!("{name}{sep}{}{sep} {cut}{more}", i + 1), q.max_chars) {
                    return false;
                }
            }
            next = Some(b + 1);
        }
        true
    }
}

fn regex(args: &Args) -> Result<Regex, String> {
    let pattern = args.str("pattern", "");
    let source = if args.flag("literal", false) {
        regex::escape(pattern)
    } else {
        pattern.to_owned()
    };
    let rx = RegexBuilder::new(&source)
        .case_insensitive(args.flag("ignore_case", false))
        .size_limit(4 * 1024 * 1024)
        .dfa_size_limit(8 * 1024 * 1024)
        .build()
        .map_err(|e| {
            format!(
                "Bad regex: {}. Look-around and backreferences are not supported; use literal=true for plain text.",
                e.to_string().lines().last().unwrap_or("").trim()
            )
        })?;
    if rx.is_match("") {
        return Err("The pattern matches an empty string - make it more specific.".into());
    }
    Ok(rx)
}

fn grep(ctx: &Ctx, args: &Args) -> Outcome {
    let shelf = ctx.shelf()?;
    let mode = match args.str("output_mode", "content") {
        "content" => Mode::Content,
        "files" | "files_with_matches" => Mode::Files,
        "count" => Mode::Count,
        other => return Err(format!("output_mode must be content, files or count, not '{other}'.")),
    };
    let rx = regex(args)?;
    let wanted = args.str("path", ".");
    let base = match shelf.folder(wanted) {
        Ok(dir) => dir,
        Err(e) => shelf.existing(wanted).map_err(|_| e)?,
    };
    let globs = Globs::new(&braces(args.str("glob", ""))?)?;
    let exts = extensions(args.str("type", ""))?;
    let around = |key: &str| args.int(key, 0).clamp(0, 10) as usize;
    let (before, after) = match mode {
        Mode::Content => (
            around("before_context").max(around("context")),
            around("after_context").max(around("context")),
        ),
        Mode::Files | Mode::Count => (0, 0),
    };
    let q = Query {
        rx,
        mode,
        before,
        after,
        limit: args.int("max_results", 1000).clamp(1, 10_000) as usize,
        max_chars: args.int("max_chars", 50_000).clamp(1000, 400_000) as usize,
    };
    let deadline = Instant::now() + Duration::from_secs(SECONDS);
    let single = base.is_file();
    let mut s = Scan::default();
    let mut visit = |e: Entry| -> bool {
        if Instant::now() > deadline {
            s.stop = Some(format!("time limit {SECONDS} s"));
            return false;
        }
        // An explicitly named file is searched whatever glob and type say, as in ripgrep.
        if e.dir || is_link(&e.path) || (!single && !(globs.matches(&e.rel) && has_ext(&e.rel, &exts))) {
            return true;
        }
        if guarded(&shelf, &e) {
            s.protected += 1;
            return true;
        }
        if e.size > MAX_FILE {
            s.big += 1;
            return true;
        }
        if s.bytes + e.size > MAX_BYTES {
            s.stop = Some(format!("{} MB read", MAX_BYTES / 1_048_576));
            return false;
        }
        let Ok(data) = fs::read(&e.path) else {
            s.unread += 1;
            return true;
        };
        s.bytes += data.len() as u64;
        let text = match Coding::decode(&data) {
            Some((_, t)) => t,
            None if data[..data.len().min(8192)].contains(&0) => return true,
            None => String::from_utf8_lossy(&data).into_owned(),
        };
        s.scanned += 1;
        s.file(&q, || shelf.rel(&e.path), &text)
    };
    let (unreadable, capped) = if single {
        let rel = base.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let size = fs::metadata(&base).map_or(0, |m| m.len());
        visit(Entry { path: base.clone(), rel, dir: false, size });
        (0, false)
    } else {
        walk(&base, true, false, &mut visit)
    };
    if capped {
        s.stop.get_or_insert_with(|| format!("{MAX_WALK} entries checked"));
    }
    let what = match mode {
        Mode::Files => format!("{} matching file(s)", s.files),
        Mode::Content | Mode::Count => format!("{} matching line(s) in {} file(s)", s.lines, s.files),
    };
    let mut summary = format!("{what}; scanned {} file(s) in {}", s.scanned, shelf.rel(&base));
    for (n, label) in [
        (s.big, "file(s) over 10 MB"),
        (s.protected, "protected file(s)"),
        (s.unread + unreadable, "unreadable item(s)"),
    ] {
        if n > 0 {
            summary.push_str(&format!("; skipped {n} {label}"));
        }
    }
    if let Some(why) = s.stop {
        summary = format!("INCOMPLETE RESULTS (stopped: {why}; narrow path, glob or type)\n{summary}");
    }
    if !s.out.is_empty() {
        summary.push('\n');
        summary.push_str(s.out.trim_end());
    }
    Ok(Output::Text(head(&summary, q.max_chars + 2000, "narrow the search")))
}

// --------------------------------------------------------------- table ----

pub(crate) const TOOLS: &[Tool] = &[
    tool("glob", Effect::Read,
        "Find files by name pattern, newest first (modification time). '**/*.rs' or '*.rs' = any depth; a pattern with / matches the path below `path`, e.g. 'src/**/*.{ts,tsx}'. Supports * ? ** {a,b} and comma-separated patterns. Skips .git, target, node_modules, .venv..., links and protected credential files. Returns up to `limit` paths with total and truncated.",
        &["pattern"], || props(json!({"pattern":{"type":"string","maxLength":1000},
            "limit":{"type":"integer","default":1000}}), &["path"]), glob),
    tool("grep", Effect::Read,
        "Search file contents with a regex, like ripgrep. path may be a folder or one file. glob and type (e.g. 'rust', 'py,ts' or '.vue') narrow the files; all filters must hold. output_mode: content = matching lines as path:line: text (context, before_context, after_context 0-10 add path-line- lines), files = matching paths, count = path:matches. max_results counts lines for content, files otherwise; max_chars bounds the output. Line-by-line matching (no multiline), no look-around. Skips .git, target, node_modules, .venv..., binary, protected and >10 MB files; credential-like lines never match. Partial results are marked INCOMPLETE.",
        &["pattern"], || props(json!({"pattern":{"type":"string","maxLength":5000},
            "glob":{"type":"string","maxLength":1000,"default":""},"type":{"type":"string","maxLength":200,"default":""},
            "output_mode":{"type":"string","enum":["content","files","count"],"default":"content"},
            "context":{"type":"integer","default":0},"before_context":{"type":"integer","default":0},
            "after_context":{"type":"integer","default":0},"ignore_case":{"type":"boolean","default":false},
            "literal":{"type":"boolean","default":false},"max_results":{"type":"integer","default":1000},
            "max_chars":{"type":"integer","default":50000}}), &["path"]), grep),
];

#[cfg(test)]
mod tests {
    use super::braces;
    use crate::compat::testkit::Fixture;
    use serde_json::{Value, json};
    use std::{
        fs,
        time::{Duration, SystemTime},
    };

    fn text(f: &Fixture, args: Value) -> String {
        f.json("grep", args).as_str().unwrap().to_owned()
    }

    fn age(f: &Fixture, rel: &str, seconds: u64) {
        let file = fs::File::options().write(true).open(f.path(rel)).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(seconds)).unwrap();
    }

    #[test]
    fn braces_expand_to_a_comma_list() {
        assert_eq!(braces("src/*.{rs,{to,ya}ml}").unwrap(), "src/*.rs,src/*.toml,src/*.yaml");
        assert_eq!(braces("*.rs").unwrap(), "*.rs");
        assert!(braces(&"{a,b}".repeat(9)).is_err());
    }

    #[test]
    fn glob_lists_newest_first_and_hides_protected() {
        let f = Fixture::new();
        for (rel, seconds) in [
            ("Demo/src/old.rs", 300),
            ("Demo/src/new.rs", 10),
            ("Demo/lib/mid.rs", 100),
            ("Demo/Cargo.toml", 50),
        ] {
            f.write(rel, b"fn main() {}\n");
            age(&f, rel, seconds);
        }
        f.write("Demo/.env", b"A=1\n");
        f.write("Demo/target/x.rs", b"");
        f.write("Demo/secrets/a.rs", b"");
        let out = f.json("glob", json!({"pattern":"**/*.{rs,toml}","path":"Demo"}));
        assert_eq!(
            out["files"],
            json!(["Demo/src/new.rs", "Demo/Cargo.toml", "Demo/lib/mid.rs", "Demo/src/old.rs"]),
            "{out}"
        );
        assert!(out["protected"] == 1 && out["truncated"] == false, "{out}");
        let one = f.json("glob", json!({"pattern":"*.rs","path":"Demo","limit":1}));
        assert!(one["files"] == json!(["Demo/src/new.rs"]) && one["total"] == 3 && one["truncated"] == true, "{one}");
        let src = f.json("glob", json!({"pattern":"src/*.rs","path":"Demo"}));
        assert_eq!(src["files"], json!(["Demo/src/new.rs", "Demo/src/old.rs"]));
        assert!(f.json("glob", json!({"pattern":"*.zzz","path":"Demo"}))["note"].is_string());
        assert!(f.call("glob", json!({"pattern":""})).is_err());
        assert!(f.call("glob", json!({"pattern":"*","path":"C:/Windows"})).is_err());
        assert!(f.call("glob", json!({"pattern":"*","path":"Demo/.env"})).is_err());
    }

    #[test]
    fn grep_modes_filters_context_and_redaction() {
        let f = Fixture::new();
        f.write("Demo/a.rs", b"fn one() {}\n// two\nfn three() {}\n");
        f.write("Demo/b.py", b"def one():\n    pass\n");
        f.write("Demo/c.txt", b"one\r\n");
        f.write("Demo/conf.py", b"password = 'hunter2hunter2'\none = 1\n");
        f.write("Demo/bin.dat", b"one\0two");
        f.write("Demo/node_modules/x.rs", b"fn one() {}\n");

        let all = text(&f, json!({"pattern":"one","path":"Demo"}));
        assert!(all.starts_with("4 matching line(s) in 4 file(s)"), "{all}");
        for line in ["Demo/a.rs:1: fn one() {}", "Demo/c.txt:1: one", "Demo/conf.py:2: one = 1"] {
            assert!(all.contains(line), "{all}");
        }
        assert!(!all.contains("hunter2") && !all.contains("node_modules") && !all.contains("bin.dat"), "{all}");

        let rust = text(&f, json!({"pattern":"one","path":"Demo","type":"rust","after_context":1}));
        assert!(rust.contains("Demo/a.rs:1: fn one() {}\nDemo/a.rs-2- // two") && !rust.contains("b.py"), "{rust}");
        let before = text(&f, json!({"pattern":"TWO","path":"Demo","ignore_case":true,"before_context":1}));
        assert!(before.contains("Demo/a.rs-1- fn one() {}\nDemo/a.rs:2: // two"), "{before}");

        let files = text(&f, json!({"pattern":"one","path":"Demo","glob":"*.py","output_mode":"files"}));
        assert!(files.ends_with("Demo/b.py\nDemo/conf.py"), "{files}");
        let both = text(&f, json!({"pattern":"one","path":"Demo","glob":"conf*","type":"py","output_mode":"files"}));
        assert!(both.ends_with("\nDemo/conf.py") && !both.contains("b.py"), "{both}");
        let count = text(&f, json!({"pattern":"fn ","path":"Demo","output_mode":"count"}));
        assert!(count.ends_with("\nDemo/a.rs:2"), "{count}");

        for hidden in ["hunter2", "line withheld"] {
            let out = text(&f, json!({"pattern":hidden,"path":"Demo","literal":true}));
            assert!(out.starts_with("0 matching") && !out.contains("protected"), "{out}");
        }
        let cut = text(&f, json!({"pattern":"one","path":"Demo","max_results":1}));
        assert!(cut.starts_with("INCOMPLETE") && cut.matches("one").count() >= 1, "{cut}");
        let exact = text(&f, json!({"pattern":"one(","path":"Demo","literal":true}));
        assert!(exact.contains("Demo/a.rs:1:") && !exact.starts_with("INCOMPLETE"), "{exact}");
        let named = text(&f, json!({"pattern":"three","path":"Demo/a.rs","type":"py"}));
        assert!(named.contains("Demo/a.rs:3: fn three() {}"), "{named}");

        for bad in [
            json!({"pattern":"one(","path":"Demo"}),
            json!({"pattern":"x*","path":"Demo"}),
            json!({"pattern":"one","type":"nosuch"}),
            json!({"pattern":"one","output_mode":"lines"}),
            json!({"pattern":"one","path":"Demo/.env"}),
        ] {
            assert!(f.call("grep", bad.clone()).is_err(), "{bad}");
        }
    }
}
