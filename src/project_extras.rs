//! Additional bounded read operations for the fixed project workspace.
use crate::project_files::{ProjectFiles, discovery, project_git, project_media_scope};
use project_git::project_git_read::{self, MAX_ACTIVITY_LIMIT};
use serde_json::{Value, json};

pub(crate) const NAMES: [&str; 6] = [
    "project_git_head",
    "project_media_metadata",
    "project_glob",
    "project_stat",
    "project_git_branches",
    "project_git_head_activity",
];

pub(crate) enum ReadExtra {
    GitHead(String),
    GitBranches(String),
    GitHeadActivity { project: String, limit: usize },
    MediaMetadata(String),
    Stat(String),
    Glob { folder: String, pattern: String },
}

fn fixed_path(s: &str, allow_empty: bool) -> bool {
    if s.is_empty() {
        return allow_empty;
    }
    s.len() <= 240
        && s.chars().all(|c| !c.is_control())
        && !s.contains(['\\', ':'])
        && s.split('/').all(|item| {
            !item.is_empty()
                && item != "."
                && item != ".."
                && !item.starts_with('.')
                && !item.eq_ignore_ascii_case("ApprovedProject")
        })
}

pub(crate) fn parse(name: &str, value: Option<&Value>) -> Result<ReadExtra, &'static str> {
    let args = value
        .and_then(Value::as_object)
        .ok_or("Arguments must be an object.")?;
    match name {
        "project_git_head" | "project_git_branches" | "project_git_head_activity" => {
            let allowed_limit = name == "project_git_head_activity";
            if args
                .keys()
                .any(|key| key != "project" && !(allowed_limit && key == "limit"))
            {
                return Err("Unsupported Git metadata arguments.");
            }
            let project = args
                .get("project")
                .and_then(Value::as_str)
                .filter(|s| s.len() <= 72 && !s.contains('/') && fixed_path(s, false))
                .ok_or("Supply one workspace project folder name, not a path.")?;
            match name {
                "project_git_head" => Ok(ReadExtra::GitHead(project.into())),
                "project_git_branches" => Ok(ReadExtra::GitBranches(project.into())),
                "project_git_head_activity" => {
                    let limit = match args.get("limit") {
                        None => 10,
                        Some(value) => value
                            .as_u64()
                            .and_then(|v| usize::try_from(v).ok())
                            .filter(|v| (1..=MAX_ACTIVITY_LIMIT).contains(v))
                            .ok_or("HEAD activity limit must be an integer from 1 to 20.")?,
                    };
                    Ok(ReadExtra::GitHeadActivity {
                        project: project.into(),
                        limit,
                    })
                }
                _ => unreachable!(),
            }
        }
        "project_media_metadata" => {
            if args.len() != 1 {
                return Err("Only path is allowed.");
            }
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| fixed_path(s, false) && s.contains('/'))
                .ok_or("Supply a relative media file path inside a workspace project.")?;
            Ok(ReadExtra::MediaMetadata(path.into()))
        }
        "project_stat" => {
            if args.len() != 1 {
                return Err("Only path is allowed.");
            }
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| fixed_path(s, false))
                .ok_or("Supply a workspace-relative file or folder path.")?;
            Ok(ReadExtra::Stat(path.into()))
        }
        "project_glob" => {
            if args
                .keys()
                .any(|key| !matches!(key.as_str(), "folder" | "pattern"))
            {
                return Err("Only folder and pattern are allowed.");
            }
            let folder = match args.get("folder") {
                None => "",
                Some(value) => value
                    .as_str()
                    .filter(|s| fixed_path(s, true))
                    .ok_or("Folder must be workspace-relative.")?,
            };
            let pattern = args
                .get("pattern")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 128
                        && s.is_ascii()
                        && !s.contains("**")
                        && !s.contains(['\\', ':'])
                        && s.chars().all(|c| !c.is_control())
                        && s.split('/')
                            .all(|p| !p.is_empty() && p != "." && p != ".." && !p.starts_with('.'))
                })
                .ok_or("Supply a bounded relative glob pattern.")?;
            Ok(ReadExtra::Glob {
                folder: folder.into(),
                pattern: pattern.into(),
            })
        }
        _ => Err("Unknown project metadata tool."),
    }
}

pub(crate) fn run(files: &ProjectFiles, request: ReadExtra) -> Result<Value, String> {
    match request {
        ReadExtra::GitHead(project) => project_git::head_in_workspace(files, &project),
        ReadExtra::GitBranches(project) => project_git_read::branches_in_workspace(files, &project),
        ReadExtra::GitHeadActivity { project, limit } => {
            project_git_read::recent_head_activity_in_workspace(files, &project, limit)
        }
        ReadExtra::MediaMetadata(path) => project_media_scope::inspect_file(files, &path),
        ReadExtra::Stat(path) => discovery::stat(files, &path),
        ReadExtra::Glob { folder, pattern } => discovery::glob(files, &folder, &pattern),
    }
}

pub(crate) fn tool_specs() -> [Value; 6] {
    [
        readonly(
            NAMES[0],
            "Read only the current branch or detached HEAD prefix for one workspace project. Does not check Git status, tree or history.",
            json!({"project":{"type":"string","minLength":1,"maxLength":72}}),
            json!(["project"]),
        ),
        readonly(
            NAMES[1],
            "Read bounded metadata for local PNG, JPEG, or WAV, or the first 12 bytes of a classic uncompressed .blend header, in an approved workspace project. Does not decode, open scenes, or return file bytes.",
            json!({"path":{"type":"string","minLength":1,"maxLength":240}}),
            json!(["path"]),
        ),
        readonly(
            NAMES[2],
            "Find approved workspace text files or directories using 1–5 relative segments with * or ?. No recursive ** or file contents.",
            json!({"folder":{"type":"string","maxLength":240},"pattern":{"type":"string","minLength":1,"maxLength":128}}),
            json!(["pattern"]),
        ),
        readonly(
            NAMES[3],
            "Read kind and bounded byte/line counts for approved workspace UTF-8 text, or directory kind. No file content or timestamps are returned.",
            json!({"path":{"type":"string","minLength":1,"maxLength":240}}),
            json!(["path"]),
        ),
        readonly(
            NAMES[4],
            "List bounded local Git branch refs and abbreviated IDs in one workspace project. Partial coverage is reported. No Git process, network, worktree status, or commit verification.",
            json!({"project":{"type":"string","minLength":1,"maxLength":72}}),
            json!(["project"]),
        ),
        readonly(
            NAMES[5],
            "Read bounded local Git HEAD reflog activity as typed labels, times and abbreviated IDs. This is not commit history. No author, message, network, or Git process.",
            json!({"project":{"type":"string","minLength":1,"maxLength":72},"limit":{"type":"integer","minimum":1,"maximum":MAX_ACTIVITY_LIMIT,"default":10}}),
            json!(["project"]),
        ),
    ]
}

fn readonly(name: &str, description: &str, properties: Value, required: Value) -> Value {
    json!({
        "name":name,"description":description,
        "inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false},
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_scope_parsers_refuse_unapproved_paths_and_arguments() {
        for path in [
            "../private.jpg",
            "C:/private.jpg",
            "ApprovedProject/p.png",
            "a/.git/config",
            "a\\\\b.wav",
        ] {
            assert!(parse(NAMES[1], Some(&json!({"path":path}))).is_err());
        }
        assert!(parse(NAMES[0], Some(&json!({"project":"Project/Sub"}))).is_err());
        assert!(parse(NAMES[0], Some(&json!({"project":"Project","extra":true}))).is_err());
        assert!(parse(NAMES[2], Some(&json!({"pattern":"../*.rs"}))).is_err());
        assert!(
            parse(
                NAMES[2],
                Some(&json!({"folder":"ApprovedProject","pattern":"*"}))
            )
            .is_err()
        );
        assert!(parse(NAMES[2], Some(&json!({"pattern":"*/*.rs"}))).is_ok());
        assert!(parse(NAMES[1], Some(&json!({"path":"Game/preview.jpg"}))).is_ok());
        assert!(parse(NAMES[0], Some(&json!({"project":"Game"}))).is_ok());
        assert!(parse(NAMES[4], Some(&json!({"project":"Game"}))).is_ok());
        assert!(parse(NAMES[4], Some(&json!({"project":"Game","limit":1}))).is_err());
        assert!(parse(NAMES[5], Some(&json!({"project":"ApprovedProject"}))).is_err());
        assert!(parse(NAMES[5], Some(&json!({"project":"Game","limit":21}))).is_err());
        assert!(parse(NAMES[5], Some(&json!({"project":"Game","limit":20}))).is_ok());
    }
}
