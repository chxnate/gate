//! Local video projects. Fixed worker, typed requests, no remote program or filter strings.
use super::{Args, Ctx, Effect, Outcome, Output, Tool};
use serde_json::{Value, json};
use std::{
    io::Write,
    os::windows::process::CommandExt,
    process::{Command, Stdio},
};

// The local Kdenlive service keeps revision state and queued jobs across MCP calls.
// A private pipe avoids opening another network listener. Never replay a mutation.
struct Editor {
    child: std::process::Child,
    replies: std::sync::mpsc::Receiver<String>,
}
impl Drop for Editor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn editor(dir: &std::path::Path, name: &str, input: &Value) -> Outcome {
    use std::{
        io::{BufRead, BufReader},
        sync::{Mutex, mpsc},
        time::Duration,
    };
    static INSTANCE: Mutex<Option<Editor>> = Mutex::new(None);
    let mut slot = INSTANCE.lock().map_err(|_| "Editor unavailable")?;
    if slot
        .as_mut()
        .is_some_and(|e| !matches!(e.child.try_wait(), Ok(None)))
    {
        *slot = None;
    }
    if slot.is_none() {
        let mut child = Command::new(r"C:\Program Files\nodejs\node.exe")
            .current_dir(dir)
            .arg(dir.join("advanced.mjs"))
            .env_remove("NODE_OPTIONS")
            .env_remove("NODE_PATH")
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Kdenlive engine unavailable")?;
        let pipe = child.stdout.take().ok_or("No editor response channel")?;
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        *slot = Some(Editor { child, replies: rx });
    }
    let active = slot.as_mut().ok_or("Editor unavailable")?;
    let msg = json!({"tool":name,"input":input});
    let stdin = active.child.stdin.as_mut().ok_or("Editor stopped")?;
    if writeln!(stdin, "{msg}").is_err() {
        *slot = None;
        return Err("Editor disconnected. Reopen the project before continuing.".into());
    }
    let Ok(reply) = active.replies.recv_timeout(Duration::from_secs(90)) else {
        *slot = None;
        return Err("Editor did not reply. Check the saved revision before retrying.".into());
    };
    let result: Value = serde_json::from_str(&reply).map_err(|_| "Invalid Kdenlive response")?;
    if let Some(e) = result["error"].as_str() {
        return Err(e.to_owned());
    }
    Ok(Output::Json(result))
}

fn invoke(ctx: &Ctx, args: &Args, name: &str) -> Outcome {
    let mut input = Value::Object(args.0.clone());
    if name == "video_import" {
        let path = args.str("source", "");
        if !path.starts_with("Inbox/") {
            let shelf = ctx.shelf()?;
            let src = shelf.existing(path)?;
            if !src.is_file() || !crate::project_scope::single_file(&src) {
                return Err("Choose an ordinary, unlinked video.".into());
            }
            input["source"] = json!(src);
        }
    }
    let dir = ctx.app_root.join("VideoEngine");
    if matches!(name, "kdenlive_catalog" | "kdenlive_project") {
        return editor(&dir, name, &input);
    }
    let mut child = Command::new(r"C:\Program Files\nodejs\node.exe")
        .current_dir(&dir)
        .arg(dir.join("worker.cjs"))
        .arg(name)
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .creation_flags(0x08000000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Local video engine unavailable.")?;
    child
        .stdin
        .take()
        .ok_or("Video input unavailable")?
        .write_all(input.to_string().as_bytes())
        .map_err(|_| "Video request failed")?;
    let out = child
        .wait_with_output()
        .map_err(|_| "Video engine stopped")?;
    let v: Value = serde_json::from_slice(&out.stdout)
        .map_err(|_| "Video engine returned no result. Check the local dashboard.")?;
    if let Some(e) = v["error"].as_str() {
        return Err(e.to_owned());
    }
    if matches!(name, "video_frame" | "video_review") {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        return Ok(Output::Image {
            note: json!({"seconds":args.num("seconds",0.),"review":v["review"]}),
            mime: "image/jpeg",
            data: STANDARD
                .decode(v["jpeg"].as_str().ok_or("No frame")?)
                .map_err(|_| "Invalid frame")?,
        });
    }
    Ok(Output::Json(v))
}
macro_rules! video {
    ($n:literal,$e:ident,$d:literal,$req:expr,$schema:tt)=>{Tool{
        name:$n,effect:Effect::$e,description:$d,group:None,open_world:false,required:$req,
        schema:||{let mut fields=json!($schema);fields["project"]=json!({"type":"string","maxLength":64,"description":"Local project name, letters, digits, spaces, underscores and dashes."});fields},
        run:|c,a|invoke(c,a,$n)
    }}
}
const P: &[&str] = &["project"];
pub(super) const TOOLS: &[Tool] = &[
    video!("kdenlive_catalog",Read,"Discover the local multitrack editor. Omit operation to list tools, folders and projects, or pass one operation for its schema and instructions. Separate from the live window and simple video timeline.",&[],{"operation":{"type":"string","maxLength":90}}),
    video!("kdenlive_project",Write,"Call a local Kdenlive operation from kdenlive_catalog. Pass operation and parameters. Use project_create or project_open first. Use expectedRevision for edits. Can export native .kdenlive projects, edit tracks/effects, render, inspect or verify jobs. No UI activation.",&["operation","parameters"],{"operation":{"type":"string","maxLength":90},"parameters":{"type":"object","additionalProperties":true}}),
    video!("video_review",Read,"Get a JPEG contact sheet of six frames, stream information, caption overlaps and timeline issues. Pass asset for original, omit for latest finished preview or export.",P,{"asset":{"type":"string"}}),
    video!("video_track",Read,"Track a visible patch of an imported clip for up to 20 seconds. Box coordinates are fractions of frame. Returns sampled center keyframes and match confidence. Stop on lost subject.",&["project","asset","box","start","end"],{"asset":{"type":"string"},"box":{"type":"array","items":{"type":"number"},"description":"[left,top,width,height] normalized 0 to 1"},"start":{"type":"number"},"end":{"type":"number"}}),
    video!(
        "kdenlive_status",
        Read,
        "Inspect one running Kdenlive editor without activating it. Returns a session, project title, bin clips, timecode, timeline duration and available live toolbar actions. English Windows UI.",
        &[],
        {}
    ),
    video!("kdenlive_live",Write,"Perform one named toolbar action directly on the current open Kdenlive project without foreground activation. Get session from kdenlive_status. Insert uses the active bin clip and current playhead. Undo and redo affect the editor's own history. No save, publish, global input or file dialogs. Verify returned state.",&["session","action"],{"session":{"type":"string","maxLength":100},"action":{"type":"string","enum":["play","pause","rewind","forward","mark_in","mark_out","insert","overwrite","mix","razor","select","spacer","ripple","slip","fit","zoom_in","zoom_out","undo","redo"]}}),
    video!("video_import",Write,"Create or extend a local project. Copy one video from Inbox/filename.mp4 or a workspace path. Appends a full-length clip. Originals stay untouched.",&["project","source"],{"source":{"type":"string","maxLength":1000}}),
    video!(
        "video_analyze",
        Read,
        "List inbox files and projects, or probe one project's imported videos including durations, dimensions, codecs, audio and frame rate.",
        &[],
        {}
    ),
    video!(
        "video_resume_project",
        Read,
        "Load saved timeline, assets, revisions and local outputs. Works across chats.",
        P,
        {}
    ),
    video!("video_edit_timeline",Write,"Replace the ordered cut list. Seconds, end exclusive. Reuse asset IDs returned by import. Existing caption times stay relative to the output.",&["project","clips"],{"clips":{"type":"array","items":{"type":"object","required":["asset","start","end"],"properties":{"asset":{"type":"string"},"start":{"type":"number"},"end":{"type":"number"}}}},"format":{"type":"string","enum":["landscape","portrait","square"]}}),
    video!("video_add_captions",Write,"Replace timed captions using output seconds. Empty array clears. Style pop animates using Remotion.",&["project","captions"],{"captions":{"type":"array","items":{"type":"object","required":["start","end","text"],"properties":{"start":{"type":"number"},"end":{"type":"number"},"text":{"type":"string"}}}},"style":{"type":"string","enum":["classic","pop"]}}),
    video!("video_add_effects",Write,"Set project color, per-cut fade through black, center zoom and source audio level. Omitted options unchanged.",P,{"color":{"type":"string","enum":["natural","vivid","mono","warm"]},"fade":{"type":"number","minimum":0,"maximum":2},"zoom":{"type":"number","minimum":1,"maximum":2},"volume":{"type":"number","minimum":0,"maximum":2}}),
    video!(
        "video_transcribe",
        Write,
        "Queue local multilingual Whisper captions for the edited timeline. Replaces captions on success. Poll video_render_status.",
        P,
        {}
    ),
    video!(
        "video_preview",
        Write,
        "Queue a low resolution MP4 of the timeline. Poll video_render_status.",
        P,
        {}
    ),
    video!("video_render",Write,"Queue a local export. Default source size and rate follow first clip with project framing. ProRes HQ is MOV, other codecs MP4. Auto tries NVIDIA then software. Pass stabilize=true for two-pass camera stabilization. Poll video_render_status.",P,{"resolution":{"type":"string","enum":["source","1080p","1440p","2160p"]},"fps":{"type":"number","minimum":1,"maximum":120},"codec":{"type":"string","enum":["h264","hevc","av1","prores"]},"encoder":{"type":"string","enum":["auto","cpu","nvidia"]},"stabilize":{"type":"boolean"}}),
    video!(
        "video_render_status",
        Read,
        "Check local job progress and output paths. No chat session required.",
        P,
        {}
    ),
    video!("video_frame",Read,"Inspect one JPEG from the latest preview or export, or an imported asset by ID.",P,{"seconds":{"type":"number","minimum":0},"asset":{"type":"string"}}),
    video!(
        "video_undo",
        Write,
        "Restore the preceding saved edit. Exports and original media are preserved.",
        P,
        {}
    ),
];
