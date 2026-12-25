# Gate MCP Video Engine

Optional local Node.js + FFmpeg + `whisper.cpp` video editing worker used by Gate MCP's `video_*` and `kdenlive_*` creator tools (disabled by default; enable the **Creative & Media** / **Engines** groups locally to use).

## Example Agent Workflow

1. Call `video_analyze` to inspect clips in your local inbox folder (`%USERPROFILE%\Videos\PC Bridge Projects\Inbox`).
2. Import chosen clips with `video_import` and inspect frames with `video_frame`.
3. Define cuts with `video_edit_timeline` (landscape, portrait, or square) and optional styling with `video_add_effects` (color, zoom, fade, volume).
4. Run `video_transcribe` (local `whisper.cpp`) and `video_add_captions` (`classic` or `pop`).
5. Queue `video_preview`, monitor with `video_render_status`, review locally, and only call `video_render` once approved.

## Notes

- `video_resume_project` restores saved project state across reconnects; `video_undo` reverts the previous timeline edit.
- Renders export MP4 alongside OpenTimelineIO (`.otio`), `.edl`, and `.srt` caption files for optional handoff into Kdenlive.
- `kdenlive_status` and `kdenlive_live` communicate with a local Kdenlive window via Windows accessibility controls without taking over global mouse or keyboard input.
- Nothing is ever published automatically.
