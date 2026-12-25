# Bridge 4 video library

Open Videos > Video library in PC Bridge 4. Videos > Open files shows the same library on disk under %USERPROFILE%\Videos\PC Bridge Projects. Put clips in Inbox. Keep Originals with the project. The video tools work on copies.

## Prompt for Sauna

Use PC Bridge 4 video_analyze to list the inbox. Ask me which clips to use. Create a new project with video_import for each chosen Inbox/filename.mp4. Inspect video_frame on imported assets. Save cuts with video_edit_timeline using seconds and the returned asset IDs. Queue video_preview, poll video_render_status and tell me when to review the local library. Wait for my feedback before video_render. Never publish.

## Editing

- video_resume_project returns saved state after reconnecting. video_undo restores the preceding edit. Autosaves and exports stay on disk.
- video_edit_timeline replaces the entire cut list. Choose landscape, portrait or square. Each clip has asset, start and end. Repeating an asset is fine. Times refer to seconds in each original.
- video_add_effects accepts color (natural, vivid, mono or warm), zoom (1–2), fade (0–2 seconds through black per clip) and volume (0–2).
- video_transcribe replaces captions with local Whisper output. Run after editing cuts. Review speech recognition before publishing. video_add_captions takes captions with start, end and text in edited seconds. Choose classic or pop. Remotion pop overlays require extra temporary space and are limited to three minutes.
- The library updates every 2.5 seconds. Play current cuts is a browser review of the selected ranges. MP4 previews show final styling. A failed or interrupted job can be submitted again. Power loss does not resume encoding mid-frame.
- Kdenlive can import Current.otio via File > OpenTimelineIO Import. Choose the profile that matches the first clip's frame rate, or the export's rate for a render's OTIO file, and import the SRT separately. The OTIO file carries cuts and local media references. Effects and animated captions are baked into the MP4 only. Save manual changes as a separate Kdenlive project. Changes in that window do not sync back.
- Render history includes MP4, OTIO, EDL and applicable SRT files. No media is published automatically. Anyone holding the edit token can request frames, transcripts and edits.

## Local runtime

The native Rust registry is in src/compat/video.rs. The worker and pop.jsx run from %LOCALAPPDATA%\PCBridge4\VideoEngine with Node.js, npm dependencies locked here, whisper.cpp 1.9.2 x64 under whisper/Release and the multilingual ggml-base model as base.bin. bins.json maps ff, probe and chrome to absolute local executable paths. Library.html and generated library.js live at the video library root. Run node worker.cjs refresh there from the engine directory to rebuild the index. Keep the engine folder when backing up the installation. No extra public listener is used.

## Live Kdenlive controls

Open one Kdenlive window locally with its English interface. Use kdenlive_status to inspect the open project and selected source. Pass the returned session and one available action to kdenlive_live. Inspect the returned state after each dispatch. For example, select a bin clip, position the playhead, then request insert. The timeline is the actual open Kdenlive document. Undo and redo operate on that document, including manual edits. Save your work in Kdenlive. Live changes do not rewrite the separate Bridge timeline.

The adapter targets visible Kdenlive toolbar controls by name and Windows accessibility identity. It sends messages to the editor window, never global keyboard or pointer input. It does not activate, restore or launch the editor. A minimized layout may have fewer available controls. A dispatched action is not proof of an edit. Check duration or timecode before retrying. Razor selects a tool and does not itself split a clip. No arbitrary screen coordinates, file dialogs, or automatic saving are exposed.
