//! Metadata-only reads beneath Projects. The parser has no access to files or the network.

#[path = "blender_inspect.rs"]
mod blender;
#[path = "project_media.rs"]
mod parser;

use self::parser::{MAX_MEDIA_BYTES, MediaMetadata};
use super::{
    FILE_ATTRIBUTE_ENCRYPTED, INVALID, ProjectFiles, UNAVAILABLE, open_checked, open_directory,
    path_parts, safe_dir_name,
};
use serde_json::{Value, json};
use std::{io::Read, os::windows::fs::MetadataExt};

const MEDIA_TOO_LARGE: &str = "The approved media file exceeds the 1 MiB size limit.";
const FORMAT_MISMATCH: &str = "The approved extension does not match the media format.";
const BLEND_COMPRESSED: &str = "Compressed Blender files are not supported by header inspection.";
const BLEND_UNSUPPORTED: &str = "The file does not have a supported classic Blender header.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Png,
    Jpeg,
    Wave,
    BlendClassic,
}

impl Kind {
    fn expected_format(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpeg",
            Self::Wave => "wav",
            Self::BlendClassic => "blend-classic",
        }
    }
}

fn media_path(rel: &str) -> Result<(Vec<&str>, &str, Kind), String> {
    let mut parts = path_parts(rel)?;
    let name = parts.pop().ok_or_else(|| INVALID.to_owned())?;
    // Match the established distinction between project subfolders and shelf-level documents.
    if parts.is_empty()
        || !parts
            .iter()
            .all(|d| safe_dir_name(d) && !d.eq_ignore_ascii_case("ApprovedProject"))
    {
        return Err(INVALID.into());
    }
    let extension = name
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .ok_or_else(|| INVALID.to_owned())?;
    let kind = if extension.eq_ignore_ascii_case("png") {
        Kind::Png
    } else if extension.eq_ignore_ascii_case("jpg") || extension.eq_ignore_ascii_case("jpeg") {
        Kind::Jpeg
    } else if extension.eq_ignore_ascii_case("wav") {
        Kind::Wave
    } else if extension.eq_ignore_ascii_case("blend") {
        Kind::BlendClassic
    } else {
        return Err(INVALID.into());
    };
    Ok((parts, name, kind))
}

fn read_bounded(mut input: impl Read, measured_len: u64) -> Result<Vec<u8>, String> {
    if measured_len > MAX_MEDIA_BYTES as u64 {
        return Err(MEDIA_TOO_LARGE.into());
    }
    let mut bytes = vec![0; measured_len as usize];
    input
        .read_exact(&mut bytes)
        .map_err(|_| UNAVAILABLE.to_owned())?;
    Ok(bytes)
}

fn inspect_classic_blend(
    rel: &str,
    mut input: impl Read,
    measured_len: u64,
) -> Result<Value, String> {
    // Unlike formats whose structures need a bounded whole-file read, ordinary
    // .blend scenes can be large. Read exactly the available header bytes only.
    let mut prefix = [0; blender::CLASSIC_HEADER_BYTES];
    let n = measured_len.min(prefix.len() as u64) as usize;
    input
        .read_exact(&mut prefix[..n])
        .map_err(|_| UNAVAILABLE.to_owned())?;
    let header = blender::inspect_classic_header(&prefix[..n]).map_err(|error| {
        if error == blender::HeaderError::Compressed {
            BLEND_COMPRESSED.to_owned()
        } else {
            BLEND_UNSUPPORTED.to_owned()
        }
    })?;
    let byte_order = match header.byte_order {
        blender::ByteOrder::Little => "little",
        blender::ByteOrder::Big => "big",
    };
    Ok(json!({
        "path": rel,
        "kind": "scene",
        "format": Kind::BlendClassic.expected_format(),
        "headerOnly": true,
        "versionCode": header.version_code,
        "pointerBytes": header.pointer_bytes,
        "byteOrder": byte_order,
    }))
}

fn summarize(rel: &str, expected: Kind, bytes: &[u8]) -> Result<Value, String> {
    let parsed = parser::inspect(bytes).map_err(|e| e.to_string())?;
    match parsed {
        MediaMetadata::Image {
            format,
            width,
            height,
        } if expected.expected_format() == format => Ok(json!({
            "path": rel, "kind": "image", "format": format, "width": width, "height": height,
        })),
        MediaMetadata::Wave {
            encoding,
            channels,
            sample_rate_hz,
            bits_per_sample,
            sample_frames,
            duration_ms,
        } if expected == Kind::Wave => Ok(json!({
            "path": rel, "kind": "audio", "format": "wav", "encoding": encoding,
            "channels": channels, "sampleRateHz": sample_rate_hz, "bitsPerSample": bits_per_sample,
            "sampleFrames": sample_frames, "durationMs": duration_ms,
        })),
        _ => Err(FORMAT_MISMATCH.into()),
    }
}

/// Inspect an existing media file, through the same retained, non-reparse Windows handles and
/// name checks used for project text. Refuses an arbitrary curated root, unapproved extensions,
/// encrypted files, and errors without returning absolute paths or untrusted media contents.
pub(crate) fn inspect_file(files: &ProjectFiles, rel: &str) -> Result<Value, String> {
    if files.allow.is_some() {
        return Err(INVALID.into());
    }
    let (dirs, name, expected) = media_path(rel)?;
    let chain = open_directory(&files.root, &dirs)?;
    let parent = chain.last().ok_or_else(|| INVALID.to_owned())?;
    // open_checked uses FILE_SHARE_READ only, preventing writers and deletions through our read.
    let file = open_checked(parent, name, false)?;
    let metadata = file.metadata().map_err(|_| UNAVAILABLE.to_owned())?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0 {
        return Err(UNAVAILABLE.into());
    }
    if expected == Kind::BlendClassic {
        return inspect_classic_blend(rel, &file, metadata.len());
    }
    let bytes = read_bounded(&file, metadata.len())?;
    summarize(rel, expected, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::{self, Write},
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    const PNG: &[u8] =
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89";
    // One 8-bit mono sample at 1,000 Hz, followed by RIFF's required pad byte.
    const WAVE: &[u8] = b"RIFF\x26\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\xe8\x03\0\0\xe8\x03\0\0\x01\0\x08\0data\x01\0\0\0\x80\0";

    #[test]
    fn path_policy_requires_project_folder_and_an_exact_media_suffix() {
        for (name, kind) in [
            ("Demo/asSet.PNG", Kind::Png),
            ("Demo/Art/tile.JpG", Kind::Jpeg),
            ("Demo/Art/thumbnail.jpeg", Kind::Jpeg),
            ("Demo/Audio/jingle.wav", Kind::Wave),
            ("Demo/Models/Fixture.BLEND", Kind::BlendClassic),
        ] {
            assert_eq!(media_path(name).unwrap().2, kind);
        }
        for name in [
            "",
            ".",
            "loose.png",
            "../Other/image.png",
            "Demo/./image.png",
            "Demo//image.png",
            "Demo/CREDEN~1.JPG",
            "Demo/AUX.jpeg",
            "/Demo/art.png",
            r"Demo\art.png",
            r"C:\Demo\art.png",
            "Demo/art.png:secret",
            "Demo/art.png ",
            "Demo/art.png.",
            "Demo/.hidden.png",
            "Demo/art.gif",
            "Demo/art.png.exe",
            "Demo/asset.blend1",
            "Demo/asset.blend.exe",
            "scene.blend",
            "ApprovedProject/scene.blend",
            "Demo/obj/tile.jpg",
            "Demo/Settings/theme.png",
            "Demo/secret.png",
            "Demo/dotted.dir/tile.png",
        ] {
            assert!(media_path(name).is_err(), "{name}");
        }
    }

    #[test]
    fn metadata_is_typed_and_never_contains_file_contents() {
        assert_eq!(
            summarize("Demo/art.png", Kind::Png, PNG).unwrap(),
            json!({
                "path": "Demo/art.png", "kind": "image", "format": "png", "width": 1, "height": 1,
            })
        );
        assert_eq!(
            summarize("Demo/jingle.wav", Kind::Wave, WAVE).unwrap(),
            json!({
                "path": "Demo/jingle.wav", "kind": "audio", "format": "wav", "encoding": "pcm",
                "channels": 1, "sampleRateHz": 1000, "bitsPerSample": 8, "sampleFrames": 1, "durationMs": 1,
            })
        );
        assert_eq!(
            summarize("Demo/fake.jpg", Kind::Jpeg, PNG),
            Err(FORMAT_MISMATCH.into())
        );
        assert_eq!(
            summarize("Demo/fake.wav", Kind::Wave, PNG),
            Err(FORMAT_MISMATCH.into())
        );
    }

    #[test]
    fn checks_byte_budget_before_reading_and_rejects_short_reads() {
        struct NeverRead;
        impl Read for NeverRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("read called before size check")
            }
        }

        assert_eq!(
            read_bounded(NeverRead, MAX_MEDIA_BYTES as u64 + 1),
            Err(MEDIA_TOO_LARGE.into())
        );
        assert_eq!(
            read_bounded(io::repeat(0), MAX_MEDIA_BYTES as u64)
                .unwrap()
                .len(),
            MAX_MEDIA_BYTES
        );
        assert_eq!(read_bounded(&b"a"[..], 2), Err(UNAVAILABLE.into()));
    }

    #[test]
    fn classic_blender_is_header_only_even_when_the_file_is_large() {
        let data = &b"BLENDER_V280synthetic scene body must not be consumed"[..];
        let mut reader = io::Cursor::new(data);
        let got = inspect_classic_blend(
            "Demo/Models/Fixture.BLEND",
            &mut reader,
            MAX_MEDIA_BYTES as u64 + 4096,
        )
        .unwrap();
        assert_eq!(
            got,
            json!({
                "path": "Demo/Models/Fixture.BLEND",
                "kind": "scene",
                "format": "blend-classic",
                "headerOnly": true,
                "versionCode": 280,
                "pointerBytes": 4,
                "byteOrder": "big",
            })
        );
        assert_eq!(reader.position(), blender::CLASSIC_HEADER_BYTES as u64);
        for compressed in [&b"\x1f\x8b"[..], &b"\x28\xb5\x2f\xfd"[..]] {
            assert_eq!(
                inspect_classic_blend("Demo/fixture.blend", compressed, compressed.len() as u64),
                Err(BLEND_COMPRESSED.into())
            );
        }
        assert_eq!(
            inspect_classic_blend("Demo/fixture.blend", &b"BLEND"[..], 5),
            Err(BLEND_UNSUPPORTED.into())
        );
        assert_eq!(
            inspect_classic_blend("Demo/fixture.blend", &b"BLEND"[..], 12),
            Err(UNAVAILABLE.into())
        );
        assert_eq!(
            inspect_classic_blend("Demo/masquerade.blend", PNG, PNG.len() as u64),
            Err(BLEND_UNSUPPORTED.into())
        );
    }

    struct TempProject(PathBuf);

    impl TempProject {
        fn new() -> Self {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "pcbridge4-media-fixture-{}-{now}",
                std::process::id()
            ));
            fs::create_dir(&dir).unwrap();
            let fixture = Self(dir);
            fs::create_dir_all(fixture.0.join("PCBridge4/workspace/Projects/Demo")).unwrap();
            fixture
        }
    }

    impl Drop for TempProject {
        fn drop(&mut self) {
            for path in [
                "PCBridge4/workspace/Projects/Demo/art.PNG",
                "PCBridge4/workspace/Projects/Demo/alias.png",
                "PCBridge4/workspace/Projects/Demo/oversize.wav",
                "PCBridge4/workspace/Projects/Demo/scene.BLEND",
                "PCBridge4/workspace/Projects/loose.png",
                "outside.png",
            ] {
                let _ = fs::remove_file(self.0.join(path));
            }
            for path in [
                "PCBridge4/workspace/Projects/Demo",
                "PCBridge4/workspace/Projects",
                "PCBridge4/workspace",
                "PCBridge4",
            ] {
                let _ = fs::remove_dir(self.0.join(path));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn anchored_provider_reads_a_local_fixture_and_refuses_unapproved_paths() {
        let fixture = TempProject::new();
        let app = fixture.0.join("PCBridge4");
        let projects = app.join("workspace/Projects");
        fs::write(projects.join("Demo/art.PNG"), PNG).unwrap();
        fs::write(projects.join("loose.png"), PNG).unwrap();
        fs::File::create_new(projects.join("Demo/oversize.wav"))
            .unwrap()
            .set_len(MAX_MEDIA_BYTES as u64 + 1)
            .unwrap();

        fs::File::create_new(projects.join("Demo/scene.BLEND"))
            .and_then(|mut file| {
                file.write_all(b"BLENDER-v320")?;
                file.set_len(MAX_MEDIA_BYTES as u64 + 1)
            })
            .unwrap();

        let outside = fixture.0.join("outside.png");
        let alias = projects.join("Demo/alias.png");
        fs::write(&outside, PNG).unwrap();
        let hardlink_created = fs::hard_link(&outside, &alias).is_ok();

        let files = ProjectFiles::workspace(&app).unwrap();
        assert_eq!(inspect_file(&files, "Demo/art.PNG").unwrap()["width"], 1);
        let blend = inspect_file(&files, "Demo/scene.BLEND").unwrap();
        assert_eq!(blend["versionCode"], 320);
        assert_eq!(blend["headerOnly"], true);
        assert_eq!(
            inspect_file(&files, "Demo/oversize.wav"),
            Err(MEDIA_TOO_LARGE.into())
        );
        assert!(inspect_file(&files, "loose.png").is_err());
        assert!(inspect_file(&files, "../outside.png").is_err());
        if hardlink_created {
            assert_eq!(
                inspect_file(&files, "Demo/alias.png"),
                Err(UNAVAILABLE.into())
            );
        }

        drop(files);
        let curated = ProjectFiles::new(
            &projects,
            super::super::Allowlist {
                source_dirs: &["Demo"],
                root_docs: &[],
            },
        )
        .unwrap();
        assert_eq!(inspect_file(&curated, "Demo/art.PNG"), Err(INVALID.into()));
        assert_eq!(
            inspect_file(&curated, "Demo/scene.BLEND"),
            Err(INVALID.into())
        );
    }
}
