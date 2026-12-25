//! Zip packing, safe unpacking and image viewing.
use super::{
    Args, Ctx, Effect, Outcome, Output, Tool,
    files::{changing, no_overwrite, walk},
    history::{self, within},
    shelf::{executable, is_link, name_ok},
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    io::{self, Cursor, Read},
    path::PathBuf,
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

const MAX_ENTRIES: usize = 100_000;
const MAX_UNPACKED: u64 = 4096 * 1024 * 1024;

fn make_zip(ctx: &Ctx, args: &Args) -> Outcome {
    let shelf = ctx.shelf()?;
    let src = shelf.existing(args.str("source", ""))?;
    let mut name = args.str("zip_path", "").to_owned();
    if name.is_empty() {
        name = src.to_string_lossy().into_owned();
    }
    if !name.to_ascii_lowercase().ends_with(".zip") || args.str("zip_path", "").is_empty() {
        name.push_str(".zip");
    }
    let zip = shelf.resolve(&name)?;
    if src.is_dir() && within(&zip, &src) {
        return Err("Put the zip outside the folder you pack.".into());
    }
    no_overwrite(&shelf, &zip, args.flag("overwrite", false))?;
    if let Some(parent) = zip.parent() {
        fs::create_dir_all(parent).map_err(|_| "Could not create the destination folder.")?;
    }
    let part = history::sibling(&zip)?;
    let top = src.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let (mut count, mut skipped) = (0usize, 0usize);
    let packed = (|| -> Result<(), String> {
        let fail = |e: &dyn std::fmt::Display| format!("Could not pack the archive ({e}).");
        let out = fs::File::create_new(&part).map_err(|e| fail(&e))?;
        let mut writer = ZipWriter::new(io::BufWriter::new(out));
        let mut error = None;
        let mut add = |path: &PathBuf, name: String, size: u64| {
            let options = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .large_file(size > 0xF000_0000);
            let done = writer
                .start_file(name, options)
                .map_err(|e| fail(&e))
                .and_then(|()| fs::File::open(path).map_err(|e| fail(&e)))
                .and_then(|mut f| io::copy(&mut f, &mut writer).map_err(|e| fail(&e)));
            match done {
                Ok(_) => count += 1,
                Err(e) => error = Some(e),
            }
            error.is_none()
        };
        let mut capped = false;
        if src.is_file() {
            add(&src, top.clone(), fs::metadata(&src).map_or(0, |m| m.len()));
        } else {
            let mut skips = 0;
            let (unreadable, full) =
                walk(&src, true, args.flag("include_ignored", false), &mut |e| {
                    // Credentials never leave in an archive.
                    if is_link(&e.path) || !e.dir && !e.rel.split('/').all(name_ok) {
                        skips += 1;
                        return true;
                    }
                    e.dir || add(&e.path, format!("{top}/{}", e.rel), e.size)
                });
            skipped = skips + unreadable;
            capped = full;
        }
        if let Some(e) = error {
            return Err(e);
        }
        if capped {
            return Err("That folder has too many entries for one archive.".into());
        }
        let mut out = writer.finish().map_err(|e| fail(&e))?;
        io::Write::flush(&mut out).map_err(|e| fail(&e))
    })();
    let done = packed.and_then(|()| {
        let _one = changing();
        no_overwrite(&shelf, &zip, args.flag("overwrite", false))?;
        let id = history::record(ctx, "zip", std::slice::from_ref(&zip))?;
        fs::rename(&part, &zip).map_err(|_| {
            history::forget(ctx, &id);
            "Could not put the archive in place.".to_owned()
        })
    });
    if let Err(e) = done {
        let _ = fs::remove_file(&part);
        return Err(e);
    }
    let mut out = json!({"zip":shelf.rel(&zip),"files":count,"size":fs::metadata(&zip).map_or(0, |m| m.len())});
    if skipped > 0 {
        out["skipped_protected_or_links"] = json!(skipped);
    }
    Ok(Output::Json(out))
}

fn extract_zip(ctx: &Ctx, args: &Args) -> Outcome {
    let shelf = ctx.shelf()?;
    let source = args.str("zip_path", "");
    let path = shelf.existing(source)?;
    let wanted = args.str("destination", "");
    let dest = if wanted.is_empty() {
        shelf.resolve(&path.with_extension("").to_string_lossy())?
    } else {
        shelf.folder(wanted).or_else(|_| shelf.resolve(wanted))?
    };
    if dest.is_file() {
        return Err(format!("{} is a file.", shelf.rel(&dest)));
    }
    let bad = |_| "That is not a readable zip archive.".to_owned();
    let file = fs::File::open(&path).map_err(|_| "Could not open the archive.")?;
    let mut zip = ZipArchive::new(io::BufReader::new(file)).map_err(bad)?;
    if zip.len() > MAX_ENTRIES {
        return Err(format!("The zip has {} entries - too many.", zip.len()));
    }
    let overwrite = args.flag("overwrite", false);
    let (mut plan, mut folders, mut names, mut skipped) =
        (Vec::new(), Vec::new(), HashSet::new(), Vec::new());
    let (mut declared, mut clashes) = (0u64, 0usize);
    for i in 0..zip.len() {
        let entry = zip.by_index_raw(i).map_err(bad)?;
        let name = entry.name().replace('\\', "/");
        let parts: Vec<_> = name.trim_end_matches('/').split('/').collect();
        if name.starts_with('/') || name.contains(':') || parts.iter().any(|p| matches!(*p, "" | "." | "..")) {
            return Err(format!("Unsafe path inside the zip (zip-slip): {name}. Nothing was unpacked."));
        }
        if entry.encrypted() || entry.is_symlink() {
            return Err(format!("{name} is encrypted or a link. Nothing was unpacked."));
        }
        if !parts.iter().all(|p| name_ok(p)) || !entry.is_dir() && executable(&name) {
            skipped.push(name);
            continue;
        }
        let target = shelf.resolve(&dest.join(parts.join("\\")).to_string_lossy())?;
        if entry.is_dir() {
            folders.push(target);
            continue;
        }
        if !names.insert(target.to_string_lossy().to_lowercase()) {
            return Err(format!("{name} occurs twice in the zip. Nothing was unpacked."));
        }
        if target.is_dir() {
            return Err(format!("{} is an existing folder. Nothing was unpacked.", shelf.rel(&target)));
        }
        if target.exists() {
            clashes += 1;
            if !overwrite {
                return Err(format!(
                    "{} already exists. Pass overwrite=true or choose another destination. Nothing was unpacked.",
                    shelf.rel(&target)
                ));
            }
        }
        declared = declared.saturating_add(entry.size());
        plan.push((i, target));
    }
    if declared > MAX_UNPACKED {
        return Err("The unpacked size is over 4096 MB.".into());
    }
    if plan.is_empty() && folders.is_empty() {
        return Err(format!("Nothing to unpack ({} protected or executable entries skipped).", skipped.len()));
    }
    let _one = changing();
    let record: Vec<_> = if dest.exists() {
        plan.iter().map(|(_, t)| t.clone()).collect()
    } else {
        vec![dest.clone()]
    };
    let id = history::record(ctx, "unzip", &record)?;
    let mut left = MAX_UNPACKED;
    let unpacked = (|| -> Result<(), String> {
        let fail = |e: &dyn std::fmt::Display| format!("Could not unpack ({e}).");
        for dir in &folders {
            fs::create_dir_all(dir).map_err(|e| fail(&e))?;
        }
        for (i, target) in &plan {
            let mut entry = zip.by_index(*i).map_err(|e| fail(&e))?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| fail(&e))?;
            }
            // Links cannot appear in between: the folders were checked above and are ours.
            let part = history::sibling(target)?;
            let mut out = fs::File::create_new(&part).map_err(|e| fail(&e))?;
            // Count real bytes: the header sizes are the archive author's claim.
            let wrote = io::copy(&mut (&mut entry).take(left + 1), &mut out);
            drop(out);
            let done = match wrote {
                Ok(n) if n <= left => {
                    left -= n;
                    fs::rename(&part, target).map_err(|e| fail(&e))
                }
                Ok(_) => Err("The unpacked size is over 4096 MB.".into()),
                Err(e) => Err(fail(&e)),
            };
            if done.is_err() {
                let _ = fs::remove_file(&part);
                return done;
            }
        }
        Ok(())
    })();
    unpacked.map_err(|e| format!("{e} Some files may have been unpacked: undo_change with change_id {id} removes them."))?;
    let mut out = json!({"extracted_to":shelf.rel(&dest),"files":plan.len(),"replaced":clashes,"change_id":id});
    if !skipped.is_empty() {
        out["skipped_protected_or_executable"] = json!(skipped.len());
        out["skipped"] = json!(skipped.iter().take(20).collect::<Vec<_>>());
    }
    Ok(Output::Json(out))
}

/// Shrink to fit and encode for an MCP image result.
pub(crate) fn jpeg(image: image::DynamicImage, max_side: u32) -> Result<(Vec<u8>, u32, u32), String> {
    let image = if image.width().max(image.height()) > max_side {
        image.thumbnail(max_side, max_side)
    } else {
        image
    };
    // Transparent pixels become white instead of their hidden colour.
    let rgba = image.to_rgba8();
    let rgb = image::RgbImage::from_fn(rgba.width(), rgba.height(), |x, y| {
        let [r, g, b, a] = rgba.get_pixel(x, y).0.map(u32::from);
        image::Rgb([r, g, b].map(|c| ((c * a + 255 * (255 - a)) / 255) as u8))
    });
    let mut data = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut data, 85)
        .encode_image(&rgb)
        .map_err(|_| "Could not encode the image.")?;
    Ok((data, rgb.width(), rgb.height()))
}

fn view_image(ctx: &Ctx, args: &Args) -> Outcome {
    let shelf = ctx.shelf()?;
    let path = shelf.existing(args.str("path", ""))?;
    if fs::metadata(&path).map_or(u64::MAX, |m| m.len()) > 100 * 1024 * 1024 {
        return Err("That image is over 100 MB.".into());
    }
    let data = fs::read(&path).map_err(|_| "Could not read the image.")?;
    let mut reader = image::ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .map_err(|_| "Could not read the image.")?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(20_000);
    limits.max_image_height = Some(20_000);
    limits.max_alloc = Some(512 * 1024 * 1024);
    reader.limits(limits);
    let image = reader
        .decode()
        .map_err(|_| "That is not a supported image (png, jpg, gif, bmp, webp), or it is too large.")?;
    let (w, h) = (image.width(), image.height());
    let (data, sw, sh) = jpeg(image, args.int("max_side", 1600).clamp(64, 4000) as u32)?;
    Ok(Output::Image {
        note: json!({"path":shelf.rel(&path),"width":w,"height":h,"shown_width":sw,"shown_height":sh}),
        mime: "image/jpeg",
        data,
    })
}

fn path(text: &str) -> Value {
    json!({"type":"string","maxLength":1000,"description":text})
}

pub(crate) const TOOLS: &[Tool] = &[
    Tool {
        name: "make_zip",
        description: "Pack a file or folder into a .zip. zip_path='' = next to it, named like it. Folders skip .git, node_modules, target... unless include_ignored=true. Credential files and links are never packed; the result counts them.",
        effect: Effect::Write,
        group: None,
        open_world: false,
        schema: || json!({"source":path("File or folder to pack."),"zip_path":path("Destination .zip."),
            "overwrite":{"type":"boolean","default":false},"include_ignored":{"type":"boolean","default":false}}),
        required: &["source"],
        run: make_zip,
    },
    Tool {
        name: "extract_zip",
        description: "Unpack a .zip. destination='' = a new folder next to the zip named like it. Existing files are replaced only with overwrite=true (and backed up). Credential-named files and programs are skipped and listed.",
        effect: Effect::Write,
        group: None,
        open_world: false,
        schema: || json!({"zip_path":path("The archive."),"destination":path("Folder to unpack into."),
            "overwrite":{"type":"boolean","default":false}}),
        required: &["zip_path"],
        run: extract_zip,
    },
    Tool {
        name: "view_image",
        description: "Return an image file (png, jpg, gif, bmp, webp) so you can look at it, shrunk to max_side.",
        effect: Effect::Read,
        group: None,
        open_world: false,
        schema: || json!({"path":path("The image."),"max_side":{"type":"integer","default":1600}}),
        required: &["path"],
        run: view_image,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::testkit::Fixture;
    use std::io::Write;

    #[test]
    fn zip_round_trip_undo_and_unsafe_entries() {
        let f = Fixture::new();
        f.write("Demo/src/a.txt", b"hello");
        f.write("Demo/.env", b"X=1");
        let packed = f.json("make_zip", json!({"source":"Demo"}));
        assert_eq!((&packed["zip"], &packed["files"]), (&json!("Demo.zip"), &json!(1)), "{packed}");
        let out = f.json("extract_zip", json!({"zip_path":"Demo.zip","destination":"Out"}));
        assert_eq!(fs::read(f.path("Out/Demo/src/a.txt")).unwrap(), b"hello");
        assert!(f.call("extract_zip", json!({"zip_path":"Demo.zip","destination":"Out"})).is_err());
        f.json("undo_change", json!({"change_id":out["change_id"]}));
        assert!(!f.path("Out").exists());

        let archive = |names: &[&str]| {
            let mut w = ZipWriter::new(Cursor::new(Vec::new()));
            for n in names {
                w.start_file(*n, SimpleFileOptions::default()).unwrap();
                w.write_all(b"x").unwrap();
            }
            w.finish().unwrap().into_inner()
        };
        f.write("slip.zip", &archive(&["ok.txt", "../evil.txt"]));
        assert!(f.call("extract_zip", json!({"zip_path":"slip.zip"})).is_err());
        assert!(!f.path("slip").exists() && !f.path("evil.txt").exists());
        f.write("mix.zip", &archive(&["run.ps1", "tool.exe", ".git/config", "id_rsa"]));
        let out = f.json("extract_zip", json!({"zip_path":"mix.zip"}));
        assert_eq!((&out["files"], &out["skipped_protected_or_executable"]), (&json!(1), &json!(3)), "{out}");
    }

    #[test]
    fn image_is_shrunk() {
        let f = Fixture::new();
        let image = image::DynamicImage::new_rgba8(300, 100);
        image.save_with_format(f.path("a.png"), image::ImageFormat::Png).unwrap();
        let note = f.json("view_image", json!({"path":"a.png","max_side":150}));
        assert_eq!((&note["width"], &note["shown_width"]), (&json!(300), &json!(150)));
        f.write("b.png", b"no");
        assert!(f.call("view_image", json!({"path":"b.png"})).is_err());
    }
}
