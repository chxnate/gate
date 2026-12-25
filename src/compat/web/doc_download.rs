//! Document downloads are deliberately narrower than download_file. Save plain UTF-8 only.
use crate::compat::{Args, Ctx, Effect, Group, Outcome, Output, Tool, files, history, shelf::name_ok};
use serde_json::json;
use std::{fs, io::Write, path::Path};
use url::Url;

fn filename(url:&Url, requested:&str) -> Result<String,String> {
    let last = url.path_segments().and_then(|mut p|p.next_back()).unwrap_or("");
    let name=if requested.is_empty() {
        if last.is_empty() {"document.txt"} else {last}
    } else {requested};
    let ext=name.rsplit_once('.').map_or("",|(_,v)|v);
    if !name_ok(name) || name.starts_with('.') || name.len()>120 || !name.bytes().all(|b|b.is_ascii_alphanumeric() || b"_.- ".contains(&b))
        || !matches!(ext.to_ascii_lowercase().as_str(),"txt"|"json"|"md"|"markdown") {
        return Err("Use a single plain documentation filename ending in .txt, .md, .markdown or .json.".into());
    }
    Ok(name.to_owned())
}
fn create(path:&Path,bytes:&[u8],mark:bool)->Result<(),String>{
    let mut f=fs::File::create_new(path).map_err(|_|"Destination already exists or is unavailable.")?;
    let write=(|| -> std::io::Result<()> {
        if mark {
            let mut stream=path.as_os_str().to_owned();stream.push(":Zone.Identifier");
            let mut origin=fs::OpenOptions::new().write(true).create_new(true).open(stream)?;
            origin.write_all(b"[ZoneTransfer]\r\nZoneId=3\r\n")?;
            origin.sync_all()?;
        }
        f.write_all(bytes)?;f.sync_all()
    })();
    drop(f);
    if write.is_err(){let _=fs::remove_file(path);return Err("Could not write or mark the document. Check NTFS support and free space.".into());}
    Ok(())
}
fn store(ctx:&Ctx,name:&str,url:&Url,body:&str)->Outcome {
    if body.contains('\0') || body.is_empty(){return Err("Expected a nonempty text document.".into());}
    let _guard=files::changing();
    let shelf=ctx.shelf()?;
    let root=shelf.root().join("downloads");
    let path=root.join(name);
    let manifest=root.join(format!("{name}.sha256.json"));
    for p in [&path,&manifest]{
        shelf.resolve(&p.to_string_lossy())?;
        if p.try_exists().map_err(|_|"Destination is unavailable.")?{return Err("Document or receipt already exists.".into());}
    }
    fs::create_dir_all(&root).map_err(|_|"Could not prepare downloads folder.")?;
    shelf.resolve(&path.to_string_lossy())?;
    let mut hash=super::sha::Sha256::new();hash.update(body.as_bytes());
    let receipt=json!({"sourceHost":url.host_str(),"path":format!("downloads/{name}"),"size":body.len(),"sha256":hash.hex(),"zone":3});
    let id=history::record(ctx,"download",&[path.clone(),manifest.clone()])?;
    if let Err(e)=create(&path,body.as_bytes(),true){history::forget(ctx,&id);return Err(e);}
    if let Err(e)=create(&manifest,receipt.to_string().as_bytes(),false){
        if fs::remove_file(&path).is_err(){return Err(format!("Incomplete download: the file remains without its receipt. Check change {id}."));}
        history::forget(ctx,&id);return Err(e);
    }
    Ok(Output::Json(json!({"receipt":receipt,"change_id":id,"manifest":format!("downloads/{name}.sha256.json")})))
}
fn download(ctx:&Ctx,a:&Args)->Outcome {
    let (url,body,html)=super::pages::get(a.str("url",""))?;
    if html {return Err("For HTML pages use web_fetch instead.".into());}
    let name=filename(&url,a.str("filename",""))?;
    store(ctx,&name,&url,&body)
}
pub(crate) const TOOLS:&[Tool]=&[Tool{
    name:"web_download",effect:Effect::Write,group:Some(Group::Web),open_world:true,
    description:"Save a public HTTPS UTF-8 document under downloads on the primary root. 1 MiB max. No overwrites, HTML, programs or execution. Includes SHA-256 receipt and Windows Internet Zone marking.",
    schema:||json!({"url":{"type":"string","maxLength":4096},"filename":{"type":"string","maxLength":120,"default":""}}),required:&["url"],run:download
}];
#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::testkit::Fixture;
    #[test]
    fn filenames_are_single_text_names(){
        let u=Url::parse("https://example.org/api/doc.md").unwrap();
        assert_eq!(filename(&u,"").unwrap(),"doc.md");
        for n in ["..\\doc.txt","a/b.txt","test.exe",".env","CON.txt","a:alt.md"] {assert!(filename(&u,n).is_err());}
    }
    #[test]
    fn marked_receipt_is_exact_and_cannot_be_overwritten(){
        let f=Fixture::new();let url=Url::parse("https://example.org/api/doc.txt?x=y").unwrap();
        let Output::Json(v)=store(&f.ctx,"doc.txt",&url,"abc").unwrap() else{panic!()};
        assert_eq!(v["receipt"]["sha256"],"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(!v.to_string().contains("x=y"));
        assert!(store(&f.ctx,"doc.txt",&url,"overwrite").is_err());
        assert_eq!(fs::read(f.path("downloads/doc.txt")).unwrap(),b"abc");
        assert!(fs::read_to_string(f.path("downloads/doc.txt:Zone.Identifier")).unwrap().contains("ZoneId=3"));
    }
}
