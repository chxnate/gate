//! Offline dependency inventory. Never submit package names, scripts, URLs or local paths to a registry.
use super::{Args, Ctx, Effect, Group, Outcome, Output, Tool, redact::secret_line, shelf::is_link};
use serde_json::{Value, json};
use std::{fs, io::Read};

fn version(value: &Value) -> &str {
    value.as_str().or_else(|| value.get("version").and_then(Value::as_str))
        .filter(|s| !s.is_empty() && s.len() <= 96 && !secret_line(s) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"*~^<>=.!+|, -_".contains(&b)))
        .unwrap_or("local, source or unspecified")
}
fn manifest(file: &str, text: &str) -> Result<Value, String> {
    let v: Value = if file.ends_with(".json") {
        serde_json::from_str(text).map_err(|_| format!("Invalid {file}"))?
    } else {
        toml::from_str(text).map_err(|_| format!("Invalid {file}"))?
    };
    if !v.is_object() { return Err(format!("Invalid {file} root")); }
    let mut rows = Vec::new();
    let mut omitted = 0;
    for kind in ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "dev-dependencies", "build-dependencies", "server-dependencies", "workspace.dependencies"] {
        let section = if kind == "workspace.dependencies" { &v["workspace"]["dependencies"] } else { &v[kind] };
        let Some(deps) = section.as_object() else { continue };
        for (name, val) in deps {
            if rows.len()>=250 || name.len()>128 || secret_line(name) || !name.bytes().all(|b|b.is_ascii_alphanumeric() || b"@-._/".contains(&b)) { omitted+=1;continue; }
            let ver = if file=="wally.toml" {
                val.as_str().and_then(|x|x.rsplit_once('@')).map_or_else(||version(val).to_owned(),|(_,ver)|version(&json!(ver)).to_owned())
            } else {version(val).to_owned()};
            rows.push(json!({"group":kind,"name":name,"requirement":ver}));
        }
    }
    Ok(json!({"file":file,"dependencies":rows,"omitted":omitted,"rojoTree":file.ends_with(".project.json") && v["tree"].is_object()}))
}
fn audit(ctx:&Ctx,a:&Args)->Outcome {
    let shelf=ctx.shelf()?;
    let dir=shelf.folder(a.str("project","."))?;
    let mut manifests=Vec::new();let mut locks=Vec::new();let mut errors=Vec::new();
    for name in ["Cargo.toml","package.json","wally.toml","default.project.json","Cargo.lock","package-lock.json","pnpm-lock.yaml","yarn.lock","wally.lock","bun.lock"] {
        let path=dir.join(name);
        let Ok(meta)=fs::symlink_metadata(&path) else {continue};
        if !meta.is_file() || is_link(&path) || shelf.resolve(&path.to_string_lossy()).is_err(){errors.push(format!("Skipped {name}"));continue;}
        if !matches!(name,"Cargo.toml"|"package.json"|"wally.toml"|"default.project.json"){locks.push(name);continue;}
        let mut raw=String::new();
        if meta.len()>1_048_576 || fs::File::open(&path).and_then(|f|f.take(1_048_577).read_to_string(&mut raw)).is_err() || raw.len()>1_048_576 { errors.push(format!("Large or unreadable {name}"));continue; }
        match manifest(name,raw.trim_start_matches('\u{feff}')){Ok(row)=>manifests.push(row),Err(e)=>errors.push(e)}
    }
    Ok(Output::Json(json!({"manifests":manifests,"lockfiles":locks,"errors":errors,"checkLatestRequested":a.flag("check_latest",true),"checkedLatest":false,"note":"Local manifest constraints only. No registry queries, script execution or file changes."})))
}
pub(crate) const TOOLS:&[Tool]=&[Tool{
    name:"gh_deps_check",description:"Read direct Cargo, npm, Wally and Rojo manifests and detect lockfiles in a workspace folder. Offline subset: check_latest is reported but online versions are never queried.",effect:Effect::Read,group:Some(Group::Diagnostics),open_world:false,
    schema:||json!({"project":{"type":"string","default":".","maxLength":1000},"check_latest":{"type":"boolean","default":true}}),required:&[],run:audit
}];
#[cfg(test)]
mod tests{
    use super::*;
    use crate::compat::{caps,testkit::Fixture};
    #[test]
    fn reports_versions_and_omits_source_urls(){
        let f=Fixture::new();
        f.write("Demo/Cargo.toml",b"[dependencies]\nserde = {version='1',features=['derive']}\nfoo = {git='https://example.org/sample'}\n");
        f.write("Demo/package.json",br#"{"devDependencies":{"typescript":"^5.4.0"},"scripts":{"build":"hidden"}}"#);
        f.write("Demo/Cargo.lock",b"unchanged");
        f.write("Demo/wally.toml",b"[invalid");
        let args=json!({"project":"Demo"});assert!(f.call("gh_deps_check",args.clone()).is_err());
        caps::set(&f.ctx.app_root,Group::Diagnostics,true).unwrap();
        let r=f.json("gh_deps_check",args);
        let s=r.to_string(); assert!(s.contains("serde") && s.contains("^5.4.0"));
        assert!(!s.contains("example.org") && !s.contains("hidden"));
        assert_eq!(r["checkedLatest"],false);assert_eq!(r["lockfiles"][0],"Cargo.lock");
        assert_eq!(r["errors"][0],"Invalid wally.toml");
    }
}
