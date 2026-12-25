//! Creative tools end-to-end integration tests (Rojo project, scripts, VFX and builds).
use crate::compat::{Group, approval, caps, testkit::Fixture};
use serde_json::json;

fn sample_vfx(name: &str) -> serde_json::Value {
    json!({
        "version": 1, "name": name, "duration": 0.6,
        "layers": [
            {"id": "core", "kind": "Part", "offset": [0, 0.5, 0],
             "properties": {"Shape": "Ball", "Material": "Neon", "Size": [0.4, 0.4, 0.4], "Color": [0.2, 0.6, 1], "Transparency": 0}},
            {"id": "glow", "kind": "PointLight", "properties": {"Color": [0.2, 0.6, 1], "Brightness": 2, "Range": 8}}
        ],
        "timeline": [{
            "name": "impact", "start": 0, "duration": 0.6, "layers": ["core", "glow"],
            "tweens": [
                {"layer": "core", "duration": 0.5, "easingStyle": "Quad", "easingDirection": "Out", "properties": {"Size": [3, 3, 3], "Transparency": 1}},
                {"layer": "glow", "duration": 0.5, "properties": {"Brightness": 0}}
            ]
        }]
    })
}

#[test]
fn test_creative_workflow_rojo_script_undo_and_vfx_isolation() {
    let f = Fixture::new();
    caps::set(&f.ctx.app_root, Group::Rojo, true).unwrap();

    // 1. Initialize primary project and an isolated control sibling
    let init1 = f.json("roblox_init_project", json!({"name": "GameOne"}));
    assert_eq!(init1["project"], "GameOne");
    assert!(f.path("roblox/GameOne/default.project.json").is_file());

    let init2 = f.json("roblox_init_project", json!({"name": "GameTwo"}));
    assert_eq!(init2["project"], "GameTwo");
    let control_before = std::fs::read(f.path("roblox/GameTwo/default.project.json")).unwrap();

    // 2. Custom script write under GameOne, verification and undo
    let script_path = "src/shared/CustomHelper.luau";
    let script_res = f.json(
        "roblox_write_script",
        json!({"project": "GameOne", "path": script_path, "code": "local M = {}\nreturn M\n"}),
    );
    assert_eq!(script_res["created"], true);
    assert_eq!(
        script_res["instance"],
        "ReplicatedStorage/Shared/CustomHelper"
    );
    let helper_file = f.path("roblox/GameOne/src/shared/CustomHelper.luau");
    assert!(helper_file.is_file());

    let change_id = script_res["change_id"].as_str().unwrap();
    let undone = f.json("undo_change", json!({"change_id": change_id}));
    assert!(undone.to_string().contains(change_id));
    assert!(!helper_file.exists());

    f.json(
        "roblox_write_script",
        json!({"project": "GameOne", "path": script_path, "code": "local M = {}\nM.tag = 'ok'\nreturn M\n"}),
    );
    assert!(helper_file.is_file());

    // 3. Valid VFX storage, tweak, retrieval on GameOne
    let vfx_res = f.json(
        "vfx_create",
        json!({"project": "GameOne", "definition": sample_vfx("slash_burst")}),
    );
    assert_eq!(vfx_res["status"], "created");
    assert!(
        f.path("roblox/GameOne/.pcbridge-vfx/definitions/slash_burst.json")
            .is_file()
    );

    f.json("vfx_tweak", json!({"project": "GameOne", "name": "slash_burst", "layer": "glow", "property_path": "Brightness", "value": "5"}));

    let listed = f.json(
        "vfx_list",
        json!({"project": "GameOne", "name": "slash_burst"}),
    );
    assert_eq!(listed["valid"], true);
    assert_eq!(listed["definition"]["name"], "slash_burst");
    assert_eq!(
        listed["definition"]["layers"][1]["properties"]["Brightness"],
        5
    );

    // 4. Confirm no changes leaked to GameTwo
    assert_eq!(
        f.json("vfx_list", json!({"project": "GameTwo"}))["effects"],
        json!([])
    );
    assert!(!f.path("roblox/GameTwo/.pcbridge-vfx").exists());
    assert!(
        !f.path("roblox/GameTwo/src/shared/CustomHelper.luau")
            .exists()
    );
    assert_eq!(
        control_before,
        std::fs::read(f.path("roblox/GameTwo/default.project.json")).unwrap()
    );
}

#[test]
#[ignore = "requires an approved local Rojo CLI"]
fn test_real_rojo_build_and_module_inclusion() {
    let f = Fixture::new();
    caps::set(&f.ctx.app_root, Group::Rojo, true).unwrap();

    f.json("roblox_init_project", json!({"name": "BuildGame"}));
    f.json(
        "roblox_write_script",
        json!({
            "project": "BuildGame",
            "path": "src/shared/CombatMath.luau",
            "code": "local Math = {}\nMath.UUID = 'combat-math-unique-sig'\nreturn Math\n"
        }),
    );

    f.json("vfx_create", json!({"project":"BuildGame","definition":sample_vfx("slash_burst")}));
    let source = f.json("vfx_export", json!({"project":"BuildGame","name":"slash_burst"}));
    assert!(source.as_str().unwrap().contains("function VFX.Play"));
    f.json("roblox_write_script", json!({"project":"BuildGame","path":"src/shared/Effects.luau","code":source}));
    approval::test_answer(true);
    let build_res = f.json(
        "roblox_headless_build",
        json!({"project": "BuildGame", "output": "BuildGame.rbxlx"}),
    );
    assert_eq!(build_res["built"], true);
    assert_eq!(build_res["studio_opened"], false);

    let place_file = f.path("roblox/BuildGame/build/BuildGame.rbxlx");
    assert!(place_file.is_file());
    let xml = std::fs::read_to_string(place_file).unwrap();
    assert!(xml.contains("roblox") || xml.contains("<roblox"));
    assert!(xml.contains("CombatMath"));
    assert!(xml.contains("slash_burst") && xml.contains("function VFX.Play"));
    assert!(xml.contains("combat-math-unique-sig"));
}
