//! `vfx_export`: turn saved, validated effects into one standalone Luau ModuleScript source.
//!
//! Only the `EFFECTS` data table is generated, from validated JSON, as escaped literals (numbers,
//! booleans, quoted strings, tables). The playback code is fixed text that never changes with the
//! input, uses no `loadstring`, `require`, HTTP or marketplace calls, and runs no script from a
//! definition. An effect the runtime cannot play is refused, never silently reduced. The tool only
//! returns text: it writes no file and does not touch Studio or Rojo.
use super::{Lib, MAX_LISTED, load, open, snake, validate};
use crate::compat::{Args, Ctx, Outcome, Output};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fmt::Write, fs};

const MAX_SOURCE: usize = 1024 * 1024;

pub(super) fn run(ctx: &Ctx, args: &Args) -> Outcome {
    let lib = open(ctx, args, false)?;
    let wanted = args.str("name", "");
    let names = if wanted.is_empty() {
        library_names(&lib)?
    } else {
        vec![wanted.to_owned()]
    };
    if names.is_empty() {
        return Err(format!(
            "Project {} has no saved effects to export.",
            lib.project
        ));
    }
    let mut all = Map::new();
    for name in &names {
        let def = load(&lib.file(name)?)?
            .ok_or_else(|| format!("No effect named '{name}' in project {}.", lib.project))?;
        validate(&def)
            .map_err(|e| format!("Effect '{name}' is not valid, so nothing was exported: {e}"))?;
        if def["name"].as_str() != Some(name.as_str()) {
            return Err(format!(
                "The file for '{name}' holds an effect with a different name, so nothing was exported."
            ));
        }
        supported(&def)?;
        all.insert(name.clone(), def);
    }
    let mut data = String::new();
    literal(&Value::Object(all), &mut data);
    let source = format!("{HEADER}local EFFECTS = {data}\n\n{RUNTIME}");
    if source.len() > MAX_SOURCE {
        return Err("The export would be larger than 1 MiB. Export fewer effects by name.".into());
    }
    Ok(Output::Text(source))
}

fn library_names(lib: &Lib) -> Result<Vec<String>, String> {
    let dir = lib.dir()?;
    if !lib.exists || !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut names: Vec<String> = fs::read_dir(&dir)
        .map_err(|e| format!("Could not list the library ({}).", e.kind()))?
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter_map(|f| {
            f.strip_suffix(".json")
                .filter(|s| snake(s))
                .map(str::to_owned)
        })
        .collect();
    names.sort();
    if names.len() > MAX_LISTED {
        return Err("Too many effects to export at once. Export them by name.".into());
    }
    Ok(names)
}

/// Refuse what the fixed runtime below does not play.
fn supported(def: &Value) -> Result<(), String> {
    let name = def["name"].as_str().unwrap_or("");
    let no = |why: String| Err(format!("Effect '{name}' cannot be exported: {why}"));
    let mut kinds = BTreeMap::new();
    for layer in def["layers"].as_array().into_iter().flatten() {
        let id = layer["id"].as_str().unwrap_or("");
        let kind = layer["kind"].as_str().unwrap_or("");
        kinds.insert(id, kind);
        match kind {
            "Trail" => {
                return no(format!(
                    "layer '{id}' is a Trail; trails are not supported by the exported runtime."
                ));
            }
            "Beam" if layer.get("attachments").is_none() => {
                return no(format!("Beam layer '{id}' needs attachments to be placed."));
            }
            "ParticleEmitter" if layer["properties"].get("Lifetime").is_none() => {
                return no(format!(
                    "ParticleEmitter layer '{id}' must set Lifetime (Roblox defaults would change the look)."
                ));
            }
            _ => {}
        }
    }
    for stage in def["timeline"].as_array().into_iter().flatten() {
        for tween in stage["tweens"].as_array().into_iter().flatten() {
            let id = tween["layer"].as_str().unwrap_or("");
            if kinds.get(id) == Some(&"Part") && tween["properties"].get("Position").is_some() {
                return no(format!(
                    "tweening Position of Part layer '{id}' is not supported; tween its offset by other means or set Position statically."
                ));
            }
        }
    }
    Ok(())
}

/// Luau string literal: ASCII only, no raw quote, backslash, newline or control character.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_graphic() || c == ' ' => out.push(c),
            c if c.is_ascii() => {
                let _ = write!(out, "\\{:03}", c as u32);
            }
            c => {
                let _ = write!(out, "\\u{{{:X}}}", c as u32);
            }
        }
    }
    out.push('"');
    out
}

fn number(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

/// Plain data only: every key and string goes through `quote`.
fn literal(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("nil"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            out.push_str(&number(n.as_f64().filter(|f| f.is_finite()).unwrap_or(0.0)))
        }
        Value::String(s) => out.push_str(&quote(s)),
        Value::Array(items) => {
            out.push('{');
            for item in items {
                literal(item, out);
                out.push(',');
            }
            out.push('}');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for k in keys {
                out.push('[');
                out.push_str(&quote(k));
                out.push_str("]=");
                literal(&map[k.as_str()], out);
                out.push(',');
            }
            out.push('}');
        }
    }
}

const HEADER: &str = "--!nocheck
-- Generated by PC Bridge 4 vfx_export. Standalone ModuleScript: no network calls and no dynamic code loading.
-- Only the EFFECTS table is generated data; everything after it is fixed playback code.
";

const RUNTIME: &str = r###"local TweenService = game:GetService("TweenService")
local RunService = game:GetService("RunService")

local MAX_ACTIVE = 12
local SEQ_KINDS = { ParticleEmitter = true, Beam = true }
local active = 0
local VFX = {}

local function v3(t)
	return Vector3.new(t[1], t[2], t[3])
end

local function numSeq(v)
	if type(v) == "number" then
		return NumberSequence.new(v)
	end
	local keys = {}
	for i, p in ipairs(v) do
		keys[i] = NumberSequenceKeypoint.new(p.time, p.value)
	end
	return NumberSequence.new(keys)
end

local function colSeq(v)
	if type(v[1]) == "number" then
		return ColorSequence.new(Color3.new(v[1], v[2], v[3]))
	end
	local keys = {}
	for i, p in ipairs(v) do
		keys[i] = ColorSequenceKeypoint.new(p.time, Color3.new(p.value[1], p.value[2], p.value[3]))
	end
	return ColorSequence.new(keys)
end

local function convert(kind, key, v)
	if key == "Color" then
		if SEQ_KINDS[kind] then
			return colSeq(v)
		end
		return Color3.new(v[1], v[2], v[3])
	elseif key == "Size" then
		if kind == "ParticleEmitter" then
			return numSeq(v)
		end
		return v3(v)
	elseif key == "Transparency" then
		if kind == "Part" then
			return v
		end
		return numSeq(v)
	elseif key == "WidthScale" then
		return numSeq(v)
	elseif key == "Position" or key == "Acceleration" then
		return v3(v)
	elseif key == "Lifetime" or key == "Speed" or key == "Rotation" or key == "RotSpeed" then
		return NumberRange.new(v[1], v[2])
	elseif key == "SpreadAngle" then
		return Vector2.new(v[1], v[2])
	elseif key == "Shape" then
		return Enum.PartType[v]
	elseif key == "Material" then
		return Enum.Material[v]
	elseif key == "Face" then
		return Enum.NormalId[v]
	end
	return v
end

local function apply(inst, kind, props)
	for key, value in pairs(props) do
		if not (kind == "Part" and key == "Position") then
			inst[key] = convert(kind, key, value)
		end
	end
end

local function anchorOf(target)
	local t = typeof(target)
	if t == "Vector3" then
		return CFrame.new(target)
	elseif t == "CFrame" then
		return target
	elseif t == "Instance" then
		if target:IsA("BasePart") then
			return target.CFrame
		elseif target:IsA("Attachment") then
			return target.WorldCFrame
		end
	end
	return nil
end

local function setActive(node, on)
	local kind, inst = node.kind, node.inst
	if kind == "Part" then
		inst.Transparency = on and node.rest or 1
	elseif kind == "Sound" then
		if on then
			inst:Play()
		elseif inst.Looped then
			inst:Stop()
		end
	else
		inst.Enabled = on and node.enabled
	end
end

function VFX.Names()
	local names = {}
	for name in pairs(EFFECTS) do
		table.insert(names, name)
	end
	table.sort(names)
	return names
end

-- VFX.Play(name, target, options) -> handle or (nil, message). target: Vector3, CFrame, BasePart or
-- Attachment (moving targets are followed). options.quality 0.1-1 scales particles (default 1).
-- handle:Destroy() stops the effect early.
function VFX.Play(name, target, options)
	local def = EFFECTS[name]
	if def == nil then
		return nil, "unknown effect"
	end
	local cf = anchorOf(target)
	if cf == nil then
		return nil, "target must be a Vector3, CFrame, BasePart or Attachment"
	end
	if active >= MAX_ACTIVE then
		return nil, "too many active effects"
	end
	local quality = 1
	if options and type(options.quality) == "number" then
		quality = math.clamp(options.quality, 0.1, 1)
	end

	active += 1
	local alive = true
	local tweens = {}
	local nodes = {}
	local parts = {}
	local tail = 0.2

	local root = Instance.new("Part")
	root.Name = "PCBridgeVFX"
	root.Anchored = true
	root.CanCollide = false
	root.CanTouch = false
	root.CanQuery = false
	root.Transparency = 1
	root.Size = Vector3.new(0.1, 0.1, 0.1)
	root.CFrame = cf

	for _, layer in ipairs(def.layers) do
		local kind = layer.kind
		local props = layer.properties
		local offset = layer.offset and v3(layer.offset) or Vector3.zero
		local node = { kind = kind, offset = offset, enabled = props.Enabled ~= false }
		if kind == "Part" then
			local part = Instance.new("Part")
			part.Anchored = true
			part.CanCollide = false
			part.CanTouch = false
			part.CanQuery = false
			part.CastShadow = false
			apply(part, kind, props)
			node.rest = props.Transparency or 0
			node.extra = props.Position and v3(props.Position) or Vector3.zero
			part.Transparency = 1
			part.Parent = root
			node.inst = part
			table.insert(parts, node)
		else
			local att = Instance.new("Attachment")
			att.Position = offset
			att.Parent = root
			local inst = Instance.new(kind)
			apply(inst, kind, props)
			if kind == "Beam" then
				local a0 = Instance.new("Attachment")
				a0.Position = offset + v3(layer.attachments[1])
				a0.Parent = root
				local a1 = Instance.new("Attachment")
				a1.Position = offset + v3(layer.attachments[2])
				a1.Parent = root
				inst.Attachment0 = a0
				inst.Attachment1 = a1
				inst.Parent = root
			else
				inst.Parent = att
			end
			if kind == "ParticleEmitter" then
				inst.Rate = props.Rate * quality
				tail = math.max(tail, props.Lifetime[2] + 0.2)
			end
			node.inst = inst
			if kind ~= "Sound" then
				inst.Enabled = false
			end
		end
		nodes[layer.id] = node
	end

	local function place()
		root.CFrame = cf
		for _, node in ipairs(parts) do
			node.inst.CFrame = cf * CFrame.new(node.offset + node.extra)
		end
	end
	place()
	root.Parent = workspace

	local connection = nil
	if typeof(target) == "Instance" then
		connection = RunService.Heartbeat:Connect(function()
			if target.Parent ~= nil then
				cf = anchorOf(target) or cf
			end
			place()
		end)
	end

	local function destroy()
		if not alive then
			return
		end
		alive = false
		active -= 1
		if connection then
			connection:Disconnect()
		end
		for _, tween in ipairs(tweens) do
			tween:Cancel()
		end
		root:Destroy()
	end

	for _, stage in ipairs(def.timeline) do
		task.delay(stage.start, function()
			if not alive then
				return
			end
			local gens = {}
			for _, id in ipairs(stage.layers) do
				local node = nodes[id]
				node.gen = (node.gen or 0) + 1
				gens[id] = node.gen
				setActive(node, true)
				if node.kind == "ParticleEmitter" and stage.emit and stage.emit > 0 then
					node.inst:Emit(math.ceil(stage.emit * quality))
				end
			end
			for _, tw in ipairs(stage.tweens or {}) do
				local node = nodes[tw.layer]
				local goals = {}
				for key, value in pairs(tw.properties) do
					goals[key] = convert(node.kind, key, value)
				end
				local info = TweenInfo.new(
					tw.duration,
					Enum.EasingStyle[tw.easingStyle or "Quad"],
					Enum.EasingDirection[tw.easingDirection or "Out"],
					0,
					false,
					tw.delay or 0
				)
				local tween = TweenService:Create(node.inst, info, goals)
				table.insert(tweens, tween)
				tween:Play()
			end
			task.delay(stage.duration, function()
				if not alive then
					return
				end
				for _, id in ipairs(stage.layers) do
					local node = nodes[id]
					if node.gen == gens[id] then
						setActive(node, false)
					end
				end
			end)
		end)
	end
	task.delay(def.duration + tail, destroy)

	return { Destroy = destroy }
end

return VFX
"###;

#[cfg(test)]
mod tests {
    use super::super::{EXPORT, TOOLS};
    use super::*;
    use crate::compat::{Group, call, caps, check_args, testkit::Fixture};
    use serde_json::json;

    fn run_tool(f: &Fixture, table: &[crate::compat::Tool], name: &str, args: Value) -> Outcome {
        let tool = table.iter().find(|t| t.name == name).expect("tool");
        call(tool, &f.ctx, &check_args(tool, Some(&args))?)
    }
    fn export(f: &Fixture, args: Value) -> Outcome {
        run_tool(f, EXPORT, "vfx_export", args)
    }
    fn save(f: &Fixture, def: Value) {
        run_tool(f, TOOLS, "vfx_create", json!({"definition": def}))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    fn text(o: Outcome) -> String {
        match o {
            Ok(Output::Text(t)) => t,
            Ok(_) => panic!("not text"),
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    fn err(o: Outcome) -> String {
        o.err().expect("an error")
    }
    fn enabled() -> Fixture {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Rojo, true).unwrap();
        f
    }
    fn simple(name: &str, layer: Value, tweens: Value) -> Value {
        let id = layer["id"].clone();
        json!({"version":1,"name":name,"duration":1,"layers":[layer],
            "timeline":[{"name":"main","start":0,"duration":1,"layers":[id],"tweens":tweens}]})
    }
    fn sample(name: &str) -> Value {
        json!({"version":1,"name":name,"duration":0.6,
            "layers":[
              {"id":"core","kind":"Part","offset":[0,0.5,0],
               "properties":{"Shape":"Ball","Material":"Neon","Size":[0.4,0.4,0.4],"Color":[0.2,0.6,1],"Transparency":0}},
              {"id":"glow","kind":"PointLight","properties":{"Color":[0.2,0.6,1],"Brightness":2,"Range":8}},
              {"id":"sparks","kind":"ParticleEmitter","properties":{"Rate":0,"Lifetime":[0.2,0.5],
                "Size":[{"time":0,"value":0.2},{"time":1,"value":0}],"Texture":"rbxassetid://123"}}],
            "timeline":[{"name":"impact","start":0,"duration":0.6,"layers":["core","glow","sparks"],"emit":20,
              "tweens":[{"layer":"core","duration":0.5,"easingStyle":"Quad","easingDirection":"Out",
                         "properties":{"Size":[3,3,3],"Transparency":1}},
                        {"layer":"glow","duration":0.5,"properties":{"Brightness":0}}]}]})
    }

    #[test]
    fn exports_one_or_all_effects_with_fixed_playback_code() {
        let f = enabled();
        assert_eq!(EXPORT.len(), 1);
        assert_eq!(EXPORT[0].group, Some(Group::Rojo));
        save(&f, sample("beta_two"));
        save(&f, sample("alpha_one"));
        let one = text(export(&f, json!({"name":"beta_two"})));
        assert!(one.contains("[\"beta_two\"]={") && !one.contains("alpha_one"));
        assert!(one.contains("function VFX.Play(name, target, options)"));
        assert!(one.contains("TweenService:Create") && one.contains("return VFX"));
        assert!(one.contains("\"rbxassetid://123\""));
        for banned in [
            "loadstring",
            "require(",
            "HttpService",
            "getfenv",
            "setfenv",
            "InsertService",
        ] {
            assert!(!one.contains(banned), "{banned}");
        }
        let all = text(export(&f, json!({})));
        let (a, b) = (
            all.find("[\"alpha_one\"]").unwrap(),
            all.find("[\"beta_two\"]").unwrap(),
        );
        assert!(a < b);
        let again = text(export(&f, json!({})));
        assert_eq!(all, again);
    }

    #[test]
    fn supported_beam_light_and_sound_layers_export() {
        let f = enabled();
        let def = json!({"version":1,"name":"mix","duration":1,
            "layers":[
              {"id":"ray","kind":"Beam","attachments":[[0,0,0],[0,2,0]],"properties":{"Width0":0.5,"Width1":0.1}},
              {"id":"lamp","kind":"SurfaceLight","properties":{"Face":"Top","Brightness":1}},
              {"id":"snd","kind":"Sound","properties":{"SoundId":"","Volume":0.5}}],
            "timeline":[{"name":"main","start":0,"duration":1,"layers":["ray","lamp","snd"],
              "tweens":[{"layer":"snd","duration":1,"properties":{"Volume":0}}]}]});
        save(&f, def);
        let src = text(export(&f, json!({"name":"mix"})));
        assert!(src.contains("[\"attachments\"]={{0,0,0,},{0,2,0,},}"));
        assert!(src.contains("[\"Face\"]=\"Top\""));
    }

    #[test]
    fn unsupported_effects_are_refused_by_name_and_reason() {
        let f = enabled();
        let cases = [
            (
                "trail_fx",
                simple(
                    "trail_fx",
                    json!({"id":"tr","kind":"Trail","attachments":[[0,0,0],[0,1,0]],"properties":{"Lifetime":0.5}}),
                    json!([]),
                ),
                "Trail",
            ),
            (
                "beam_fx",
                simple(
                    "beam_fx",
                    json!({"id":"bm","kind":"Beam","properties":{"Width0":1}}),
                    json!([]),
                ),
                "needs attachments",
            ),
            (
                "emit_fx",
                simple(
                    "emit_fx",
                    json!({"id":"em","kind":"ParticleEmitter","properties":{"Rate":5}}),
                    json!([]),
                ),
                "must set Lifetime",
            ),
            (
                "move_fx",
                simple(
                    "move_fx",
                    json!({"id":"pt","kind":"Part","properties":{"Size":[1,1,1]}}),
                    json!([{"layer":"pt","duration":0.5,"properties":{"Position":[1,0,0]}}]),
                ),
                "Position",
            ),
        ];
        for (name, def, needle) in cases {
            save(&f, def);
            let e = err(export(&f, json!({"name":name})));
            assert!(e.contains(name) && e.contains(needle), "{name}: {e}");
        }
        save(&f, sample("fine_one"));
        let e = err(export(&f, json!({})));
        assert!(e.contains("cannot be exported"), "{e}");
    }

    #[test]
    fn hostile_names_and_tampered_files_never_reach_the_output() {
        let f = enabled();
        let hostile = "\"]]--\n\\\r\0é\u{2028}; os.execute('x') --";
        let q = quote(hostile);
        assert!(q.is_ascii() && q.starts_with('"') && q.ends_with('"'));
        assert!(!q.contains(['\n', '\r', '\0']));
        let inner: Vec<char> = q[1..q.len() - 1].chars().collect();
        let mut i = 0;
        while i < inner.len() {
            match inner[i] {
                '\\' => i += 2,
                '"' => panic!("raw quote in {q}"),
                _ => i += 1,
            }
        }
        let mut lit = String::new();
        literal(
            &json!({(hostile): [hostile, 1.5, true, null, -0.0]}),
            &mut lit,
        );
        assert!(!lit.contains('\n') && lit.is_ascii());

        let dir = "roblox/VFXStudio/.pcbridge-vfx/definitions";
        let mut evil = sample("evil_one");
        evil["name"] = json!(hostile);
        f.write(&format!("{dir}/evil_one.json"), evil.to_string().as_bytes());
        let e = err(export(&f, json!({"name":"evil_one"})));
        assert!(e.contains("not valid") && !e.contains("os.execute"), "{e}");
        let mut extra = sample("extra_one");
        extra["script"] = json!("print('x')");
        f.write(
            &format!("{dir}/extra_one.json"),
            extra.to_string().as_bytes(),
        );
        assert!(err(export(&f, json!({"name":"extra_one"}))).contains("unknown field"));
        f.write(
            &format!("{dir}/file_one.json"),
            sample("other_one").to_string().as_bytes(),
        );
        assert!(err(export(&f, json!({"name":"file_one"}))).contains("different name"));
        f.write(&format!("{dir}/broken_one.json"), b"{nope");
        assert!(err(export(&f, json!({}))).contains("not valid"));
        for bad in ["../x", "A\"B", "x]]--", "con.json"] {
            assert!(export(&f, json!({"name":bad})).is_err(), "{bad}");
        }
        assert!(export(&f, json!({"project":"../x"})).is_err());
    }

    #[test]
    fn export_needs_the_permission_and_existing_effects() {
        let f = Fixture::new();
        assert!(err(export(&f, json!({}))).contains("turned off"));
        let f = enabled();
        assert!(err(export(&f, json!({}))).contains("no saved effects"));
        assert!(err(export(&f, json!({"name":"missing_one"}))).contains("No effect"));
        assert!(err(export(&f, json!({"project":"Nope"}))).contains("no project folder"));
        assert!(err(export(&f, json!({"other":1}))).contains("does not take"));
    }
}
