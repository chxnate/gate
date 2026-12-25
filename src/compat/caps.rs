//! Owner-controlled permission groups, cached bitmask lookup, and security profiles.
//! Only the local dashboard (and tests) writes this file; no MCP tool can modify it.
use serde_json::{Value, json};
use std::{
    fs,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Mutex,
    time::UNIX_EPOCH,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Group {
    Diagnostics,
    Studio,
    StudioLaunch,
    Rojo,
    Blender,
    Engines,
    Web,
    Browser,
    Github,
    Branches,
    Discord,
    Tiktok,
    RobloxCloud,
    Desktop,
    Processes,
    Shell,
    CreativeView,
    RepoActions,
    SkillImports,
    StudioFlow,
    BlenderRecipes,
    DevJobs,
    Env,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Category {
    Coding,
    Web,
    System,
    Creator,
    Accounts,
}

impl Category {
    pub(crate) const ALL: [Self; 5] = [
        Self::Coding,
        Self::Web,
        Self::System,
        Self::Creator,
        Self::Accounts,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Coding => "Coding & Git",
            Self::Web => "Web & Browser",
            Self::System => "System, Desktop & Shell",
            Self::Creator => "Creator Packs (Roblox, Blender, Engines)",
            Self::Accounts => "Accounts & Secrets",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccessProfile {
    /// Strictest: all optional tool groups off. Scoped workspace files only.
    Safe,
    /// Daily coding: diagnostics, Git/GitHub review, local branches, web read, jobs, previews.
    Developer,
    /// Full local workstation: Developer + desktop, processes, browser, creator packs, GitHub.
    Power,
    /// Unrestricted opt-in: every active group enabled (including Shell, .env, and accounts).
    FullAccess,
}

impl AccessProfile {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Safe => "Safe (Lockdown)",
            Self::Developer => "Developer",
            Self::Power => "Power User",
            Self::FullAccess => "Full Access",
        }
    }

    pub(crate) fn groups(self) -> &'static [Group] {
        match self {
            Self::Safe => &[],
            Self::Developer => &[
                Group::Diagnostics,
                Group::RepoActions,
                Group::Branches,
                Group::DevJobs,
                Group::Web,
                Group::CreativeView,
                Group::Processes,
            ],
            Self::Power => &[
                Group::Diagnostics,
                Group::RepoActions,
                Group::Branches,
                Group::DevJobs,
                Group::Web,
                Group::Browser,
                Group::CreativeView,
                Group::Processes,
                Group::Desktop,
                Group::Github,
                Group::SkillImports,
                Group::Studio,
                Group::StudioLaunch,
                Group::Rojo,
                Group::StudioFlow,
                Group::Blender,
                Group::BlenderRecipes,
                Group::Engines,
            ],
            Self::FullAccess => &Group::ALL,
        }
    }
}

impl Group {
    pub(crate) const ALL: [Self; 23] = [
        Self::Diagnostics,
        Self::Studio,
        Self::StudioLaunch,
        Self::Rojo,
        Self::Blender,
        Self::Engines,
        Self::Web,
        Self::Browser,
        Self::Github,
        Self::Branches,
        Self::Discord,
        Self::Tiktok,
        Self::RobloxCloud,
        Self::Desktop,
        Self::Processes,
        Self::Shell,
        Self::CreativeView,
        Self::RepoActions,
        Self::SkillImports,
        Self::StudioFlow,
        Self::BlenderRecipes,
        Self::DevJobs,
        Self::Env,
    ];

    pub(crate) const fn bit(self) -> u32 {
        1u32 << (self as u32)
    }

    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::Diagnostics => "diagnostics",
            Self::Studio => "studio",
            Self::StudioLaunch => "studio-launch",
            Self::Rojo => "rojo",
            Self::Blender => "blender",
            Self::Engines => "engines",
            Self::Web => "web",
            Self::Browser => "browser",
            Self::Github => "github",
            Self::Branches => "local-branch",
            Self::Discord => "discord",
            Self::Tiktok => "tiktok",
            Self::RobloxCloud => "roblox-cloud",
            Self::Desktop => "desktop",
            Self::Processes => "processes",
            Self::Shell => "shell",
            Self::CreativeView => "creative-view",
            Self::RepoActions => "repo-actions",
            Self::SkillImports => "skill-imports",
            Self::StudioFlow => "studio-flow",
            Self::BlenderRecipes => "blender-recipes",
            Self::DevJobs => "dev-jobs",
            Self::Env => "env",
        }
    }

    pub(crate) fn category(self) -> Category {
        match self {
            Self::Diagnostics
            | Self::RepoActions
            | Self::Branches
            | Self::DevJobs
            | Self::SkillImports => Category::Coding,
            Self::Web | Self::Browser | Self::CreativeView => Category::Web,
            Self::Desktop | Self::Processes | Self::Shell => Category::System,
            Self::Studio
            | Self::StudioLaunch
            | Self::Rojo
            | Self::StudioFlow
            | Self::Blender
            | Self::BlenderRecipes
            | Self::Engines
            | Self::RobloxCloud => Category::Creator,
            Self::Github | Self::Discord | Self::Tiktok | Self::Env => Category::Accounts,
        }
    }

    pub(crate) fn risk_tag(self) -> &'static str {
        match self {
            Self::Diagnostics | Self::Studio | Self::Processes | Self::CreativeView => "READ",
            Self::Web | Self::Browser | Self::SkillImports | Self::BlenderRecipes => "NET/LOCAL",
            Self::RepoActions
            | Self::Branches
            | Self::DevJobs
            | Self::Rojo
            | Self::StudioLaunch
            | Self::StudioFlow
            | Self::Blender
            | Self::Engines => "WRITE",
            Self::Desktop | Self::Github | Self::Discord | Self::Tiktok | Self::RobloxCloud => {
                "ELEVATED"
            }
            Self::Shell | Self::Env => "FULL",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Diagnostics => "Static project diagnostics",
            Self::Studio => "Studio session and window counts",
            Self::StudioLaunch => "Open Roblox Studio with approval",
            Self::Rojo => "Roblox project edits, VFX and Rojo builds",
            Self::Blender => "Open Blender and render frames",
            Self::Engines => "Godot, Unity and Unreal",
            Self::Web => "Public web reading and downloads",
            Self::Browser => "Local HTML reader tabs",
            Self::CreativeView => "Image and layout previews only",
            Self::RepoActions => "Reviewed Git and GitHub changes",
            Self::SkillImports => "Text-only GitHub skill imports",
            Self::StudioFlow => "Studio plugin, preview and Rojo",
            Self::BlenderRecipes => "Blender metadata recipes",
            Self::DevJobs => "Restricted project jobs",
            Self::Env => "Project .env files (read full values and edit)",
            Self::Github => "GitHub account",
            Self::Branches => "Create local Git branches with approval",
            Self::Discord => "Discord bot",
            Self::Tiktok => "TikTok draft uploads",
            Self::RobloxCloud => "Roblox test place and saved versions",
            Self::Desktop => "List windows, open folders and copy text with approval",
            Self::Processes => "System usage and program list",
            Self::Shell => "PowerShell commands (as your Windows account)",
        }
    }
}

const NAME: &str = "tool-permissions.json";
const POLICY_NAME: &str = "owner-policy.json";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OwnerPolicy {
    /// Trust updated local installations (Roblox Studio, StudioMCP, Rojo, Blender)
    /// under their standard local folders until the owner toggles this off again.
    pub(crate) trust_local_builds: bool,
    /// Skip per-action approval dialogs for enabled tools until the owner toggles this off again.
    pub(crate) auto_approve: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct PolicyCacheEntry {
    path: PathBuf,
    sig: Option<(u64, u128)>,
    policy: OwnerPolicy,
}

static POLICY_CACHE: Mutex<Option<PolicyCacheEntry>> = Mutex::new(None);

fn parse_policy(bytes: &[u8]) -> OwnerPolicy {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return OwnerPolicy::default();
    };
    if value["version"] != 1 {
        return OwnerPolicy::default();
    }
    OwnerPolicy {
        trust_local_builds: value["trust_local_builds"].as_bool().unwrap_or(false),
        auto_approve: value["auto_approve"].as_bool().unwrap_or(false),
    }
}

/// Persistent local-only owner switches. Missing, linked, or malformed means safe defaults (off).
pub(crate) fn policy(app_root: &Path) -> OwnerPolicy {
    let path = app_root.join("settings").join(POLICY_NAME);
    let sig = match fs::symlink_metadata(&path) {
        Ok(meta)
            if meta.is_file() && meta.file_attributes() & 0x400 == 0 && meta.len() <= 512 =>
        {
            Some(file_sig(&meta))
        }
        _ => None,
    };
    if let Ok(guard) = POLICY_CACHE.lock()
        && let Some(entry) = guard.as_ref()
        && entry.path == path
        && entry.sig == sig
    {
        return entry.policy;
    }
    let pol = if sig.is_some() {
        fs::read(&path)
            .ok()
            .map_or_else(OwnerPolicy::default, |b| parse_policy(&b))
    } else {
        OwnerPolicy::default()
    };
    if let Ok(mut guard) = POLICY_CACHE.lock() {
        *guard = Some(PolicyCacheEntry {
            path,
            sig,
            policy: pol,
        });
    }
    pol
}

/// Called only from the local dashboard (and tests); no MCP tool reaches this.
pub(crate) fn save_policy(app_root: &Path, pol: OwnerPolicy) -> Result<(), String> {
    let dir = app_root.join("settings");
    let target = dir.join(POLICY_NAME);
    let temp = dir.join(format!(".{POLICY_NAME}.{}.tmp", std::process::id()));
    let data = json!({
        "version": 1,
        "trust_local_builds": pol.trust_local_builds,
        "auto_approve": pol.auto_approve,
    })
    .to_string();
    fs::write(&temp, data)
        .and_then(|()| fs::rename(&temp, &target))
        .map_err(|_| {
            let _ = fs::remove_file(&temp);
            "Could not save owner policy.".to_owned()
        })?;
    let sig = fs::symlink_metadata(&target).ok().map(|m| file_sig(&m));
    if let Ok(mut guard) = POLICY_CACHE.lock() {
        *guard = Some(PolicyCacheEntry {
            path: target,
            sig,
            policy: pol,
        });
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
struct CacheEntry {
    path: PathBuf,
    sig: Option<(u64, u128)>,
    mask: u32,
}

static CACHE: Mutex<Option<CacheEntry>> = Mutex::new(None);

fn file_sig(meta: &fs::Metadata) -> (u64, u128) {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    (meta.len(), mtime)
}

fn parse_mask(bytes: &[u8]) -> u32 {
    let Some(value) = serde_json::from_slice::<Value>(bytes).ok() else {
        return 0;
    };
    if value["version"] != 1 {
        return 0;
    }
    let Some(on) = value["enabled"].as_array() else {
        return 0;
    };
    let mut mask = 0u32;
    for g in Group::ALL {
        if on.iter().any(|v| v.as_str() == Some(g.key())) {
            mask |= g.bit();
        }
    }
    mask
}

/// Any missing, linked, oversized or malformed file means every group is off.
/// Uses a lightweight stat-verified bitmask cache to avoid repeated disk reads and JSON parses.
pub(crate) fn enabled_mask(app_root: &Path) -> u32 {
    let path = app_root.join("settings").join(NAME);
    let sig = match fs::symlink_metadata(&path) {
        Ok(meta)
            if meta.is_file() && meta.file_attributes() & 0x400 == 0 && meta.len() <= 1024 =>
        {
            Some(file_sig(&meta))
        }
        _ => None,
    };
    if let Ok(guard) = CACHE.lock()
        && let Some(entry) = guard.as_ref()
        && entry.path == path
        && entry.sig == sig
    {
        return entry.mask;
    }
    let mask = if sig.is_some() {
        fs::read(&path).ok().map_or(0, |b| parse_mask(&b))
    } else {
        0
    };
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some(CacheEntry { path, sig, mask });
    }
    mask
}

pub(crate) fn enabled(app_root: &Path, group: Group) -> bool {
    enabled_mask(app_root) & group.bit() != 0
}

fn write_mask(app_root: &Path, mask: u32) -> Result<(), String> {
    let keys: Vec<_> = Group::ALL
        .into_iter()
        .filter(|g| mask & g.bit() != 0)
        .map(Group::key)
        .collect();
    let dir = app_root.join("settings");
    let target = dir.join(NAME);
    let temp = dir.join(format!(".{NAME}.{}.tmp", std::process::id()));
    let data = json!({"version":1,"enabled":keys}).to_string();
    fs::write(&temp, data)
        .and_then(|()| fs::rename(&temp, &target))
        .map_err(|_| {
            let _ = fs::remove_file(&temp);
            "Could not save tool permissions.".to_owned()
        })?;
    let sig = fs::symlink_metadata(&target).ok().map(|m| file_sig(&m));
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some(CacheEntry {
            path: target,
            sig,
            mask,
        });
    }
    Ok(())
}

/// Called only from the local window (and fixtures); no MCP tool reaches this.
pub(crate) fn set(app_root: &Path, group: Group, on: bool) -> Result<(), String> {
    let mut mask = enabled_mask(app_root);
    if on {
        mask |= group.bit();
    } else {
        mask &= !group.bit();
    }
    write_mask(app_root, mask)
}

/// Atomically switch to a predefined security profile (local dashboard only).
pub(crate) fn apply_profile(
    app_root: &Path,
    profile: AccessProfile,
    active_mask: u32,
) -> Result<(), String> {
    let mut mask = 0u32;
    for &g in profile.groups() {
        mask |= g.bit();
    }
    write_mask(app_root, mask & active_mask)
}

/// Detect whether the currently enabled active groups match a standard profile.
pub(crate) fn detect_profile(enabled: u32, active_mask: u32) -> Option<AccessProfile> {
    let current = enabled & active_mask;
    for profile in [
        AccessProfile::Safe,
        AccessProfile::Developer,
        AccessProfile::Power,
        AccessProfile::FullAccess,
    ] {
        let mut target = 0u32;
        for &g in profile.groups() {
            target |= g.bit();
        }
        if current == (target & active_mask) {
            return Some(profile);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::testkit::Fixture;

    #[test]
    fn saved_groups_round_trip_and_damage_means_off() {
        let f = Fixture::new();
        let root = &f.ctx.app_root;
        assert!(!enabled(root, Group::Studio));
        set(root, Group::Studio, true).unwrap();
        set(root, Group::Web, true).unwrap();
        assert!(enabled(root, Group::Studio) && enabled(root, Group::Web));
        set(root, Group::Studio, false).unwrap();
        assert!(!enabled(root, Group::Studio) && enabled(root, Group::Web));
        fs::write(root.join("settings").join(NAME), "{broken").unwrap();
        assert!(!enabled(root, Group::Web));
    }

    #[test]
    fn security_profiles_apply_and_detect_cleanly() {
        let f = Fixture::new();
        let root = &f.ctx.app_root;
        let active_mask = Group::ALL.into_iter().fold(0u32, |m, g| m | g.bit());

        assert_eq!(
            detect_profile(enabled_mask(root), active_mask),
            Some(AccessProfile::Safe)
        );

        apply_profile(root, AccessProfile::Developer, active_mask).unwrap();
        assert_eq!(
            detect_profile(enabled_mask(root), active_mask),
            Some(AccessProfile::Developer)
        );
        assert!(enabled(root, Group::Diagnostics));
        assert!(!enabled(root, Group::Shell));
        assert!(!enabled(root, Group::Env));

        apply_profile(root, AccessProfile::FullAccess, active_mask).unwrap();
        assert_eq!(
            detect_profile(enabled_mask(root), active_mask),
            Some(AccessProfile::FullAccess)
        );
        assert!(enabled(root, Group::Shell));
        assert!(enabled(root, Group::Env));

        apply_profile(root, AccessProfile::Safe, active_mask).unwrap();
        assert_eq!(enabled_mask(root), 0);
        assert_eq!(
            detect_profile(enabled_mask(root), active_mask),
            Some(AccessProfile::Safe)
        );
    }

    #[test]
    fn owner_policy_persists_and_fails_closed_on_damage() {
        let f = Fixture::new();
        let root = &f.ctx.app_root;
        assert_eq!(policy(root), OwnerPolicy::default());
        let saved = OwnerPolicy {
            trust_local_builds: true,
            auto_approve: true,
        };
        save_policy(root, saved).unwrap();
        assert_eq!(policy(root), saved);
        let toggled = OwnerPolicy {
            trust_local_builds: true,
            auto_approve: false,
        };
        save_policy(root, toggled).unwrap();
        assert_eq!(policy(root), toggled);
        fs::write(root.join("settings").join(POLICY_NAME), "{corrupt").unwrap();
        assert_eq!(policy(root), OwnerPolicy::default());
    }
}
