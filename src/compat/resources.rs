//! Task-manager style readings: machine totals and a bounded per-program resource list.
//! Native Windows calls only: no shell, no program paths, no command lines, no control.
use super::{Args, Ctx, Effect, Group, Outcome, Output, Tool};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    mem::zeroed,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, HANDLE},
    Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives},
    System::{
        ProcessStatus::{EnumProcesses, K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        SystemInformation::{GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX},
        Threading::{GetProcessTimes, GetSystemTimes, OpenProcess, QueryFullProcessImageNameW},
    },
};

const DEFAULT_LIMIT: i64 = 25;
const MAX_LIMIT: i64 = 100;
const MAX_SAMPLE_MS: i64 = 1000;
/// Window used for the machine-wide CPU percentage.
const CPU_SAMPLE_MS: u64 = 250;
const MAX_NAME_CHARS: usize = 64;
/// Hard stop for the process ID table, far above any real machine.
const MAX_PIDS: usize = 1 << 16;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const DRIVE_FIXED: u32 = 3;

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: sole owner of a handle returned by OpenProcess.
        unsafe { CloseHandle(self.0) };
    }
}

fn ticks(t: &FILETIME) -> u64 {
    (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        round1(part as f64 * 100.0 / whole as f64)
    }
}

/// Idle, kernel (includes idle) and user time of the whole machine, in 100 ns units.
fn system_times() -> Option<(u64, u64, u64)> {
    // SAFETY: three writable FILETIME values.
    unsafe {
        let (mut idle, mut kernel, mut user): (FILETIME, FILETIME, FILETIME) = zeroed();
        let ok = GetSystemTimes(&mut idle, &mut kernel, &mut user) != 0;
        ok.then(|| (ticks(&idle), ticks(&kernel), ticks(&user)))
    }
}

fn cpu_percent_over(ms: u64) -> Option<f64> {
    let a = system_times()?;
    thread::sleep(Duration::from_millis(ms));
    let b = system_times()?;
    let total = (b.1 + b.2).checked_sub(a.1 + a.2)?;
    let idle = b.0.checked_sub(a.0)?;
    Some(percent(total.saturating_sub(idle), total))
}

fn fixed_disks() -> Vec<Value> {
    // SAFETY: plain query with no arguments.
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for bit in 0..26u32 {
        if mask & (1 << bit) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let root: Vec<u16> = format!("{letter}:\\").encode_utf16().chain([0]).collect();
        // Only fixed disks: network and removable drives can block for a long time.
        // SAFETY: `root` is NUL-terminated.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            continue;
        }
        let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
        // SAFETY: `root` is NUL-terminated and the three outputs are live locals.
        if unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut total, &mut free) } == 0 {
            continue;
        }
        out.push(json!({
            "drive": format!("{letter}:"), "total_bytes": total, "free_bytes": avail,
            "used_percent": percent(total.saturating_sub(avail), total)
        }));
    }
    out
}

fn system_stats(_: &Ctx, _: &Args) -> Outcome {
    // SAFETY: dwLength is set before the call, as the API requires.
    let mem = unsafe {
        let mut m: MEMORYSTATUSEX = zeroed();
        m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut m) == 0 {
            return Err("Windows would not report memory use.".into());
        }
        m
    };
    let used = mem.ullTotalPhys.saturating_sub(mem.ullAvailPhys);
    let cores = thread::available_parallelism().map_or(1, usize::from);
    // SAFETY: no arguments.
    let uptime_ms = unsafe { GetTickCount64() };
    Ok(Output::Json(json!({
        "memory": {
            "total_bytes": mem.ullTotalPhys,
            "available_bytes": mem.ullAvailPhys,
            "used_bytes": used,
            "used_percent": percent(used, mem.ullTotalPhys),
            "commit_limit_bytes": mem.ullTotalPageFile,
            "commit_available_bytes": mem.ullAvailPageFile
        },
        "cpu": {
            "logical_cores": cores,
            "usage_percent": cpu_percent_over(CPU_SAMPLE_MS),
            "sample_ms": CPU_SAMPLE_MS
        },
        "uptime_seconds": uptime_ms / 1000,
        "disks": fixed_disks()
    })))
}

#[derive(Clone, Debug, PartialEq)]
struct Row {
    pid: u32,
    name: String,
    /// Working set.
    memory: u64,
    /// Private committed memory.
    commit: u64,
    /// Kernel plus user time, 100 ns units.
    cpu_ticks: u64,
    cpu_pct: Option<f64>,
}

/// Only the file name: a path never leaves this module. Control characters are dropped.
fn base_name(path: &str) -> String {
    let file = path.rsplit(['\\', '/']).next().unwrap_or("");
    file.chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect()
}

fn image_name(process: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 4096];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 units; the API updates `len` to the text length.
    let ok = unsafe { QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return None;
    }
    let name = base_name(&String::from_utf16_lossy(buf.get(..len as usize)?));
    (!name.is_empty()).then_some(name)
}

fn read_row(pid: u32) -> Option<Row> {
    // SAFETY: a limited query handle, closed by `Handle`.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let process = Handle(process);
    let name = image_name(process.0)?;
    // SAFETY: `cb` matches the structure; times are live FILETIME locals.
    unsafe {
        let mut counters: PROCESS_MEMORY_COUNTERS = zeroed();
        counters.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if K32GetProcessMemoryInfo(process.0, &mut counters, counters.cb) == 0 {
            return None;
        }
        let (mut created, mut exited, mut kernel, mut user): (
            FILETIME,
            FILETIME,
            FILETIME,
            FILETIME,
        ) = zeroed();
        let timed =
            GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) != 0;
        Some(Row {
            pid,
            name,
            memory: counters.WorkingSetSize as u64,
            commit: counters.PagefileUsage as u64,
            cpu_ticks: if timed {
                ticks(&kernel) + ticks(&user)
            } else {
                0
            },
            cpu_pct: None,
        })
    }
}

fn all_pids() -> Result<Vec<u32>, String> {
    let mut capacity = 2048usize;
    loop {
        let mut ids = vec![0u32; capacity];
        let mut needed = 0u32;
        // SAFETY: `ids` is writable for `capacity` entries.
        if unsafe { EnumProcesses(ids.as_mut_ptr(), (capacity * 4) as u32, &mut needed) } == 0 {
            return Err("Windows would not list programs.".into());
        }
        let count = needed as usize / 4;
        if count < capacity || capacity >= MAX_PIDS {
            ids.truncate(count);
            return Ok(ids);
        }
        capacity *= 2;
    }
}

struct Scan {
    rows: Vec<Row>,
    /// Programs Windows listed, not counting the idle pseudo-process.
    seen: usize,
}

fn scan() -> Result<Scan, String> {
    let ids: Vec<u32> = all_pids()?.into_iter().filter(|pid| *pid != 0).collect();
    let seen = ids.len();
    let rows = ids.into_iter().filter_map(read_row).collect();
    Ok(Scan { rows, seen })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sort {
    Memory,
    Cpu,
    Name,
    Pid,
}

#[derive(Debug)]
struct Query {
    /// Lowercase; empty means every program.
    filter: String,
    sort: Sort,
    limit: usize,
    sample_ms: u64,
}

fn parse(args: &Args) -> Result<Query, String> {
    let filter = args.str("name", "").trim().to_lowercase();
    if filter.chars().any(char::is_control) {
        return Err("Argument 'name' contains control characters.".into());
    }
    let sort = match args
        .str("sort", "memory")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "memory" => Sort::Memory,
        "cpu" => Sort::Cpu,
        "name" => Sort::Name,
        "pid" => Sort::Pid,
        _ => return Err("Argument 'sort' must be memory, cpu, name or pid.".into()),
    };
    let limit = args.int("limit", DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(format!(
            "Argument 'limit' must be between 1 and {MAX_LIMIT}."
        ));
    }
    let sample_ms = args.int("sample_ms", 0);
    if !(0..=MAX_SAMPLE_MS).contains(&sample_ms) {
        return Err(format!(
            "Argument 'sample_ms' must be between 0 and {MAX_SAMPLE_MS}."
        ));
    }
    Ok(Query {
        filter,
        sort,
        limit: limit as usize,
        sample_ms: sample_ms as u64,
    })
}

/// Filter, order (ties always by pid) and cut. Returns how many matched before the cut.
fn select(mut rows: Vec<Row>, q: &Query) -> (usize, Vec<Row>) {
    if !q.filter.is_empty() {
        let pid = q.filter.parse::<u32>().ok();
        rows.retain(|r| Some(r.pid) == pid || r.name.to_lowercase().contains(&q.filter));
    }
    let matched = rows.len();
    rows.sort_by(|a, b| {
        let order = match q.sort {
            Sort::Memory => b.memory.cmp(&a.memory),
            Sort::Cpu if q.sample_ms > 0 => b
                .cpu_pct
                .unwrap_or(-1.0)
                .total_cmp(&a.cpu_pct.unwrap_or(-1.0)),
            Sort::Cpu => b.cpu_ticks.cmp(&a.cpu_ticks),
            Sort::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            Sort::Pid => std::cmp::Ordering::Equal,
        };
        order.then(a.pid.cmp(&b.pid))
    });
    rows.truncate(q.limit);
    (matched, rows)
}

fn list_processes(_: &Ctx, args: &Args) -> Outcome {
    let q = parse(args)?;
    let mut now = scan()?;
    if q.sample_ms > 0 {
        let before: HashMap<u32, u64> = now.rows.iter().map(|r| (r.pid, r.cpu_ticks)).collect();
        let start = Instant::now();
        thread::sleep(Duration::from_millis(q.sample_ms));
        now = scan()?;
        let wall = (start.elapsed().as_nanos() / 100).max(1) as f64;
        let cores = thread::available_parallelism().map_or(1, usize::from) as f64;
        for row in &mut now.rows {
            row.cpu_pct = before
                .get(&row.pid)
                .and_then(|old| row.cpu_ticks.checked_sub(*old))
                .map(|used| round1((used as f64 * 100.0 / (wall * cores)).clamp(0.0, 100.0)));
        }
    }
    let readable = now.rows.len();
    let not_readable = now.seen.saturating_sub(readable);
    let (matched, rows) = select(now.rows, &q);
    let sampled = q.sample_ms > 0;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut v = json!({
                "pid": r.pid, "name": r.name, "memory_bytes": r.memory,
                "commit_bytes": r.commit,
                "cpu_seconds": (r.cpu_ticks as f64 / 1e5).round() / 100.0
            });
            if sampled {
                v["cpu_percent"] = json!(r.cpu_pct);
            }
            v
        })
        .collect();
    Ok(Output::Json(json!({
        "processes": list, "matched": matched, "returned": list.len(),
        "readable": readable, "not_readable": not_readable,
        "truncated": matched > list.len()
    })))
}

pub(super) const TOOLS: &[Tool] = &[
    Tool {
        name: "system_stats",
        description: "Machine totals like Task Manager: RAM and commit, CPU load (250 ms sample) and core count, uptime and fixed-disk capacity. No program, path or user data.",
        effect: Effect::Read,
        group: Some(Group::Processes),
        open_world: true,
        schema: || json!({}),
        required: &[],
        run: system_stats,
    },
    Tool {
        name: "list_processes",
        description: "Running programs with resource use: program file name (no path or command line), PID, memory (working set and private commit) and total CPU seconds. name = case-insensitive part of the program name, or a PID. sort: memory (default) | cpu | name | pid. limit 1-100 (default 25). sample_ms 1-1000 adds cpu_percent measured over that window (percent of the whole machine) and makes sort=cpu use it. Programs Windows will not let this account read are only counted in not_readable. Read-only: it cannot stop or change anything.",
        effect: Effect::Read,
        group: Some(Group::Processes),
        open_world: true,
        schema: || {
            json!({
                "name": {"type":"string","maxLength":MAX_NAME_CHARS,"default":""},
                "sort": {"type":"string","enum":["memory","cpu","name","pid"],"maxLength":8,"default":"memory"},
                "limit": {"type":"integer","minimum":1,"maximum":MAX_LIMIT,"default":DEFAULT_LIMIT},
                "sample_ms": {"type":"integer","minimum":0,"maximum":MAX_SAMPLE_MS,"default":0}
            })
        },
        required: &[],
        run: list_processes,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{call, caps, check_args, testkit::Fixture};

    fn row(pid: u32, name: &str, memory: u64, cpu_ticks: u64) -> Row {
        Row {
            pid,
            name: name.into(),
            memory,
            commit: memory / 2,
            cpu_ticks,
            cpu_pct: None,
        }
    }

    fn sample() -> Vec<Row> {
        vec![
            row(40, "Zeta.exe", 300, 5),
            row(10, "alpha.exe", 100, 90),
            row(30, "beta.exe", 300, 50),
            row(20, "alphabet.exe", 200, 10),
        ]
    }

    fn query(filter: &str, sort: Sort, limit: usize) -> Query {
        Query {
            filter: filter.into(),
            sort,
            limit,
            sample_ms: 0,
        }
    }

    fn pids(rows: &[Row]) -> Vec<u32> {
        rows.iter().map(|r| r.pid).collect()
    }

    fn parsed(tool: &Tool, args: Value) -> Result<Query, String> {
        parse(&check_args(tool, Some(&args))?)
    }

    #[test]
    fn sorts_every_way_with_pid_as_tie_break() {
        let (n, rows) = select(sample(), &query("", Sort::Memory, 10));
        assert_eq!((n, pids(&rows)), (4, vec![30, 40, 20, 10]));
        assert_eq!(
            pids(&select(sample(), &query("", Sort::Cpu, 10)).1),
            vec![10, 30, 20, 40]
        );
        assert_eq!(
            pids(&select(sample(), &query("", Sort::Name, 10)).1),
            vec![10, 20, 30, 40]
        );
        assert_eq!(
            pids(&select(sample(), &query("", Sort::Pid, 10)).1),
            vec![10, 20, 30, 40]
        );
    }

    #[test]
    fn sampled_cpu_percent_orders_and_unmeasured_goes_last() {
        let mut rows = sample();
        rows[0].cpu_pct = Some(1.0);
        rows[1].cpu_pct = Some(7.5);
        rows[2].cpu_pct = None;
        rows[3].cpu_pct = Some(1.0);
        let q = Query {
            sample_ms: 100,
            ..query("", Sort::Cpu, 10)
        };
        assert_eq!(pids(&select(rows, &q).1), vec![10, 20, 40, 30]);
    }

    #[test]
    fn filter_matches_name_part_or_exact_pid_and_limit_cuts() {
        let (n, rows) = select(sample(), &query("alpha", Sort::Pid, 10));
        assert_eq!((n, pids(&rows)), (2, vec![10, 20]));
        let (n, rows) = select(sample(), &query("alpha", Sort::Pid, 1));
        assert_eq!((n, pids(&rows)), (2, vec![10]));
        assert_eq!(
            pids(&select(sample(), &query("30", Sort::Pid, 10)).1),
            vec![30]
        );
        assert_eq!(select(sample(), &query("zeta", Sort::Pid, 10)).0, 1);
        assert_eq!(select(sample(), &query("nothing", Sort::Pid, 10)).0, 0);
    }

    #[test]
    fn names_never_carry_a_path_or_control_characters() {
        assert_eq!(base_name("C:\\Users\\someone\\app\\Game.exe"), "Game.exe");
        assert_eq!(base_name("/tmp/x/tool"), "tool");
        assert_eq!(base_name("a\u{0}b\n.exe"), "ab.exe");
        assert_eq!(base_name("C:\\dir\\"), "");
        assert_eq!(base_name(&"x".repeat(500)).chars().count(), MAX_NAME_CHARS);
    }

    #[test]
    fn arguments_are_strict() {
        let tool = &TOOLS[1];
        let q = parsed(tool, json!({})).unwrap();
        assert_eq!((q.limit, q.sample_ms, q.sort), (25, 0, Sort::Memory));
        assert!(q.filter.is_empty());
        let top = parsed(tool, json!({"sort":"CPU","limit":100,"sample_ms":1000})).unwrap();
        assert_eq!((top.sort, top.limit, top.sample_ms), (Sort::Cpu, 100, 1000));
        assert_eq!(
            parsed(tool, json!({"name":"  Chrome "})).unwrap().filter,
            "chrome"
        );
        for bad in [
            json!({"limit":0}),
            json!({"limit":101}),
            json!({"limit":-5}),
            json!({"limit":"5"}),
            json!({"limit":2.5}),
            json!({"sample_ms":-1}),
            json!({"sample_ms":1001}),
            json!({"sort":"path"}),
            json!({"name":"a".repeat(65)}),
            json!({"name":"a\nb"}),
            json!({"pid":4}),
            json!({"kill":true}),
            json!({"commandline":true}),
        ] {
            assert!(parsed(tool, bad.clone()).is_err(), "{bad}");
        }
        assert!(check_args(&TOOLS[0], Some(&json!({"drive":"C"}))).is_err());
    }

    #[test]
    fn both_resource_tools_are_read_only_and_permission_gated() {
        assert_eq!(TOOLS.len(), 2);
        assert!(TOOLS.iter().all(|t| t.effect == Effect::Read));
        assert_eq!(TOOLS[0].group, Some(Group::Processes));
        assert_eq!(TOOLS[1].group, Some(Group::Processes));
        for tool in TOOLS {
            let schema = (tool.schema)();
            assert!(tool.required.iter().all(|k| schema.get(*k).is_some()));
        }
    }

    #[test]
    fn list_is_off_until_enabled_then_reports_this_test_program_only_by_name() {
        let f = Fixture::new();
        let list = &TOOLS[1];
        let run = |args: Value| call(list, &f.ctx, &check_args(list, Some(&args))?);
        assert!(run(json!({})).err().unwrap().contains("turned off"));
        caps::set(&f.ctx.app_root, Group::Processes, true).unwrap();
        let own = std::process::id();
        let Output::Json(v) =
            run(json!({"name":own.to_string(),"limit":100,"sort":"pid"})).unwrap()
        else {
            panic!("json expected")
        };
        let found = v["processes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["pid"] == own)
            .unwrap();
        assert!(found["memory_bytes"].as_u64().unwrap() > 0);
        let name = found["name"].as_str().unwrap();
        assert!(!name.is_empty() && !name.contains('\\') && !name.contains('/'));
        let mut keys: Vec<_> = found.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            ["commit_bytes", "cpu_seconds", "memory_bytes", "name", "pid"]
        );
        assert!(run(json!({"limit":101})).is_err());
    }

    #[test]
    fn system_stats_reports_sane_machine_totals() {
        let f = Fixture::new();
        let stats = &TOOLS[0];
        assert!(call(stats, &f.ctx, &check_args(stats, None).unwrap()).is_err());
        caps::set(&f.ctx.app_root, Group::Processes, true).unwrap();
        let Output::Json(v) = call(stats, &f.ctx, &check_args(stats, None).unwrap()).unwrap()
        else {
            panic!("json expected")
        };
        assert!(v["memory"]["total_bytes"].as_u64().unwrap() > 0);
        assert!(v["memory"]["used_percent"].as_f64().unwrap() <= 100.0);
        assert!(v["cpu"]["logical_cores"].as_u64().unwrap() >= 1);
        assert!(
            v["cpu"]["usage_percent"]
                .as_f64()
                .is_none_or(|p| (0.0..=100.0).contains(&p))
        );
        assert!(v["uptime_seconds"].as_u64().is_some());
        for d in v["disks"].as_array().unwrap() {
            assert!(d["total_bytes"].as_u64().unwrap() >= d["free_bytes"].as_u64().unwrap());
        }
    }
}
