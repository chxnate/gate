//! Local benchmark for Bridge 4. No legacy services are started or stopped.
use crate::core::Controller;
use serde_json::json;
use std::{
    fs::OpenOptions,
    io::Write,
    mem::size_of,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::System::{
    ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
    Threading::{GetCurrentProcess, GetProcessTimes},
};

fn process_memory() -> Option<(usize, usize, usize)> {
    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    let result = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
            counters.cb,
        )
    };
    (result != 0).then_some((
        counters.WorkingSetSize,
        counters.PeakWorkingSetSize,
        counters.PrivateUsage,
    ))
}

fn process_cpu_100ns() -> Option<u64> {
    use windows_sys::Win32::Foundation::FILETIME;
    let (mut created, mut exited, mut kernel, mut user) =
        (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    let ok = unsafe {
        GetProcessTimes(GetCurrentProcess(), &mut created, &mut exited, &mut kernel, &mut user)
    };
    let units = |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
    (ok != 0).then(|| units(kernel).saturating_add(units(user)))
}

fn percentile(samples: &[u64], p: usize) -> u64 {
    let index = (samples.len() * p).div_ceil(100).saturating_sub(1);
    samples[index.min(samples.len() - 1)]
}

pub fn run(controller: Controller, root: &Path) -> Result<PathBuf, String> {
    let start = Instant::now();
    controller.start()?;
    let result = (|| {
        controller.check_local()?;
        let start_to_ready_us = start.elapsed().as_micros();
        // Measure only this process. Do not sample or search other applications.
        let idle_start = Instant::now();
        let cpu_before = process_cpu_100ns();
        std::thread::sleep(Duration::from_secs(2));
        let idle_secs = idle_start.elapsed().as_secs_f64();
        let idle_cpu_percent = cpu_before.zip(process_cpu_100ns()).map(|(a,b)| {
            b.saturating_sub(a) as f64 / 100_000.0 / idle_secs
        });
        let idle = process_memory();
        let mut samples = Vec::with_capacity(120);
        for _ in 0..120 {
            let timer = Instant::now();
            controller.check_local()?;
            samples.push(timer.elapsed().as_micros() as u64);
        }
        samples.sort_unstable();
        let loaded = process_memory();
        let mem = |s: Option<(usize,usize,usize)>| s.map(|(working,peak,private)| {
            json!({"working_set_bytes":working, "process_peak_working_set_bytes":peak,
                "private_bytes":private})
        });
        let data = json!({
            "build":"PC Bridge 4", "workload":"120 authenticated local MCP ping connections",
            "start_listener_to_first_auth_ping_us":start_to_ready_us,
            "idle_cpu_one_core_percent":idle_cpu_percent,"idle_duration_s":idle_secs,"samples":samples.len(), "p50_us":percentile(&samples,50),
            "p95_us":percentile(&samples,95), "maximum_us":samples[samples.len()-1],
            "memory_idle_after_two_seconds":mem(idle), "memory_after_requests":mem(loaded),
            "comparison":"Bridge 4 only; requires an equivalent legacy run before claiming speedup"
        });
        let now = SystemTime::now().duration_since(UNIX_EPOCH)
            .map_err(|_| "Windows system clock is invalid".to_owned())?;
        let path = root.join("logs").join(format!("benchmark-{}-{}.json",
            now.as_millis(), std::process::id()));
        let mut output = OpenOptions::new().create_new(true).write(true).open(&path)
            .map_err(|e| format!("Could not create the benchmark report: {e}"))?;
        serde_json::to_writer_pretty(&mut output, &data).map_err(|e| e.to_string())?;
        output.write_all(b"\n").map_err(|e| e.to_string())?;
        Ok(path)
    })();
    controller.stop();
    result
}

#[cfg(test)]
mod tests {
    use super::percentile;

    #[test]
    fn nearest_rank_is_bounded() {
        let values: Vec<u64> = (1..=120).collect();
        assert_eq!(percentile(&values, 50), 60);
        assert_eq!(percentile(&values, 95), 114);
        assert_eq!(percentile(&values, 100), 120);
    }
}
