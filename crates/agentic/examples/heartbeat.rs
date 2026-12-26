//! Run with `cargo run -p mistletoe-agentic --example heartbeat -- --output
//! /absolute/private/heartbeat.json --interval-ms 5000 --max-slots 4`.
//! Set the interval below the consumer's freshness window. Use a dedicated
//! output file in a private directory. Each limit is per function, so budget
//! for simultaneous use. Gateway and storage keep the owner's ceiling during
//! compute pressure. These are concurrency slots, not a disk-space guarantee.
//!
//! Compute slots are capped by process parallelism (zero on probe failure).
//! Linux additionally uses MemAvailable as a conservative estimate at 256 MiB
//! per slot and suspends new compute work when a battery is discharging.
//! Missing optional probes leave the parallelism bound in effect. Adjust
//! these heuristics for local workloads and container memory limits.
use agentic::{Error, Result, config};
use clap::Parser;
use serde_json::json;
use std::{path::PathBuf, thread, time::Duration};

#[derive(Parser)]
struct Args {
    /// Absolute destination in a private directory. Replaced on each tick.
    #[arg(long)]
    output: PathBuf,
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(1..))]
    interval_ms: u64,
    /// Maximum concurrent jobs for each function.
    #[arg(long)]
    max_slots: u64,
    /// Write a single observation and exit.
    #[arg(long)]
    once: bool,
}

#[cfg(target_os = "linux")]
fn power_and_memory() -> (bool, Option<u64>) {
    use std::fs;
    let on_battery = fs::read_dir("/sys/class/power_supply")
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            fs::read_to_string(entry.path().join("status"))
                .is_ok_and(|text| text.trim() == "Discharging")
        });
    let available_kib = fs::read_to_string("/proc/meminfo").ok().and_then(|info| {
        info.lines().find_map(|line| {
            let text = line.strip_prefix("MemAvailable:")?.trim();
            text.strip_suffix("kB")?.trim().parse().ok()
        })
    });
    (on_battery, available_kib)
}

#[cfg(not(target_os = "linux"))]
fn power_and_memory() -> (bool, Option<u64>) {
    (false, None)
}

fn compute_slots(owner: u64, cpus: u64, on_battery: bool, available_kib: Option<u64>) -> u64 {
    if on_battery {
        return 0;
    }
    let cores = owner.min(cpus);
    available_kib.map_or(cores, |kib| cores.min(kib / (256 * 1024)))
}

fn main() -> Result<()> {
    let args = Args::parse();
    if !args.output.is_absolute() {
        return Err(Error::protocol("expected an absolute heartbeat path"));
    }
    config::private_dir(args.output.parent().ok_or(Error::Denied)?)?;
    loop {
        let cpus = thread::available_parallelism().map_or(0, |n| n.get() as u64);
        let (on_battery, available_kib) = power_and_memory();
        let compute = compute_slots(args.max_slots, cpus, on_battery, available_kib);
        let observed_ms = journal::journal::now_ms()?;
        config::atomic_json(
            &args.output,
            &json!({
                "observed_ms": observed_ms,
                "healthy": true,
                "capacity": {
                    "execution": compute, "verification": compute,
                    "gateway": args.max_slots, "storage": args.max_slots
                }
            }),
        )?;
        if args.once {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(args.interval_ms));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_is_bounded_by_owner_and_observed_resources() {
        assert_eq!(compute_slots(2, 8, false, None), 2);
        assert_eq!(compute_slots(8, 3, false, None), 3);
        assert_eq!(compute_slots(8, 3, false, Some(512 * 1024)), 2);
        assert_eq!(compute_slots(8, 3, false, Some(1)), 0);
        assert_eq!(compute_slots(8, 3, true, None), 0);
        assert_eq!(compute_slots(8, 0, false, None), 0);
    }
}
