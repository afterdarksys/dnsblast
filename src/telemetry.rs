//! Process and optional Linux interface counters sampled once per case, including warmup.
use anyhow::{Context, Result};
use serde::Serialize;
use std::time::Instant;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Telemetry {
    pub wall_seconds: f64,
    pub process_cpu_percent: Option<f64>,
    pub network: Option<Network>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Network {
    pub interface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_drops: u64,
    pub tx_drops: u64,
}

pub(crate) struct Sample {
    wall: Instant,
    cpu: Option<f64>,
    network: Option<Network>,
}

impl Sample {
    pub fn start(interface: Option<&str>) -> Result<Self> {
        let network = interface.map(read_interface).transpose()?;
        Ok(Self {
            wall: Instant::now(),
            cpu: process_cpu(),
            network,
        })
    }
    pub fn finish(self) -> Result<Telemetry> {
        let wall_seconds = self.wall.elapsed().as_secs_f64();
        let process_cpu_percent = self.cpu.zip(process_cpu()).and_then(|(before, after)| {
            (wall_seconds > 0.0 && after >= before).then(|| 100.0 * (after - before) / wall_seconds)
        });
        let network = if let Some(start) = self.network {
            let end = read_interface(&start.interface)?;
            let delta = |a: u64, b: u64| {
                b.checked_sub(a)
                    .context("network counter reset during case")
            };
            Some(Network {
                interface: start.interface,
                rx_bytes: delta(start.rx_bytes, end.rx_bytes)?,
                tx_bytes: delta(start.tx_bytes, end.tx_bytes)?,
                rx_drops: delta(start.rx_drops, end.rx_drops)?,
                tx_drops: delta(start.tx_drops, end.tx_drops)?,
            })
        } else {
            None
        };
        Ok(Telemetry {
            wall_seconds,
            process_cpu_percent,
            network,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn process_cpu() -> Option<f64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is writable for the call and clock_gettime does not retain it.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    (rc == 0).then(|| ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_cpu() -> Option<f64> {
    None
}

fn read_interface(name: &str) -> Result<Network> {
    let data = std::fs::read_to_string("/proc/net/dev")
        .context("--interface requires Linux /proc/net/dev")?;
    let fields = data
        .lines()
        .filter_map(|line| line.rsplit_once(':'))
        .find(|(iface, _)| iface.trim() == name)
        .with_context(|| format!("unknown interface {name:?}"))?
        .1;
    let numbers = fields
        .split_whitespace()
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()?;
    anyhow::ensure!(numbers.len() >= 12, "incomplete /proc/net/dev counters");
    Ok(Network {
        interface: name.into(),
        rx_bytes: numbers[0],
        tx_bytes: numbers[8],
        rx_drops: numbers[3],
        tx_drops: numbers[11],
    })
}
