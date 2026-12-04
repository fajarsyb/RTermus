//! Remote Monitoring Bar telemetry parser (FR-206).
//! Passive RTT latency is always safe; Linux `/proc` CPU/RAM/Net telemetry is strictly opt-in.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteTelemetry {
    pub rtt_ms: u32,
    pub cpu_pct: Option<f32>,
    pub ram_used_gb: Option<f32>,
    pub ram_total_gb: Option<f32>,
    pub net_rx_bytes: Option<u64>,
    pub net_tx_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuSample {
    pub total: u64,
    pub idle: u64,
}

/// Parses the first aggregate `cpu ...` line of Linux `/proc/stat`.
pub fn parse_proc_stat_cpu(proc_stat: &str) -> Option<CpuSample> {
    let line = proc_stat.lines().find(|l| l.starts_with("cpu "))?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    let total: u64 = nums.iter().sum();
    Some(CpuSample { total, idle })
}

pub fn compute_cpu_percent(prev: CpuSample, curr: CpuSample) -> f32 {
    let total_delta = curr.total.saturating_sub(prev.total);
    let idle_delta = curr.idle.saturating_sub(prev.idle);
    if total_delta == 0 {
        return 0.0;
    }
    let busy = total_delta.saturating_sub(idle_delta) as f32;
    ((busy / total_delta as f32) * 100.0).clamp(0.0, 100.0)
}

/// Parses Linux `/proc/meminfo` returning `(used_gb, total_gb)`.
pub fn parse_proc_meminfo(meminfo: &str) -> Option<(f32, f32)> {
    let mut total_kb = None;
    let mut avail_kb = None;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next()?.parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    let total = total_kb?;
    let avail = avail_kb?;
    let used = total.saturating_sub(avail);
    let to_gb = |kb: u64| (kb as f32) / (1024.0 * 1024.0);
    Some((to_gb(used), to_gb(total)))
}

/// Parses Linux `/proc/net/dev` summing non-loopback interfaces `(rx_bytes, tx_bytes)`.
pub fn parse_proc_net_dev(net_dev: &str) -> Option<(u64, u64)> {
    let mut rx_sum = 0u64;
    let mut tx_sum = 0u64;
    let mut found = false;
    for line in net_dev.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx_sum = rx_sum.saturating_add(cols[0]);
            tx_sum = tx_sum.saturating_add(cols[8]);
            found = true;
        }
    }
    if found {
        Some((rx_sum, tx_sum))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_cpu_mem_and_net() {
        let s1 = parse_proc_stat_cpu("cpu  1000 0 500 8500 0 0 0 0\n").unwrap();
        let s2 = parse_proc_stat_cpu("cpu  1200 0 600 9200 0 0 0 0\n").unwrap();
        let pct = compute_cpu_percent(s1, s2);
        assert!((pct - 30.0).abs() < 0.01);

        let mem = "MemTotal:        8388608 kB\nMemFree:         2097152 kB\nMemAvailable:    5242880 kB\n";
        let (used, total) = parse_proc_meminfo(mem).unwrap();
        assert!((total - 8.0).abs() < 0.01);
        assert!((used - 3.0).abs() < 0.01);

        let net = "Inter-| Receive | Transmit\n face | bytes packets ...\n  lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\neth0: 4096 10 0 0 0 0 0 0 1024 5 0 0 0 0 0 0\n";
        assert_eq!(parse_proc_net_dev(net), Some((4096, 1024)));
    }
}
