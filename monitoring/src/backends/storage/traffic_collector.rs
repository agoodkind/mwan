//! Multi-WAN conntrack traffic watcher loop with checkpointing and journal flushing.

use crate::config::Config;
use crate::core::hooks::ClientIdentitySource;
use crate::core::hooks::ProviderInfo;
use anyhow::Result;
#[cfg(any(test, target_os = "linux"))]
use std::time::Duration as Wait;

#[cfg(any(test, target_os = "linux"))]
fn retry_backoff(attempt: u32) -> Wait {
    Wait::from_secs((30u64 << attempt.min(4)).min(300))
}

#[cfg(target_os = "linux")]
fn build_wan_contexts(
    wans: &[ProviderInfo],
) -> (
    Vec<crate::core::traffic::accounting::WanContext>,
    std::collections::HashMap<String, u32>,
) {
    let mut contexts = Vec::with_capacity(wans.len());
    let mut ifindices = std::collections::HashMap::with_capacity(wans.len());
    for provider in wans {
        let addresses = crate::backends::net::iface_addrs(&provider.interface_name)
            .map(|nets| nets.into_iter().map(|net| net.addr()).collect())
            .unwrap_or_default();
        if let Ok(index) = nix::net::if_::if_nametoindex(provider.interface_name.as_str()) {
            ifindices.insert(provider.name.clone(), index);
        }
        contexts.push(crate::core::traffic::accounting::WanContext::from_provider(
            provider, addresses,
        ));
    }
    (contexts, ifindices)
}

#[cfg(target_os = "linux")]
fn compute_uplink_deltas(
    previous: &std::collections::HashMap<String, crate::core::traffic::accounting::WanUplink>,
    current: &std::collections::HashMap<String, crate::core::traffic::accounting::WanUplink>,
) -> std::collections::HashMap<String, crate::core::traffic::accounting::WanUplink> {
    let mut deltas = std::collections::HashMap::with_capacity(current.len());
    for (wan, now_uplink) in current {
        if let Some(prev_uplink) = previous.get(wan)
            && let Some((rx_bytes, tx_bytes)) = now_uplink.delta(prev_uplink)
        {
            deltas.insert(
                wan.clone(),
                crate::core::traffic::accounting::WanUplink {
                    iface: now_uplink.iface.clone(),
                    rx_bytes,
                    tx_bytes,
                },
            );
        }
    }
    deltas
}

/// Run the continuous multi-WAN traffic watcher loop until `crate::running()` becomes false.
#[cfg(target_os = "linux")]
pub fn watch(
    cfg: &Config,
    wans: &[ProviderInfo],
    identity: &dyn ClientIdentitySource,
) -> Result<()> {
    use super::traffic_history::Store;
    use super::traffic_history::raw_archive_path;
    use super::traffic_restart::Checkpoint;
    use super::traffic_restart::WanCheckpoint;
    use super::traffic_restart::WorkerStatus;
    use super::traffic_restart::monotonic_secs;
    use super::traffic_restart::write_worker_status;
    use crate::backends::netfilter::Collector;
    use crate::backends::netfilter::read_wan_uplinks;
    use crate::core::traffic::accounting::MultiWanAccounting;
    use chrono::Utc;
    use std::collections::BTreeMap;
    use std::collections::HashMap;
    use std::time::Instant;

    let mut status = WorkerStatus {
        pid: std::process::id(),
        revision: env!("MONITORING_REVISION").to_owned(),
        iterations: 0,
        errors: 0,
    };
    write_worker_status(&cfg.storage.runtime_dir, "traffic", &status)?;

    let checkpoint = Checkpoint::open(&cfg.storage.runtime_dir, cfg.traffic.offload_delay_secs)?;
    let mut store = Store::open(
        cfg.storage.traffic_dir(),
        &cfg.storage.runtime_dir,
        cfg.traffic.max_link_mbps,
    )?;

    let mut last_flush = Instant::now();
    let mut last_archive = Instant::now();
    let mut first_archive = !raw_archive_path(cfg.storage.traffic_dir()).try_exists()?;
    let mut dirty = false;
    let mut last_flush_until = None;
    let sample_wait = Wait::from_secs(cfg.traffic.sample_interval_secs);
    let mut attempts = 0u32;

    while crate::running() {
        let cycle_start = Instant::now();
        let result = (|| -> Result<()> {
            let mut kernel = Collector::open()?;
            let mut accounting = MultiWanAccounting::new(&cfg.traffic);
            let (mut wan_contexts, mut ifindices) = build_wan_contexts(wans);
            let mut restored = checkpoint.load(monotonic_secs()?, &ifindices)?;
            if let Some(mut saved) = restored.take() {
                let unmatched_map: HashMap<String, crate::core::traffic::accounting::Unmatched> =
                    saved
                        .wans
                        .iter()
                        .map(|(wan, entry)| (wan.clone(), entry.unmatched.clone()))
                        .collect();
                accounting.restore_unmatched(unmatched_map);
                accounting.restore_pending_samples(std::mem::take(&mut saved.pending_samples));
                if saved.expired {
                    for sealed in accounting.seal_all() {
                        store.record_interval(
                            sealed.start,
                            sealed.end,
                            &sealed.identity,
                            sealed.buckets,
                        )?;
                        dirty = true;
                    }
                    accounting.restore_unmatched(HashMap::new());
                } else {
                    restored = Some(saved);
                }
            }

            let mut current_identity = identity.read(Utc::now())?;
            let mut next_identity_refresh = Instant::now() + Wait::from_secs(60);
            let mut previous_uplinks = read_wan_uplinks(wans)?;
            let mut previous_time = Utc::now();
            let mut first = true;

            while crate::running() {
                let started = Instant::now();
                kernel.read(
                    true,
                    started + Wait::from_secs(30),
                    crate::running,
                    |flow| {
                        accounting.observe(flow, Utc::now(), first);
                    },
                )?;
                let end_uplinks = read_wan_uplinks(wans)?;
                let end_time = Utc::now();
                let mut pending = accounting.finish_dump(previous_time, end_time);

                let (interval_start, recovered_uplinks, recovered) =
                    if first && let Some(saved) = restored.take() {
                        let span = end_time - saved.saved_at;
                        if accounting
                            .restore_active_counters(&mut pending, saved.connections, span)
                            .unwrap_or(false)
                        {
                            let map: HashMap<String, crate::core::traffic::accounting::WanUplink> =
                                saved
                                    .wans
                                    .into_iter()
                                    .map(|(wan, entry)| (wan, entry.uplink))
                                    .collect();
                            (saved.saved_at, Some(map), true)
                        } else {
                            (previous_time, None, false)
                        }
                    } else {
                        (previous_time, None, false)
                    };
                let interval_prev_uplinks = recovered_uplinks.as_ref().unwrap_or(&previous_uplinks);

                if first && !recovered {
                    pending.reject("missing or outdated WAN baseline");
                }

                let uplink_deltas = compute_uplink_deltas(interval_prev_uplinks, &end_uplinks);
                accounting.enqueue_sample(
                    &pending,
                    &current_identity,
                    &wan_contexts,
                    &uplink_deltas,
                    interval_start,
                    end_time,
                );
                for sealed in accounting.drain_ready(end_time) {
                    store.record_interval(
                        sealed.start,
                        sealed.end,
                        &sealed.identity,
                        sealed.buckets,
                    )?;
                }

                let pending_samples = accounting.export_pending_samples();
                if pending.rejection.is_none()
                    || (!pending_samples.is_empty() && !(first && !recovered))
                {
                    let unmatched_export = accounting.export_unmatched();
                    let mut wan_checkpoints = BTreeMap::new();
                    for (wan, uplink) in &end_uplinks {
                        if let Some(&ifindex) = ifindices.get(wan) {
                            wan_checkpoints.insert(
                                wan.clone(),
                                WanCheckpoint {
                                    ifindex,
                                    uplink: uplink.clone(),
                                    unmatched: unmatched_export
                                        .get(wan)
                                        .cloned()
                                        .unwrap_or_default(),
                                },
                            );
                        }
                    }
                    let connections = if pending.rejection.is_none() {
                        pending.connections
                    } else {
                        Vec::new()
                    };
                    checkpoint.save(
                        monotonic_secs()?,
                        end_time,
                        wan_checkpoints,
                        connections,
                        pending_samples,
                    )?;
                } else {
                    checkpoint.clear()?;
                }

                previous_uplinks = end_uplinks;
                previous_time = end_time;
                first = false;
                dirty = true;

                status.iterations += 1;
                write_worker_status(&cfg.storage.runtime_dir, "traffic", &status)?;

                let watermark = end_time - accounting.offload_delay();
                let flush_until = accounting
                    .oldest_pending_start()
                    .map_or(watermark, |oldest| oldest.min(watermark));
                last_flush_until = Some(flush_until);

                let now_inst = Instant::now();
                let scheduled_archive =
                    now_inst.duration_since(last_archive) >= Wait::from_secs(900);
                if scheduled_archive || now_inst.duration_since(last_flush) >= Wait::from_secs(60) {
                    let persist_archive = first_archive || scheduled_archive;
                    store.flush_minutes(flush_until, false, persist_archive)?;
                    last_flush = now_inst;
                    if persist_archive {
                        last_archive = now_inst;
                        first_archive = false;
                        dirty = false;
                    }
                }

                if Instant::now() >= next_identity_refresh {
                    current_identity = identity.read(Utc::now())?;
                    let (updated_contexts, updated_ifindices) = build_wan_contexts(wans);
                    wan_contexts = updated_contexts;
                    ifindices = updated_ifindices;
                    next_identity_refresh = Instant::now() + Wait::from_secs(60);
                }

                kernel.read(false, started + sample_wait, crate::running, |flow| {
                    accounting.observe(flow, Utc::now(), false)
                })?;
            }
            Ok(())
        })();

        if !crate::running() {
            break;
        }
        if let Err(err) = result {
            let _ = checkpoint.clear();
            store.record_gap(Utc::now());
            status.errors += 1;
            let _ = write_worker_status(&cfg.storage.runtime_dir, "traffic", &status);
            eprintln!("Traffic collector stopped: {err:#}");
            if cycle_start.elapsed() >= Wait::from_secs(300) {
                attempts = 0;
            }
            let wake = Instant::now() + retry_backoff(attempts);
            attempts = attempts.saturating_add(1);
            while crate::running() && Instant::now() < wake {
                std::thread::sleep(Wait::from_millis(250));
            }
        }
    }

    if dirty {
        let shutdown_until = last_flush_until.unwrap_or_else(|| {
            Utc::now() - chrono::Duration::seconds(cfg.traffic.offload_delay_secs as i64)
        });
        store.flush_minutes(shutdown_until, false, true)?;
    }
    Ok(())
}

/// Non-Linux stub for `watch`.
#[cfg(not(target_os = "linux"))]
pub fn watch(
    _cfg: &Config,
    _wans: &[ProviderInfo],
    _identity: &dyn ClientIdentitySource,
) -> Result<()> {
    anyhow::bail!("traffic collection requires Linux")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_failures_back_off_with_an_upper_limit() {
        assert_eq!(
            (0..7)
                .map(|attempt| retry_backoff(attempt).as_secs())
                .collect::<Vec<_>>(),
            [30, 60, 120, 240, 300, 300, 300]
        );
    }
}
