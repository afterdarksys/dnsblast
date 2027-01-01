use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use chrono::{DateTime, Utc};
use hickory_proto::rr::RecordType;
use serde::Serialize;
use tokio::{
    sync::Barrier,
    task::JoinSet,
    time::{Instant as TokioInstant, sleep_until, timeout},
};

use crate::{
    config::{RunConfig, RunLimit, Target, Transport, record_type_label},
    dns::{DnsClient, encode_query, inspect_response},
    report::{RankingEntry, rank_results},
    stats::{Aggregate, TargetResult},
};

#[derive(Debug, Clone, Serialize)]
pub struct ConfigSnapshot {
    pub targets: Vec<Target>,
    pub names: Vec<String>,
    pub record_types: Vec<String>,
    pub interface: Option<String>,
    pub weights: Vec<u16>,
    pub edns: bool,
    pub recursion_desired: bool,
    pub thresholds: crate::config::Thresholds,
    pub transport: String,
    pub secure: crate::secure::Options,
    pub worker_transports: Vec<Transport>,
    pub requests: Option<u64>,
    pub duration_ms: Option<u64>,
    pub concurrency: usize,
    pub rate: Option<u64>,
    pub timeout_ms: u64,
    pub warmup: u64,
    pub dnssec: bool,
    pub experimental_tcp_nodelay: bool,
    pub edns_payload: u16,
    pub workers: usize,
    pub seed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunResult {
    pub schema_version: u32,
    pub started_at: DateTime<Utc>,
    pub config: ConfigSnapshot,
    pub results: Vec<TargetResult>,
    pub ranking: Vec<RankingEntry>,
    pub interrupted: bool,
    pub telemetry: crate::telemetry::Telemetry,
    pub failures: Vec<String>,
}

// Explicit mode lists own one single-worker runtime per entry. Drop may
// happen in an async task, where waiting for runtime shutdown would panic.
#[derive(Default)]
struct Dedicated(Vec<tokio::runtime::Runtime>);
impl Drop for Dedicated {
    fn drop(&mut self) {
        for runtime in self.0.drain(..) {
            runtime.shutdown_background();
        }
    }
}

struct Plan {
    dedicated: Dedicated,
    secure_clients: BTreeMap<String, BTreeMap<Transport, Arc<crate::secure::Settings>>>,
    settings: RunConfig,
    cycle: Vec<RecordType>,
}
impl Plan {
    fn handle(&self, id: usize) -> tokio::runtime::Handle {
        if self.dedicated.0.is_empty() {
            tokio::runtime::Handle::current()
        } else {
            self.dedicated.0[id % self.workers].handle().clone()
        }
    }

    fn client(&self, id: usize, target: &Target) -> DnsClient {
        let mode = self
            .worker_transports
            .get(id % self.workers)
            .copied()
            .unwrap_or(self.transport);
        // Stagger dual-mode lanes so both protocols can start immediately.
        let dual_index = if self.worker_transports.is_empty() {
            id
        } else {
            let dual_count =
                |slice: &[Transport]| slice.iter().filter(|&&t| t == Transport::Both).count();
            id / self.workers * dual_count(&self.worker_transports)
                + dual_count(&self.worker_transports[..id % self.workers])
        };
        let mut addr = target.address;
        if let Some(port) = self
            .secure
            .ports
            .get(&target.label)
            .and_then(|ports| ports.get(&mode))
        {
            addr.set_port(*port);
        }
        let client = DnsClient::new(mode, addr)
            .start_with_tcp(dual_index % 2 == 1)
            .with_nodelay(self.experimental_tcp_nodelay);
        if let Some(settings) = self
            .secure_clients
            .get(&target.label)
            .and_then(|clients| clients.get(&mode))
        {
            client.with_secure(Arc::clone(settings))
        } else {
            client
        }
    }

    fn indices<'a>(
        &self,
        id: usize,
        next: &'a AtomicU64,
        fixed: bool,
    ) -> impl Iterator<Item = u64> + 'a {
        // Fixed mixed runs give every lane its own slots independent of latency.
        let striped = fixed && self.transport == Transport::Both;
        let mut slots = (id as u64..).step_by(self.concurrency);
        std::iter::from_fn(move || {
            if striped {
                slots.next()
            } else {
                Some(next.fetch_add(1, Ordering::Relaxed))
            }
        })
    }
}

impl std::ops::Deref for Plan {
    type Target = RunConfig;
    fn deref(&self) -> &Self::Target {
        &self.settings
    }
}

pub async fn run(config: RunConfig) -> Result<RunResult> {
    config.validate()?;
    // Session tickets must stay local to the benchmark target and protocol.
    let protocols = config.protocols();
    let mut secure_clients = BTreeMap::new();
    for target in &config.targets {
        secure_clients.insert(target.label.clone(), config.secure.clients(&protocols)?);
    }
    let mut dedicated = Dedicated::default();
    for (id, mode) in config.worker_transports.iter().enumerate() {
        dedicated.0.push(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name(format!("dns-{mode:?}-{id}"))
                .enable_all()
                .build()?,
        );
    }
    let sample = crate::telemetry::Sample::start(config.interface.as_deref())?;
    let started_at = Utc::now();
    let cancelled = Arc::new(AtomicBool::new(false));
    let interrupted = Arc::new(AtomicBool::new(false));

    let signal_cancelled = Arc::clone(&cancelled);
    let signal_interrupted = Arc::clone(&interrupted);
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_interrupted.store(true, Ordering::Relaxed);
            signal_cancelled.store(true, Ordering::Release);
        }
    });

    let barrier = Arc::new(Barrier::new(config.targets.len() + 1));
    let config = Arc::new(Plan {
        dedicated,
        secure_clients,
        cycle: config.type_cycle(),
        settings: config,
    });
    let mut targets = JoinSet::new();
    for target in config.targets.iter().cloned() {
        let worker_config = Arc::clone(&config);
        let worker_barrier = Arc::clone(&barrier);
        let worker_cancelled = Arc::clone(&cancelled);
        targets.spawn(async move {
            run_target(target, worker_config, worker_barrier, worker_cancelled).await
        });
    }

    barrier.wait().await;
    let mut results = Vec::with_capacity(config.targets.len());
    while let Some(joined) = targets.join_next().await {
        match joined {
            Ok(Ok(result)) => results.push(result),
            Ok(Err(error)) => eprintln!("dnsblast: target worker failed: {error:#}"),
            Err(error) => eprintln!("dnsblast: target task failed: {error}"),
        }
    }
    signal_task.abort();
    results.sort_by(|left, right| left.target.label.cmp(&right.target.label));
    let ranking = rank_results(&results);

    let mut failures = Vec::new();
    if results.len() != config.targets.len() {
        failures.push("missing target results".into());
    }
    for result in &results {
        failures.extend(config.thresholds.check(result));
        for (mode, stats) in &result.connections {
            if stats.setup_attempts > 0 && result.by_transport[mode].responses == 0 {
                failures.push(format!(
                    "{}: {mode} produced no valid replies",
                    result.target.label
                ));
            }
        }
        if let RunLimit::Requests(expected) = config.limit
            && expected != result.attempts
        {
            failures.push(format!(
                "{}: expected {expected} attempts, got {}",
                result.target.label, result.attempts
            ));
        }
    }
    Ok(RunResult {
        telemetry: sample.finish()?,
        failures,
        schema_version: 1,
        started_at,
        config: ConfigSnapshot::from(&config.settings),
        results,
        ranking,
        interrupted: interrupted.load(Ordering::Relaxed),
    })
}

async fn run_target(
    target: Target,
    config: Arc<Plan>,
    barrier: Arc<Barrier>,
    cancelled: Arc<AtomicBool>,
) -> Result<TargetResult> {
    run_warmup(&target, &config, Arc::clone(&cancelled)).await;
    let next_index = Arc::new(AtomicU64::new(0));
    let shard_count = config.workers.min(config.concurrency).max(1);
    let protocols = config.protocols();
    let shards = (0..shard_count)
        .map(|id| {
            let mut shard = Shard::new();
            let mode = config
                .worker_transports
                .get(id)
                .copied()
                .unwrap_or(config.transport);
            for &protocol in &protocols {
                if mode == protocol
                    || (mode == Transport::Both
                        && matches!(protocol, Transport::Udp | Transport::Tcp))
                {
                    shard.insert(protocol, Mutex::new(Aggregate::new(&config.record_types)?));
                }
            }
            Ok(Arc::new(shard))
        })
        .collect::<Result<Vec<_>>>();
    // All targets must reach the barrier even if histogram setup fails.
    barrier.wait().await;
    let shards = shards?;
    let started = Instant::now();
    let mut workers = JoinSet::new();

    for worker_id in 0..config.concurrency {
        let worker_target = target.clone();
        let worker_config = Arc::clone(&config);
        let worker_index = Arc::clone(&next_index);
        let worker_cancelled = Arc::clone(&cancelled);
        let worker_aggregate = Arc::clone(&shards[worker_id % shard_count]);
        workers.spawn_on(
            async move {
                run_worker(
                    worker_id,
                    worker_target,
                    worker_config,
                    worker_index,
                    worker_cancelled,
                    worker_aggregate,
                    started,
                )
                .await
            },
            &config.handle(worker_id),
        );
    }

    let mut connections = BTreeMap::<String, crate::secure::ConnectionStats>::new();
    while let Some(joined) = workers.join_next().await {
        match joined {
            Ok(Ok(Some((mode, stats)))) => connections
                .entry(mode.label().into())
                .or_default()
                .merge(stats),
            Ok(Ok(None)) => {}
            Ok(Err(error)) => eprintln!("dnsblast: worker for {} failed: {error:#}", target.label),
            Err(error) => eprintln!("dnsblast: worker task for {} failed: {error}", target.label),
        }
    }
    let elapsed = started.elapsed();
    let mut aggregate = Aggregate::new(&config.record_types)?;
    let mut by_transport = std::collections::BTreeMap::new();
    for mode in protocols {
        let label = mode.label();
        let mut protocol = Aggregate::new(&config.record_types)?;
        for shard in &shards {
            let Some(bucket) = shard.get(&mode) else {
                continue;
            };
            let bucket = bucket
                .lock()
                .map_err(|_| anyhow::anyhow!("aggregation shard was poisoned"))?;
            protocol.merge(&bucket)?;
        }
        if let Some(stats) = connections.get_mut(label) {
            stats.first_query_latency = protocol.session_latency(false);
            stats.reused_query_latency = protocol.session_latency(true);
        }
        by_transport.insert(label.to_owned(), protocol.summary(elapsed));
        aggregate.merge(&protocol)?;
    }
    let mut result = aggregate.finish(target, elapsed);
    result.connections = connections;
    result.by_transport = by_transport;
    Ok(result)
}

async fn run_warmup(target: &Target, config: &Arc<Plan>, cancelled: Arc<AtomicBool>) {
    if config.warmup == 0 {
        return;
    }
    let next = Arc::new(AtomicU64::new(0));
    let mut workers = JoinSet::new();
    let started = Instant::now();
    let worker_count = config.concurrency.min(config.warmup as usize);
    for worker_id in 0..worker_count {
        let target = target.clone();
        let config = Arc::clone(config);
        let next = Arc::clone(&next);
        let cancelled = Arc::clone(&cancelled);
        let handle = config.handle(worker_id);
        workers.spawn_on(
            async move {
                let mut client = config.client(worker_id, &target);
                for index in config.indices(worker_id, &next, true) {
                    if cancelled.load(Ordering::Acquire) {
                        break;
                    }
                    if index >= config.warmup {
                        break;
                    }
                    if let Some(rate) = config.rate {
                        let due = started + Duration::from_secs_f64(index as f64 / rate as f64);
                        sleep_until_cancelled(TokioInstant::from_std(due), &cancelled).await;
                        if cancelled.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    let (name, record_type) = select_query(&config, index);
                    let id = client.query_id(transaction_id(config.seed, worker_id, index));
                    if let Ok(query) = encode_query(
                        id,
                        name,
                        record_type,
                        config.dnssec,
                        config.edns.then_some(config.edns_payload),
                        config.recursion_desired,
                    ) && (!matches!(
                        timeout(config.timeout, client.exchange_buffered(&query)).await,
                        Ok(Ok(_))
                    ) || matches!(record_type, RecordType::AXFR | RecordType::IXFR))
                    {
                        client.invalidate_last();
                    }
                }
            },
            &handle,
        );
    }
    while workers.join_next().await.is_some() {}
}

type Shard = BTreeMap<Transport, Mutex<Aggregate>>;

async fn run_worker(
    worker_id: usize,
    target: Target,
    config: Arc<Plan>,
    next_index: Arc<AtomicU64>,
    cancelled: Arc<AtomicBool>,
    shard: Arc<Shard>,
    started: Instant,
) -> Result<Option<(Transport, crate::secure::ConnectionStats)>> {
    let mut client = config.client(worker_id, &target);
    for index in config.indices(
        worker_id,
        &next_index,
        matches!(config.limit, RunLimit::Requests(_)),
    ) {
        if cancelled.load(Ordering::Acquire) {
            break;
        }
        if let RunLimit::Duration(duration) = config.limit
            && started.elapsed() >= duration
        {
            break;
        }
        if let RunLimit::Requests(requests) = config.limit
            && index >= requests
        {
            break;
        }
        if let Some(rate) = config.rate {
            let due = started + Duration::from_secs_f64(index as f64 / rate as f64);
            if let RunLimit::Duration(duration) = config.limit
                && due >= started + duration
            {
                break;
            }
            sleep_until_cancelled(TokioInstant::from_std(due), &cancelled).await;
            if cancelled.load(Ordering::Acquire) {
                break;
            }
            if let RunLimit::Duration(duration) = config.limit
                && started.elapsed() >= duration
            {
                break;
            }
        }

        let (name, record_type) = select_query(&config, index);
        let id = client.query_id(transaction_id(config.seed, worker_id, index));
        let aggregate = shard
            .get(&client.next_transport())
            .expect("configured protocol");
        let query = match encode_query(
            id,
            name,
            record_type,
            config.dnssec,
            config.edns.then_some(config.edns_payload),
            config.recursion_desired,
        ) {
            Ok(query) => query,
            Err(_) => {
                aggregate
                    .lock()
                    .map_err(|_| anyhow::anyhow!("aggregation shard was poisoned"))?
                    .record_error(record_type, 0);
                continue;
            }
        };
        let sent = query.len() as u64;
        let reused = client.reusing_session();
        let query_started = Instant::now();
        match timeout(config.timeout, client.exchange_buffered(&query)).await {
            Err(_) => {
                client.invalidate_last();
                aggregate
                    .lock()
                    .map_err(|_| anyhow::anyhow!("aggregation shard was poisoned"))?
                    .record_timeout(record_type, sent);
            }
            Ok(Err(_)) => {
                client.invalidate_last();
                aggregate
                    .lock()
                    .map_err(|_| anyhow::anyhow!("aggregation shard was poisoned"))?
                    .record_error(record_type, sent);
            }
            Ok(Ok(response)) => match inspect_response(id, response) {
                Ok(observation) => {
                    let latency_us = query_started
                        .elapsed()
                        .as_micros()
                        .min(u128::from(u64::MAX)) as u64;
                    let mut bucket = aggregate
                        .lock()
                        .map_err(|_| anyhow::anyhow!("aggregation shard was poisoned"))?;
                    if let Some(reused) = reused {
                        bucket.record_session_latency(reused, latency_us)?;
                    }
                    bucket.record_response(
                        record_type,
                        latency_us,
                        sent,
                        response.len() as u64,
                        &observation.response_code,
                        observation.truncated,
                        observation.authenticated_data,
                        observation.dnssec_records,
                        observation.rrsig_response,
                    )
                }
                Err(_) => {
                    client.invalidate_last();
                    aggregate
                        .lock()
                        .map_err(|_| anyhow::anyhow!("aggregation shard was poisoned"))?
                        .record_error(record_type, sent);
                }
            },
        }
        if matches!(record_type, RecordType::AXFR | RecordType::IXFR) {
            // Zone transfers can contain multiple framed responses. This benchmark records
            // the first response and reconnects so transfer frames cannot leak into the
            // next request on a persistent TCP connection.
            client.invalidate_last();
        }
    }
    Ok(client.stats())
}

async fn sleep_until_cancelled(due: TokioInstant, cancelled: &AtomicBool) {
    const CANCELLATION_POLL: Duration = Duration::from_millis(25);
    loop {
        if cancelled.load(Ordering::Acquire) || TokioInstant::now() >= due {
            return;
        }
        sleep_until(std::cmp::min(due, TokioInstant::now() + CANCELLATION_POLL)).await;
    }
}

fn select_query(config: &Plan, index: u64) -> (&hickory_proto::rr::Name, RecordType) {
    let combinations = (config.names.len() * config.cycle.len()) as u64;
    let selected = (index.wrapping_add(config.seed) % combinations) as usize;
    let name_index = selected / config.cycle.len();
    let type_index = selected % config.cycle.len();
    (&config.names[name_index], config.cycle[type_index])
}

fn transaction_id(seed: u64, worker_id: usize, index: u64) -> u16 {
    let mixed = seed
        .wrapping_add(index)
        .wrapping_add((worker_id as u64).wrapping_mul(0x9E37_79B9));
    (mixed ^ (mixed >> 16) ^ (mixed >> 32)) as u16
}

impl From<&RunConfig> for ConfigSnapshot {
    fn from(config: &RunConfig) -> Self {
        let (requests, duration_ms) = match config.limit {
            RunLimit::Requests(requests) => (Some(requests), None),
            RunLimit::Duration(duration) => (
                None,
                Some(duration.as_millis().min(u128::from(u64::MAX)) as u64),
            ),
        };
        Self {
            targets: config.targets.clone(),
            interface: config.interface.clone(),
            weights: config.weights.clone(),
            edns: config.edns,
            recursion_desired: config.recursion_desired,
            thresholds: config.thresholds.clone(),
            names: config.names.iter().map(ToString::to_string).collect(),
            record_types: config
                .record_types
                .iter()
                .copied()
                .map(record_type_label)
                .collect(),
            secure: config.secure.clone(),
            transport: if config.protocols().len() > 1
                && config.protocols().iter().any(|mode| mode.encrypted())
            {
                "mixed"
            } else {
                config.transport.label()
            }
            .to_owned(),
            worker_transports: config.worker_transports.clone(),
            requests,
            duration_ms,
            concurrency: config.concurrency,
            rate: config.rate,
            timeout_ms: config.timeout.as_millis().min(u128::from(u64::MAX)) as u64,
            warmup: config.warmup,
            dnssec: config.dnssec,
            experimental_tcp_nodelay: config.experimental_tcp_nodelay,
            edns_payload: config.edns_payload,
            workers: config.workers,
            seed: config.seed,
        }
    }
}
