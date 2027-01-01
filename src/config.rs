use std::{
    collections::HashSet,
    fs,
    net::{IpAddr, SocketAddr},
    path::Path,
    str::FromStr,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use hickory_proto::rr::{Name, RecordType};
use serde::Serialize;

use crate::cli::Cli;

#[derive(Debug, Clone, Serialize)]
pub struct Target {
    pub label: String,
    pub address: SocketAddr,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    serde::Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Udp,
    Tcp,
    Both,
    Dot,
    Doh,
    Doq,
    Doh3,
}
impl Transport {
    pub fn label(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Both => "both",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doq => "doq",
            Self::Doh3 => "doh3",
        }
    }
    pub fn encrypted(self) -> bool {
        matches!(self, Self::Dot | Self::Doh | Self::Doq | Self::Doh3)
    }
    pub fn default_port(self) -> u16 {
        match self {
            Self::Dot | Self::Doq => 853,
            Self::Doh | Self::Doh3 => 443,
            _ => 53,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum RunLimit {
    Requests(u64),
    Duration(Duration),
}

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub targets: Vec<Target>,
    pub secure: crate::secure::Options,
    pub names: Vec<Name>,
    pub record_types: Vec<RecordType>,
    pub interface: Option<String>,
    pub weights: Vec<u16>,
    pub edns: bool,
    pub recursion_desired: bool,
    pub thresholds: Thresholds,
    pub transport: Transport,
    pub worker_transports: Vec<Transport>,
    pub limit: RunLimit,
    pub concurrency: usize,
    pub rate: Option<u64>,
    pub timeout: Duration,
    pub warmup: u64,
    pub dnssec: bool,
    pub experimental_tcp_nodelay: bool,
    pub edns_payload: u16,
    pub workers: usize,
    pub seed: u64,
}

impl RunConfig {
    pub fn from_cli(cli: &Cli) -> Result<Self> {
        let mut targets = Vec::with_capacity(cli.servers.len());
        let mut labels = HashSet::new();
        for raw in &cli.servers {
            let target = parse_target(raw)?;
            if !labels.insert(target.label.to_ascii_lowercase()) {
                bail!("duplicate server label {:?}", target.label);
            }
            targets.push(target);
        }

        let mut raw_names = cli.names.clone();
        if let Some(path) = &cli.names_file {
            raw_names.extend(read_names(path)?);
        }
        let names = parse_names(&raw_names)?;
        let (record_types, weights) = parse_mix(&cli.record_types)?;

        let limit = match (cli.requests, cli.duration.as_deref()) {
            (Some(_), Some(_)) => bail!("use either --requests or --duration, not both"),
            (Some(requests), None) => RunLimit::Requests(requests),
            (None, Some(raw)) => RunLimit::Duration(
                humantime::parse_duration(raw)
                    .with_context(|| format!("invalid --duration {raw:?}"))?,
            ),
            (None, None) => RunLimit::Requests(1_000),
        };
        let timeout = humantime::parse_duration(&cli.timeout)
            .with_context(|| format!("invalid --timeout {:?}", cli.timeout))?;

        let (transport, worker_transports, workers) = match cli.transport.as_slice() {
            [] => bail!("transport cannot be empty"),
            [mode] => (
                *mode,
                vec![],
                cli.workers.unwrap_or_else(crate::cli::default_workers),
            ),
            modes => {
                let mode = if modes.iter().all(|t| *t == modes[0]) {
                    modes[0]
                } else {
                    Transport::Both
                };
                (mode, modes.to_vec(), cli.workers.unwrap_or(modes.len()))
            }
        };
        let mut secure = crate::secure::Options {
            tls: cli.tls.clone(),
            doh: cli.doh.clone(),
            ..Default::default()
        };
        if let Some(value) = &cli.tls_server_name {
            secure.tls.server_name = Some(value.clone());
        }
        if let Some(value) = &cli.tls_ca_file {
            secure.tls.ca_file = Some(value.clone());
        }
        if let Some(value) = &cli.doh_path {
            secure.doh.path = value.clone();
        }
        if let Some(value) = cli.doh_method {
            secure.doh.method = value;
        }
        let mut config = Self {
            secure,
            targets,
            names,
            record_types,
            interface: cli.interface.clone(),
            weights,
            edns: cli.edns,
            recursion_desired: cli.recursion_desired,
            thresholds: Thresholds {
                max_error_percent: cli.max_error_percent,
                max_p99_us: cli.max_p99_us,
                min_qps: cli.min_qps,
            },
            transport,
            worker_transports,
            limit,
            concurrency: cli.concurrency,
            rate: cli.rate,
            timeout,
            warmup: cli.warmup,
            dnssec: cli.dnssec,
            experimental_tcp_nodelay: cli.experimental_tcp_nodelay,
            edns_payload: cli.edns_payload,
            workers,
            seed: cli.seed,
        };
        let modes = config.protocols();
        for (target, raw) in config.targets.iter_mut().zip(&cli.servers) {
            let explicit = raw
                .split_once('=')
                .and_then(|(_, s)| s.parse::<SocketAddr>().ok())
                .map(|a| a.port());
            let mut ports = std::collections::BTreeMap::new();
            for &mode in &modes {
                let override_port = match mode {
                    Transport::Dot => cli.dot_port,
                    Transport::Doh => cli.doh_port,
                    Transport::Doq => cli.doq_port,
                    Transport::Doh3 => cli.doh3_port,
                    _ => None,
                };
                let port = override_port
                    .or(explicit)
                    .unwrap_or_else(|| mode.default_port());
                if port == 0 {
                    bail!("target port must be nonzero");
                }
                ports.insert(mode, port);
            }
            target.address.set_port(ports[&modes[0]]);
            config.secure.ports.insert(target.label.clone(), ports);
        }
        config.validate()?;
        Ok(config)
    }

    pub fn protocols(&self) -> Vec<Transport> {
        let mut protocols = Vec::new();
        let modes = if self.worker_transports.is_empty() {
            std::slice::from_ref(&self.transport)
        } else {
            &self.worker_transports
        };
        for &mode in modes {
            if mode == Transport::Both {
                protocols.extend([Transport::Udp, Transport::Tcp]);
            } else {
                protocols.push(mode);
            }
        }
        protocols.sort_unstable();
        protocols.dedup();
        protocols
    }
    pub fn validate(&self) -> Result<()> {
        let modes = self.protocols();
        self.secure.validate(&modes)?;
        self.thresholds.validate()?;
        if !self.edns && self.dnssec {
            bail!("DNSSEC requires EDNS");
        }
        if !self.weights.is_empty()
            && (self.weights.len() != self.record_types.len()
                || self.weights.contains(&0)
                || self.weights.iter().map(|&w| usize::from(w)).sum::<usize>() > 65535)
        {
            bail!("supply one positive weight per type, totaling at most 65535");
        }
        if !self.worker_transports.is_empty() {
            if self.worker_transports.len() != self.workers {
                bail!("--workers must match the number of transport entries");
            }
            if self.concurrency < self.workers {
                bail!("--concurrency must cover every dedicated transport thread");
            }
        }
        if self.experimental_tcp_nodelay
            && !modes
                .iter()
                .any(|p| matches!(p, Transport::Tcp | Transport::Dot | Transport::Doh))
        {
            bail!("--experimental-tcp-nodelay requires TCP traffic");
        }
        if self.targets.is_empty() {
            bail!("at least one --server LABEL=IP[:PORT] is required");
        }
        if self.names.is_empty() {
            bail!("at least one --name or a non-empty --names-file is required");
        }
        if self.record_types.is_empty() {
            bail!("at least one --type is required");
        }
        if self.concurrency == 0 {
            bail!("--concurrency must be greater than zero");
        }
        if self.workers == 0 {
            bail!("--workers must be greater than zero");
        }
        if self.timeout.is_zero() {
            bail!("--timeout must be greater than zero");
        }
        if self.rate == Some(0) {
            bail!("--rate must be greater than zero");
        }
        if !(512..=65_535).contains(&self.edns_payload) {
            bail!("--edns-payload must be between 512 and 65535");
        }
        match self.limit {
            RunLimit::Requests(0) => bail!("--requests must be greater than zero"),
            RunLimit::Duration(duration) if duration.is_zero() => {
                bail!("--duration must be greater than zero")
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn parse_target(raw: &str) -> Result<Target> {
    let (label, address) = raw
        .split_once('=')
        .with_context(|| format!("invalid server {raw:?}; expected LABEL=IP[:PORT]"))?;
    if label.trim().is_empty() {
        bail!("server label cannot be empty in {raw:?}");
    }
    let address = if let Ok(socket) = SocketAddr::from_str(address) {
        socket
    } else if let Ok(ip) = IpAddr::from_str(address) {
        SocketAddr::new(ip, 53)
    } else {
        bail!("invalid server address {address:?}; use an IP, IPv4:port, or [IPv6]:port");
    };
    Ok(Target {
        label: label.trim().to_owned(),
        address,
    })
}

fn read_names(path: &Path) -> Result<Vec<String>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read names file {}", path.display()))?;
    Ok(content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect())
}

fn parse_names(raw_names: &[String]) -> Result<Vec<Name>> {
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    for raw in raw_names {
        let canonical = if raw.ends_with('.') {
            raw.to_owned()
        } else {
            format!("{raw}.")
        };
        let name =
            Name::from_str(&canonical).with_context(|| format!("invalid DNS name {raw:?}"))?;
        if seen.insert(name.to_ascii().to_ascii_lowercase()) {
            names.push(name);
        }
    }
    Ok(names)
}

pub fn parse_record_types(raw_types: &[String]) -> Result<Vec<RecordType>> {
    let mut types = Vec::new();
    let mut seen = HashSet::new();
    for raw_group in raw_types {
        for raw in raw_group
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if raw.eq_ignore_ascii_case("ALL") {
                for record_type in all_record_types() {
                    if seen.insert(record_type) {
                        types.push(record_type);
                    }
                }
                continue;
            }
            let upper = raw.to_ascii_uppercase();
            let record_type = if let Some(number) = upper.strip_prefix("TYPE") {
                RecordType::from(
                    number
                        .parse::<u16>()
                        .with_context(|| format!("invalid numeric DNS record type {raw:?}"))?,
                )
            } else if let Ok(number) = upper.parse::<u16>() {
                RecordType::from(number)
            } else {
                RecordType::from_str(&upper)
                    .with_context(|| format!("invalid DNS record type {raw:?}"))?
            };
            if record_type.is_zero() || record_type == RecordType::OPT {
                bail!("record type {raw:?} cannot be used as a standalone question");
            }
            if seen.insert(record_type) {
                types.push(record_type);
            }
        }
    }
    if types.is_empty() {
        bail!("at least one DNS record type is required");
    }
    Ok(types)
}

pub fn record_type_label(record_type: RecordType) -> String {
    match record_type {
        RecordType::Unknown(number) => format!("TYPE{number}"),
        known => known.to_string(),
    }
}

pub fn all_record_types() -> Vec<RecordType> {
    use RecordType::*;
    vec![
        A, AAAA, ANAME, ANY, AXFR, CAA, CDS, CDNSKEY, CERT, CNAME, CSYNC, DNSKEY, DS, HINFO, HTTPS,
        IXFR, KEY, MX, NAPTR, NS, NSEC, NSEC3, NSEC3PARAM, NULL, OPENPGPKEY, PTR, RRSIG, SIG,
        SMIMEA, SOA, SRV, SSHFP, SVCB, TLSA, TSIG, TXT,
    ]
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Thresholds {
    pub max_p99_us: Option<u64>,
    pub max_error_percent: Option<f64>,
    pub min_qps: Option<f64>,
}
impl Thresholds {
    fn validate(&self) -> Result<()> {
        if self
            .max_error_percent
            .is_some_and(|n| !(0.0..=100.0).contains(&n))
        {
            bail!("max-error-percent must be between 0 and 100");
        }
        if self.min_qps.is_some_and(|n| !n.is_finite() || n < 0.0) {
            bail!("min-qps must be finite and nonnegative");
        }
        Ok(())
    }
}

fn parse_mix(groups: &[String]) -> Result<(Vec<RecordType>, Vec<u16>)> {
    if !groups.iter().any(|s| s.contains(':')) {
        return Ok((parse_record_types(groups)?, vec![]));
    }
    let mut types = Vec::new();
    let mut weights = Vec::new();
    let mut seen = HashSet::new();
    for item in groups.iter().flat_map(|s| s.split(',')) {
        let (kind, weight) = item.split_once(':').unwrap_or((item, "1"));
        let parsed = parse_record_types(&[kind.to_owned()])?;
        if parsed.len() != 1 || !seen.insert(parsed[0]) {
            bail!("weighted types must be unique and cannot include ALL");
        }
        types.push(parsed[0]);
        weights.push(
            weight
                .trim()
                .parse::<u16>()
                .with_context(|| format!("invalid weight in {item:?}"))?,
        );
    }
    Ok((types, weights))
}

impl RunConfig {
    // Spread each type's slots evenly through the cycle. Stable ties preserve input order.
    pub fn type_cycle(&self) -> Vec<RecordType> {
        if self.weights.is_empty() {
            return self.record_types.clone();
        }
        let mut slots = Vec::new();
        for (&kind, &weight) in self.record_types.iter().zip(&self.weights) {
            for i in 0..u64::from(weight) {
                slots.push((((2 * i + 1) << 32) / u64::from(weight), kind));
            }
        }
        slots.sort_by_key(|slot| slot.0);
        slots.into_iter().map(|slot| slot.1).collect()
    }
}

impl Thresholds {
    pub fn check(&self, result: &crate::stats::TargetResult) -> Vec<String> {
        let mut failures = Vec::new();
        let name = &result.target.label;
        if result.attempts == 0 {
            failures.push(format!("{name}: no attempts"));
        }
        if let Some(limit) = self.max_p99_us
            && result.latency.p99_us.is_none_or(|n| n > limit)
        {
            failures.push(format!("{name}: p99 missing or above {limit} us"));
        }
        let percent =
            100.0 * (result.errors + result.timeouts) as f64 / result.attempts.max(1) as f64;
        if let Some(limit) = self.max_error_percent
            && percent > limit
        {
            failures.push(format!("{name}: {percent:.4}% errors exceeds {limit}%"));
        }
        if let Some(limit) = self.min_qps
            && result.qps < limit
        {
            failures.push(format!("{name}: {:.2} QPS below {limit}", result.qps));
        }
        failures
    }
}
