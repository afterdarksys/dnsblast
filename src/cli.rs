use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser, ValueEnum, parser::ValueSource};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum TransportInput {
    Single(Transport),
    List(Vec<Transport>),
}
impl From<TransportInput> for Vec<Transport> {
    fn from(value: TransportInput) -> Self {
        match value {
            TransportInput::Single(t) => vec![t],
            TransportInput::List(ts) => ts,
        }
    }
}

use crate::config::Transport;

#[derive(Debug, Clone, Copy, ValueEnum, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Stdout,
    Json,
    Log,
}

#[derive(Debug, Clone, Parser, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[command(
    name = "dnsblast",
    version,
    about = "Concurrent comparative DNS/DNSSEC performance testing",
    long_about = "Pummel one or more authorized DNS servers with the same query plan and compare throughput, latency, errors, response codes, and DNSSEC behavior."
)]
pub struct Cli {
    #[arg(skip)]
    pub tls: crate::secure::Tls,
    #[arg(skip)]
    pub doh: crate::secure::Doh,
    /// Certificate identity and HTTP authority, independent of the target IP
    #[arg(long)]
    #[serde(skip)]
    pub tls_server_name: Option<String>,
    /// Trust only the PEM CA certificates in this file
    #[arg(long)]
    #[serde(skip)]
    pub tls_ca_file: Option<PathBuf>,
    /// HTTPS endpoint path (default /dns-query)
    #[arg(long)]
    #[serde(skip)]
    pub doh_path: Option<String>,
    /// HTTP method for both DoH variants (default POST)
    #[arg(long, value_enum, ignore_case = true)]
    #[serde(skip)]
    pub doh_method: Option<crate::secure::Method>,
    /// Override the DNS over TLS port
    #[arg(long)]
    pub dot_port: Option<u16>,
    /// Override the DNS over HTTP/2 port
    #[arg(long)]
    pub doh_port: Option<u16>,
    /// Override the DNS over QUIC port
    #[arg(long)]
    pub doq_port: Option<u16>,
    /// Override the DNS over HTTP/3 port
    #[arg(long)]
    pub doh3_port: Option<u16>,

    /// Observe Linux interface byte/drop counters without changing routing
    #[arg(long)]
    pub interface: Option<String>,
    /// Select a named matrix case from the YAML profile
    #[arg(long)]
    #[serde(skip)]
    pub case: Option<String>,
    #[arg(skip)]
    pub matrix: Option<Vec<Case>>,

    /// Include an EDNS OPT record (required for DNSSEC)
    #[arg(long, action=clap::ArgAction::Set, default_value="true")]
    pub edns: bool,
    /// Set the recursion desired bit (disable for authoritative tests)
    #[arg(long, action=clap::ArgAction::Set, default_value="true")]
    pub recursion_desired: bool,
    /// Maximum acceptable p99 latency in microseconds
    #[arg(long)]
    pub max_p99_us: Option<u64>,
    /// Maximum percentage of attempts ending in timeout or transport/protocol error
    #[arg(long)]
    pub max_error_percent: Option<f64>,
    /// Minimum parsed responses per second per target
    #[arg(long)]
    pub min_qps: Option<f64>,

    /// YAML workload profile. Explicit CLI options override the profile.
    #[arg(long, value_name = "PATH")]
    #[serde(skip)]
    pub config: Option<PathBuf>,

    /// Validate and print the effective workload as JSON without sending queries
    #[arg(long)]
    #[serde(skip)]
    pub dry_run: bool,

    /// Experiment with disabling Nagle on persistent TCP connections
    #[arg(long, action=clap::ArgAction::Set, num_args=0..=1, require_equals=true, default_missing_value="true", default_value="false")]
    pub experimental_tcp_nodelay: bool,

    /// Target server; repeat for comparisons (example: bind=192.0.2.53:53)
    #[arg(short = 's', long = "server", value_name = "LABEL=IP[:PORT]")]
    pub servers: Vec<String>,

    /// DNS name to query; repeat for a mixed workload
    #[arg(short = 'n', long = "name", value_name = "DOMAIN")]
    pub names: Vec<String>,

    /// Newline-delimited names; blank lines and # comments are ignored
    #[arg(long, value_name = "PATH")]
    pub names_file: Option<PathBuf>,

    /// Query types with optional integer weights (A:7,AAAA:3), or ALL
    #[arg(short = 't', long = "type", default_value = "A", value_name = "TYPE")]
    pub record_types: Vec<String>,

    /// One mode for all threads, or one per thread (udp,tcp,both)
    #[arg(long, value_enum, value_delimiter = ',', default_value = "udp")]
    #[serde(deserialize_with = "deserialize_transports")]
    pub transport: Vec<Transport>,

    /// Measured requests per target (default: 1000)
    #[arg(short = 'r', long, value_name = "COUNT")]
    pub requests: Option<u64>,

    /// Measured duration per target, such as 30s or 5m
    #[arg(short = 'd', long, value_name = "DURATION")]
    pub duration: Option<String>,

    /// In-flight queries per target
    #[arg(short = 'c', long, default_value_t = 32)]
    pub concurrency: usize,

    /// Maximum queries per second per target
    #[arg(long, value_name = "QPS")]
    pub rate: Option<u64>,

    /// Timeout for each network operation
    #[arg(long, default_value = "2s", value_name = "DURATION")]
    pub timeout: String,

    /// Unmeasured warmup queries per target
    #[arg(long, default_value_t = 0)]
    pub warmup: u64,

    /// Set EDNS DNSSEC OK and report DNSSEC observations
    #[arg(long, action=clap::ArgAction::Set, num_args=0..=1, require_equals=true, default_missing_value="true", default_value="false")]
    pub dnssec: bool,

    /// Advertised EDNS UDP payload size
    #[arg(long, default_value_t = 1232)]
    pub edns_payload: u16,

    /// Tokio runtime worker threads
    #[arg(long)]
    pub workers: Option<usize>,

    /// Deterministic query-plan offset
    #[arg(long, default_value_t = 0)]
    pub seed: u64,

    /// Result format
    #[arg(short = 'o', long = "output", value_enum, default_value_t = OutputFormat::Stdout)]
    pub output: OutputFormat,

    /// Write JSON/log output atomically to this path
    #[arg(long, value_name = "PATH")]
    pub output_file: Option<PathBuf>,
}

fn deserialize_transports<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<Transport>, D::Error> {
    TransportInput::deserialize(d).map(Into::into)
}

pub fn default_workers() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
}

// Keep one set of defaults for both input formats.
impl Default for Cli {
    fn default() -> Self {
        Self::parse_from(["dnsblast"])
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    record_types: Option<Vec<String>>,
    transport: Option<TransportInput>,
    dnssec: Option<bool>,
    edns: Option<bool>,
    recursion_desired: Option<bool>,
    edns_payload: Option<u16>,
    experimental_tcp_nodelay: Option<bool>,
    rate: Option<u64>,
    concurrency: Option<usize>,
    workers: Option<usize>,
}

impl Cli {
    pub fn load() -> Result<Self> {
        let matches = Self::command().get_matches();
        let mut cli = Self::from_arg_matches(&matches)?;
        let Some(path) = &cli.config else {
            return Ok(cli);
        };
        let data = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read profile {}", path.display()))?;
        let profile: Cli = serde_yaml_ng::from_str(&data)
            .with_context(|| format!("invalid profile {}", path.display()))?;
        let explicit = |id| matches.value_source(id) == Some(ValueSource::CommandLine);
        macro_rules! inherit {
            ($($field:ident),*) => {
                $(if !explicit(stringify!($field)) { cli.$field = profile.$field; })*
            };
        }
        cli.tls = profile.tls;
        cli.doh = profile.doh;
        inherit!(
            dot_port,
            doh_port,
            doq_port,
            doh3_port,
            interface,
            edns,
            recursion_desired,
            max_p99_us,
            max_error_percent,
            min_qps,
            servers,
            names,
            names_file,
            record_types,
            transport,
            concurrency,
            rate,
            timeout,
            warmup,
            dnssec,
            edns_payload,
            workers,
            seed,
            output,
            output_file,
            experimental_tcp_nodelay
        );
        if !explicit("requests") && !explicit("duration") {
            cli.requests = profile.requests;
            cli.duration = profile.duration;
        }
        cli.matrix = profile.matrix;
        if let Some(cases) = &mut cli.matrix {
            // An explicit flag wins over every case as well as the profile.
            for case in cases {
                macro_rules! clear_overrides {
                    ($($field:ident),*) => {
                        $(if explicit(stringify!($field)) { case.$field = None; })*
                    };
                }
                clear_overrides!(
                    record_types,
                    transport,
                    dnssec,
                    edns,
                    recursion_desired,
                    edns_payload,
                    experimental_tcp_nodelay,
                    rate,
                    concurrency,
                    workers
                );
            }
        }
        Ok(cli)
    }

    pub fn plans(&self) -> Result<Vec<(String, crate::config::RunConfig)>> {
        use crate::config::RunConfig;
        let Some(cases) = &self.matrix else {
            anyhow::ensure!(self.case.is_none(), "--case requires a matrix");
            return Ok(vec![("default".into(), RunConfig::from_cli(self)?)]);
        };
        anyhow::ensure!(!cases.is_empty(), "matrix must contain at least one case");
        let mut names = std::collections::HashSet::new();
        let mut plans = Vec::new();
        let mut base = self.clone();
        base.matrix = None;
        for case in cases {
            anyhow::ensure!(
                !case.name.trim().is_empty() && names.insert(&case.name),
                "empty or duplicate matrix case {:?}",
                case.name
            );
            if self.case.as_ref().is_some_and(|name| name != &case.name) {
                continue;
            }
            let mut cli = base.clone();
            macro_rules! apply {
                ($($field:ident),*) => {
                    $(if let Some(value) = &case.$field { cli.$field = value.clone(); })*
                };
            }
            apply!(
                record_types,
                dnssec,
                edns,
                recursion_desired,
                edns_payload,
                experimental_tcp_nodelay,
                concurrency
            );
            if let Some(modes) = &case.transport {
                cli.transport = modes.clone().into();
            }
            cli.workers = case.workers.or(cli.workers);
            cli.rate = case.rate.or(cli.rate);
            plans.push((
                case.name.clone(),
                RunConfig::from_cli(&cli).with_context(|| format!("case {:?}", case.name))?,
            ));
        }
        anyhow::ensure!(!plans.is_empty(), "unknown matrix case {:?}", self.case);
        Ok(plans)
    }
}
