# DNSBlast

DNSBlast is a modern Rust toolkit for high-concurrency DNS performance testing.
It runs the same deterministic workload against multiple DNS servers at once,
making comparisons between your server, BIND, NSD, or other implementations
straightforward.

It supports:

- simultaneous named targets with independent concurrency and rate limits;
- UDP, TCP, DoT, DoH over HTTP/2, DoQ and DoH over HTTP/3 workers;
- fixed-request and fixed-duration runs;
- individual, repeated, comma-delimited, or `ALL` record types;
- EDNS DNSSEC OK queries and AD, RRSIG, and DNSSEC-record observations;
- streaming counters and worker-bounded sharded HDR latency histograms;
- stdout tables, versioned JSON, and atomic human-readable log files;
- warmup traffic, deterministic query plans, Ctrl-C partial results, and
  per-record-type breakdowns.

Only load-test systems you own or are explicitly authorized to test.

## Build

DNSBlast requires Rust 1.88 or newer.

```bash
cargo build --release
./target/release/dnsblast --help
```

For the least client-side overhead, benchmark with the release binary.

## Automate a workload

Start with [examples/lab.yaml](examples/lab.yaml). It points at a loopback
test fixture. Set the target and names to match your authorized test zone.
Preview the resolved workload without opening sockets or writing results.

```bash
dnsblast --config examples/lab.yaml --dry-run
dnsblast --config examples/lab.yaml --output-file baseline.json
dnsblast --config examples/lab.yaml --dnssec --output-file signed.json
dnsblast --config examples/lab.yaml --type DNSKEY,DS --dnssec --output-file keys.json
dnsblast --config examples/lab.yaml --transport tcp --experimental-tcp-nodelay --output-file tcp.json
```

YAML keys use snake_case. Use lists for `servers`, `names`, and `record_types`.
Core settings include `names_file`, `transport`, `requests`, `duration`, `concurrency`,
`rate`, `timeout`, `warmup`, `dnssec`, `edns_payload`, `workers`, `seed`, `output`,
`output_file`, and `experimental_tcp_nodelay`. Paths are relative to the
working directory. Unknown keys fail. Explicit CLI options replace the
corresponding YAML value, including entire lists. Names from `names_file`
are still added to `names`. Either CLI run limit replaces both profile limits.
Use `--dnssec=false` or `--experimental-tcp-nodelay=false` to disable an option.

TCP_NODELAY is an opt-in TCP experiment. Compare against an otherwise
identical TCP run with the option disabled. JSON records the effective
setting. Dry runs print only the workload and skip output path checks.

## Mix UDP and TCP across threads

Use [examples/mixed.yaml](examples/mixed.yaml) for three dedicated worker
threads. The following previews send no traffic.

```bash
dnsblast --config examples/mixed.yaml --dry-run
dnsblast --config examples/mixed.yaml --transport both --workers 4 --dry-run
dnsblast --config examples/mixed.yaml --transport udp,udp,tcp,both --dry-run
```

| CLI | YAML | Scheduling |
| --- | --- | --- |
| `--transport udp` | `transport: udp` | UDP only (default) |
| `--transport tcp` | `transport: tcp` | Persistent TCP only |
| `--transport both` | `transport: both` | Each in-flight query slot alternates UDP and TCP on a shared Tokio pool |
| `--transport udp,tcp,both` | `transport: [udp, tcp, both]` | Separate UDP, TCP and alternating worker threads |

A single mode uses `--workers` threads or the available parallelism by
default. A list of two or more modes sets the thread count. If you also
set `workers`, it must match the list length. Use at least one concurrency
slot per dedicated thread. Matrix entries accept the same YAML forms.

Each target uses the same IP and port for both protocols. Concurrency
slots are assigned to dedicated threads in round-robin order. Each slot
has at most one pending query. Dual slots alternate protocols, retaining
their UDP sockets and TCP connections independently. Successive dual
slots start on opposite protocols. TCP_NODELAY affects TCP, DoT and HTTP/2.

Rate, warmup, request count and concurrency are shared across protocols per
target. Each query uses one protocol. With six slots and the three-thread
example above, two slots are UDP, two TCP and two alternating. Over 60
measured requests that yields 30 UDP and 30 TCP. Fixed mixed runs assign
request indices to slots in round-robin order, so small runs may skip slots
and record types may correlate with the protocol. In timed runs, faster
slots can complete more queries. Thread counts do not guarantee QPS ratios.

JSON reports show `config.worker_transports` for explicit thread lists
(empty for a shared pool), plus `results[].by_transport` with attempts,
responses, successes, errors, timeouts, QPS, response Mbps and latency.
Protocol rates use the same elapsed interval as the target total.
Thresholds apply to the combined target results.

## Encrypted DNS

[examples/encrypted.yaml](examples/encrypted.yaml) uses one dedicated thread
per encrypted protocol. You can also select a single mode, mix encrypted
and plain worker threads, or set the transport separately in each matrix
case. These commands only preview the resolved configuration.

```bash
dnsblast --config examples/encrypted.yaml --dry-run
dnsblast --config examples/encrypted.yaml --transport doh3 --doh-method get --dry-run
dnsblast --config examples/encrypted.yaml --transport udp,tcp,dot,doh,doq,doh3 --concurrency 6 --dry-run
```

| Mode | Protocol | Default port | Port flag |
| --- | --- | --- | --- |
| `dot` | [DNS over TLS](https://www.rfc-editor.org/rfc/rfc7858.html) | TCP 853 | `--dot-port` |
| `doh` | [DNS over HTTPS](https://www.rfc-editor.org/rfc/rfc8484.html) using HTTP/2 | TCP 443 | `--doh-port` |
| `doq` | [DNS over QUIC](https://www.rfc-editor.org/rfc/rfc9250.html) | UDP 853 | `--doq-port` |
| `doh3` | DNS over HTTPS using [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html) | UDP 443 | `--doh3-port` |

A protocol port override takes precedence over an explicit server port,
which takes precedence over the default. Omit the port in `--server` to
use the defaults. The YAML equivalents are `dot_port`, `doh_port`,
`doq_port` and `doh3_port`. In a mixed report, read
`config.secure.ports` for the mapping by target label and protocol.
The single address in the target summary uses the first protocol's port.
`both` continues to mean UDP and TCP only.

### Certificate and HTTP settings

The client connects directly to the configured IP. Set `--tls-server-name`
to supply the certificate name, TLS SNI and HTTP authority. Otherwise the
certificate must cover the target IP. The same override applies to every
target in the run. No hostname lookup, proxy, redirect, or plaintext fallback
is used. Verification is mandatory. The default trust store uses the
bundled WebPKI roots. `--tls-ca-file` replaces them with the PEM certificates
in the specified file. The rustls ring backend supports classical key exchange.

For a private lab, add the following to a profile and supply the lab CA file.

```yaml
tls:
  server_name: resolver.test
  ca_file: ./lab-ca.pem
  verify_certificate: true
doh:
  path: /dns-query
  method: POST
```

`--doh-path` takes an absolute path without a query or fragment.
`--doh-method` selects GET or POST for both HTTP versions. POST is the
default. GET places the encoded DNS message in the request URL, where it
may appear in server logs. DoH accepts successful responses with the
`application/dns-message` media type. DoQ uses the fixed `doq` ALPN and
requires a single length-prefixed response per stream. Multi-message
transfers are outside the encrypted benchmark's scope.

### Reading connection measurements

Each concurrency slot owns a persistent connection. HTTP/2, HTTP/3 and
DoQ open one stream per query, with one outstanding exchange per slot.
Increasing concurrency opens more connections. The timeout includes setup
and the entire exchange. A failed connection is discarded. The next query
can reconnect. An encrypted protocol with setup attempts and no parsed
responses fails the case, even if other protocols succeeded.

`results[].connections` breaks down the measured phase by encrypted mode.

- `setup_attempts` counts connection attempts. `connections` counts completed
  setups. `reused_queries` counts attempts on an existing connection.
- `setup_us` sums completed connection setup times, including handshake
  and protocol initialization. `handshake_us` sums completed TLS or QUIC
  handshake times. Both sums can exceed elapsed time across concurrent slots.
- `first_query_latency` includes setup and `reused_query_latency` covers later
  queries on established connections. Both use parsed responses and report
  microseconds. Missing samples yield null. Neither metric indicates DNS cache state.
- `resumed_handshakes` counts TLS resumptions observed for DoT and HTTP/2.
  It is null for QUIC transports or when no TLS handshake completed.
  Warmup uses separate connections and may populate the same target's
  session cache. `first_error` captures a transport diagnostic when available.

The existing process CPU metric includes all client work. Payload Mbps
excludes TLS, QUIC and HTTP framing. Use interface counters for link totals.

## Weighted mixes and automated comparisons

[examples/matrix.yaml](examples/matrix.yaml) compares seven cases, from
plain UDP to TCP with TCP_NODELAY. It expects a local fixture on port 5353.
Preview the entire matrix or filter it by name without sending traffic.

```bash
dnsblast --config examples/matrix.yaml --dry-run
dnsblast --config examples/matrix.yaml --case dnssec --type A:7,AAAA:2,MX:1 --dry-run
```

With an authorized fixture available, omit `--dry-run` and use
`--output-file comparison.json` to save the results. Cases run sequentially.
Targets within one case still run concurrently. All selected cases are
validated before the first query. Explicit flags override case values, then
profile values, then built-in defaults. Each matrix entry needs a unique
`name` and may override `record_types`, `transport`, `dnssec`, `edns`,
`recursion_desired`, `edns_payload`, `experimental_tcp_nodelay`, `rate`,
`concurrency`, and `workers`.

- `--type A:7,AAAA:2,MX:1` distributes seven A, two AAAA and one MX
  question over each ten-query cycle per name. A partial cycle can differ.
  Weights are positive integers with a combined maximum of 65,535. Omitted
  weights count as one. Weighted lists reject duplicates and ALL.
  In JSON, `weights` aligns with `record_types`. An empty array means equal weights.
- `--recursion-desired=false` clears RD. This changes the request and does
  not guarantee an authoritative answer.
- `--edns=false` omits OPT. DNSSEC requires EDNS. Both EDNS and RD default to true.
- `--max-p99-us`, `--max-error-percent`, and `--min-qps` set optional limits
  per target. Use `max_p99_us`, `max_error_percent`, and `min_qps` at the
  top of YAML. Equality passes. Missing latency fails a configured p99 check.
  Error percentage counts timeouts plus transport and protocol errors divided
  by attempts. Inspect DNS response codes separately for SERVFAIL or REFUSED.
- `telemetry.process_cpu_percent` measures process CPU on Linux and macOS.
  One fully occupied core equals 100%. On Linux, `--interface lo` or YAML
  `interface: lo` also reports interface-wide RX/TX bytes and drops from
  /proc/net/dev. It observes all traffic on that interface and does not
  select a route. Counters span the case including setup, warmup and merge.
  Dry runs skip OS counter checks.

A single run retains the original JSON layout and adds `telemetry` and
`failures`. Matrix JSON wraps runs in `cases`, each with `name` and `run`,
even when selecting one case. Check `cases[].run.failures` in CI.
Exit 0 means all checks passed. Exit 1 indicates a threshold or completeness
failure after reporting all cases. Exit 2 indicates an execution or input
error. Ctrl-C stops the matrix and returns 130 after partial reporting.

## Compare saved runs and export metrics

Use Python 3.9+ with the standard library. These commands only read JSON.

```bash
python3 scripts/results.py current.json --baseline previous.json
python3 scripts/results.py current.json --prometheus > dnsblast.prom
```

The comparison matches case names and target labels. It rejects missing
targets or interrupted runs and lists changed configuration keys alongside
the before and after values. Percentage changes use the earlier result
as the denominator. A missing or zero baseline yields null. Review changed
settings before treating a difference as a regression.

Prometheus output is a snapshot of gauges with case and target labels.
Latency is in seconds. The case failure gauge applies to the entire case.
For a textfile collector, write to a temporary file and rename after success.

## Isolated integration tests

With Docker and a populated Cargo cache, run `scripts/test-container.sh`.
Use `cargo fetch --locked` first if dependencies are missing. The script
vendors locked sources offline and mounts only a temporary copy read-only.
Docker may fetch the Rust image. The test container runs with
`--network none` and opens only its own loopback fixtures. No host ports
are published. The fixtures generate a temporary CA and server certificate, verify all six
protocols, exercise certificate rejection, and check wire flags and reports.
They do not simulate a signed zone or measure physical link capacity.

## Compare 1 Gb/s and 10 Gb/s links

1. Establish a baseline with one target, one query type and a fixed rate.
   Repeat with the same names and DO enabled, then test the production mix.
   Check response codes, truncation and RRSIG counts to verify the workload.
   EDNS is present in both modes. DNSSEC toggles DO.
2. Compare `response_mbps` per target and per type in JSON. It uses parsed
   DNS response bytes over the full measured interval, excluding framing,
   headers and retries. For example, 100,000 responses/s averaging 500 bytes
   yield 400 Mbps of DNS payload. That accounts for 40% of a nominal 1 Gb/s
   link or 4% of 10 Gb/s. Check NIC counters for actual link usage.
3. Vary one setting at a time. Estimate required concurrency from target
   QPS times mean response time in seconds. Each UDP worker retains a
   65,535-byte receive buffer after first use, about 64 MiB per 1,024
   concurrent queries per target. Check generator CPU and socket drops
   before attributing a plateau to the server. Compare worker counts
   at fixed concurrency.
4. Keep the highest repeatable rate that meets your latency and error
   budget for each workload. The rate is paced on average per target,
   including warmup in its own phase. Scheduling can produce short bursts.
   Measured time includes socket setup and draining outstanding queries.
   Warmup uses separate connections. Histogram setup and merging are excluded.

## Compare several DNS servers

```bash
./target/release/dnsblast \
  --server mine=10.10.0.10 \
  --server bind=10.10.0.11:53 \
  --server nsd=10.10.0.12 \
  --name example.net \
  --name www.example.net \
  --type A,AAAA,MX,NS,SOA,DNSKEY \
  --dnssec \
  --duration 60s \
  --warmup 10000 \
  --concurrency 512 \
  --workers 8
```

Each server receives its own 512-query concurrency pool. Targets finish the
warmup phase before a shared start barrier releases measured traffic, so one
target does not get a head start.

Example summary:

```text
DNSBlast comparison — 3 target(s), UDP, 2026-07-23T18:00:00+00:00
RANK TARGET                     QPS   ATTEMPTS      RESP        OK   TIMEOUT      ERROR    P50(us)    P99(us)
1    mine                 812345.12   48740707  48740707  48740707         0          0         91        420
2    nsd                  779120.30   46747218  46747218  46747218         0          0         98        451
3    bind                 741005.82   44460349  44460349  44460349         0          0        103        487
```

## Workloads

Use direct names, a file, or both:

```bash
./target/release/dnsblast \
  -s auth-a=192.0.2.10 -s auth-b=192.0.2.11 \
  --names-file zones.txt \
  --type ALL \
  --requests 1000000 \
  --concurrency 256 \
  --seed 20260723 \
  --output json \
  --output-file results.json
```

Names files contain one DNS name per line. Empty lines and lines starting with
`#` are ignored. Names and types are deduplicated while preserving their first
appearance. The seed rotates the cross-product of names and record types,
allowing exact workload reproduction.

`ALL` currently expands to:

```text
A AAAA ANAME ANY AXFR CAA CDS CDNSKEY CERT CNAME CSYNC DNSKEY DS HINFO
HTTPS IXFR KEY MX NAPTR NS NSEC NSEC3 NSEC3PARAM NULL OPENPGPKEY PTR
RRSIG SIG SMIMEA SOA SRV SSHFP SVCB TLSA TSIG TXT
```

Any 16-bit QTYPE not named in that preset can be requested with RFC 3597-style
`TYPE<number>` syntax (for example, `TYPE256` for URI) or as a bare number.

`AXFR` and `IXFR` metrics cover the first response message. DNSBlast reconnects
after those queries so additional transfer frames cannot be mistaken for the
next response. Full-zone transfer throughput is a distinct benchmark and is
not measured by this release.

## TCP and rate-controlled tests

```bash
./target/release/dnsblast \
  -s recursive=2001:db8::53 \
  -n example.org \
  -t A -t AAAA \
  --transport tcp \
  --duration 5m \
  --concurrency 128 \
  --rate 50000 \
  --timeout 1s
```

The rate is queries per second **per target**. TCP workers retain their
connections until an I/O/protocol failure or transfer query requires a clean
reconnect.

## Results

Human output is the default:

```bash
dnsblast ... --output stdout
```

JSON can go to stdout or an atomically replaced file:

```bash
dnsblast ... --output json
dnsblast ... --output json --output-file run-01.json
```

Human-readable log output requires a file:

```bash
dnsblast ... --output log --output-file run-01.log
```

JSON has `schema_version: 1` and includes the effective configuration, every
target aggregate, per-record-type summaries, and QPS ranking. Valid DNS replies
such as `NXDOMAIN` count as responses; only `NOERROR` counts as success.
Timeouts and transport/protocol errors have separate counters. Latency
percentiles describe parsed DNS responses, while QPS is parsed responses per
elapsed second.

## DNSSEC scope

With `--dnssec`, DNSBlast:

- emits EDNS with the DO bit and configured payload size;
- counts responses with the AD bit;
- counts responses containing RRSIG;
- counts DNSSEC record instances across response sections;
- can directly query DNSKEY, DS, RRSIG, NSEC, NSEC3, and related types.

It intentionally does not cryptographically validate the chain of trust in the
load-generation hot path. That would mix client cryptographic CPU cost into the
server benchmark. Use a validating resolver or a dedicated validation pass when
chain correctness—not server response behavior—is the measurement target.

## Benchmark discipline

For carrier-grade measurements:

1. Run the release build from dedicated generator hardware.
2. Keep targets on equivalent network paths and synchronize host clocks.
3. Raise file-descriptor and ephemeral-port limits for very high concurrency.
4. Warm caches deliberately, or flush all target caches before cold-cache runs.
5. Start below saturation with `--rate`, then increase in controlled steps.
6. Repeat runs, alternate target ordering/topology, and compare distributions,
   not a single peak QPS number.
7. Watch generator CPU, NIC drops, socket errors, and link utilization so the
   load generator does not become the bottleneck.

The complete implementation contract is in [docs/SPEC.md](docs/SPEC.md).

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
scripts/test-container.sh
cargo build --release
```

The engine integration tests open loopback UDP and TCP sockets.
