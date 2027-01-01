use std::{
    net::SocketAddr,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use dnsblast::{
    config::{RunConfig, RunLimit, Target, Transport},
    engine,
};
use hickory_proto::{
    op::{Message, OpCode},
    rr::{Name, RecordType},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
};

fn config(targets: Vec<Target>, transport: Transport, requests: u64) -> RunConfig {
    RunConfig {
        targets,
        names: vec![Name::from_str("example.test.").unwrap()],
        record_types: vec![RecordType::A, RecordType::AAAA],
        transport,
        worker_transports: vec![],
        secure: Default::default(),
        limit: RunLimit::Requests(requests),
        concurrency: 4,
        rate: None,
        timeout: Duration::from_millis(200),
        warmup: 2,
        dnssec: true,
        interface: None,
        weights: vec![],
        edns: true,
        recursion_desired: true,
        thresholds: Default::default(),
        experimental_tcp_nodelay: false,
        edns_payload: 1232,
        workers: 2,
        seed: 7,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac1_ac5_ac10_udp_targets_run_concurrently_with_exact_counts_and_warmup_excluded() {
    let (first_address, first_seen, first_server) = udp_server().await;
    let (second_address, second_seen, second_server) = udp_server().await;
    let result = engine::run(config(
        vec![
            Target {
                label: "bind".into(),
                address: first_address,
            },
            Target {
                label: "nsd".into(),
                address: second_address,
            },
        ],
        Transport::Udp,
        40,
    ))
    .await
    .unwrap();

    first_server.abort();
    second_server.abort();
    assert_eq!(result.results.len(), 2);
    assert_eq!(result.ranking.len(), 2);
    for target in &result.results {
        assert_eq!(target.attempts, 40);
        assert_eq!(target.responses, 40);
        assert_eq!(target.successes, 40);
        assert_eq!(target.errors, 0);
        assert_eq!(target.timeouts, 0);
    }
    assert_eq!(first_seen.load(Ordering::Relaxed), 42);
    assert_eq!(second_seen.load(Ordering::Relaxed), 42);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac4_tcp_transport_reuses_connections_and_completes() {
    let (address, seen, server) = tcp_server().await;
    let result = engine::run(config(
        vec![Target {
            label: "tcp".into(),
            address,
        }],
        Transport::Tcp,
        20,
    ))
    .await
    .unwrap();

    server.abort();
    assert_eq!(result.results[0].attempts, 20);
    assert_eq!(result.results[0].responses, 20);
    assert_eq!(seen.load(Ordering::Relaxed), 22);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ac4_unresponsive_target_is_bounded_by_timeout() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let unused = socket.local_addr().unwrap();
    drop(socket);
    let mut test_config = config(
        vec![Target {
            label: "down".into(),
            address: unused,
        }],
        Transport::Udp,
        4,
    );
    test_config.warmup = 0;
    test_config.timeout = Duration::from_millis(30);
    let started = Instant::now();
    let result = engine::run(test_config).await.unwrap();

    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(result.results[0].attempts, 4);
    assert_eq!(result.results[0].timeouts + result.results[0].errors, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ac5_ac6_duration_and_rate_are_enforced_per_target() {
    let (address, seen, server) = udp_server().await;
    let mut test_config = config(
        vec![Target {
            label: "paced".into(),
            address,
        }],
        Transport::Udp,
        1,
    );
    test_config.limit = RunLimit::Duration(Duration::from_millis(160));
    test_config.rate = Some(100);
    test_config.warmup = 0;
    let started = Instant::now();
    let result = engine::run(test_config).await.unwrap();
    let elapsed = started.elapsed();

    server.abort();
    assert!(elapsed >= Duration::from_millis(120));
    assert!(elapsed < Duration::from_secs(1));
    assert!((10..=25).contains(&result.results[0].attempts));
    assert_eq!(seen.load(Ordering::Relaxed), result.results[0].attempts);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac12_one_unresponsive_target_does_not_hide_healthy_results() {
    let (healthy_address, _, healthy_server) = udp_server().await;
    let unused_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let unused_address = unused_socket.local_addr().unwrap();
    drop(unused_socket);
    let mut test_config = config(
        vec![
            Target {
                label: "healthy".into(),
                address: healthy_address,
            },
            Target {
                label: "down".into(),
                address: unused_address,
            },
        ],
        Transport::Udp,
        8,
    );
    test_config.warmup = 0;
    test_config.timeout = Duration::from_millis(30);
    let result = engine::run(test_config).await.unwrap();

    healthy_server.abort();
    let healthy = result
        .results
        .iter()
        .find(|result| result.target.label == "healthy")
        .unwrap();
    let down = result
        .results
        .iter()
        .find(|result| result.target.label == "down")
        .unwrap();
    assert_eq!(healthy.responses, 8);
    assert_eq!(down.timeouts + down.errors, 8);
}

async fn udp_server() -> (SocketAddr, Arc<AtomicU64>, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let seen = Arc::new(AtomicU64::new(0));
    let task_seen = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        let mut buffer = vec![0_u8; 65_535];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            task_seen.fetch_add(1, Ordering::Relaxed);
            let response = response_for(&buffer[..length]);
            if socket.send_to(&response, peer).await.is_err() {
                break;
            }
        }
    });
    (address, seen, task)
}

async fn tcp_server() -> (SocketAddr, Arc<AtomicU64>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(AtomicU64::new(0));
    let task_seen = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let connection_seen = Arc::clone(&task_seen);
            tokio::spawn(handle_tcp(stream, connection_seen));
        }
    });
    (address, seen, task)
}

async fn handle_tcp(mut stream: TcpStream, seen: Arc<AtomicU64>) {
    while let Ok(length) = stream.read_u16().await {
        let mut query = vec![0_u8; length as usize];
        if stream.read_exact(&mut query).await.is_err() {
            break;
        }
        seen.fetch_add(1, Ordering::Relaxed);
        let response = response_for(&query);
        if stream
            .write_all(&(response.len() as u16).to_be_bytes())
            .await
            .is_err()
            || stream.write_all(&response).await.is_err()
        {
            break;
        }
    }
}

fn response_for(wire: &[u8]) -> Vec<u8> {
    let request = Message::from_vec(wire).unwrap();
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.add_queries(request.queries);
    if let Some(edns) = request.edns {
        response.set_edns(edns);
    }
    response.to_vec().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warmup_respects_rate_and_stays_out_of_results() {
    let (address, seen, server) = udp_server().await;
    let mut cfg = config(
        vec![Target {
            label: "lab".into(),
            address,
        }],
        Transport::Udp,
        1,
    );
    cfg.warmup = 3;
    cfg.rate = Some(20);
    let started = Instant::now();
    let result = engine::run(cfg).await.unwrap();
    server.abort();
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert_eq!(seen.load(Ordering::Relaxed), 4);
    assert_eq!(result.results[0].attempts, 1);
}

// The CLI runs in a subprocess while this test serves both protocols on loopback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn matrix_cli_preserves_results_and_signals_failed_thresholds() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let tcp_seen = Arc::new(AtomicU64::new(0));
    let seen = tcp_seen.clone();
    let tcp_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(handle_tcp(stream, seen.clone()));
        }
    });
    let udp_task = tokio::spawn(async move {
        let mut buf = [0; 2048];
        let mut observed = std::collections::BTreeMap::new();
        for _ in 0..50 {
            let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
            let q = Message::from_vec(&buf[..len]).unwrap();
            let flags = (
                q.metadata.recursion_desired,
                q.edns.as_ref().map(|e| e.flags().dnssec_ok),
            );
            *observed.entry(flags).or_insert(0) += 1;
            udp.send_to(&response_for(&buf[..len]), peer).await.unwrap();
        }
        observed
    });
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_dnsblast"));
    cmd.current_dir(dir.path()).args([
        "--config",
        concat!(env!("CARGO_MANIFEST_DIR"), "/examples/matrix.yaml"),
        "--server",
        &format!("fixture={addr}"),
        "--requests",
        "10",
        "--warmup",
        "0",
        "--min-qps",
        "1000000000",
        "--output-file",
        "results.json",
    ]);
    #[cfg(target_os = "linux")]
    cmd.args(["--interface", "lo"]);
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("results.json")).unwrap()).unwrap();
    let cases = report["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for case in cases {
        let run = &case["run"];
        assert_eq!(run["results"][0]["responses"], 10);
        assert!(run["failures"][0].as_str().unwrap().contains("QPS"));
        #[cfg(target_os = "linux")]
        {
            assert!(run["telemetry"]["network"]["rx_bytes"].as_u64().unwrap() > 0);
            assert!(run["telemetry"]["process_cpu_percent"].is_number());
        }
    }
    let mix = &cases[0]["run"]["results"][0]["by_record_type"];
    assert_eq!(mix["A"]["responses"], 7);
    assert_eq!(mix["AAAA"]["responses"], 2);
    assert_eq!(mix["MX"]["responses"], 1);
    let flags = tokio::time::timeout(Duration::from_secs(2), udp_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(flags[&(true, Some(false))], 10);
    assert_eq!(flags[&(false, Some(false))], 10);
    assert_eq!(flags[&(true, None)], 10);
    assert_eq!(flags[&(true, Some(true))], 20);
    assert_eq!(tcp_seen.load(Ordering::Relaxed), 20);
    tcp_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dedicated_and_dual_workers_share_limits_and_keep_tcp_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let tcp_seen = Arc::new(AtomicU64::new(0));
    let udp_seen = Arc::new(AtomicU64::new(0));
    let connections = Arc::new(AtomicU64::new(0));
    let count = connections.clone();
    let seen = tcp_seen.clone();
    let tcp_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(handle_tcp(stream, seen.clone()));
        }
    });
    let seen = udp_seen.clone();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
            seen.fetch_add(1, Ordering::Relaxed);
            udp.send_to(&response_for(&buf[..len]), peer).await.unwrap();
        }
    });
    let start = Instant::now();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_dnsblast"))
        .args([
            "--config",
            "examples/mixed.yaml",
            "--server",
            &format!("fixture={addr}"),
            "--experimental-tcp-nodelay",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(start.elapsed() >= Duration::from_millis(290));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let result = &doc["results"][0];
    assert_eq!(result["attempts"], 60);
    assert_eq!(result["by_transport"]["udp"]["responses"], 30);
    assert_eq!(result["by_transport"]["tcp"]["responses"], 30);
    assert_eq!(udp_seen.load(Ordering::Relaxed), 33);
    assert_eq!(tcp_seen.load(Ordering::Relaxed), 33);
    // Three TCP connections in warmup and four in the measured phase.
    assert_eq!(connections.load(Ordering::Relaxed), 7);

    let mut cfg = config(
        vec![Target {
            label: "dual".into(),
            address: addr,
        }],
        Transport::Both,
        9,
    );
    cfg.warmup = 0;
    cfg.concurrency = 1;
    let run = engine::run(cfg).await.unwrap();
    assert_eq!(run.results[0].by_transport["udp"].responses, 5);
    assert_eq!(run.results[0].by_transport["tcp"].responses, 4);
    assert_eq!(connections.load(Ordering::Relaxed), 8);
    tcp_task.abort();
    udp_task.abort();
}
