//! Local-only encrypted DNS fixtures. Run via scripts/test-container.sh.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, Bytes};
use hickory_proto::op::{Message, OpCode};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use std::{net::SocketAddr, process::Command, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};

const HOST: &str = "resolver.test";
const MIME: &str = "application/dns-message";

fn fixture_tls(dir: &std::path::Path) -> ServerConfig {
    let mut ca = CertificateParams::new(vec![]).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    std::fs::write(dir.join("ca.pem"), ca.self_signed(&key).unwrap().pem()).unwrap();
    let issuer = Issuer::new(ca, key);
    let leaf = CertificateParams::new(vec![HOST.into()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = leaf.signed_by(&key, &issuer).unwrap();
    ServerConfig::builder_with_provider(Arc::new(dnsblast::secure::provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap()
}

fn answer(query: &[u8], zero: bool) -> Vec<u8> {
    let q = Message::from_vec(query).unwrap();
    if zero {
        assert_eq!(q.metadata.id, 0);
    }
    assert!(q.edns.unwrap().flags().dnssec_ok);
    let mut r = Message::response(q.metadata.id, OpCode::Query);
    r.add_queries(q.queries);
    r.to_vec().unwrap()
}

fn http_answer(req: &http::Request<()>, data: Vec<u8>) -> (http::Response<()>, Bytes) {
    assert_eq!(req.uri().host(), Some(HOST));
    assert_eq!(req.headers()["accept"], MIME);
    let query = if req.method() == http::Method::GET {
        assert!(data.is_empty());
        URL_SAFE_NO_PAD
            .decode(req.uri().query().unwrap().strip_prefix("dns=").unwrap())
            .unwrap()
    } else {
        assert_eq!(req.method(), http::Method::POST);
        assert_eq!(req.headers()["content-type"], MIME);
        data
    };
    let (status, mime) = match req.uri().path() {
        "/custom" => (200, MIME),
        "/bad-type" => (200, "text/plain"),
        _ => (404, MIME),
    };
    let resp = http::Response::builder()
        .status(status)
        .header("content-type", mime)
        .body(())
        .unwrap();
    (resp, answer(&query, true).into())
}

async fn tls_fixture(mut config: ServerConfig, http: bool) -> SocketAddr {
    config.alpn_protocols = vec![if http {
        b"h2".to_vec()
    } else {
        b"dot".to_vec()
    }];
    let accept = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let accept = accept.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = accept.accept(socket).await else {
                    return;
                };
                assert_eq!(stream.get_ref().1.server_name(), Some(HOST));
                if http {
                    let mut server = h2::server::handshake(stream).await.unwrap();
                    while let Some(Ok((req, mut sender))) = server.accept().await {
                        tokio::spawn(async move {
                            let (parts, mut body) = req.into_parts();
                            let mut data = Vec::new();
                            while let Some(chunk) = body.data().await {
                                data.extend(chunk.unwrap());
                            }
                            let (response, answer) =
                                http_answer(&http::Request::from_parts(parts, ()), data);
                            sender
                                .send_response(response, false)
                                .unwrap()
                                .send_data(answer, true)
                                .unwrap();
                        });
                    }
                } else {
                    while let Ok(len) = stream.read_u16().await {
                        let mut buf = vec![0; len as usize];
                        stream.read_exact(&mut buf).await.unwrap();
                        let response = answer(&buf, false);
                        stream.write_u16(response.len() as u16).await.unwrap();
                        stream.write_all(&response).await.unwrap();
                        stream.flush().await.unwrap();
                    }
                }
            });
        }
    });
    addr
}

fn quic_fixture(mut config: ServerConfig, http: bool) -> SocketAddr {
    config.alpn_protocols = vec![if http {
        b"h3".to_vec()
    } else {
        b"doq".to_vec()
    }];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(config).unwrap();
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                if http {
                    let mut server = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                        .await
                        .unwrap();
                    while let Ok(Some(resolver)) = server.accept().await {
                        let (req, mut stream) = resolver.resolve_request().await.unwrap();
                        let mut data = Vec::new();
                        while let Some(mut buf) = stream.recv_data().await.unwrap() {
                            data.extend(buf.copy_to_bytes(buf.remaining()));
                        }
                        let (response, answer) = http_answer(&req, data);
                        stream.send_response(response).await.unwrap();
                        stream.send_data(answer).await.unwrap();
                        stream.finish().await.unwrap();
                    }
                } else {
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let data = recv.read_to_end(65537).await.unwrap();
                        assert_eq!(
                            u16::from_be_bytes([data[0], data[1]]) as usize,
                            data.len() - 2
                        );
                        let response = answer(&data[2..], true);
                        send.write_all(&(response.len() as u16).to_be_bytes())
                            .await
                            .unwrap();
                        send.write_all(&response).await.unwrap();
                        send.finish().unwrap();
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn encrypted_cli_reuses_verified_connections_and_rejects_bad_peers() {
    let dir = tempfile::tempdir().unwrap();
    let tls = fixture_tls(dir.path());
    let dot = tls_fixture(tls.clone(), false).await.port();
    let doh = tls_fixture(tls.clone(), true).await.port();
    let doq = quic_fixture(tls.clone(), false).port();
    let doh3 = quic_fixture(tls, true).port();
    let profile = format!(
        "servers: [fixture=127.0.0.1]\nnames: [example.test]\ntransport: [dot, doh, doq, doh3]\ndot_port: {dot}\ndoh_port: {doh}\ndoq_port: {doq}\ndoh3_port: {doh3}\ntls: {{server_name: resolver.test, ca_file: ca.pem}}\ndoh: {{path: /custom}}\nrequests: 12\nconcurrency: 4\ntimeout: 3s\ndnssec: true\noutput: json\n"
    );
    std::fs::write(dir.path().join("test.yaml"), &profile).unwrap();
    std::fs::write(
        dir.path().join("untrusted.yaml"),
        profile.replace(", ca_file: ca.pem", ""),
    )
    .unwrap();
    let run = |path: &str, args: &[&str], exit: i32| {
        let output = Command::new(env!("CARGO_BIN_EXE_dnsblast"))
            .current_dir(dir.path())
            .args(["--config", path])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{} {}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    for method in ["post", "get"] {
        let report = run("test.yaml", &["--doh-method", method], 0);
        let target = &report["results"][0];
        assert_eq!(target["responses"], 12, "{target}");
        for mode in ["dot", "doh", "doq", "doh3"] {
            assert_eq!(target["by_transport"][mode]["responses"], 3);
            assert_eq!(target["connections"][mode]["connections"], 1);
            assert_eq!(target["connections"][mode]["reused_queries"], 2);
            assert!(target["connections"][mode]["first_query_latency"]["p99_us"].is_number());
            assert!(target["connections"][mode]["reused_query_latency"]["p99_us"].is_number());
        }
    }
    // Explicit target port handles plain DNS. The other four use their overrides.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0; 1024];
        for _ in 0..2 {
            let (size, peer) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&answer(&buf[..size], false), peer)
                .await
                .unwrap();
        }
    });
    let tcp_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for _ in 0..2 {
            let mut buf = vec![0; stream.read_u16().await.unwrap() as usize];
            stream.read_exact(&mut buf).await.unwrap();
            let resp = answer(&buf, false);
            stream.write_u16(resp.len() as u16).await.unwrap();
            stream.write_all(&resp).await.unwrap();
        }
    });
    let all = run(
        "test.yaml",
        &[
            "--server",
            &format!("fixture={address}"),
            "--transport",
            "udp,tcp,dot,doh,doq,doh3",
            "--concurrency",
            "6",
        ],
        0,
    );
    let target = &all["results"][0];
    assert_eq!(target["responses"], 12, "{target}");
    for mode in ["udp", "tcp", "dot", "doh", "doq", "doh3"] {
        assert_eq!(target["by_transport"][mode]["responses"], 2);
    }
    udp_task.await.unwrap();
    tcp_task.await.unwrap();
    for (file, args) in [
        ("test.yaml", vec!["--tls-server-name", "wrong.test"]),
        ("untrusted.yaml", vec![]),
    ] {
        let doc = run(file, &args, 1);
        let target = &doc["results"][0];
        assert_eq!(target["errors"], 12, "{target}");
        assert_eq!(target["responses"], 0);
        for mode in ["dot", "doh", "doq", "doh3"] {
            assert_eq!(target["connections"][mode]["connections"], 0);
            assert!(target["connections"][mode]["first_error"].is_string());
        }
    }
    for path in ["/bad-type", "/missing"] {
        let doc = run(
            "test.yaml",
            &[
                "--transport",
                "doh,doh3",
                "--doh-path",
                path,
                "--requests",
                "2",
                "--concurrency",
                "2",
            ],
            1,
        );
        assert_eq!(doc["results"][0]["errors"], 2);
    }
}
