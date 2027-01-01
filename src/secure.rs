//! Verified, persistent encrypted DNS transports. Endpoints are always literal IPs.
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::Arc, time::Instant};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, Bytes};
use http::{Request, Response, header};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinHandle,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        self,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

use crate::config::Transport;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tls {
    pub server_name: Option<String>,
    pub ca_file: Option<PathBuf>,
    pub verify_certificate: bool,
}
impl Default for Tls {
    fn default() -> Self {
        Self {
            server_name: None,
            ca_file: None,
            verify_certificate: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    #[default]
    Post,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Doh {
    pub path: String,
    pub method: Method,
    pub http_version: Option<u8>,
}
impl Default for Doh {
    fn default() -> Self {
        Self {
            path: "/dns-query".into(),
            method: Method::Post,
            http_version: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Options {
    pub tls: Tls,
    pub doh: Doh,
    pub ports: BTreeMap<String, BTreeMap<Transport, u16>>,
}

impl Options {
    pub fn validate(&self, modes: &[Transport]) -> Result<()> {
        ensure!(
            self.tls.verify_certificate,
            "certificate verification cannot be disabled"
        );
        if let Some(name) = &self.tls.server_name {
            ServerName::try_from(name.as_str()).context("invalid TLS server name")?;
        }
        let path = &self.doh.path;
        ensure!(
            path.starts_with('/') && !path.starts_with("//") && !path.contains(['#', '?']),
            "DoH path must be an absolute path without a query or fragment"
        );
        path.parse::<http::uri::PathAndQuery>()
            .context("invalid DoH path")?;
        if let Some(v) = self.doh.http_version {
            ensure!(
                matches!(v, 2 | 3)
                    && !(modes.contains(&Transport::Doh) && v != 2)
                    && !(modes.contains(&Transport::Doh3) && v != 3),
                "use doh for HTTP/2 and doh3 for HTTP/3"
            );
        }
        if modes.iter().any(|mode| mode.encrypted()) {
            self.roots()?;
        }
        Ok(())
    }

    fn roots(&self) -> Result<rustls::RootCertStore> {
        let mut roots = rustls::RootCertStore::empty();
        if let Some(path) = &self.tls.ca_file {
            for cert in CertificateDer::pem_file_iter(path)
                .with_context(|| format!("cannot read CA file {}", path.display()))?
            {
                roots.add(cert.context("invalid PEM certificate")?)?;
            }
            ensure!(
                !roots.is_empty(),
                "no PEM certificates in {}",
                path.display()
            );
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        Ok(roots)
    }

    pub(crate) fn clients(
        &self,
        modes: &[Transport],
    ) -> Result<BTreeMap<Transport, Arc<Settings>>> {
        let mut out = BTreeMap::new();
        for &mode in modes.iter().filter(|t| t.encrypted()) {
            let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(self.roots()?)
                .with_no_client_auth();
            config.alpn_protocols = vec![match mode {
                Transport::Dot => b"dot".to_vec(),
                Transport::Doh => b"h2".to_vec(),
                Transport::Doq => b"doq".to_vec(),
                Transport::Doh3 => b"h3".to_vec(),
                _ => unreachable!(),
            }];
            out.insert(
                mode,
                Arc::new(Settings {
                    mode,
                    tls: Arc::new(config),
                    name: self.tls.server_name.clone(),
                    doh: self.doh.clone(),
                }),
            );
        }
        Ok(out)
    }
}

pub(crate) struct Settings {
    mode: Transport,
    tls: Arc<rustls::ClientConfig>,
    name: Option<String>,
    doh: Doh,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct ConnectionStats {
    pub setup_attempts: u64,
    pub connections: u64,
    pub reused_queries: u64,
    pub setup_us: u64,
    pub handshake_us: u64,
    pub resumed_handshakes: Option<u64>,
    pub first_error: Option<String>,
    pub first_query_latency: Option<crate::stats::LatencySummary>,
    pub reused_query_latency: Option<crate::stats::LatencySummary>,
}

impl ConnectionStats {
    pub(crate) fn merge(&mut self, other: Self) {
        self.setup_attempts += other.setup_attempts;
        self.connections += other.connections;
        self.reused_queries += other.reused_queries;
        self.setup_us += other.setup_us;
        self.handshake_us += other.handshake_us;
        if let Some(n) = other.resumed_handshakes {
            *self.resumed_handshakes.get_or_insert(0) += n;
        }
        if self.first_error.is_none() {
            self.first_error = other.first_error;
        }
    }
}

type H3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct Driver(JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum Session {
    Dot(Box<TlsStream<TcpStream>>),
    Doh(h2::client::SendRequest<Bytes>, Driver),
    Doq(quinn::Connection, quinn::Endpoint),
    Doh3(H3Sender, Driver, quinn::Endpoint),
}

pub(crate) struct Client {
    config: Arc<Settings>,
    addr: SocketAddr,
    session: Option<Session>,
    pub stats: ConnectionStats,
}

impl Client {
    pub fn new(config: Arc<Settings>, addr: SocketAddr) -> Self {
        Self {
            config,
            addr,
            session: None,
            stats: ConnectionStats::default(),
        }
    }
    pub fn established(&self) -> bool {
        self.session.is_some()
    }
    pub fn reset(&mut self) {
        self.session = None;
    }

    fn identity(&self) -> String {
        self.config
            .name
            .clone()
            .unwrap_or_else(|| self.addr.ip().to_string())
    }

    async fn connect(&mut self, nodelay: bool) -> Result<Session> {
        let mode = self.config.mode;
        let identity = self.identity();
        let config = Arc::clone(&self.config.tls);
        match mode {
            Transport::Dot | Transport::Doh => {
                let socket = TcpStream::connect(self.addr).await?;
                socket.set_nodelay(nodelay)?;
                let start = Instant::now();
                let stream = TlsConnector::from(config)
                    .connect(ServerName::try_from(identity)?, socket)
                    .await?;
                let tls = stream.get_ref().1;
                self.stats.handshake_us += start.elapsed().as_micros() as u64;
                *self.stats.resumed_handshakes.get_or_insert(0) += u64::from(matches!(
                    tls.handshake_kind(),
                    Some(rustls::HandshakeKind::Resumed)
                ));
                if mode == Transport::Dot {
                    return Ok(Session::Dot(Box::new(stream)));
                }
                ensure!(
                    tls.alpn_protocol() == Some(b"h2"),
                    "server did not negotiate HTTP/2"
                );
                let (sender, connection) = h2::client::handshake(stream).await?;
                let driver = Driver(tokio::spawn(async move {
                    let _ = connection.await;
                }));
                Ok(Session::Doh(sender, driver))
            }
            Transport::Doq | Transport::Doh3 => {
                let bind = if self.addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let endpoint = quinn::Endpoint::client(bind.parse()?)?;
                let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(config)?;
                let client = quinn::ClientConfig::new(Arc::new(crypto));
                let start = Instant::now();
                let connection = endpoint.connect_with(client, self.addr, &identity)?.await?;
                self.stats.handshake_us += start.elapsed().as_micros() as u64;
                if mode == Transport::Doq {
                    return Ok(Session::Doq(connection, endpoint));
                }
                let (mut conn, sender) =
                    h3::client::new(h3_quinn::Connection::new(connection)).await?;
                let driver = Driver(tokio::spawn(async move {
                    conn.wait_idle().await;
                }));
                Ok(Session::Doh3(sender, driver, endpoint))
            }
            _ => bail!("expected encrypted transport"),
        }
    }

    fn request(&self, wire: &[u8]) -> Result<(Request<()>, Option<Bytes>)> {
        let name = self.identity();
        let host = if name.contains(':') {
            format!("[{name}]")
        } else {
            name
        };
        let port = self.addr.port();
        let authority = if port == 443 {
            host
        } else {
            format!("{host}:{port}")
        };
        let uri = format!("https://{authority}{}", self.config.doh.path);
        let builder = Request::builder().header(header::ACCEPT, MIME);
        Ok(match self.config.doh.method {
            Method::Post => (
                builder
                    .method("POST")
                    .uri(uri)
                    .header(header::CONTENT_TYPE, MIME)
                    .header(header::CONTENT_LENGTH, wire.len())
                    .body(())?,
                Some(Bytes::copy_from_slice(wire)),
            ),
            Method::Get => (
                builder
                    .method("GET")
                    .uri(format!("{uri}?dns={}", URL_SAFE_NO_PAD.encode(wire)))
                    .body(())?,
                None,
            ),
        })
    }

    pub async fn exchange(&mut self, wire: &[u8], out: &mut Vec<u8>, nodelay: bool) -> Result<()> {
        if self.session.is_none() {
            self.stats.setup_attempts += 1;
            let start = Instant::now();
            self.session = Some(self.connect(nodelay).await?);
            self.stats.setup_us += start.elapsed().as_micros() as u64;
            self.stats.connections += 1;
        } else {
            self.stats.reused_queries += 1;
        }
        let request = matches!(self.config.mode, Transport::Doh | Transport::Doh3)
            .then(|| self.request(wire))
            .transpose()?;
        out.clear();
        match self.session.as_mut().expect("connected") {
            Session::Dot(socket) => {
                socket.write_all(&frame(wire)?).await?;
                socket.flush().await?;
                let len = socket.read_u16().await?;
                out.resize(usize::from(len), 0);
                socket.read_exact(out).await?;
            }
            Session::Doq(conn, _endpoint) => {
                let (mut send, mut recv) = conn.open_bi().await?;
                send.write_all(&frame(wire)?).await?;
                send.finish()?;
                let mut prefix = [0u8; 2];
                recv.read_exact(&mut prefix).await?;
                out.resize(usize::from(u16::from_be_bytes(prefix)), 0);
                recv.read_exact(out).await?;
                ensure!(
                    recv.read(&mut [0u8; 1]).await?.is_none(),
                    "unexpected trailing DoQ response bytes"
                );
            }
            Session::Doh(sender, _driver) => {
                let (request, body) = request.expect("HTTP request");
                let mut ready = sender.clone().ready().await?;
                let (response, mut send) = ready.send_request(request, body.is_none())?;
                if let Some(data) = body {
                    send.send_data(data, true)?;
                }
                let response = response.await?;
                check_response(&response)?;
                let mut stream = response.into_body();
                while let Some(chunk) = stream.data().await {
                    let chunk = chunk?;
                    stream.flow_control().release_capacity(chunk.len())?;
                    append(out, chunk)?;
                }
            }
            Session::Doh3(sender, _driver, _endpoint) => {
                let (request, body) = request.expect("HTTP request");
                let mut stream = sender.send_request(request).await?;
                if let Some(data) = body {
                    stream.send_data(data).await?;
                }
                stream.finish().await?;
                check_response(&stream.recv_response().await?)?;
                while let Some(chunk) = stream.recv_data().await? {
                    append(out, chunk)?;
                }
            }
        }
        ensure!(out.len() >= 12, "short DNS response");
        Ok(())
    }
}

const MIME: &str = "application/dns-message";

fn frame(wire: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(wire.len())?;
    let mut frame = Vec::with_capacity(wire.len() + 2);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(wire);
    Ok(frame)
}

fn check_response<T>(response: &Response<T>) -> Result<()> {
    ensure!(
        response.status().is_success(),
        "HTTP status {}",
        response.status()
    );
    let mime = response
        .headers()
        .get(header::CONTENT_TYPE)
        .context("missing DNS content type")?
        .to_str()?;
    ensure!(
        mime.split(';')
            .next()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case(MIME)),
        "invalid DNS content type"
    );
    Ok(())
}

fn append(out: &mut Vec<u8>, mut data: impl Buf) -> Result<()> {
    ensure!(
        data.remaining() <= 65535 - out.len(),
        "oversized DNS response"
    );
    while data.has_remaining() {
        let chunk = data.chunk();
        out.extend_from_slice(chunk);
        data.advance(chunk.len());
    }
    Ok(())
}

// Keep TLS and QUIC on Quinn's ring backend. rustls deprecates this provider
// because it offers classical key exchange only.
#[allow(deprecated)]
pub fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
