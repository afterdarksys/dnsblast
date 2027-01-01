use std::{io, net::SocketAddr};

use anyhow::{Context, Result, bail};
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query},
    rr::{Name, RecordType},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

use crate::config::Transport;

#[derive(Debug)]
pub struct ResponseObservation {
    pub response_code: String,
    pub truncated: bool,
    pub authenticated_data: bool,
    pub rrsig_response: bool,
    pub dnssec_records: u64,
}

pub fn build_query(
    id: u16,
    name: &Name,
    record_type: RecordType,
    dnssec: bool,
    edns_payload: u16,
) -> Result<Vec<u8>> {
    encode_query(id, name, record_type, dnssec, Some(edns_payload), true)
}

pub fn encode_query(
    id: u16,
    name: &Name,
    record_type: RecordType,
    dnssec: bool,
    edns_payload: Option<u16>,
    recursion_desired: bool,
) -> Result<Vec<u8>> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = recursion_desired;
    message.add_query(Query::query(name.clone(), record_type));
    if let Some(edns_payload) = edns_payload {
        let mut edns = Edns::new();
        edns.set_max_payload(edns_payload).set_dnssec_ok(dnssec);
        message.set_edns(edns);
    } else if dnssec {
        bail!("DNSSEC requires EDNS");
    }
    message.to_vec().context("failed to encode DNS query")
}

pub fn inspect_response(expected_id: u16, wire: &[u8]) -> Result<ResponseObservation> {
    let message = Message::from_vec(wire).context("malformed DNS response")?;
    if message.metadata.id != expected_id {
        bail!(
            "DNS transaction ID mismatch: expected {expected_id}, received {}",
            message.metadata.id
        );
    }
    if message.metadata.message_type != MessageType::Response {
        bail!("received a DNS query instead of a response");
    }
    let mut dnssec_records = 0_u64;
    let mut rrsig_response = false;
    for record in message.all_sections() {
        let record_type = record.record_type();
        if record_type.is_dnssec() {
            dnssec_records = dnssec_records.saturating_add(1);
        }
        rrsig_response |= record_type == RecordType::RRSIG;
    }
    Ok(ResponseObservation {
        response_code: format!("{:?}", message.metadata.response_code),
        truncated: message.metadata.truncation,
        authenticated_data: message.metadata.authentic_data,
        rrsig_response,
        dnssec_records,
    })
}

pub struct DnsClient {
    transport: Transport,
    next_tcp: bool,
    secure: Option<Box<crate::secure::Client>>,
    target: SocketAddr,
    udp: Option<UdpSocket>,
    tcp: Option<TcpStream>,
    nodelay: bool,
    response: Vec<u8>,
    frame: Vec<u8>,
}

impl DnsClient {
    pub fn new(transport: Transport, target: SocketAddr) -> Self {
        Self {
            transport,
            secure: None,
            next_tcp: transport == Transport::Tcp,
            target,
            udp: None,
            tcp: None,
            nodelay: false,
            response: Vec::new(),
            frame: Vec::new(),
        }
    }

    pub(crate) fn with_secure(mut self, settings: std::sync::Arc<crate::secure::Settings>) -> Self {
        self.secure = Some(Box::new(crate::secure::Client::new(settings, self.target)));
        self
    }
    pub(crate) fn stats(self) -> Option<(Transport, crate::secure::ConnectionStats)> {
        self.secure.map(|client| (self.transport, client.stats))
    }
    pub(crate) fn reusing_session(&self) -> Option<bool> {
        self.secure.as_ref().map(|client| client.established())
    }

    pub(crate) fn query_id(&self, id: u16) -> u16 {
        if matches!(
            self.transport,
            Transport::Doq | Transport::Doh | Transport::Doh3
        ) {
            0
        } else {
            id
        }
    }

    pub(crate) fn start_with_tcp(mut self, tcp: bool) -> Self {
        if self.transport == Transport::Both {
            self.next_tcp = tcp;
        }
        self
    }

    pub(crate) fn next_transport(&self) -> Transport {
        if self.transport.encrypted() {
            return self.transport;
        }
        if self.next_tcp {
            Transport::Tcp
        } else {
            Transport::Udp
        }
    }

    pub(crate) fn invalidate_last(&mut self) {
        if self.transport != Transport::Both {
            self.invalidate();
        } else if self.next_tcp {
            self.udp = None;
        } else {
            self.tcp = None;
        }
    }

    pub fn with_nodelay(mut self, enabled: bool) -> Self {
        self.nodelay = enabled;
        self
    }

    pub fn invalidate(&mut self) {
        self.udp = None;
        self.tcp = None;
        if let Some(client) = &mut self.secure {
            client.reset();
        }
    }

    pub async fn exchange(&mut self, query: &[u8]) -> io::Result<Vec<u8>> {
        Ok(self.exchange_buffered(query).await?.to_vec())
    }

    pub async fn exchange_buffered(&mut self, query: &[u8]) -> io::Result<&[u8]> {
        if self.transport.encrypted() {
            let client = self.secure.as_mut().ok_or_else(|| {
                io::Error::other("encrypted transport requires configured credentials")
            })?;
            if let Err(error) = client
                .exchange(query, &mut self.response, self.nodelay)
                .await
            {
                client
                    .stats
                    .first_error
                    .get_or_insert_with(|| format!("{error:#}"));
                return Err(io::Error::other(error));
            }
            return Ok(&self.response);
        }
        let tcp = self.next_tcp;
        if self.transport == Transport::Both {
            self.next_tcp = !tcp;
        }
        if tcp {
            self.exchange_tcp(query).await
        } else {
            self.exchange_udp(query).await
        }
    }

    async fn exchange_udp(&mut self, query: &[u8]) -> io::Result<&[u8]> {
        if self.udp.is_none() {
            let bind = if self.target.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(self.target).await?;
            self.udp = Some(socket);
        }
        let socket = self.udp.as_ref().expect("UDP socket was initialized");
        socket.send(query).await?;
        self.response.resize(65_535, 0);
        let received = socket.recv(&mut self.response).await?;
        Ok(&self.response[..received])
    }

    async fn exchange_tcp(&mut self, query: &[u8]) -> io::Result<&[u8]> {
        if self.tcp.is_none() {
            let stream = TcpStream::connect(self.target).await?;
            if self.nodelay {
                stream.set_nodelay(true)?;
            }
            self.tcp = Some(stream);
        }
        let stream = self.tcp.as_mut().expect("TCP stream was initialized");
        let length = u16::try_from(query.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "DNS query exceeds 65535 bytes")
        })?;
        self.frame.clear();
        self.frame.extend_from_slice(&length.to_be_bytes());
        self.frame.extend_from_slice(query);
        stream.write_all(&self.frame).await?;
        let response_length = stream.read_u16().await? as usize;
        if self.response.len() < response_length {
            self.response.resize(response_length, 0);
        }
        let response = &mut self.response[..response_length];
        stream.read_exact(response).await?;
        Ok(response)
    }
}
