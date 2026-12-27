//! HTTP/3 SNI router.
//!
//! This is a UDP proxy for QUIC/HTTP/3. It decrypts QUIC v1 Initial packets
//! using the public Initial secrets, extracts the TLS `ClientHello` SNI from
//! CRYPTO frames, then forwards the original UDP datagrams unchanged to the
//! selected backend. Later datagrams are routed by learned QUIC connection IDs.

#![allow(clippy::similar_names)]

#[path = "../h3_cid_routes.rs"]
mod cid_routes;
#[path = "../config_loader.rs"]
mod config_loader;
#[path = "../downstream.rs"]
mod downstream;
use downstream::Protocol;
#[path = "../h3_metrics.rs"]
mod metrics;
#[path = "../metrics_push.rs"]
mod metrics_push;
#[path = "../privs.rs"]
mod privs;
#[path = "../quic_lb.rs"]
mod quic_lb;
#[path = "../resolver.rs"]
mod resolver;
#[path = "../sni_labels.rs"]
mod sni_labels;
#[path = "../sni_match.rs"]
mod sni_match;
#[path = "../version.rs"]
mod version;

use cid_routes::CidRoutes;
use sni_match::compile_full_match;
#[path = "../h3_udp.rs"]
mod udp;
use udp::{MAX_DATAGRAM_SIZE, Packet, PacketPool, SendQueue, send_or_queue};

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use ring::aead;
use ring::hkdf;
use socket2::{Domain, Socket, Type};
use tokio::net::UdpSocket;
use tracing::{debug, error, info, trace, warn};

// Prost derives these identifiers and method signatures from the wire schema.
#[allow(
    clippy::struct_field_names,
    clippy::trivially_copy_pass_by_ref,
    clippy::doc_markdown
)]
mod protos {
    include!(concat!(env!("OUT_DIR"), "/sni_router.rs"));
}

const PROTO_DESCRIPTOR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/descriptor.bin"));

const QUIC_VERSION_1: u32 = 0x0000_0001;
const QUIC_PACKET_TYPE_INITIAL: u8 = 0;
const QUIC_PACKET_TYPE_ZERO_RTT: u8 = 1;
const QUIC_PACKET_TYPE_HANDSHAKE: u8 = 2;
const QUIC_PACKET_TYPE_RETRY: u8 = 3;
const QUIC_V1_INITIAL_SALT: &[u8] = &[
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Servers must discard Initials in smaller datagrams (RFC 9000 section 14.1).
const MIN_INITIAL_DATAGRAM_SIZE: usize = 1200;

const MAX_PENDING_DATAGRAMS: usize = 32;
const MAX_PENDING_BYTES: usize = 128 * 1024;

/// Accepted `ClientHello` bytes remembered per path.
const MAX_HELLO_BYTES_PER_PATH: usize = 256 * 1024;

const MAX_CRYPTO_FRAGMENTS: usize = 128;

fn positive_usize(value: &str) -> std::result::Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| "must be a positive integer fitting usize".to_owned())
}

#[derive(Clone, Debug, clap::Args)]
struct Limits {
    /// Maximum retained backend paths (each currently owns a UDP socket).
    #[arg(long = "max-paths", default_value_t = 1024, value_parser = positive_usize)]
    paths: usize,

    /// Maximum retained backend paths per client (IPv4 address or IPv6 /64).
    #[arg(long = "max-paths-per-client", default_value_t = 64, value_parser = positive_usize)]
    paths_per_client: usize,

    /// Maximum simultaneous `ClientHello` reassemblies.
    #[arg(long = "max-pending-handshakes", default_value_t = 1024, value_parser = positive_usize)]
    pending_handshakes: usize,

    /// Maximum simultaneous `ClientHello` reassemblies per client (IPv4 address or IPv6 /64).
    #[arg(long = "max-pending-handshakes-per-client", default_value_t = 64, value_parser = positive_usize)]
    pending_handshakes_per_client: usize,

    /// Maximum total buffered Initial datagram bytes across pending handshakes.
    #[arg(long = "max-pending-bytes", default_value_t = 16 * 1024 * 1024, value_parser = positive_usize)]
    pending_bytes: usize,

    /// Maximum retained connection IDs per backend path.
    #[arg(long = "max-cids-per-path", default_value_t = 64, value_parser = positive_usize)]
    cids_per_path: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            paths: 1024,
            paths_per_client: 64,
            pending_handshakes: 1024,
            pending_handshakes_per_client: 64,
            pending_bytes: 16 * 1024 * 1024,
            cids_per_path: 64,
        }
    }
}

/// HTTP/3 SNI router.
#[derive(clap::Parser)]
#[clap(version)]
struct Opt {
    /// Allow running as root, acknowledging that this is discouraged.
    #[arg(long)]
    allow_root: bool,

    /// Verbosity level. Can be error, warn info, debug, or trace.
    #[arg(long, short, default_value = "info")]
    verbose: String,

    /// UDP address to listen to. Defaults to [::]:443.
    #[arg(long, short, default_value = "[::]:443")]
    listen: SocketAddr,

    /// Restrict router to only be able to read under this directory.
    #[arg(long, default_value = "/")]
    restrict_dirs: Vec<std::path::PathBuf>,

    /// Drop idle connection-id routing state after this many milliseconds.
    #[arg(long, default_value_t = 300_000)]
    idle_timeout_ms: u64,

    /// Asciiproto config. For this binary, proxy.addr is interpreted as a UDP backend.
    #[arg(long, short)]
    config: String,

    #[command(flatten)]
    limits: Limits,
}

#[derive(Debug, Clone)]
enum Backend {
    Null,
    Udp { addr: SocketAddr },
    Host(Arc<str>),
}

#[derive(Debug, Clone)]
struct Acl {
    rules: Vec<AclRule>,
    default_action: protos::AclAction,
}

#[derive(Debug, Clone)]
struct AclRule {
    source: ipnet::Ipv6Net,
    action: protos::AclAction,
}

#[derive(Debug, Clone)]
struct Rule {
    pattern: std::sync::Arc<str>,
    re: regex::Regex,
    backend: Backend,
    acl: Acl,
    timeout: Option<Duration>,
}

#[derive(Debug)]
struct LbConfig {
    codec: quic_lb::Codec,
    servers: HashMap<u32, SocketAddr>,
}

#[derive(Debug)]
struct Config {
    prometheus: Option<metrics_push::Config>,
    quic_lb: Vec<LbConfig>,
    max_lifetime: Option<Duration>,
    handshake_timeout: Option<Duration>,
    rules: Vec<Rule>,
    default: Rule,
}

#[derive(Clone, Debug)]
struct Route {
    backend: Backend,
    timeout: Option<Duration>,
    sni: Option<String>,
}

fn load_acl(pb: &protos::Acl) -> Result<Acl> {
    let mut rules = Vec::new();
    for rule in &pb.rules {
        let source: ipnet::IpNet = rule
            .source
            .parse()
            .context(format!("parsing cidr {}", rule.source))?;
        let source = match source {
            ipnet::IpNet::V4(v4net) => {
                let net = v4net.network().to_ipv6_mapped();
                let prefix = 96 + v4net.prefix_len();
                ipnet::Ipv6Net::new(net, prefix)?
            }
            ipnet::IpNet::V6(v6) => v6,
        };
        if rule.action() == protos::AclAction::Unspecified {
            return Err(anyhow!("ACL action can't be 'UNSPECIFIED'"));
        }
        rules.push(AclRule {
            source,
            action: rule.action(),
        });
    }
    Ok(Acl {
        rules,
        default_action: pb.default_action(),
    })
}

async fn resolve_one_addr(addr: &str) -> Result<SocketAddr> {
    resolver::lookup_host(addr)
        .await
        .with_context(|| format!("resolving backend address {addr:?}"))?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("backend address {addr:?} resolved to no socket addresses"))
}

fn load_backend(pb: &protos::Backend) -> Result<Backend> {
    if pb.frontend_tls.is_some() {
        return Err(anyhow!(
            "frontend_tls is TCP-only and is not supported by sni-router-h3"
        ));
    }
    if pb.sorry.is_some() {
        return Err(anyhow!(
            "sorry backends are TCP-only and are not supported by sni-router-h3"
        ));
    }
    match pb
        .backend_type
        .as_ref()
        .ok_or_else(|| anyhow!("backend missing actual backend"))?
    {
        protos::backend::BackendType::Null(_) => Ok(Backend::Null),
        protos::backend::BackendType::Proxy(proxy) => {
            if proxy.proxy_header {
                return Err(anyhow!(
                    "proxy_header is TCP-only and is not supported by sni-router-h3"
                ));
            }
            if let Ok(addr) = proxy.addr.parse() {
                return Ok(Backend::Udp { addr });
            }
            let (host, port) = proxy
                .addr
                .rsplit_once(':')
                .context("missing backend port")?;
            if host.is_empty() || host.contains(':') || port.parse::<u16>().is_err() {
                bail!("invalid backend address {:?}", proxy.addr);
            }
            Ok(Backend::Host(proxy.addr.as_str().into()))
        }
        protos::backend::BackendType::Pass(_) => Err(anyhow!(
            "pass backends are TCP-only and are not supported by sni-router-h3"
        )),
    }
}

fn load_rule(rule: &protos::Rule, is_default: bool) -> Result<Rule> {
    let re = if is_default {
        if let Some(r) = rule.regex.as_ref() {
            return Err(anyhow!("default rule can't have regex. Had {r}"));
        }
        ""
    } else {
        rule.regex
            .as_ref()
            .ok_or_else(|| anyhow!("No regex supplied in rule"))?
    };
    Ok(Rule {
        pattern: rule.regex.as_deref().unwrap_or("<default>").into(),
        re: if is_default {
            regex::Regex::new(re)?
        } else {
            compile_full_match(re)?
        },
        acl: rule.acl.as_ref().map_or(
            Ok(Acl {
                rules: vec![],
                default_action: protos::AclAction::Accept,
            }),
            load_acl,
        )?,
        timeout: (rule.max_lifetime_ms > 0).then(|| Duration::from_millis(rule.max_lifetime_ms)),
        backend: load_backend(
            rule.backend
                .as_ref()
                .ok_or_else(|| anyhow!("rule missing backend"))?,
        )?,
    })
}

async fn load_config(filename: &str) -> Result<Config> {
    let pool = prost_reflect::DescriptorPool::decode(PROTO_DESCRIPTOR)?;
    let md = pool
        .get_message_by_name("sni_router.SNIConfig")
        .ok_or_else(|| anyhow!("Unable to reflect SNIConfig"))?;
    let cwd = std::env::current_dir()
        .map_or_else(|_| "<unknown>".to_string(), |c| c.display().to_string());
    let txt = std::fs::read_to_string(filename)
        .with_context(|| format!("opening {filename:?} from cwd {cwd:?}"))?;
    let dyn_msg = prost_reflect::DynamicMessage::parse_text_format(md, &txt)?;
    let protocfg: protos::SniConfig = dyn_msg.transcode_to()?;

    let mut quic_lb = Vec::new();
    let mut config_ids = HashSet::new();
    for lb in protocfg.quic_lb {
        let id = u8::try_from(lb.config_id).context("QUIC-LB configuration ID must be 0..6")?;
        if !config_ids.insert(id) {
            bail!("duplicate QUIC-LB configuration ID");
        }
        let codec = quic_lb::Codec::from_key_file(id, std::path::Path::new(&lb.key_file))?;
        let mut servers = HashMap::new();
        for server in lb.servers {
            let sid = server.server_id.context("QUIC-LB server ID is required")?;
            let addr = normalize_socket_addr(resolve_one_addr(&server.addr).await?);
            if servers.insert(sid, addr).is_some() {
                bail!("duplicate QUIC-LB server ID");
            }
        }
        if servers.is_empty() {
            bail!("QUIC-LB configuration requires at least one backend");
        }
        quic_lb.push(LbConfig { codec, servers });
    }
    let mut config = Config {
        prometheus: metrics_push::load(protocfg.prometheus, "sni-router-h3")?,
        quic_lb,
        max_lifetime: (protocfg.max_lifetime_ms > 0)
            .then(|| Duration::from_millis(protocfg.max_lifetime_ms)),
        handshake_timeout: (protocfg.handshake_timeout_ms > 0)
            .then(|| Duration::from_millis(protocfg.handshake_timeout_ms)),
        rules: vec![],
        default: {
            let rule = load_rule(
                &protocfg
                    .default
                    .ok_or_else(|| anyhow!("default rule is missing"))?,
                true,
            )?;
            if !rule.re.as_str().is_empty() {
                return Err(anyhow!("default rule can't have regex"));
            }
            rule
        },
    };
    for rule in protocfg.rules {
        config.rules.push(load_rule(&rule, false)?);
    }
    Ok(config)
}

fn peer_ip_v6(peer: SocketAddr) -> Ipv6Addr {
    match peer.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// Number of resources held per client network.
///
/// IPv6 clients are grouped by /64, since a single host commonly controls all
/// addresses in one.
#[derive(Default)]
struct ClientCounts(HashMap<Ipv6Addr, usize>);

impl ClientCounts {
    fn key(peer: SocketAddr) -> Ipv6Addr {
        let ip = peer_ip_v6(peer);
        if ip.to_ipv4_mapped().is_some() {
            ip
        } else {
            Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64))
        }
    }

    fn get(&self, peer: SocketAddr) -> usize {
        self.0.get(&Self::key(peer)).copied().unwrap_or(0)
    }

    fn add(&mut self, peer: SocketAddr) {
        *self.0.entry(Self::key(peer)).or_default() += 1;
    }

    fn remove(&mut self, peer: SocketAddr) {
        if let std::collections::hash_map::Entry::Occupied(mut entry) =
            self.0.entry(Self::key(peer))
        {
            *entry.get_mut() -= 1;
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }
}

fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().map_or(SocketAddr::V6(v6), |ip| {
            SocketAddr::new(IpAddr::V4(ip), v6.port())
        }),
        SocketAddr::V4(_) => addr,
    }
}

fn socket_addrs_equal(left: SocketAddr, right: SocketAddr) -> bool {
    normalize_socket_addr(left) == normalize_socket_addr(right)
}

fn send_addr_for_socket(socket: &UdpSocket, addr: SocketAddr) -> Result<SocketAddr> {
    let local = socket
        .local_addr()
        .context("getting UDP socket local addr")?;
    match (local, addr) {
        (SocketAddr::V6(_), SocketAddr::V4(v4)) => Ok(SocketAddr::V6(SocketAddrV6::new(
            v4.ip().to_ipv6_mapped(),
            v4.port(),
            0,
            0,
        ))),
        (SocketAddr::V4(_), SocketAddr::V6(v6)) if v6.ip().to_ipv4_mapped().is_none() => Err(
            anyhow!("cannot send to IPv6 address {addr} from IPv4 UDP listener {local}"),
        ),
        (_, addr) => Ok(addr),
    }
}

struct ProxySockets {
    client: Arc<UdpSocket>,
    writer: Option<SendQueue>,
}

impl ProxySockets {
    /// Take ownership of a nonblocking socket. Must be called in a runtime.
    fn from_std(client: std::net::UdpSocket) -> Result<Self> {
        Ok(Self {
            client: Arc::new(
                UdpSocket::from_std(client).context("converting UDP socket to tokio")?,
            ),
            writer: None,
        })
    }

    #[cfg(test)]
    fn new(client_listen: SocketAddr) -> Result<Self> {
        Self::from_std(bind_std_udp_socket(client_listen, true)?)
    }

    fn client_addr(&self) -> Result<SocketAddr> {
        self.client
            .local_addr()
            .context("getting client UDP socket addr")
    }

    fn send_to_client(&mut self, packet: &[u8], addr: SocketAddr) -> Result<()> {
        let addr = send_addr_for_socket(&self.client, addr)?;
        send_or_queue(&self.client, &mut self.writer, packet, Some(addr))
    }
}

struct BackendDatagram {
    protocol: Protocol,
    conn_id: usize,
    packet: Packet,
}

fn acl_action(acl: &Acl, peer: &Ipv6Addr) -> protos::AclAction {
    for rule in &acl.rules {
        if rule.source.contains(peer) {
            return rule.action;
        }
    }
    acl.default_action
}

fn min_timeout(a: Option<Duration>, b: Option<Duration>) -> Option<Duration> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

/// Extract normalized SNI `host_name` from a TLS `ClientHello` handshake message.
fn extract_tls_sni(clienthello: &[u8]) -> Result<Option<String>> {
    if clienthello.len() < 4 {
        bail!("ClientHello too short for handshake header");
    }
    if clienthello[0] != 1 {
        bail!("not a ClientHello (handshake type {})", clienthello[0]);
    }
    let body_len = ((clienthello[1] as usize) << 16)
        | ((clienthello[2] as usize) << 8)
        | (clienthello[3] as usize);
    if clienthello.len() < 4 + body_len {
        bail!("truncated ClientHello body");
    }
    let body = &clienthello[4..4 + body_len];

    let mut i = 0usize;
    if body.len() < 35 {
        bail!("ClientHello body too short");
    }
    i += 2 + 32;
    let sid_len = body[i] as usize;
    i += 1;
    if body.len() < i + sid_len {
        bail!("truncated session_id");
    }
    i += sid_len;

    if body.len() < i + 2 {
        bail!("missing cipher_suites length");
    }
    let cs_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if body.len() < i + cs_len || !cs_len.is_multiple_of(2) {
        bail!("invalid cipher_suites vector");
    }
    i += cs_len;

    if body.len() < i + 1 {
        bail!("missing compression_methods length");
    }
    let cmethod_len = body[i] as usize;
    i += 1;
    if body.len() < i + cmethod_len {
        bail!("invalid compression_methods vector");
    }
    i += cmethod_len;

    if i == body.len() {
        return Ok(None);
    }
    if body.len() < i + 2 {
        bail!("missing extensions length");
    }
    let ext_total = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if body.len() < i + ext_total {
        bail!("truncated extensions block");
    }

    let mut j = i;
    while j + 4 <= i + ext_total {
        let etype = u16::from_be_bytes([body[j], body[j + 1]]);
        let elen = u16::from_be_bytes([body[j + 2], body[j + 3]]) as usize;
        j += 4;
        if j + elen > i + ext_total {
            bail!("truncated extension body");
        }
        if etype == 0x0000 {
            let ext = &body[j..j + elen];
            if ext.len() < 2 {
                bail!("server_name: missing list length");
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            if ext.len() < 2 + list_len {
                bail!("server_name: truncated list");
            }
            let mut k = 2usize;
            while k + 3 <= 2 + list_len {
                let name_type = ext[k];
                let host_len = u16::from_be_bytes([ext[k + 1], ext[k + 2]]) as usize;
                k += 3;
                if k + host_len > 2 + list_len {
                    bail!("server_name: truncated host entry");
                }
                if name_type == 0 {
                    return Ok(Some(sni_match::normalize(&String::from_utf8_lossy(
                        &ext[k..k + host_len],
                    ))));
                }
                k += host_len;
            }
            return Ok(None);
        }
        j += elen;
    }

    Ok(None)
}

#[derive(Clone, Debug)]
struct LongPacketCids {
    version: u32,
    packet_type: u8,
    dcid: Vec<u8>,
    scid: Vec<u8>,
}

#[derive(Debug)]
struct InitialHeader {
    cids: LongPacketCids,
    packet_number_offset: usize,
    packet_end: usize,
}

#[derive(Debug)]
struct DecryptedInitial {
    dcid: Vec<u8>,
    payload: Vec<u8>,
}

#[derive(Clone, Copy)]
struct HkdfLen(usize);

impl hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

struct InitialKeyBytes {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

struct InitialKeys {
    open: aead::LessSafeKey,
    hp: aead::quic::HeaderProtectionKey,
    iv: [u8; 12],
}

fn read_varint_at(buf: &[u8], offset: usize) -> Result<(u64, usize)> {
    let first = *buf
        .get(offset)
        .ok_or_else(|| anyhow!("missing QUIC varint"))?;
    let len = 1usize << (first >> 6);
    if buf.len() < offset + len {
        bail!("truncated QUIC varint");
    }
    let mut value = u64::from(first & 0x3f);
    for b in &buf[offset + 1..offset + len] {
        value = (value << 8) | u64::from(*b);
    }
    Ok((value, len))
}

fn read_varint(buf: &[u8], offset: &mut usize) -> Result<u64> {
    let (value, len) = read_varint_at(buf, *offset)?;
    *offset += len;
    Ok(value)
}

fn parse_long_packet_cids(packet: &[u8]) -> Result<Option<LongPacketCids>> {
    if packet.first().is_none_or(|first| first & 0x80 == 0) {
        return Ok(None);
    }
    if packet.len() < 7 {
        bail!("truncated QUIC long header");
    }
    let first = packet[0];
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let packet_type = (first & 0x30) >> 4;
    let mut i = 5usize;
    let dcid_len = packet[i] as usize;
    i += 1;
    if packet.len() < i + dcid_len + 1 {
        bail!("truncated QUIC destination connection ID");
    }
    let dcid = packet[i..i + dcid_len].to_vec();
    i += dcid_len;
    let scid_len = packet[i] as usize;
    i += 1;
    if packet.len() < i + scid_len {
        bail!("truncated QUIC source connection ID");
    }
    let scid = packet[i..i + scid_len].to_vec();
    Ok(Some(LongPacketCids {
        version,
        packet_type,
        dcid,
        scid,
    }))
}

fn parse_initial_header(packet: &[u8]) -> Result<InitialHeader> {
    let cids =
        parse_long_packet_cids(packet)?.ok_or_else(|| anyhow!("not a QUIC long-header packet"))?;
    if cids.version != QUIC_VERSION_1 {
        bail!("unsupported QUIC version {:#x}", cids.version);
    }
    if cids.packet_type != QUIC_PACKET_TYPE_INITIAL {
        bail!("not a QUIC Initial packet");
    }

    let mut i = 5 + 1 + cids.dcid.len() + 1 + cids.scid.len();
    let (token_len, token_len_len) = read_varint_at(packet, i)?;
    i += token_len_len;
    let token_len = usize::try_from(token_len).context("QUIC token length too large")?;
    if packet.len() < i + token_len {
        bail!("truncated QUIC Initial token");
    }
    i += token_len;
    let (packet_len, packet_len_len) = read_varint_at(packet, i)?;
    i += packet_len_len;
    let packet_len = usize::try_from(packet_len).context("QUIC Initial packet length too large")?;
    let packet_end = i
        .checked_add(packet_len)
        .ok_or_else(|| anyhow!("QUIC Initial packet length overflow"))?;
    if packet_end > packet.len() {
        bail!("truncated QUIC Initial packet payload");
    }
    Ok(InitialHeader {
        cids,
        packet_number_offset: i,
        packet_end,
    })
}

fn hkdf_expand_label(secret: &hkdf::Prk, label: &[u8], len: usize) -> Result<Vec<u8>> {
    let full_label_len = b"tls13 ".len() + label.len();
    if full_label_len > u8::MAX as usize {
        bail!("HKDF label too long");
    }
    let len_u16 = u16::try_from(len).context("HKDF output length too large")?;
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&len_u16.to_be_bytes());
    info.push(u8::try_from(full_label_len)?);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);

    let mut out = vec![0u8; len];
    secret
        .expand(&[&info], HkdfLen(len))
        .map_err(|_| anyhow!("HKDF expand failed"))?
        .fill(&mut out)
        .map_err(|_| anyhow!("HKDF fill failed"))?;
    Ok(out)
}

fn initial_key_bytes(dcid: &[u8]) -> Result<InitialKeyBytes> {
    let initial_secret = hkdf::Salt::new(hkdf::HKDF_SHA256, QUIC_V1_INITIAL_SALT).extract(dcid);
    let client_initial_secret = hkdf_expand_label(&initial_secret, b"client in", 32)?;
    let client_initial_secret = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_initial_secret);

    let key = hkdf_expand_label(&client_initial_secret, b"quic key", 16)?;
    let iv = hkdf_expand_label(&client_initial_secret, b"quic iv", 12)?;
    let hp = hkdf_expand_label(&client_initial_secret, b"quic hp", 16)?;
    Ok(InitialKeyBytes {
        key: key.try_into().expect("quic key length is fixed"),
        iv: iv.try_into().expect("quic iv length is fixed"),
        hp: hp.try_into().expect("quic hp length is fixed"),
    })
}

fn initial_keys(dcid: &[u8]) -> Result<InitialKeys> {
    let bytes = initial_key_bytes(dcid)?;
    let open = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_128_GCM, &bytes.key)
            .map_err(|_| anyhow!("failed to create QUIC Initial AEAD key"))?,
    );
    let hp = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &bytes.hp)
        .map_err(|_| anyhow!("failed to create QUIC Initial header protection key"))?;
    Ok(InitialKeys {
        open,
        hp,
        iv: bytes.iv,
    })
}

fn packet_nonce(iv: &[u8; 12], packet_number: u64) -> aead::Nonce {
    let mut nonce = *iv;
    for (dst, src) in nonce[4..].iter_mut().zip(packet_number.to_be_bytes()) {
        *dst ^= src;
    }
    aead::Nonce::assume_unique_for_key(nonce)
}

fn decrypt_initial_packet(packet: &[u8]) -> Result<DecryptedInitial> {
    decrypt_initial_packet_with_dcid(packet, None)
}

fn decrypt_initial_packet_with_dcid(
    packet: &[u8],
    key_dcid: Option<&[u8]>,
) -> Result<DecryptedInitial> {
    let header = parse_initial_header(packet)?;
    let keys = initial_keys(key_dcid.unwrap_or(&header.cids.dcid))?;

    let sample_offset = header.packet_number_offset + 4;
    if header.packet_end < sample_offset + aead::quic::AES_128.sample_len() {
        bail!("QUIC Initial packet too short for header protection sample");
    }
    let mask = keys
        .hp
        .new_mask(&packet[sample_offset..sample_offset + aead::quic::AES_128.sample_len()])
        .map_err(|_| anyhow!("QUIC Initial header protection failed"))?;

    let first = packet[0] ^ (mask[0] & 0x0f);
    let packet_number_len = usize::from(first & 0x03) + 1;
    let packet_number_end = header.packet_number_offset + packet_number_len;
    if packet_number_end > header.packet_end {
        bail!("truncated QUIC Initial packet number");
    }

    let mut packet_number = 0u64;
    let mut associated_data = packet[..packet_number_end].to_vec();
    associated_data[0] = first;
    for (i, byte) in associated_data[header.packet_number_offset..]
        .iter_mut()
        .enumerate()
    {
        *byte ^= mask[i + 1];
        packet_number = (packet_number << 8) | u64::from(*byte);
    }

    let mut payload = packet[packet_number_end..header.packet_end].to_vec();
    let plaintext_len = keys
        .open
        .open_in_place(
            packet_nonce(&keys.iv, packet_number),
            aead::Aad::from(&associated_data),
            &mut payload,
        )
        .map_err(|_| anyhow!("QUIC Initial decrypt failed"))?
        .len();
    payload.truncate(plaintext_len);

    Ok(DecryptedInitial {
        dcid: header.cids.dcid,
        payload,
    })
}

fn read_crypto_frames(payload: &[u8]) -> Result<Vec<(u64, &[u8])>> {
    let mut frames = Vec::new();
    let mut i = 0usize;
    while i < payload.len() {
        let frame_type = read_varint(payload, &mut i)?;
        match frame_type {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                skip_ack_frame(payload, &mut i, frame_type == 0x03)?;
            }
            0x06 => {
                let offset = read_varint(payload, &mut i)?;
                let len = usize::try_from(read_varint(payload, &mut i)?)
                    .context("CRYPTO frame length too large")?;
                if payload.len() < i + len {
                    bail!("truncated CRYPTO frame");
                }
                frames.push((offset, &payload[i..i + len]));
                i += len;
            }
            0x1c => {
                skip_transport_close_frame(payload, &mut i)?;
            }
            0x1d => {
                skip_application_close_frame(payload, &mut i)?;
            }
            _ => bail!("unexpected frame type {frame_type:#x} in Initial packet"),
        }
    }
    Ok(frames)
}

/// Accepted `ClientHello` messages by the Initial DCID they arrived with.
type AcceptedHellos = HashMap<Vec<u8>, Vec<u8>>;

/// Length of the first packet in a datagram, given its parsed long header.
fn long_packet_len(packet: &[u8], cids: &LongPacketCids) -> Result<usize> {
    match cids.packet_type {
        QUIC_PACKET_TYPE_INITIAL => Ok(parse_initial_header(packet)?.packet_end),
        QUIC_PACKET_TYPE_ZERO_RTT | QUIC_PACKET_TYPE_HANDSHAKE => {
            let mut i = 5 + 1 + cids.dcid.len() + 1 + cids.scid.len();
            let len = usize::try_from(read_varint(packet, &mut i)?)?;
            i.checked_add(len)
                .filter(|end| *end <= packet.len())
                .context("truncated QUIC packet payload")
        }
        other => bail!("QUIC packet type {other} has no length"),
    }
}

/// Whether CRYPTO data agrees with the accepted `ClientHello`. Data after its
/// end is allowed, since it can't change the message.
fn crypto_matches_hello(payload: &[u8], hello: &[u8]) -> bool {
    read_crypto_frames(payload).is_ok_and(|frames| {
        frames.iter().all(|(offset, data)| {
            let accepted = usize::try_from(*offset)
                .ok()
                .and_then(|offset| hello.get(offset..))
                .unwrap_or_default();
            accepted.iter().zip(*data).all(|(a, b)| a == b)
        })
    })
}

/// Check that a client datagram can't show the backend a `ClientHello` other
/// than those that passed SNI routing and ACLs. Returns the drop reason if not.
///
/// An Initial can open a new backend connection only if it's protected by keys
/// derived from its own DCID, so others are left for the backend to judge.
fn verify_client_datagram(
    datagram: &[u8],
    accepted: &AcceptedHellos,
) -> std::result::Result<(), &'static str> {
    let mut rest = datagram;
    let mut first_dcid = None;
    while let Ok(Some(cids)) = parse_long_packet_cids(rest) {
        if cids.version != QUIC_VERSION_1 {
            // Could be an Initial that we don't know how to inspect.
            return Err("unsupported_packet");
        }
        // Coalesced packets must share a DCID (RFC 9000 section 12.2).
        if first_dcid.get_or_insert_with(|| cids.dcid.clone()) != &cids.dcid {
            return Err("coalesced_cid_mismatch");
        }
        if cids.packet_type == QUIC_PACKET_TYPE_INITIAL {
            let ok = match (accepted.get(&cids.dcid), decrypt_initial_packet(rest)) {
                (Some(hello), Ok(initial)) => crypto_matches_hello(&initial.payload, hello),
                (None, Err(_)) => true,
                // Either a new unchecked handshake, or a packet for a checked
                // one that we fail to read but the backend may not.
                (None, Ok(_)) | (Some(_), Err(_)) => false,
            };
            if !ok {
                return Err("clienthello_mismatch");
            }
        }
        let Ok(len) = long_packet_len(rest, &cids) else {
            break;
        };
        rest = &rest[len..];
    }
    Ok(())
}

fn skip_ack_frame(payload: &[u8], i: &mut usize, has_ecn: bool) -> Result<()> {
    let _largest_acknowledged = read_varint(payload, i)?;
    let _ack_delay = read_varint(payload, i)?;
    let ack_range_count = read_varint(payload, i)?;
    let _first_ack_range = read_varint(payload, i)?;
    for _ in 0..ack_range_count {
        let _gap = read_varint(payload, i)?;
        let _ack_range_length = read_varint(payload, i)?;
    }
    if has_ecn {
        let _ect0_count = read_varint(payload, i)?;
        let _ect1_count = read_varint(payload, i)?;
        let _ecn_ce_count = read_varint(payload, i)?;
    }
    Ok(())
}

fn skip_transport_close_frame(payload: &[u8], i: &mut usize) -> Result<()> {
    let _error_code = read_varint(payload, i)?;
    let _frame_type = read_varint(payload, i)?;
    let reason_len =
        usize::try_from(read_varint(payload, i)?).context("CONNECTION_CLOSE reason too large")?;
    if payload.len() < *i + reason_len {
        bail!("truncated CONNECTION_CLOSE reason");
    }
    *i += reason_len;
    Ok(())
}

fn skip_application_close_frame(payload: &[u8], i: &mut usize) -> Result<()> {
    let _error_code = read_varint(payload, i)?;
    let reason_len =
        usize::try_from(read_varint(payload, i)?).context("CONNECTION_CLOSE reason too large")?;
    if payload.len() < *i + reason_len {
        bail!("truncated CONNECTION_CLOSE reason");
    }
    *i += reason_len;
    Ok(())
}

#[derive(Default, Debug)]
struct CryptoReassembly {
    bytes: Vec<u8>,
    fragments: BTreeMap<u64, Vec<u8>>,
}

impl CryptoReassembly {
    fn insert(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let next = u64::try_from(self.bytes.len()).expect("usize fits in u64");
        if offset > next {
            if !self.fragments.contains_key(&offset) && self.fragments.len() >= MAX_CRYPTO_FRAGMENTS
            {
                bail!("too many pending CRYPTO fragments");
            }
            if self
                .fragments
                .get(&offset)
                .is_none_or(|old| old.len() < data.len())
            {
                self.fragments.insert(offset, data.to_vec());
            }
            return Ok(());
        }
        self.append(offset, data);
        while self.fragments.first_key_value().is_some_and(|(offset, _)| {
            *offset <= u64::try_from(self.bytes.len()).expect("usize fits in u64")
        }) {
            let (offset, fragment) = self.fragments.pop_first().expect("fragment available");
            self.append(offset, &fragment);
        }
        Ok(())
    }

    fn append(&mut self, offset: u64, data: &[u8]) {
        let next = u64::try_from(self.bytes.len()).expect("usize fits in u64");
        let skip = usize::try_from(next - offset).unwrap_or(usize::MAX);
        if let Some(suffix) = data.get(skip..) {
            self.bytes.extend_from_slice(suffix);
        }
    }

    fn clienthello(&self) -> Result<Option<&[u8]>> {
        if self.bytes.len() < 4 {
            return Ok(None);
        }
        if self.bytes[0] != 1 {
            bail!(
                "first TLS handshake message in QUIC Initial is {}, expected ClientHello",
                self.bytes[0]
            );
        }
        let body_len = ((self.bytes[1] as usize) << 16)
            | ((self.bytes[2] as usize) << 8)
            | (self.bytes[3] as usize);
        let needed = 4 + body_len;
        if self.bytes.len() < needed {
            return Ok(None);
        }
        Ok(Some(&self.bytes[..needed]))
    }
}

struct CompleteHello {
    sni: Option<String>,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct PendingConnection {
    lookup: Option<tokio::task::Id>,
    client_addr: SocketAddr,
    initial_dcid: Vec<u8>,
    datagrams: Vec<Vec<u8>>,
    buffered_bytes: usize,
    crypto: CryptoReassembly,
    /// The complete `ClientHello`, once accepted. Empty for migrated paths.
    hello: Vec<u8>,
    created: Instant,
    last_seen: Instant,
}

impl PendingConnection {
    fn new(client_addr: SocketAddr, initial_dcid: Vec<u8>, now: Instant) -> Self {
        Self {
            client_addr,
            initial_dcid,
            lookup: None,
            datagrams: Vec::new(),
            buffered_bytes: 0,
            crypto: CryptoReassembly::default(),
            hello: Vec::new(),
            created: now,
            last_seen: now,
        }
    }

    fn push_datagram(&mut self, datagram: Vec<u8>) -> Result<()> {
        if self.datagrams.len() >= MAX_PENDING_DATAGRAMS {
            bail!("too many pending Initial datagrams");
        }
        let new_buffered_bytes = self
            .buffered_bytes
            .checked_add(datagram.len())
            .ok_or_else(|| anyhow!("pending datagram byte count overflow"))?;
        if new_buffered_bytes > MAX_PENDING_BYTES {
            bail!("too many pending Initial bytes");
        }
        self.buffered_bytes = new_buffered_bytes;
        self.datagrams.push(datagram);
        Ok(())
    }
}

struct Connection {
    backend_addr: SocketAddr,
    hellos: AcceptedHellos,
    backend_socket: Arc<UdpSocket>,
    backend_writer: Option<SendQueue>,
    backend_task: tokio::task::JoinHandle<()>,
    client_addr: SocketAddr,
    initial_key_dcid: Vec<u8>,
    cids: HashSet<Vec<u8>>,
    created: Instant,
    last_seen: Instant,
    deadline: Option<Instant>,
    sni: Option<String>,
}

impl Connection {
    fn expired(&self, now: Instant, idle_timeout: Duration) -> bool {
        now.saturating_duration_since(self.last_seen) >= idle_timeout
            || self.deadline.is_some_and(|deadline| now >= deadline)
    }
}

struct BackendLookup {
    key: (SocketAddr, Vec<u8>),
    route: Route,
    result: Result<SocketAddr>,
}

struct Router {
    lookups: tokio::task::JoinSet<BackendLookup>,
    limits: Limits,
    pending_bytes: usize,
    sni_labels: sni_labels::SniLabels,
    metrics: metrics::Metrics,
    config: Arc<Config>,
    packet_pool: Arc<PacketPool>,
    idle_timeout: Duration,
    next_connection_id: usize,
    connections: HashMap<usize, Connection>,
    /// CIDs that backends chose. Clients must not be able to add to this, since
    /// short headers match any prefix.
    cid_routes: CidRoutes,
    /// Initial DCIDs that clients chose. Only used in long headers.
    initial_routes: HashMap<Vec<u8>, usize>,
    // A path retains its own upstream source port and reply destination.
    // Connections to one backend sharing a client address share this socket.
    lb_paths: HashMap<(SocketAddr, SocketAddr), usize>,
    client_routes: HashMap<SocketAddr, HashSet<usize>>,
    pending: HashMap<(SocketAddr, Vec<u8>), PendingConnection>,
    client_paths: ClientCounts,
    client_pending: ClientCounts,
}

impl Router {
    fn new(config: Arc<Config>, idle_timeout: Duration) -> Self {
        Self {
            config,
            lookups: tokio::task::JoinSet::new(),
            limits: Limits::default(),
            pending_bytes: 0,
            sni_labels: sni_labels::SniLabels::default(),
            metrics: metrics::Metrics::default(),
            packet_pool: Arc::new(PacketPool::default()),
            idle_timeout,
            next_connection_id: 0,
            connections: HashMap::new(),
            cid_routes: CidRoutes::default(),
            initial_routes: HashMap::new(),
            lb_paths: HashMap::new(),
            client_routes: HashMap::new(),
            pending: HashMap::new(),
            client_paths: ClientCounts::default(),
            client_pending: ClientCounts::default(),
        }
    }

    fn remove_pending(&mut self, key: &(SocketAddr, Vec<u8>)) -> Option<PendingConnection> {
        let pending = self.pending.remove(key)?;
        self.pending_bytes -= pending.buffered_bytes;
        self.client_pending.remove(pending.client_addr);
        self.metrics
            .for_peer(pending.client_addr)
            .remove_pending(pending.buffered_bytes);
        Some(pending)
    }

    fn record_sni(&mut self, peer: SocketAddr, sni: Option<&str>) {
        let label = match sni {
            Some(name) if self.config.rules.iter().any(|rule| rule.re.is_match(name)) => {
                self.sni_labels.label(name)
            }
            Some(_) => "<unknown>",
            None => "<missing>",
        };
        self.metrics
            .for_peer(peer)
            .sni
            .with_label_values(&[label])
            .inc();
    }

    fn set_config(&mut self, config: Arc<Config>) {
        self.config = config;
    }

    fn route_for_sni(&self, peer: SocketAddr, sni: Option<String>) -> Result<Route> {
        let protocol = Protocol::of(peer);
        let peer = peer_ip_v6(peer);
        if let Some(sni_ref) = sni.as_deref() {
            for rule in &self.config.rules {
                if !rule.re.is_match(sni_ref) {
                    continue;
                }
                match acl_action(&rule.acl, &peer) {
                    protos::AclAction::Unspecified => {
                        return Err(anyhow!("unspecified ACL action"));
                    }
                    protos::AclAction::Continue => {}
                    protos::AclAction::Drop => {
                        self.metrics
                            .for_protocol(protocol)
                            .blocked
                            .with_label_values(&[rule.pattern.as_ref(), "acl"])
                            .inc();
                        return Ok(Route {
                            backend: Backend::Null,
                            timeout: min_timeout(self.config.max_lifetime, rule.timeout),
                            sni,
                        });
                    }
                    protos::AclAction::Accept => {
                        return Ok(Route {
                            backend: rule.backend.clone(),
                            timeout: min_timeout(self.config.max_lifetime, rule.timeout),
                            sni,
                        });
                    }
                }
            }
        }
        Ok(Route {
            backend: match acl_action(&self.config.default.acl, &peer) {
                protos::AclAction::Accept => self.config.default.backend.clone(),
                protos::AclAction::Unspecified => bail!("unspecified default ACL action"),
                protos::AclAction::Drop | protos::AclAction::Continue => {
                    self.metrics
                        .for_protocol(protocol)
                        .blocked
                        .with_label_values(&[self.config.default.pattern.as_ref(), "acl"])
                        .inc();
                    Backend::Null
                }
            },
            timeout: min_timeout(self.config.max_lifetime, self.config.default.timeout),
            sni,
        })
    }

    async fn handle_datagram(
        &mut self,
        peer: SocketAddr,
        packet: &[u8],
        backend_events: &tokio::sync::mpsc::Sender<BackendDatagram>,
    ) -> Result<()> {
        self.metrics.for_peer(peer).client.received(packet.len());
        if packet.is_empty() {
            self.metrics.for_peer(peer).dropped("malformed", 1);
            debug!("dropping empty QUIC datagram from {peer}");
            return Ok(());
        }
        let (long, conn_id) = match self.packet_connection_id(peer, packet) {
            Ok(route) => route,
            Err(e) => {
                self.metrics.for_peer(peer).dropped("malformed", 1);
                debug!("dropping datagram with malformed QUIC header from {peer}: {e}");
                return Ok(());
            }
        };
        trace!("Got packet with CIDS {long:?}");

        // Decode before learned-CID and peer-affinity lookups. New CIDs are
        // delivered in encrypted frames, so they need not have been observed.
        let cid = match long.as_ref() {
            Some(long) => Some(long.dcid.as_slice()),
            None => packet.get(1..1 + quic_lb::CID_LEN),
        };
        let lb_addr = cid.and_then(|cid| self.lb_backend(cid));
        let is_initial = long.as_ref().is_some_and(|long| {
            long.version == QUIC_VERSION_1 && long.packet_type == QUIC_PACKET_TYPE_INITIAL
        });
        if is_initial && let Ok(initial) = decrypt_initial_packet(packet) {
            // This may open a new backend connection, so knowing the CID is not
            // enough. Require SNI routing unless this handshake already had it.
            let id = match lb_addr {
                Some(addr) => self
                    .lb_paths
                    .get(&(normalize_socket_addr(peer), addr))
                    .copied(),
                None => conn_id,
            };
            let conn = id.and_then(|id| self.connections.get(&id));
            if conn.is_none_or(|conn| !conn.hellos.contains_key(&initial.dcid)) {
                return self
                    .handle_initial(peer, packet, initial, backend_events)
                    .await;
            }
        }
        if let Some(addr) = lb_addr {
            let path_key = (normalize_socket_addr(peer), addr);
            if let Some(id) = self.lb_paths.get(&path_key).copied() {
                let conn = &self.connections[&id];
                if conn.expired(Instant::now(), self.idle_timeout) {
                    self.metrics.for_peer(peer).dropped("expired", 1);
                    return Ok(());
                }
                return self.forward_established_client_datagram(id, peer, packet);
            }
            // Clients can't migrate before the handshake completes.
            if is_initial {
                self.metrics.for_peer(peer).dropped("invalid_initial", 1);
                return Ok(());
            }
            if let Err(reason) = verify_client_datagram(packet, &AcceptedHellos::new()) {
                self.metrics.for_peer(peer).dropped(reason, 1);
                return Ok(());
            }
            let mut pending = PendingConnection::new(peer, Vec::new(), Instant::now());
            pending.push_datagram(packet.to_vec())?;
            return self
                .establish_and_flush(
                    pending,
                    Route {
                        backend: Backend::Udp { addr },
                        timeout: self.config.max_lifetime,
                        sni: None,
                    },
                    backend_events,
                )
                .await;
        }

        match conn_id {
            Some(id) => self.forward_established_client_datagram(id, peer, packet),
            None => self.handle_unrouted_client_datagram(peer, packet, long),
        }
    }

    fn lb_backend(&self, cid: &[u8]) -> Option<SocketAddr> {
        self.config.quic_lb.iter().find_map(|config| {
            let plaintext = config.codec.decrypt(cid)?;
            let id = u32::from_be_bytes(plaintext[..4].try_into().ok()?);
            config.servers.get(&id).copied()
        })
    }

    fn peer_connection_id(&self, peer: SocketAddr, now: Instant) -> Option<usize> {
        let ids = self.client_routes.get(&normalize_socket_addr(peer))?;
        let mut live = ids.iter().copied().filter(|id| {
            self.connections
                .get(id)
                .is_some_and(|conn| !conn.expired(now, self.idle_timeout))
        });
        let id = live.next()?;
        if live.next().is_some() {
            debug!("dropping datagram from ambiguous peer {peer}");
            return None;
        }
        Some(id)
    }

    fn forward_by_peer_affinity(
        &mut self,
        peer: SocketAddr,
        packet: &[u8],
        validate_initial: bool,
    ) -> Result<()> {
        let Some(id) = self.peer_connection_id(peer, Instant::now()) else {
            self.metrics.for_peer(peer).dropped("no_unique_peer", 1);
            debug!("no unique live peer affinity for {peer}");
            return Ok(());
        };
        if validate_initial {
            let conn = self.connections.get(&id).expect("live peer connection");
            if let Err(e) = decrypt_initial_packet_with_dcid(packet, Some(&conn.initial_key_dcid)) {
                self.metrics.for_peer(peer).dropped("invalid_initial", 1);
                debug!("dropping Initial from {peer} that does not match connection id={id}: {e}");
                return Ok(());
            }
        }
        debug!("forwarding datagram by peer affinity peer={peer} connection id={id}");
        self.forward_established_client_datagram(id, peer, packet)
    }

    fn is_client(&self, conn_id: usize, peer: SocketAddr) -> bool {
        self.connections
            .get(&conn_id)
            .is_some_and(|conn| socket_addrs_equal(conn.client_addr, peer))
    }

    /// Find the client's connection using this DCID in long headers.
    fn long_header_route(&self, peer: SocketAddr, dcid: &[u8]) -> Option<usize> {
        [self.cid_routes.get(dcid), self.initial_routes.get(dcid)]
            .into_iter()
            .flatten()
            .copied()
            .find(|id| self.is_client(*id, peer))
    }

    /// Find the client's connection by CID. Those of other clients are ignored,
    /// so that they can't get in the way of routing by address.
    fn packet_connection_id(
        &self,
        peer: SocketAddr,
        packet: &[u8],
    ) -> Result<(Option<LongPacketCids>, Option<usize>)> {
        let long = parse_long_packet_cids(packet)?;
        let conn_id = match long.as_ref() {
            Some(long) => self.long_header_route(peer, &long.dcid),
            // Short headers don't say how long the CID is.
            None => packet.get(1..).and_then(|bytes| {
                self.cid_routes
                    .match_prefix(bytes, |id| self.is_client(id, peer))
            }),
        };
        Ok((long, conn_id))
    }

    fn handle_backend_datagram(
        &mut self,
        sockets: &mut ProxySockets,
        datagram: BackendDatagram,
    ) -> Result<()> {
        let connection = self.connections.get_mut(&datagram.conn_id);
        let protocol = connection
            .as_ref()
            .map_or(datagram.protocol, |conn| Protocol::of(conn.client_addr));
        self.metrics
            .for_protocol(protocol)
            .backend
            .received(datagram.packet.len());
        let long = match parse_long_packet_cids(&datagram.packet) {
            Ok(long) => long,
            Err(e) => {
                self.metrics
                    .for_protocol(protocol)
                    .dropped("malformed_backend", 1);
                debug!(
                    "dropping backend datagram for connection id={} with malformed QUIC header: {e}",
                    datagram.conn_id
                );
                return Ok(());
            }
        };
        trace!(
            "Got backend packet for connection id={} with CIDS {long:?}",
            datagram.conn_id
        );
        let BackendDatagram {
            conn_id, packet, ..
        } = datagram;
        let retry_key_dcid = long
            .as_ref()
            .filter(|long| {
                long.version == QUIC_VERSION_1
                    && long.packet_type == QUIC_PACKET_TYPE_RETRY
                    && !long.scid.is_empty()
            })
            .map(|long| long.scid.clone());
        let new_cid = long.and_then(|long| (!long.scid.is_empty()).then_some(long.scid));
        let client_addr = {
            let Some(conn) = connection else {
                self.metrics
                    .for_protocol(protocol)
                    .dropped("stale_backend", 1);
                return Ok(());
            };
            let now = Instant::now();
            if conn.expired(now, self.idle_timeout) {
                self.metrics.for_protocol(protocol).dropped("expired", 1);
                return Ok(());
            }
            conn.last_seen = now;
            if let Some(dcid) = retry_key_dcid {
                conn.initial_key_dcid = dcid;
            }
            conn.client_addr
        };
        if let Some(cid) = new_cid {
            self.add_cid_route(conn_id, cid);
        }
        sockets.send_to_client(&packet, client_addr)?;
        trace!("forwarded backend datagram for connection id={conn_id}");
        Ok(())
    }

    /// Handle a datagram with an unknown CID that doesn't start a handshake.
    fn handle_unrouted_client_datagram(
        &mut self,
        peer: SocketAddr,
        packet: &[u8],
        long: Option<LongPacketCids>,
    ) -> Result<()> {
        let Some(long) = long else {
            return self.forward_by_peer_affinity(peer, packet, false);
        };
        if long.version == QUIC_VERSION_1
            && matches!(
                long.packet_type,
                QUIC_PACKET_TYPE_HANDSHAKE | QUIC_PACKET_TYPE_ZERO_RTT
            )
        {
            return self.forward_by_peer_affinity(peer, packet, false);
        }
        if long.version != QUIC_VERSION_1 || long.packet_type != QUIC_PACKET_TYPE_INITIAL {
            self.metrics.for_peer(peer).dropped("unsupported_packet", 1);
            debug!(
                "dropping unrouted long-header client datagram from {peer}: version={:#x} type={}",
                long.version, long.packet_type
            );
            return Ok(());
        }

        debug!("Initial from {peer} did not decrypt as a new connection");
        self.forward_by_peer_affinity(peer, packet, true)
    }

    /// Add an Initial to its pending handshake. Returns the `ClientHello` if
    /// that completed it, or the reason to drop the handshake.
    fn buffer_initial(
        &mut self,
        peer: SocketAddr,
        packet: &[u8],
        pending_key: &(SocketAddr, Vec<u8>),
        crypto_frames: Vec<(u64, &[u8])>,
    ) -> std::result::Result<Option<CompleteHello>, &'static str> {
        let now = Instant::now();
        let pending = self.pending.entry(pending_key.clone()).or_insert_with(|| {
            self.metrics.for_peer(peer).pending.inc();
            self.client_pending.add(peer);
            PendingConnection::new(peer, pending_key.1.clone(), now)
        });
        // Buffer first: a rejected datagram must not grow CID/CRYPTO state.
        pending
            .push_datagram(packet.to_vec())
            .map_err(|_| "pending_handshake_limit")?;
        self.pending_bytes += packet.len();
        self.metrics
            .for_peer(peer)
            .pending_bytes
            .add(i64::try_from(packet.len()).expect("datagram size fits i64"));
        pending.last_seen = now;
        // Validate these retransmissions against the accepted hello before flushing.
        if pending.lookup.is_some() {
            return Ok(None);
        }
        for (offset, data) in crypto_frames {
            pending
                .crypto
                .insert(offset, data)
                .map_err(|_| "crypto_fragment_limit")?;
        }
        let Some(hello) = pending
            .crypto
            .clienthello()
            .map_err(|_| "invalid_initial")?
        else {
            return Ok(None);
        };
        let sni = extract_tls_sni(hello).unwrap_or_else(|e| {
            warn!("using default backend for {peer} because ClientHello SNI parse failed: {e}");
            None
        });
        Ok(Some(CompleteHello {
            sni,
            bytes: hello.to_vec(),
        }))
    }

    async fn handle_initial(
        &mut self,
        peer: SocketAddr,
        packet: &[u8],
        decrypted: DecryptedInitial,
        backend_events: &tokio::sync::mpsc::Sender<BackendDatagram>,
    ) -> Result<()> {
        if packet.len() < MIN_INITIAL_DATAGRAM_SIZE {
            self.metrics.for_peer(peer).dropped("undersized_initial", 1);
            debug!("dropping undersized Initial datagram from {peer}");
            return Ok(());
        }
        let crypto_frames = match read_crypto_frames(&decrypted.payload) {
            Ok(frames) => frames,
            Err(e) => {
                self.metrics.for_peer(peer).dropped("invalid_frames", 1);
                debug!("dropping QUIC Initial with unparsable frames from {peer}: {e}");
                return Ok(());
            }
        };

        let pending_key = (normalize_socket_addr(peer), decrypted.dcid.clone());
        let buffered_count = self
            .pending
            .get(&pending_key)
            .map_or(0, |pending| pending.datagrams.len());
        if !self.pending.contains_key(&pending_key) {
            if self.client_pending.get(peer) >= self.limits.pending_handshakes_per_client {
                self.metrics
                    .for_peer(peer)
                    .dropped("client_pending_handshake_limit", 1);
                return Ok(());
            }
            if self.pending.len() >= self.limits.pending_handshakes {
                self.metrics
                    .for_peer(peer)
                    .dropped("pending_handshake_limit", 1);
                return Ok(());
            }
        }
        if self
            .pending_bytes
            .checked_add(packet.len())
            .is_none_or(|bytes| bytes > self.limits.pending_bytes)
        {
            self.metrics
                .for_peer(peer)
                .dropped("pending_bytes_limit", 1);
            return Ok(());
        }
        let progress = self.buffer_initial(peer, packet, &pending_key, crypto_frames);
        let CompleteHello { sni, bytes: hello } = match progress {
            Ok(Some(progress)) => progress,
            Ok(None) => {
                trace!("QUIC Initial from {peer} still pending");
                return Ok(());
            }
            Err(reason) => {
                self.remove_pending(&pending_key);
                self.metrics
                    .for_peer(peer)
                    .dropped(reason, buffered_count + 1);
                return Ok(());
            }
        };
        self.record_sni(peer, sni.as_deref());
        let route = self.route_for_sni(peer, sni)?;
        self.metrics
            .for_peer(peer)
            .routing_latency
            .observe(self.pending[&pending_key].created.elapsed().as_secs_f64() * 1000.0);
        if let Backend::Host(host) = &route.backend {
            if self.lookups.len() >= self.limits.pending_handshakes {
                self.remove_pending(&pending_key);
                self.metrics
                    .for_peer(peer)
                    .dropped("pending_handshake_limit", buffered_count + 1);
                return Ok(());
            }
            let host = host.clone();
            let timeout = self.pending_timeout();
            let pending = self
                .pending
                .get_mut(&pending_key)
                .expect("buffered Initial");
            pending.crypto = CryptoReassembly::default();
            pending.hello = hello;
            let remaining = timeout.saturating_sub(pending.created.elapsed());
            let task = self.lookups.spawn(async move {
                let result = tokio::time::timeout(remaining, resolve_one_addr(&host))
                    .await
                    .context("backend lookup timed out")
                    .and_then(|result| result);
                BackendLookup {
                    key: pending_key,
                    route,
                    result,
                }
            });
            pending.lookup = Some(task.id());
            return Ok(());
        }
        let mut pending = self.remove_pending(&pending_key).expect("buffered Initial");
        pending.hello = hello;
        self.flush_initial(pending, route, backend_events).await
    }

    fn pending_timeout(&self) -> Duration {
        self.config
            .handshake_timeout
            .unwrap_or(self.idle_timeout)
            .min(self.idle_timeout)
    }

    async fn finish_lookup(
        &mut self,
        id: tokio::task::Id,
        lookup: BackendLookup,
        backend_events: &tokio::sync::mpsc::Sender<BackendDatagram>,
    ) -> Result<()> {
        // Cleanup may have expired this peer/DCID and admitted a new handshake.
        if self.pending.get(&lookup.key).and_then(|p| p.lookup) != Some(id) {
            return Ok(());
        }
        let pending = self.remove_pending(&lookup.key).expect("matching lookup");
        if pending.created.elapsed() >= self.pending_timeout() {
            self.metrics
                .for_peer(pending.client_addr)
                .dropped("pending_timeout", pending.datagrams.len());
            return Ok(());
        }
        let addr = lookup.result.inspect_err(|_| {
            self.metrics
                .for_peer(pending.client_addr)
                .dropped("backend_dns", pending.datagrams.len());
        })?;
        let route = Route {
            backend: Backend::Udp { addr },
            ..lookup.route
        };
        self.flush_initial(pending, route, backend_events).await
    }

    async fn flush_initial(
        &mut self,
        pending: PendingConnection,
        route: Route,
        backend_events: &tokio::sync::mpsc::Sender<BackendDatagram>,
    ) -> Result<()> {
        // The backend may resolve conflicting fragments differently than we do.
        let accepted =
            AcceptedHellos::from([(pending.initial_dcid.clone(), pending.hello.clone())]);
        if let Some(reason) = pending
            .datagrams
            .iter()
            .find_map(|datagram| verify_client_datagram(datagram, &accepted).err())
        {
            self.metrics
                .for_peer(pending.client_addr)
                .dropped(reason, pending.datagrams.len());
            return Ok(());
        }
        self.establish_and_flush(pending, route, backend_events)
            .await
    }

    fn forward_established_client_datagram(
        &mut self,
        conn_id: usize,
        peer: SocketAddr,
        packet: &[u8],
    ) -> Result<()> {
        let Some(conn) = self.connections.get_mut(&conn_id) else {
            return Ok(());
        };
        let now = Instant::now();
        if conn.expired(now, self.idle_timeout) {
            self.metrics.for_peer(peer).dropped("expired", 1);
            return Ok(());
        }
        if let Err(reason) = verify_client_datagram(packet, &conn.hellos) {
            self.metrics.for_peer(peer).dropped(reason, 1);
            debug!("dropping datagram from {peer} for connection id={conn_id}: {reason}");
            return Ok(());
        }
        if Protocol::of(conn.client_addr) != Protocol::of(peer) {
            self.metrics.for_peer(conn.client_addr).active_paths.dec();
            self.metrics.for_peer(peer).active_paths.inc();
        }
        conn.client_addr = peer;
        conn.last_seen = now;
        send_or_queue(&conn.backend_socket, &mut conn.backend_writer, packet, None)
    }

    fn check_registration(
        &self,
        pending: &PendingConnection,
        existing_id: Option<usize>,
        conn_id: usize,
    ) -> bool {
        // Reject the entire registration before creating a socket, forwarding
        // buffered datagrams, or inserting its CID.
        let dcid = &pending.initial_dcid;
        if let Some(owner) = self
            .cid_routes
            .get(dcid)
            .or_else(|| self.initial_routes.get(dcid))
            && *owner != conn_id
        {
            debug!(
                "rejecting QUIC CID registration for connection id={conn_id}: owned by id={owner}"
            );
            self.metrics
                .for_peer(pending.client_addr)
                .dropped("cid_collision", pending.datagrams.len());
            return false;
        }
        let retained = existing_id.map(|id| &self.connections[&id].cids);
        if retained.is_none_or(|cids| !cids.contains(dcid))
            && retained.map_or(0, HashSet::len) >= self.limits.cids_per_path
            && self.lb_backend(dcid).is_none()
        {
            self.metrics.for_peer(pending.client_addr).cid_limit.inc();
            self.metrics
                .for_peer(pending.client_addr)
                .dropped("cid_limit", pending.datagrams.len());
            return false;
        }
        if let Some(id) = existing_id {
            let hellos = &self.connections[&id].hellos;
            let bytes: usize = hellos.values().map(Vec::len).sum();
            if hellos.len() >= self.limits.cids_per_path
                || bytes + pending.hello.len() > MAX_HELLO_BYTES_PER_PATH
            {
                self.metrics
                    .for_peer(pending.client_addr)
                    .dropped("clienthello_limit", pending.datagrams.len());
                return false;
            }
        }
        if existing_id.is_none() {
            if self.client_paths.get(pending.client_addr) >= self.limits.paths_per_client {
                self.metrics
                    .for_peer(pending.client_addr)
                    .dropped("client_path_limit", pending.datagrams.len());
                return false;
            }
            if self.connections.len() >= self.limits.paths {
                self.metrics
                    .for_peer(pending.client_addr)
                    .dropped("path_limit", pending.datagrams.len());
                return false;
            }
        }
        true
    }

    fn flush_existing_path(
        &mut self,
        id: usize,
        pending: PendingConnection,
        timeout: Option<Duration>,
    ) -> Result<()> {
        let now = Instant::now();
        let conn = self.connections.get_mut(&id).expect("indexed path");
        if conn.expired(now, self.idle_timeout) {
            self.metrics
                .for_peer(pending.client_addr)
                .dropped("expired", pending.datagrams.len());
            return Ok(());
        }
        if let Some(timeout) = timeout {
            let deadline = now + timeout;
            conn.deadline = Some(conn.deadline.map_or(deadline, |old| old.min(deadline)));
        }
        for datagram in &pending.datagrams {
            send_or_queue(
                &conn.backend_socket,
                &mut conn.backend_writer,
                datagram,
                None,
            )?;
        }
        conn.last_seen = now;
        conn.hellos
            .insert(pending.initial_dcid.clone(), pending.hello);
        self.add_initial_route(id, pending.initial_dcid);
        Ok(())
    }

    async fn establish_and_flush(
        &mut self,
        pending: PendingConnection,
        route: Route,
        backend_events: &tokio::sync::mpsc::Sender<BackendDatagram>,
    ) -> Result<()> {
        let Backend::Udp { addr } = route.backend else {
            self.metrics
                .for_peer(pending.client_addr)
                .dropped("null_backend", pending.datagrams.len());
            debug!(
                "dropping QUIC connection from {} with SNI {:?}: null backend",
                pending.client_addr, route.sni
            );
            return Ok(());
        };

        let path_key = (
            normalize_socket_addr(pending.client_addr),
            normalize_socket_addr(addr),
        );
        let lb_path = self.config.quic_lb.iter().any(|config| {
            config
                .servers
                .values()
                .any(|backend| *backend == path_key.1)
        });
        let addr = if lb_path { path_key.1 } else { addr };
        let existing_id = lb_path
            .then(|| self.lb_paths.get(&path_key).copied())
            .flatten()
            .or_else(|| {
                // After a Retry the client repeats its ClientHello, using the
                // CID that the backend gave it.
                let id = self.long_header_route(pending.client_addr, &pending.initial_dcid)?;
                socket_addrs_equal(self.connections[&id].backend_addr, addr).then_some(id)
            });
        let conn_id = existing_id.unwrap_or(self.next_connection_id);
        if !self.check_registration(&pending, existing_id, conn_id) {
            return Ok(());
        }
        if let Some(id) = existing_id {
            return self.flush_existing_path(id, pending, route.timeout);
        }
        self.next_connection_id += 1;
        let now = Instant::now();
        let deadline = route.timeout.map(|timeout| now + timeout);
        let backend_socket = Arc::new(connect_backend_socket(addr).await?);
        let backend_socket_addr = backend_socket
            .local_addr()
            .map_or_else(|e| format!("<unknown: {e}>"), |addr| addr.to_string());
        let backend_task = spawn_backend_reader(
            Protocol::of(pending.client_addr),
            conn_id,
            backend_socket.clone(),
            backend_events.clone(),
            self.packet_pool.clone(),
        );
        let initial_dcid = pending.initial_dcid.clone();
        self.connections.insert(
            conn_id,
            Connection {
                backend_addr: addr,
                hellos: if pending.hello.is_empty() {
                    AcceptedHellos::new()
                } else {
                    AcceptedHellos::from([(pending.initial_dcid.clone(), pending.hello)])
                },
                backend_socket: backend_socket.clone(),
                backend_writer: None,
                backend_task,
                client_addr: pending.client_addr,
                initial_key_dcid: pending.initial_dcid,
                cids: HashSet::new(),
                created: now,
                last_seen: now,
                deadline,
                sni: route.sni.clone(),
            },
        );
        self.client_paths.add(pending.client_addr);
        self.metrics.for_peer(pending.client_addr).paths.inc();
        self.metrics
            .for_peer(pending.client_addr)
            .active_paths
            .inc();
        self.add_initial_route(conn_id, initial_dcid);
        if lb_path {
            self.lb_paths.insert(path_key, conn_id);
        }
        self.client_routes
            .entry(normalize_socket_addr(pending.client_addr))
            .or_default()
            .insert(conn_id);
        debug!(
            "routing QUIC connection id={conn_id} peer={} sni={:?} backend={addr} backend_socket={backend_socket_addr}",
            pending.client_addr, route.sni
        );
        let conn = self
            .connections
            .get_mut(&conn_id)
            .expect("connection inserted");
        for datagram in pending.datagrams {
            send_or_queue(&backend_socket, &mut conn.backend_writer, &datagram, None)
                .context("flushing pending Initial datagram to backend")?;
        }
        Ok(())
    }

    /// Register the DCID of a handshake that passed `check_registration`.
    fn add_initial_route(&mut self, conn_id: usize, dcid: Vec<u8>) {
        if dcid.is_empty() || self.lb_backend(&dcid).is_some() {
            return;
        }
        if let Some(conn) = self.connections.get_mut(&conn_id)
            && conn.cids.insert(dcid.clone())
        {
            self.initial_routes.insert(dcid, conn_id);
        }
    }

    /// Register a CID that the backend chose.
    fn add_cid_route(&mut self, conn_id: usize, cid: Vec<u8>) {
        if cid.is_empty() || self.lb_backend(&cid).is_some() {
            return;
        }
        if let Some(conn) = self.connections.get_mut(&conn_id) {
            if self.cid_routes.get(&cid) == Some(&conn_id) {
                return;
            }
            if !conn.cids.contains(&cid) && conn.cids.len() >= self.limits.cids_per_path {
                self.metrics.for_peer(conn.client_addr).cid_limit.inc();
                return;
            }
            if !self.cid_routes.insert(cid.clone(), conn_id) {
                debug!("ignoring conflicting QUIC CID registration for connection id={conn_id}");
                return;
            }
            conn.cids.insert(cid);
        }
    }

    fn cleanup(&mut self) {
        let now = Instant::now();
        let expired: Vec<_> = self
            .connections
            .iter()
            .filter_map(|(conn_id, conn)| conn.expired(now, self.idle_timeout).then_some(*conn_id))
            .collect();
        for conn_id in expired {
            if let Some(conn) = self.connections.remove(&conn_id) {
                self.client_paths.remove(conn.client_addr);
                self.metrics.for_peer(conn.client_addr).active_paths.dec();
                debug!(
                    "forgetting QUIC connection id={conn_id} sni={:?} age_ms={} idle_ms={}",
                    conn.sni,
                    now.duration_since(conn.created).as_millis(),
                    now.duration_since(conn.last_seen).as_millis()
                );
                for cid in conn.cids {
                    if self.cid_routes.get(&cid) == Some(&conn_id) {
                        self.cid_routes.remove(&cid);
                    }
                    if self.initial_routes.get(&cid) == Some(&conn_id) {
                        self.initial_routes.remove(&cid);
                    }
                }
                let client = normalize_socket_addr(conn.client_addr);
                if let Some(ids) = self.client_routes.get_mut(&client) {
                    ids.remove(&conn_id);
                    if ids.is_empty() {
                        self.client_routes.remove(&client);
                    }
                }
                conn.backend_task.abort();
            }
        }

        self.lb_paths
            .retain(|_, id| self.connections.contains_key(id));

        let pending_timeout = self.pending_timeout();
        self.pending.retain(|_, pending| {
            let keep = now.duration_since(pending.last_seen) < pending_timeout
                && now.duration_since(pending.created) < pending_timeout;
            if !keep {
                self.pending_bytes -= pending.buffered_bytes;
                self.client_pending.remove(pending.client_addr);
                self.metrics
                    .for_peer(pending.client_addr)
                    .remove_pending(pending.buffered_bytes);
                self.metrics
                    .for_peer(pending.client_addr)
                    .dropped("pending_timeout", pending.datagrams.len());
                debug!(
                    "dropping pending QUIC Initial state from {} after {} ms",
                    pending.client_addr,
                    now.duration_since(pending.created).as_millis()
                );
            }
            keep
        });
    }
}

async fn connect_backend_socket(addr: SocketAddr) -> Result<UdpSocket> {
    let bind_addr = if addr.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let socket = bind_udp_socket(bind_addr, false)
        .with_context(|| format!("binding backend UDP socket for {addr}"))?;
    socket
        .connect(addr)
        .await
        .with_context(|| format!("connecting backend UDP socket to {addr}"))?;
    Ok(socket)
}

fn spawn_backend_reader(
    protocol: Protocol,
    conn_id: usize,
    socket: Arc<UdpSocket>,
    backend_events: tokio::sync::mpsc::Sender<BackendDatagram>,
    pool: Arc<PacketPool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Err(e) = socket.readable().await {
                warn!("backend UDP readiness failed for connection id={conn_id}: {e:#}");
                break;
            }
            // Wait for channel space before checking out a large receive buffer.
            let Ok(permit) = backend_events.reserve().await else {
                break;
            };
            let mut packet = pool.acquire();
            match socket.try_recv(packet.buffer_mut()) {
                Ok(len) => {
                    packet.set_len(len);
                    permit.send(BackendDatagram {
                        protocol,
                        conn_id,
                        packet,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    warn!("backend UDP recv failed for connection id={conn_id}: {e:#}");
                    break;
                }
            }
        }
    })
}

async fn mainloop(
    mut sockets: ProxySockets,
    mut router: Router,
    mut loader: config_loader::Loader<Config>,
) -> Result<()> {
    let metrics = metrics_push::start(
        router.metrics.registry.clone(),
        router.config.prometheus.clone(),
    )?;
    let mut client_buf = vec![0u8; MAX_DATAGRAM_SIZE];
    let (backend_tx, mut backend_rx) = tokio::sync::mpsc::channel::<BackendDatagram>(1024);
    let mut hups = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .expect("Registering SIGHUP");
    let mut cleanup = tokio::time::interval(Duration::from_secs(30));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            r = sockets.client.recv_from(&mut client_buf) => {
                let (n, peer) = match r {
                    Ok(r) => r,
                    Err(e) => {
                        router.metrics.errors.with_label_values(&["client_receive"]).inc();
                        error!("client UDP recv failed: {e:#}");
                        continue;
                    }
                };
                let packet = &client_buf[..n];
                if let Err(e) = router.handle_datagram(peer, packet, &backend_tx).await {
                    router.metrics.errors.with_label_values(&["client"]).inc();
                    warn!("handling client UDP datagram from {peer}: {e:#}");
                }
            }
            lookup = router.lookups.join_next_with_id(), if !router.lookups.is_empty() => {
                let (id, lookup) = lookup.context("missing backend lookup")??;
                if let Err(e) = router.finish_lookup(id, lookup, &backend_tx).await {
                    router.metrics.errors.with_label_values(&["backend"]).inc();
                    warn!("setting up resolved backend: {e:#}");
                }
            }
            datagram = backend_rx.recv() => {
                let Some(datagram) = datagram else {
                    return Err(anyhow!("backend datagram channel closed"));
                };
                if let Err(e) = router.handle_backend_datagram(&mut sockets, datagram) {
                    router.metrics.errors.with_label_values(&["backend"]).inc();
                    warn!("handling backend UDP datagram: {e:#}");
                }
            }
            _ = hups.recv() => loader.request()?,
            loaded = loader.next() => {
                router.set_config(Arc::new(loaded?));
                metrics.send_replace(router.config.prometheus.clone());
            }
            _ = cleanup.tick() => {
                router.cleanup();
            }
        }
    }
}

fn bind_udp_socket(addr: SocketAddr, dual_stack: bool) -> Result<UdpSocket> {
    UdpSocket::from_std(bind_std_udp_socket(addr, dual_stack)?)
        .context("converting UDP socket to tokio")
}

/// Bind a nonblocking UDP socket without needing a Tokio runtime.
fn bind_std_udp_socket(addr: SocketAddr, dual_stack: bool) -> Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(socket2::Protocol::UDP))
        .context("creating UDP socket")?;
    if addr.is_ipv6() {
        socket
            .set_only_v6(!dual_stack)
            .context("setting UDP socket dual-stack mode")?;
    }
    socket
        .bind(&addr.into())
        .with_context(|| format!("binding UDP socket to {addr}"))?;
    socket
        .set_nonblocking(true)
        .context("setting UDP socket nonblocking")?;
    Ok(socket.into())
}

// Not `#[tokio::main]`: that starts worker threads before the body runs, and
// privileges are dropped per thread.
fn main() -> Result<()> {
    let opt = Opt::parse();
    privs::check_root(opt.allow_root)?;

    tracing_subscriber::fmt()
        .with_env_filter(metrics_push::log_filter(&opt.verbose))
        .with_writer(std::io::stderr)
        .event_format(tracing_subscriber::fmt::format().with_ansi(false))
        .init();
    info!("HTTP/3 SNI Router {}", version::version_string());

    let client = bind_std_udp_socket(opt.listen, true)
        .with_context(|| format!("listening on UDP {}", opt.listen))?;

    privs::h3_drop(
        &opt.restrict_dirs
            .iter()
            .map(std::path::PathBuf::as_path)
            .collect::<Vec<_>>(),
    )?;
    // Every thread started from here on inherits the restrictions.
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting Tokio runtime")?
        .block_on(run(opt, client))
}

/// Serve traffic. Privileges must already have been dropped.
async fn run(opt: Opt, client: std::net::UdpSocket) -> Result<()> {
    let sockets = ProxySockets::from_std(client)?;
    debug!("Listening on UDP {}", sockets.client_addr()?);

    resolver::start_hosts_reload()?;
    let runtime = tokio::runtime::Handle::current();
    let (config, loader) =
        config_loader::Loader::start(opt.config, move |path| runtime.block_on(load_config(path)))
            .await?;
    let mut router = Router::new(Arc::new(config), Duration::from_millis(opt.idle_timeout_ms));
    router.limits = opt.limits;
    mainloop(sockets, router, loader).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const AEAD_TAG_LEN: usize = 16;

    #[test]
    fn resource_limit_flags_require_positive_values() -> Result<()> {
        let defaults = Opt::try_parse_from(["sni-router-h3", "-c", "h3.conf"])?;
        assert_eq!(defaults.limits.paths, Limits::default().paths);
        assert_eq!(
            defaults.limits.pending_handshakes,
            Limits::default().pending_handshakes
        );
        assert_eq!(
            defaults.limits.pending_bytes,
            Limits::default().pending_bytes
        );
        assert_eq!(
            defaults.limits.cids_per_path,
            Limits::default().cids_per_path
        );
        assert_eq!(
            defaults.limits.paths_per_client,
            Limits::default().paths_per_client
        );
        assert_eq!(
            defaults.limits.pending_handshakes_per_client,
            Limits::default().pending_handshakes_per_client
        );
        for flag in [
            "--max-paths",
            "--max-paths-per-client",
            "--max-pending-handshakes",
            "--max-pending-handshakes-per-client",
            "--max-pending-bytes",
            "--max-cids-per-path",
        ] {
            let parsed = Opt::try_parse_from(["sni-router-h3", "-c", "h3.conf", flag, "1"])?;
            assert!(
                [
                    parsed.limits.paths,
                    parsed.limits.paths_per_client,
                    parsed.limits.pending_handshakes,
                    parsed.limits.pending_handshakes_per_client,
                    parsed.limits.pending_bytes,
                    parsed.limits.cids_per_path
                ]
                .contains(&1)
            );
            for value in ["0", "-1", "invalid", &format!("{}0", usize::MAX)] {
                assert!(
                    Opt::try_parse_from(["sni-router-h3", "-c", "h3.conf", flag, value]).is_err()
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn pending_budgets_preserve_existing_state_and_release_on_completion_and_timeout()
    -> Result<()> {
        let config = make_config("default: < backend: < null: <> > >").await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        router.limits.pending_handshakes = 1;
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let peer = "127.0.0.1:40001".parse()?;
        let other = "127.0.0.1:40002".parse()?;
        let hello = minimal_clienthello_sni("good.example");
        let split = hello.len() / 2;
        let first =
            protected_initial_packet(b"initial1", b"client01", &crypto_frame(0, &hello[..split]));
        let key = (peer, b"initial1".to_vec());
        router.handle_datagram(peer, &first, &tx).await?;
        let second =
            protected_initial_packet(b"initial2", b"client02", &crypto_frame(0, &hello[..split]));
        router.handle_datagram(other, &second, &tx).await?;
        assert_eq!(router.pending.len(), 1);
        assert_eq!(router.pending_bytes, first.len());
        assert_eq!(
            router
                .metrics
                .ipv4
                .drops
                .with_label_values(&["pending_handshake_limit"])
                .get(),
            1
        );

        router.limits.pending_handshakes = 2;
        router.limits.pending_bytes = first.len();
        router.handle_datagram(other, &second, &tx).await?;
        let last_seen = router.pending[&key].last_seen;
        let suffix = protected_initial_packet(
            b"initial1",
            b"client03",
            &crypto_frame(split as u64, &hello[split..]),
        );
        router.handle_datagram(peer, &suffix, &tx).await?;
        assert_eq!(router.pending[&key].last_seen, last_seen);
        assert_eq!(router.pending_bytes, first.len());
        assert_eq!(
            router.metrics.ipv4.pending_bytes.get(),
            i64::try_from(first.len()).unwrap_or(i64::MAX)
        );
        assert_eq!(
            router
                .metrics
                .ipv4
                .drops
                .with_label_values(&["pending_bytes_limit"])
                .get(),
            2
        );

        router.limits.pending_bytes = first.len() + suffix.len();
        router.handle_datagram(peer, &suffix, &tx).await?;
        assert!(router.pending.is_empty());
        assert_eq!(router.pending_bytes, 0);
        assert_eq!(router.metrics.ipv4.pending_bytes.get(), 0);
        router.handle_datagram(other, &second, &tx).await?;
        router.pending.values_mut().next().unwrap().created =
            Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
        router.cleanup();
        assert!(router.pending.is_empty());
        assert_eq!(router.pending_bytes, 0);
        assert_eq!(router.metrics.ipv4.pending_bytes.get(), 0);
        router.handle_datagram(peer, &first, &tx).await?;
        assert_eq!(router.pending.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn oversized_and_invalid_pending_handshakes_release_all_state() -> Result<()> {
        let config = make_config("default: < backend: < null: <> > >").await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let peer = "127.0.0.1:40001".parse()?;
        // Distinct SCIDs must not accumulate after the datagram limit is hit.
        for n in 0..=MAX_PENDING_DATAGRAMS {
            let packet = protected_initial_packet(
                b"initial1",
                &(n as u64).to_be_bytes(),
                &crypto_frame(1, &[1]),
            );
            router.handle_datagram(peer, &packet, &tx).await?;
            if n < MAX_PENDING_DATAGRAMS {
                assert_eq!(
                    router.pending.values().next().unwrap().datagrams.len(),
                    n + 1
                );
            }
        }
        assert!(router.pending.is_empty());
        assert_eq!(router.pending_bytes, 0);
        // The per-handshake byte bound applies before the datagram count bound.
        let payload = crypto_frame(1, &vec![0; 60_000]);
        for _ in 0..3 {
            let packet = protected_initial_packet(b"initial2", b"", &payload);
            router.handle_datagram(peer, &packet, &tx).await?;
        }
        assert!(router.pending.is_empty());
        assert_eq!(router.pending_bytes, 0);
        let mut payload = Vec::new();
        for n in 0..=MAX_CRYPTO_FRAGMENTS {
            payload.extend(crypto_frame((n * 2 + 1) as u64, &[1]));
        }
        let packet = protected_initial_packet(b"initial3", b"client03", &payload);
        router.handle_datagram(peer, &packet, &tx).await?;
        assert!(router.pending.is_empty());
        assert_eq!(router.pending_bytes, 0);
        assert_eq!(
            router
                .metrics
                .ipv4
                .drops
                .with_label_values(&["crypto_fragment_limit"])
                .get(),
            1
        );
        let packet =
            protected_initial_packet(b"initial4", b"client04", &crypto_frame(0, &[2, 0, 0, 0]));
        router.handle_datagram(peer, &packet, &tx).await?;
        assert!(router.pending.is_empty());
        assert_eq!(router.pending_bytes, 0);
        assert_eq!(router.metrics.ipv4.pending.get(), 0);
        assert_eq!(router.metrics.ipv4.pending_bytes.get(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn path_limit_preserves_existing_traffic_and_cleanup_releases_capacity() -> Result<()> {
        let peer = "127.0.0.1:40001".parse()?;
        let other = "127.0.0.1:40002".parse()?;
        let (mut router, backend) = peer_fixture(peer).await?;
        router.limits.paths = 1;
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let initial = protected_initial_packet(
            b"another1",
            b"client02",
            &crypto_frame(0, &minimal_clienthello_sni("good.example")),
        );
        router.handle_datagram(other, &initial, &tx).await?;
        assert_backend_empty(&backend);
        assert_eq!(router.connections.len(), 1);
        assert_eq!(router.next_connection_id, 1);
        assert!(!router.initial_routes.contains_key(b"another1".as_slice()));
        assert!(!router.client_routes.contains_key(&other));
        assert_eq!(
            router
                .metrics
                .ipv4
                .drops
                .with_label_values(&["path_limit"])
                .get(),
            1
        );
        let packet = [b"\x40".as_slice(), b"original", b"payload"].concat();
        router.handle_datagram(peer, &packet, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, packet);
        router.connections.get_mut(&0).unwrap().deadline = Some(Instant::now());
        router.cleanup();
        router.handle_datagram(other, &initial, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, initial);
        assert_eq!(router.connections.len(), 1);
        assert_eq!(router.next_connection_id, 2);
        router.connections[&1].backend_task.abort();
        Ok(())
    }

    #[test]
    fn client_counts_group_ipv6_by_prefix_and_release_entries() -> Result<()> {
        let mut counts = ClientCounts::default();
        counts.add("[2001:db8::1]:1".parse()?);
        counts.add("[2001:db8::ffff:0:0:2]:2".parse()?);
        counts.add("[::ffff:192.0.2.1]:1".parse()?);
        assert_eq!(counts.get("[2001:db8::3]:3".parse()?), 2);
        assert_eq!(counts.get("[2001:db8:0:1::1]:1".parse()?), 0);
        assert_eq!(counts.get("192.0.2.1:2".parse()?), 1);
        assert_eq!(counts.get("192.0.2.2:1".parse()?), 0);
        counts.remove("[2001:db8::3]:3".parse()?);
        counts.remove("[2001:db8::3]:3".parse()?);
        counts.remove("192.0.2.1:2".parse()?);
        assert!(counts.0.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn one_client_cannot_exhaust_paths_or_pending_handshakes() -> Result<()> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let config = make_config(&format!(
            "default: < backend: < proxy: < addr: \"{}\" > > >",
            backend.local_addr()?
        ))
        .await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        router.limits.paths = 3;
        router.limits.paths_per_client = 2;
        router.limits.pending_handshakes = 3;
        router.limits.pending_handshakes_per_client = 2;
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let other: SocketAddr = "127.0.0.2:40001".parse()?;
        let hello = minimal_clienthello_sni("good.example");
        let (start, end) = hello.split_at(hello.len() / 2);

        // Varying the source port must not evade the limits.
        for n in 0..4u8 {
            let peer = SocketAddr::new("127.0.0.1".parse()?, 40001 + u16::from(n));
            let first = protected_initial_packet(&[n; 8], b"", &crypto_frame(0, start));
            router.handle_datagram(peer, &first, &tx).await?;
        }
        let first = protected_initial_packet(b"another1", b"", &crypto_frame(0, start));
        router.handle_datagram(other, &first, &tx).await?;
        assert_eq!(router.pending.len(), 3);

        // Completing a handshake releases its pending slot.
        let second =
            protected_initial_packet(b"another1", b"", &crypto_frame(start.len() as u64, end));
        router.handle_datagram(other, &second, &tx).await?;
        assert_eq!(router.connections.len(), 1);
        assert_eq!(router.client_pending.get(other), 0);
        let old = Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
        for pending in router.pending.values_mut() {
            pending.created = old;
        }
        router.cleanup();
        assert!(router.client_pending.0.is_empty());

        router.connections.get_mut(&0).unwrap().deadline = Some(Instant::now());
        router.cleanup();
        assert!(router.client_paths.0.is_empty());
        for n in 0..4u8 {
            let peer = SocketAddr::new("127.0.0.1".parse()?, 40001 + u16::from(n));
            let packet = protected_initial_packet(&[n; 8], b"", &crypto_frame(0, &hello));
            router.handle_datagram(peer, &packet, &tx).await?;
        }
        assert_eq!(router.connections.len(), 2);
        let packet = protected_initial_packet(b"another2", b"", &crypto_frame(0, &hello));
        router.handle_datagram(other, &packet, &tx).await?;
        assert_eq!(router.connections.len(), 3);
        for reason in ["client_path_limit", "client_pending_handshake_limit"] {
            let drops = router.metrics.ipv4.drops.with_label_values(&[reason]).get();
            assert_eq!(drops, 2, "{reason}");
        }
        for conn in router.connections.values() {
            conn.backend_task.abort();
        }
        Ok(())
    }

    #[tokio::test]
    async fn cid_limit_bounds_client_and_backend_aliases_without_stopping_forwarding() -> Result<()>
    {
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let peer = client.local_addr()?;
        let (mut router, backend) = peer_fixture(peer).await?;
        router.limits.cids_per_path = 2;
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        for scid in [b"client01".as_slice(), b"client02", b"client01"] {
            let mut packet = long_packet_with_cids(b"original", scid);
            packet[0] = 0xe0;
            router.handle_datagram(peer, &packet, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, packet);
        }
        for n in 0..128u64 {
            let mut packet = long_packet_with_cids(b"original", &n.to_be_bytes());
            packet[0] = 0xe0;
            router.handle_datagram(peer, &packet, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, packet);
            assert!(router.cid_routes.get(&n.to_be_bytes()).is_none());
        }
        assert_eq!(router.connections[&0].cids.len(), 1);
        assert_eq!(router.metrics.ipv4.cid_limit.get(), 0);
        let mut sockets = ProxySockets::new("127.0.0.1:0".parse()?)?;
        for scid in [b"server01", b"server02", b"server01"] {
            let reply = long_packet_with_cids(b"", scid);
            router.handle_backend_datagram(
                &mut sockets,
                BackendDatagram {
                    protocol: Protocol::Ipv4,
                    conn_id: 0,
                    packet: router.packet_pool.copy_packet(&reply),
                },
            )?;
            assert_eq!(receive_backend_packet(&client).await?, reply);
        }
        assert_eq!(router.connections[&0].cids.len(), 2);
        assert_eq!(router.initial_routes.get(b"original".as_slice()), Some(&0));
        assert_eq!(router.cid_routes.get(b"server01"), Some(&0));
        assert!(router.cid_routes.get(b"server02").is_none());
        assert!(router.cid_routes.get(b"client01").is_none());
        assert_eq!(router.metrics.ipv4.cid_limit.get(), 1);
        router.connections[&0].backend_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn shared_quic_lb_paths_apply_cid_limits_atomically_and_respect_path_limit() -> Result<()>
    {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = backend.local_addr()?;
        let mut config = make_config(&format!(
            "default: < backend: < proxy: < addr: \"{addr}\" > > >"
        ))
        .await?;
        let codec = quic_lb::Codec::new(0, &[0x55; 16])?;
        config.quic_lb.push(LbConfig {
            codec: codec.clone(),
            servers: HashMap::from([(123, addr)]),
        });
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        router.limits.paths = 1;
        router.limits.cids_per_path = 1;
        let peer = "127.0.0.1:40001".parse()?;
        let other = "127.0.0.1:40002".parse()?;
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let hello = crypto_frame(0, &minimal_clienthello_sni("good.example"));
        let first = protected_initial_packet(b"initial1", b"client01", &hello);
        router.handle_datagram(peer, &first, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, first);
        let second = protected_initial_packet(b"initial2", b"client01", &hello);
        router.handle_datagram(peer, &second, &tx).await?;
        assert_backend_empty(&backend);
        router.limits.cids_per_path = 2;
        router.handle_datagram(peer, &second, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, second);
        assert_eq!(router.connections.len(), 1);
        assert_eq!(router.connections[&0].cids.len(), 2);
        let last_seen = router.connections[&0].last_seen;
        let third = protected_initial_packet(b"initial3", b"client02", &hello);
        router.handle_datagram(peer, &third, &tx).await?;
        assert_backend_empty(&backend);
        assert_eq!(router.connections[&0].last_seen, last_seen);
        assert!(!router.initial_routes.contains_key(b"initial3".as_slice()));
        assert!(router.cid_routes.get(b"client02").is_none());
        assert_eq!(router.metrics.ipv4.cid_limit.get(), 2);
        let packet = routable_packet(&codec, 123, 1);
        router.handle_datagram(peer, &packet, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, packet);
        router.handle_datagram(other, &packet, &tx).await?;
        assert_backend_empty(&backend);
        assert_eq!(router.connections.len(), 1);
        assert_eq!(router.lb_paths.len(), 1);
        assert_eq!(
            router
                .metrics
                .ipv4
                .drops
                .with_label_values(&["path_limit"])
                .get(),
            1
        );
        assert_eq!(router.pending_bytes, 0);
        router.connections[&0].backend_task.abort();
        Ok(())
    }

    #[test]
    fn crypto_fragment_limit_allows_retransmissions_and_contiguous_progress() -> Result<()> {
        let mut crypto = CryptoReassembly::default();
        for n in 0..MAX_CRYPTO_FRAGMENTS {
            crypto.insert((n * 2 + 1) as u64, &[1])?;
        }
        crypto.insert(1, &[1, 1])?;
        assert!(
            crypto
                .insert((MAX_CRYPTO_FRAGMENTS * 2 + 1) as u64, &[1])
                .is_err()
        );
        assert_eq!(crypto.fragments.len(), MAX_CRYPTO_FRAGMENTS);
        crypto.insert(0, &vec![1; MAX_CRYPTO_FRAGMENTS * 2])?;
        assert!(crypto.fragments.is_empty());
        crypto.insert(1000, &[1])?;
        Ok(())
    }

    #[tokio::test]
    async fn sni_metric_labels_are_bounded_without_affecting_routing() -> Result<()> {
        let config = make_config(
            "rules: < regex: \".*\" backend: < null: <> > > default: < backend: < null: <> > >",
        )
        .await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        let peer = "127.0.0.1:1234".parse()?;
        for n in 0..1024 + 100 {
            router.record_sni(peer, Some(&format!("{n}.example")));
        }
        router.record_sni(peer, Some("0.example"));
        router.record_sni(peer, Some(&"x".repeat(256)));
        router.record_sni(peer, None);
        assert_eq!(
            router
                .metrics
                .ipv4
                .sni
                .with_label_values(&["<other>"])
                .get(),
            101
        );
        assert_eq!(
            router
                .metrics
                .ipv4
                .sni
                .with_label_values(&["0.example"])
                .get(),
            2
        );
        let families = router.metrics.registry.gather();
        let family = families
            .iter()
            .find(|family| family.name() == "sni")
            .unwrap();
        assert_eq!(family.get_metric().len(), 1024 + 2);
        assert_eq!(
            router
                .route_for_sni("127.0.0.1:1".parse()?, Some("new.example".to_owned()))?
                .sni
                .as_deref(),
            Some("new.example")
        );
        Ok(())
    }

    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "one end-to-end metrics scenario")]
    async fn metrics_track_routing_traffic_drops_and_expiry() -> Result<()> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let config = make_config(&format!(
            "rules: < regex: \"good[.]example\" backend: < proxy: < addr: \"{}\" > > > default: < backend: < null: <> > >",
            backend.local_addr()?
        )).await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        let peer = "127.0.0.1:12345".parse()?;
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let hello = minimal_clienthello_sni("good.example");
        let split = hello.len() / 2;
        let first = protected_initial_packet(b"initial1", b"", &crypto_frame(0, &hello[..split]));
        let second = protected_initial_packet(
            b"initial1",
            b"",
            &crypto_frame(split as u64, &hello[split..]),
        );
        router.handle_datagram(peer, &first, &tx).await?;
        assert_eq!(router.metrics.ipv4.pending.get(), 1);
        assert_eq!(router.metrics.ipv4.paths.get(), 0);
        router.handle_datagram(peer, &second, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, first);
        assert_eq!(receive_backend_packet(&backend).await?, second);
        assert_eq!(router.metrics.ipv4.pending.get(), 0);
        assert_eq!(router.metrics.ipv4.paths.get(), 1);
        assert_eq!(router.metrics.ipv4.active_paths.get(), 1);
        assert_eq!(
            router
                .metrics
                .ipv4
                .sni
                .with_label_values(&["good.example"])
                .get(),
            1
        );
        assert_eq!(router.metrics.ipv4.routing_latency.get_sample_count(), 1);
        assert_eq!(router.metrics.ipv4.client.datagrams.get(), 2);
        assert_eq!(
            router.metrics.ipv4.client.bytes.get(),
            (first.len() + second.len()) as u64
        );

        let denied = protected_initial_packet(
            b"initial2",
            b"",
            &crypto_frame(0, &minimal_clienthello_sni("other.example")),
        );
        router.handle_datagram(peer, &denied, &tx).await?;
        assert_eq!(
            router
                .metrics
                .ipv4
                .sni
                .with_label_values(&["<unknown>"])
                .get(),
            1
        );
        assert_eq!(
            router
                .metrics
                .ipv4
                .drops
                .with_label_values(&["null_backend"])
                .get(),
            1
        );
        assert_eq!(router.metrics.ipv4.paths.get(), 1);
        router.handle_datagram(peer, &[], &tx).await?;
        assert_eq!(
            router
                .metrics
                .ipv4
                .drops
                .with_label_values(&["malformed"])
                .get(),
            1
        );

        let mut sockets = ProxySockets::new("127.0.0.1:0".parse()?)?;
        let malformed = router.packet_pool.copy_packet(&[0x80]);
        router.handle_backend_datagram(
            &mut sockets,
            BackendDatagram {
                protocol: Protocol::Ipv4,
                conn_id: 0,
                packet: malformed,
            },
        )?;
        assert_eq!(router.metrics.ipv4.backend.datagrams.get(), 1);
        assert_eq!(router.metrics.ipv4.backend.bytes.get(), 1);
        assert_eq!(
            router
                .metrics
                .ipv4
                .drops
                .with_label_values(&["malformed_backend"])
                .get(),
            1
        );

        router.connections.get_mut(&0).unwrap().last_seen =
            Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
        router.cleanup();
        assert_eq!(router.metrics.ipv4.active_paths.get(), 0);
        assert_eq!(router.metrics.ipv4.paths.get(), 1);
        let incomplete =
            protected_initial_packet(b"initial3", b"", &crypto_frame(0, &hello[..split]));
        router.handle_datagram(peer, &incomplete, &tx).await?;
        assert_eq!(router.metrics.ipv4.pending.get(), 1);
        router.pending.values_mut().next().unwrap().created =
            Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
        router.cleanup();
        assert_eq!(router.metrics.ipv4.pending.get(), 0);
        assert_eq!(
            router
                .metrics
                .ipv4
                .drops
                .with_label_values(&["pending_timeout"])
                .get(),
            1
        );
        let families = router.metrics.registry.gather();
        assert!(
            families
                .iter()
                .any(|family| family.name() == "quic_active_paths")
        );
        Ok(())
    }

    #[tokio::test]
    async fn prometheus_settings_are_loaded_from_shared_config() -> Result<()> {
        let config = make_config(
            "default: < backend: < null: <> > > prometheus: < url: \"http://localhost:9091\" job: \"custom\" >",
        )
        .await?;
        assert_eq!(
            config.prometheus.as_ref().map(|p| p.url.as_str()),
            Some("http://localhost:9091")
        );
        Ok(())
    }

    #[tokio::test]
    async fn idle_and_channel_blocked_readers_do_not_hold_receive_buffers() -> Result<()> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let pool = Arc::new(PacketPool::default());
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let mut tasks = Vec::new();
        let mut addresses = Vec::new();
        for id in 0..64 {
            let socket = Arc::new(connect_backend_socket(backend.local_addr()?).await?);
            addresses.push(socket.local_addr()?);
            tasks.push(spawn_backend_reader(
                Protocol::Ipv4,
                id,
                socket,
                tx.clone(),
                pool.clone(),
            ));
        }
        tokio::task::yield_now().await;
        assert_eq!(
            pool.allocated(),
            0,
            "idle readers allocated receive buffers"
        );
        for addr in addresses {
            backend.send_to(b"reply", addr).await?;
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while rx.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        tokio::task::yield_now().await;
        assert_eq!(pool.allocated(), 1, "channel waiters held receive buffers");
        let datagram = rx.recv().await.unwrap();
        assert_eq!(&*datagram.packet, b"reply");
        for task in tasks {
            task.abort();
        }
        Ok(())
    }

    #[tokio::test]
    async fn pooled_backend_receive_preserves_large_datagrams() -> Result<()> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let socket = Arc::new(connect_backend_socket(backend.local_addr()?).await?);
        let pool = Arc::new(PacketPool::default());
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let task = spawn_backend_reader(Protocol::Ipv4, 7, socket.clone(), tx, pool.clone());
        let payload = vec![0xab; 60_000];
        backend.send_to(&payload, socket.local_addr()?).await?;
        let datagram = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await?
            .unwrap();
        assert_eq!(datagram.conn_id, 7);
        assert_eq!(&*datagram.packet, payload);
        drop(datagram);
        backend.send_to(&payload, socket.local_addr()?).await?;
        let datagram = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await?
            .unwrap();
        assert_eq!(&*datagram.packet, payload);
        assert_eq!(
            pool.allocated(),
            1,
            "second datagram did not reuse its buffer"
        );
        task.abort();
        Ok(())
    }

    async fn make_config(s: &str) -> Result<Config> {
        let tmp_dir = tempfile::TempDir::new()?;
        let config_file = tmp_dir.path().join("config.cfg");
        std::fs::write(&config_file, s)?;
        load_config(config_file.to_str().unwrap()).await
    }

    fn hex_to_vec(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn push_u16_len_prefixed(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(
            &u16::try_from(value.len())
                .expect("test vector length fits in u16")
                .to_be_bytes(),
        );
        out.extend_from_slice(value);
    }

    fn minimal_clienthello_sni(host: &str) -> Vec<u8> {
        let mut server_name_list = Vec::new();
        server_name_list.push(0);
        push_u16_len_prefixed(&mut server_name_list, host.as_bytes());

        let mut server_name_ext = Vec::new();
        push_u16_len_prefixed(&mut server_name_ext, &server_name_list);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0u16.to_be_bytes());
        push_u16_len_prefixed(&mut extensions, &server_name_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        push_u16_len_prefixed(&mut body, &extensions);

        let mut hello = Vec::new();
        hello.push(1);
        let len = body.len();
        hello.extend_from_slice(&[
            u8::try_from((len >> 16) & 0xff).unwrap(),
            u8::try_from((len >> 8) & 0xff).unwrap(),
            u8::try_from(len & 0xff).unwrap(),
        ]);
        hello.extend_from_slice(&body);
        hello
    }

    fn encode_varint(value: u64) -> Vec<u8> {
        if value < 64 {
            vec![u8::try_from(value).unwrap()]
        } else if value < 16_384 {
            let value = u16::try_from(value).unwrap() | 0x4000;
            value.to_be_bytes().to_vec()
        } else if value < 1_073_741_824 {
            let value = u32::try_from(value).unwrap() | 0x8000_0000;
            value.to_be_bytes().to_vec()
        } else {
            let value = value | 0xc000_0000_0000_0000;
            value.to_be_bytes().to_vec()
        }
    }

    fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x06];
        frame.extend_from_slice(&encode_varint(offset));
        frame.extend_from_slice(&encode_varint(u64::try_from(data.len()).unwrap()));
        frame.extend_from_slice(data);
        frame
    }

    fn long_packet_with_cids(dcid: &[u8], scid: &[u8]) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.push(0xc0);
        packet.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
        packet.push(u8::try_from(dcid.len()).unwrap());
        packet.extend_from_slice(dcid);
        packet.push(u8::try_from(scid.len()).unwrap());
        packet.extend_from_slice(scid);
        packet
    }

    fn protected_initial_packet(dcid: &[u8], scid: &[u8], payload: &[u8]) -> Vec<u8> {
        protected_initial_packet_with_key_dcid(dcid, scid, payload, dcid, 0)
    }

    fn protected_initial_packet_with_key_dcid(
        dcid: &[u8],
        scid: &[u8],
        payload: &[u8],
        key_dcid: &[u8],
        packet_number: u32,
    ) -> Vec<u8> {
        let key_bytes = initial_key_bytes(key_dcid).unwrap();
        let open = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_128_GCM, &key_bytes.key).unwrap(),
        );
        let hp = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &key_bytes.hp).unwrap();
        let packet_number_bytes = packet_number.to_be_bytes();
        let packet_number = u64::from(packet_number);

        let mut ciphertext = payload.to_vec();
        // Pad with PADDING frames. Headers only make the datagram larger.
        if ciphertext.len() < MIN_INITIAL_DATAGRAM_SIZE {
            ciphertext.resize(MIN_INITIAL_DATAGRAM_SIZE, 0);
        }
        let mut header = Vec::new();
        header.push(0xc3);
        header.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
        header.push(u8::try_from(dcid.len()).unwrap());
        header.extend_from_slice(dcid);
        header.push(u8::try_from(scid.len()).unwrap());
        header.extend_from_slice(scid);
        header.push(0);
        let packet_len = packet_number_bytes.len() + ciphertext.len() + AEAD_TAG_LEN;
        header.extend_from_slice(&encode_varint(u64::try_from(packet_len).unwrap()));
        let packet_number_offset = header.len();
        header.extend_from_slice(&packet_number_bytes);

        open.seal_in_place_append_tag(
            packet_nonce(&key_bytes.iv, packet_number),
            aead::Aad::from(&header),
            &mut ciphertext,
        )
        .unwrap();

        let mut packet = header;
        packet.extend_from_slice(&ciphertext);
        let sample_offset = packet_number_offset + 4;
        let mask = hp
            .new_mask(&packet[sample_offset..sample_offset + aead::quic::AES_128.sample_len()])
            .unwrap();
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..packet_number_bytes.len() {
            packet[packet_number_offset + i] ^= mask[i + 1];
        }
        packet
    }

    async fn receive_backend_packet(socket: &UdpSocket) -> Result<Vec<u8>> {
        let mut packet = vec![0; MAX_DATAGRAM_SIZE];
        let len = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut packet)).await??;
        packet.truncate(len);
        Ok(packet)
    }

    fn assert_backend_empty(socket: &UdpSocket) {
        let result = socket.try_recv(&mut [0; 2048]);
        assert!(matches!(result, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    async fn peer_fixture(peer: SocketAddr) -> Result<(Router, UdpSocket)> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let config = make_config(&format!(
            "default: < backend: < proxy: < addr: \"{}\" > > >",
            backend.local_addr()?
        ))
        .await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        let hello = minimal_clienthello_sni("good.example");
        let initial = protected_initial_packet(b"original", b"", &crypto_frame(0, &hello));
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        router.handle_datagram(peer, &initial, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, initial);
        Ok((router, backend))
    }

    fn opaque_long_packet(dcid: &[u8], packet_type: u8) -> Vec<u8> {
        let mut packet = long_packet_with_cids(dcid, b"");
        packet[0] = 0xc0 | (packet_type << 4);
        packet.push(17); // packet number plus opaque authentication tag
        packet.extend_from_slice(&[0; 17]);
        packet
    }

    #[tokio::test]
    async fn peer_affinity_forwards_unknown_cids_for_ipv4_and_ipv6() -> Result<()> {
        for (established, incoming) in [
            ("127.0.0.1:12345", "127.0.0.1:12345"),
            ("127.0.0.1:12345", "[::ffff:127.0.0.1]:12345"),
            ("[::1]:12345", "[::1]:12345"),
        ] {
            let (mut router, backend) = peer_fixture(established.parse()?).await?;
            let (tx, _rx) = tokio::sync::mpsc::channel(1);
            for packet in [
                opaque_long_packet(b"rotated1", QUIC_PACKET_TYPE_HANDSHAKE),
                opaque_long_packet(b"rotated2", QUIC_PACKET_TYPE_ZERO_RTT),
                [b"\x40".as_slice(), b"rotated3", b"payload"].concat(),
            ] {
                router
                    .handle_datagram(incoming.parse()?, &packet, &tx)
                    .await?;
                assert_eq!(receive_backend_packet(&backend).await?, packet);
            }
            for cid in [b"rotated1", b"rotated2", b"rotated3"] {
                assert_eq!(router.cid_routes.get(cid), None);
            }
            let last_seen = router.connections[&0].last_seen;
            let packet = opaque_long_packet(b"unknown1", QUIC_PACKET_TYPE_HANDSHAKE);
            router
                .handle_datagram("127.0.0.1:54321".parse()?, &packet, &tx)
                .await?;
            assert_backend_empty(&backend);
            assert_eq!(router.connections[&0].last_seen, last_seen);
        }
        Ok(())
    }

    #[tokio::test]
    async fn rotated_initial_validates_old_keys_and_forwards_coalesced_datagram() -> Result<()> {
        let peer = "127.0.0.1:12345".parse()?;
        let (mut router, backend) = peer_fixture(peer).await?;
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let initial =
            protected_initial_packet_with_key_dcid(b"rotated1", b"", &[0x01], b"original", 1);
        assert!(decrypt_initial_packet(&initial).is_err());
        assert!(decrypt_initial_packet_with_dcid(&initial, Some(b"original")).is_ok());
        let mut coalesced = initial.clone();
        coalesced.extend_from_slice(&opaque_long_packet(b"rotated1", QUIC_PACKET_TYPE_HANDSHAKE));
        coalesced.extend_from_slice(b"\x40rotated1application");
        router.handle_datagram(peer, &coalesced, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, coalesced);
        assert_eq!(router.cid_routes.get(b"rotated1"), None);
        let last_seen = router.connections[&0].last_seen;

        let mut corrupt = initial.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let wrong_key =
            protected_initial_packet_with_key_dcid(b"rotated2", b"", &[0x01], b"wrongkey", 1);
        let mut unsupported_version = opaque_long_packet(b"unknown1", QUIC_PACKET_TYPE_HANDSHAKE);
        unsupported_version[4] = 2;
        for packet in [
            vec![],
            corrupt,
            wrong_key,
            initial[..initial.len() - 1].to_vec(),
            vec![0xc0, 0, 0, 0, 1, 16, 42],
            unsupported_version,
            opaque_long_packet(b"unknown2", QUIC_PACKET_TYPE_RETRY),
        ] {
            router.handle_datagram(peer, &packet, &tx).await?;
            assert_backend_empty(&backend);
            assert_eq!(router.connections[&0].last_seen, last_seen);
        }
        Ok(())
    }

    #[tokio::test]
    async fn fresh_initial_keeps_sni_acl_routing_and_ambiguous_peers_drop() -> Result<()> {
        let first = UdpSocket::bind("127.0.0.1:0").await?;
        let second = UdpSocket::bind("127.0.0.1:0").await?;
        let config = make_config(&format!(
            r#"
            rules: < regex: "first[.]example" backend: < proxy: < addr: "{}" > > >
            rules: < regex: "second[.]example" backend: < proxy: < addr: "{}" > > >
            rules: < regex: "blocked[.]example" acl: < default_action: DROP >
                     backend: < proxy: < addr: "{}" > > >
            default: < backend: < null: <> > >
        "#,
            first.local_addr()?,
            second.local_addr()?,
            second.local_addr()?
        ))
        .await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        let peer = "127.0.0.1:12345".parse()?;
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let hello = minimal_clienthello_sni("first.example");
        let initial = protected_initial_packet(b"initial1", b"", &crypto_frame(0, &hello));
        router.handle_datagram(peer, &initial, &tx).await?;
        assert_eq!(receive_backend_packet(&first).await?, initial);

        // A fresh, fragmented ClientHello on the same peer must await its own SNI.
        let hello = minimal_clienthello_sni("second.example");
        let split = hello.len() / 2;
        let a = protected_initial_packet(b"initial2", b"", &crypto_frame(0, &hello[..split]));
        router.handle_datagram(peer, &a, &tx).await?;
        assert_backend_empty(&first);
        assert_backend_empty(&second);
        let b = protected_initial_packet_with_key_dcid(
            b"initial2",
            b"",
            &crypto_frame(u64::try_from(split)?, &hello[split..]),
            b"initial2",
            1,
        );
        router.handle_datagram(peer, &b, &tx).await?;
        assert_eq!(receive_backend_packet(&second).await?, a);
        assert_eq!(receive_backend_packet(&second).await?, b);
        assert_eq!(router.peer_connection_id(peer, Instant::now()), None);

        let hello = minimal_clienthello_sni("blocked.example");
        let denied = protected_initial_packet(b"initial3", b"", &crypto_frame(0, &hello));
        router.handle_datagram(peer, &denied, &tx).await?;
        assert_eq!(router.connections.len(), 2);
        let seen: Vec<_> = (0..2).map(|id| router.connections[&id].last_seen).collect();
        for packet in [
            opaque_long_packet(b"rotated1", QUIC_PACKET_TYPE_HANDSHAKE),
            opaque_long_packet(b"rotated2", QUIC_PACKET_TYPE_ZERO_RTT),
            b"\x40rotated3payload".to_vec(),
            protected_initial_packet_with_key_dcid(b"rotated4", b"", &[0x01], b"initial1", 1),
        ] {
            router.handle_datagram(peer, &packet, &tx).await?;
        }
        assert_backend_empty(&first);
        assert_backend_empty(&second);
        for (id, last_seen) in seen.into_iter().enumerate() {
            assert_eq!(router.connections[&id].last_seen, last_seen);
        }
        router.add_cid_route(0, b"backend1".to_vec());
        router.add_cid_route(1, b"backend2".to_vec());
        for (cid, backend) in [(b"backend1", &first), (b"backend2", &second)] {
            let packet = [b"\x40".as_slice(), cid, b"payload"].concat();
            router.handle_datagram(peer, &packet, &tx).await?;
            assert_eq!(receive_backend_packet(backend).await?, packet);
            assert_eq!(router.peer_connection_id(peer, Instant::now()), None);
        }
        Ok(())
    }

    #[tokio::test]
    async fn affinity_excludes_expired_routes_and_peer_reuse_is_safe() -> Result<()> {
        let peer = "127.0.0.1:12345".parse()?;
        let (mut router, backend) = peer_fixture(peer).await?;
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        router.connections.get_mut(&0).unwrap().deadline = Some(Instant::now());
        assert_eq!(router.peer_connection_id(peer, Instant::now()), None);
        let packet = opaque_long_packet(b"unknown1", QUIC_PACKET_TYPE_HANDSHAKE);
        let last_seen = router.connections[&0].last_seen;
        router.handle_datagram(peer, &packet, &tx).await?;
        assert_backend_empty(&backend);
        assert_eq!(router.connections[&0].last_seen, last_seen);

        let hello = minimal_clienthello_sni("good.example");
        let initial = protected_initial_packet(b"newstart", b"", &crypto_frame(0, &hello));
        router.handle_datagram(peer, &initial, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, initial);
        assert_eq!(router.peer_connection_id(peer, Instant::now()), Some(1));
        router.cleanup();
        assert_eq!(router.client_routes[&peer], HashSet::from([1]));
        router.handle_datagram(peer, &packet, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, packet);
        router.connections.get_mut(&1).unwrap().last_seen =
            Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
        let last_seen = router.connections[&1].last_seen;
        router.handle_datagram(peer, &packet, &tx).await?;
        assert_backend_empty(&backend);
        assert_eq!(router.connections[&1].last_seen, last_seen);
        router.cleanup();
        assert!(!router.client_routes.contains_key(&peer));
        Ok(())
    }

    #[tokio::test]
    async fn equivalent_sni_spellings_cannot_dodge_acl() -> Result<()> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = backend.local_addr()?;
        let config = make_config(&format!(
            r#"
            rules: < regex: "admin[.]example" acl: < default_action: DROP >
                     backend: < proxy: < addr: "{addr}" > > >
            default: < backend: < proxy: < addr: "{addr}" > > >
        "#
        ))
        .await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let peer = "127.0.0.1:40001".parse()?;
        for (n, sni) in ["admin.example", "ADMIN.example", "admin.example."]
            .into_iter()
            .enumerate()
        {
            let hello = crypto_frame(0, &minimal_clienthello_sni(sni));
            let initial = protected_initial_packet(&n.to_be_bytes(), b"", &hello);
            router.handle_datagram(peer, &initial, &tx).await?;
            assert!(router.connections.is_empty(), "{sni} accepted");
        }
        assert_backend_empty(&backend);
        Ok(())
    }

    /// Router where only `www.example` is allowed, sharing its backend with
    /// `admin.example`.
    async fn acl_fixture(codec: Option<&quic_lb::Codec>) -> Result<(Router, UdpSocket)> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = backend.local_addr()?;
        let mut config = make_config(&format!(
            r#"
            rules: < regex: "admin[.]example" acl: < default_action: DROP >
                     backend: < proxy: < addr: "{addr}" > > >
            rules: < regex: "www[.]example" backend: < proxy: < addr: "{addr}" > > >
            default: < backend: < null: <> > >
        "#
        ))
        .await?;
        if let Some(codec) = codec {
            config.quic_lb.push(LbConfig {
                codec: codec.clone(),
                servers: HashMap::from([(123, addr)]),
            });
        }
        let router = Router::new(Arc::new(config), Duration::from_secs(60));
        Ok((router, backend))
    }

    #[tokio::test]
    async fn known_cids_do_not_exempt_new_clienthellos_from_acl() -> Result<()> {
        let (mut router, backend) = acl_fixture(None).await?;
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let peer = "127.0.0.1:40001".parse()?;
        let www = minimal_clienthello_sni("www.example");
        let admin = minimal_clienthello_sni("admin.example");
        let packet = |dcid: &[u8], number, offset: usize, data: &[u8]| {
            protected_initial_packet_with_key_dcid(
                dcid,
                b"",
                &crypto_frame(offset as u64, data),
                dcid,
                number,
            )
        };
        let first = packet(b"initial1", 0, 0, &www);
        router.handle_datagram(peer, &first, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, first);
        router.add_cid_route(0, b"backend1".to_vec());

        // Retransmissions, also partial ones, acknowledgements, and Initials
        // using the original keys with the backend's CID still work.
        let allowed = [
            first.clone(),
            packet(b"initial1", 1, 20, &www[20..]),
            packet(b"initial1", 2, www.len(), b"more"),
            protected_initial_packet_with_key_dcid(b"initial1", b"", &[1], b"initial1", 3),
            protected_initial_packet_with_key_dcid(b"backend1", b"", &[1], b"initial1", 4),
        ];
        for packet in &allowed {
            router.handle_datagram(peer, packet, &tx).await?;
            assert_eq!(&receive_backend_packet(&backend).await?, packet);
        }

        let mut coalesced = opaque_long_packet(b"initial1", QUIC_PACKET_TYPE_HANDSHAKE);
        coalesced.extend(packet(b"initial1", 5, 0, &admin));
        let mut other_cid = opaque_long_packet(b"initial1", QUIC_PACKET_TYPE_HANDSHAKE);
        other_cid.extend(packet(b"initial9", 5, 0, &www));
        let mut other_version = packet(b"initial1", 5, 0, &admin);
        other_version[1..5].copy_from_slice(&0x6b33_43cf_u32.to_be_bytes());
        // The backend may recover a packet number that we can't.
        let unreadable = protected_initial_packet_with_key_dcid(
            b"initial1",
            b"",
            &crypto_frame(0, &admin),
            b"wrongkey",
            6,
        );
        for (packet, reason, count) in [
            (packet(b"initial1", 5, 0, &admin), "clienthello_mismatch", 1),
            (
                packet(b"initial1", 5, 20, &admin[20..]),
                "clienthello_mismatch",
                2,
            ),
            (coalesced, "clienthello_mismatch", 3),
            (unreadable, "clienthello_mismatch", 4),
            (other_cid, "coalesced_cid_mismatch", 1),
            (other_version, "unsupported_packet", 1),
            // A CID chosen by the backend is no better.
            (packet(b"backend1", 5, 0, &admin), "null_backend", 1),
        ] {
            router.handle_datagram(peer, &packet, &tx).await?;
            assert_backend_empty(&backend);
            let drops = router.metrics.ipv4.drops.with_label_values(&[reason]).get();
            assert_eq!(drops, count, "{reason}");
        }
        assert_eq!(router.connections.len(), 1);
        router.connections[&0].backend_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn undersized_initials_do_not_allocate_state() -> Result<()> {
        let (mut router, backend) = acl_fixture(None).await?;
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let peer = "127.0.0.1:40001".parse()?;
        // Synthetic decrypted packet, since only the datagram size matters.
        let initial = || DecryptedInitial {
            dcid: b"initial1".to_vec(),
            payload: crypto_frame(0, &minimal_clienthello_sni("www.example")),
        };
        let datagram = [0; MIN_INITIAL_DATAGRAM_SIZE];
        router
            .handle_initial(peer, &datagram[1..], initial(), &tx)
            .await?;
        assert_backend_empty(&backend);
        assert!(router.connections.is_empty() && router.pending.is_empty());
        let drops = &router.metrics.ipv4.drops;
        assert_eq!(drops.with_label_values(&["undersized_initial"]).get(), 1);
        router
            .handle_initial(peer, &datagram, initial(), &tx)
            .await?;
        assert_eq!(receive_backend_packet(&backend).await?, datagram);
        router.connections[&0].backend_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn conflicting_clienthello_fragments_are_not_forwarded() -> Result<()> {
        let (mut router, backend) = acl_fixture(None).await?;
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let peer = "127.0.0.1:40001".parse()?;
        let www = minimal_clienthello_sni("www.example");
        let mut conflict = www.clone();
        *conflict.last_mut().unwrap() ^= 1;
        for (offset, data) in [(20u64, &conflict[20..]), (0, &www[..])] {
            // Hold back the start, so that the first packet stays pending.
            let packet = protected_initial_packet(b"initial1", b"", &crypto_frame(offset, data));
            router.handle_datagram(peer, &packet, &tx).await?;
        }
        assert_backend_empty(&backend);
        assert!(router.connections.is_empty());
        assert!(router.pending.is_empty());
        let drops = &router.metrics.ipv4.drops;
        assert_eq!(drops.with_label_values(&["clienthello_mismatch"]).get(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn fragmented_clienthello_after_retry_stays_on_path() -> Result<()> {
        let codec = quic_lb::Codec::new(0, &[0x55; 16])?;
        let lb_cid = routable_packet(&codec, 123, 1)[1..=quic_lb::CID_LEN].to_vec();
        for (codec, retry_cid) in [
            (None, b"retrycid".to_vec()),
            (Some(&codec), b"retrycid".to_vec()),
            (Some(&codec), lb_cid),
        ] {
            let client = UdpSocket::bind("127.0.0.1:0").await?;
            let peer = client.local_addr()?;
            let (mut router, backend) = acl_fixture(codec).await?;
            let (tx, _rx) = tokio::sync::mpsc::channel(8);
            let www = minimal_clienthello_sni("www.example");
            let first = protected_initial_packet(b"initial1", b"", &crypto_frame(0, &www));
            router.handle_datagram(peer, &first, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, first);

            let mut retry = long_packet_with_cids(b"", &retry_cid);
            retry[0] = 0xf0;
            retry.extend_from_slice(b"token-and-tag-placeholder");
            let packet = router.packet_pool.copy_packet(&retry);
            let mut sockets = ProxySockets::new("127.0.0.1:0".parse()?)?;
            let datagram = BackendDatagram {
                protocol: Protocol::Ipv4,
                conn_id: 0,
                packet,
            };
            router.handle_backend_datagram(&mut sockets, datagram)?;

            let a = protected_initial_packet(&retry_cid, b"", &crypto_frame(0, &www[..30]));
            let b = protected_initial_packet(&retry_cid, b"", &crypto_frame(30, &www[30..]));
            router.handle_datagram(peer, &a, &tx).await?;
            router.handle_datagram(peer, &b, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, a);
            assert_eq!(receive_backend_packet(&backend).await?, b);
            // Retransmitting only a part doesn't need the rest again.
            router.handle_datagram(peer, &b, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, b);
            assert_eq!(router.connections.len(), 1);
            router.connections[&0].backend_task.abort();
        }
        Ok(())
    }

    #[tokio::test]
    async fn quic_lb_cids_do_not_exempt_new_clienthellos_from_acl() -> Result<()> {
        let codec = quic_lb::Codec::new(0, &[0x55; 16])?;
        let (mut router, backend) = acl_fixture(Some(&codec)).await?;
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let peer = "127.0.0.1:40001".parse()?;
        let migrated = routable_packet(&codec, 123, 1);
        let cid = &migrated[1..=quic_lb::CID_LEN];
        let admin = crypto_frame(0, &minimal_clienthello_sni("admin.example"));
        let denied = protected_initial_packet(cid, b"", &admin);
        let mut coalesced = opaque_long_packet(cid, QUIC_PACKET_TYPE_HANDSHAKE);
        coalesced.extend(&denied);
        let old_keys = protected_initial_packet_with_key_dcid(cid, b"", &[1], b"original", 1);

        // Without a path, and then with one.
        for paths in [0, 1] {
            for packet in [&denied, &coalesced] {
                router.handle_datagram(peer, packet, &tx).await?;
            }
            if paths == 0 {
                router.handle_datagram(peer, &old_keys, &tx).await?;
            }
            assert_backend_empty(&backend);
            assert_eq!(router.connections.len(), paths);
            for packet in [&migrated, &old_keys] {
                router.handle_datagram(peer, packet, &tx).await?;
                assert_eq!(&receive_backend_packet(&backend).await?, packet);
            }
        }
        assert_eq!(router.connections.len(), 1);
        router.connections[&0].backend_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn clients_cannot_claim_cid_prefixes() -> Result<()> {
        let victim = "127.0.0.1:40001".parse()?;
        let (mut router, backend) = peer_fixture(victim).await?;
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let attacker = "127.0.0.2:40001".parse()?;
        let hello = crypto_frame(0, &minimal_clienthello_sni("good.example"));
        // Try to claim all one byte CIDs, in every way a client can.
        for n in 0..=u8::MAX {
            let peer = SocketAddr::new(Ipv6Addr::from(u128::from(n) << 64).into(), 1);
            let initial = protected_initial_packet(&[n], &[n], &hello);
            router.handle_datagram(peer, &initial, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, initial);
            let mut packet = long_packet_with_cids(&[n], &[n ^ 1]);
            packet[0] = 0xe0;
            router.handle_datagram(peer, &packet, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, packet);
        }
        // A backend with short CIDs may also give some to the attacker.
        let initial = protected_initial_packet(b"attacker", b"", &hello);
        router.handle_datagram(attacker, &initial, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, initial);
        let id = router.peer_connection_id(attacker, Instant::now()).unwrap();
        router.add_cid_route(id, b"r".to_vec());
        router.add_cid_route(0, b"known".to_vec());
        router.add_cid_route(id, b"known-longer".to_vec());

        for cid in [b"rotated1".as_slice(), b"known-longer"] {
            let packet = [b"\x40", cid, b"payload"].concat();
            router.handle_datagram(victim, &packet, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, packet);
        }
        // The victim's CID is found even when its address is ambiguous.
        let initial = protected_initial_packet(b"another1", b"", &hello);
        router.handle_datagram(victim, &initial, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, initial);
        let packet = b"\x40known-longer";
        router.handle_datagram(victim, packet, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, packet);
        for conn in router.connections.values() {
            conn.backend_task.abort();
        }
        Ok(())
    }

    #[tokio::test]
    async fn cid_collisions_preserve_owner_during_registration_and_cleanup() -> Result<()> {
        for quic_lb_enabled in [false, true] {
            let client = UdpSocket::bind("127.0.0.1:0").await?;
            let peer = client.local_addr()?;
            let other_client = UdpSocket::bind("127.0.0.1:0").await?;
            let other_peer = other_client.local_addr()?;
            let (mut router, backend) = peer_fixture(peer).await?;
            if quic_lb_enabled {
                let mut config = make_config(&format!(
                    "default: < backend: < proxy: < addr: \"{}\" > > >",
                    backend.local_addr()?
                ))
                .await?;
                config.quic_lb.push(LbConfig {
                    codec: quic_lb::Codec::new(0, &[0x55; 16])?,
                    servers: HashMap::from([(123, backend.local_addr()?)]),
                });
                router.set_config(Arc::new(config));
            }
            let (tx, _rx) = tokio::sync::mpsc::channel(8);
            router.add_cid_route(0, b"original".to_vec());
            let hello = crypto_frame(0, &minimal_clienthello_sni("good.example"));
            let clash = protected_initial_packet(b"original", b"", &hello);
            router.handle_datagram(other_peer, &clash, &tx).await?;
            assert_backend_empty(&backend);
            assert_eq!(router.connections.len(), 1);
            assert_eq!(router.next_connection_id, 1);
            assert_eq!(router.cid_routes.get(b"original"), Some(&0));
            assert!(!router.client_routes.contains_key(&other_peer));
            assert_eq!(
                router
                    .metrics
                    .ipv4
                    .drops
                    .with_label_values(&["cid_collision"])
                    .get(),
                1
            );

            // Establish another path with unique CIDs.
            let initial = protected_initial_packet(b"another1", b"client02", &hello);
            router.handle_datagram(other_peer, &initial, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, initial);
            assert_eq!(router.initial_routes.get(b"another1".as_slice()), Some(&1));

            if quic_lb_enabled {
                // A new handshake reusing an existing QUIC-LB path must also
                // reject collisions before forwarding or registering any CID.
                let last_seen = router.connections[&1].last_seen;
                let shared = protected_initial_packet(b"original", b"client03", &hello);
                router.handle_datagram(other_peer, &shared, &tx).await?;
                assert_backend_empty(&backend);
                assert_eq!(router.connections[&1].last_seen, last_seen);
                assert!(!router.connections[&1].cids.contains(b"original".as_slice()));
            }

            // Later client and backend headers cannot claim an existing CID.
            let mut packet = long_packet_with_cids(b"another1", b"original");
            packet[0] = 0xe0;
            router.handle_datagram(other_peer, &packet, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, packet);
            let mut sockets = ProxySockets::new("127.0.0.1:0".parse()?)?;
            let reply = long_packet_with_cids(b"client02", b"original");
            router.handle_backend_datagram(
                &mut sockets,
                BackendDatagram {
                    protocol: Protocol::Ipv4,
                    conn_id: 1,
                    packet: router.packet_pool.copy_packet(&reply),
                },
            )?;
            assert_eq!(receive_backend_packet(&other_client).await?, reply);
            assert_eq!(router.cid_routes.get(b"original"), Some(&0));
            assert!(!router.connections[&1].cids.contains(b"original".as_slice()));

            // Re-registering a CID for its owner is harmless.
            router.add_cid_route(0, b"original".to_vec());
            assert_eq!(router.cid_routes.get(b"original"), Some(&0));
            router.connections.get_mut(&1).unwrap().deadline = Some(Instant::now());
            router.cleanup();
            assert_eq!(router.cid_routes.get(b"original"), Some(&0));
            assert!(!router.initial_routes.contains_key(b"another1".as_slice()));
            let packet = [b"\x40".as_slice(), b"original", b"payload"].concat();
            router.handle_datagram(peer, &packet, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, packet);

            // Once the owner is removed, the CID is available again.
            router.connections.get_mut(&0).unwrap().deadline = Some(Instant::now());
            router.cleanup();
            router.handle_datagram(other_peer, &clash, &tx).await?;
            assert_eq!(receive_backend_packet(&backend).await?, clash);
            assert!(router.cid_routes.get(b"original").is_none());
            assert_eq!(router.initial_routes.get(b"original".as_slice()), Some(&2));
            router.connections[&2].backend_task.abort();
        }
        Ok(())
    }

    #[tokio::test]
    async fn expired_known_cids_drop_both_directions_without_refreshing_state() -> Result<()> {
        for lifetime_expired in [false, true] {
            let client = UdpSocket::bind("127.0.0.1:0").await?;
            let peer = client.local_addr()?;
            let (mut router, backend) = peer_fixture(peer).await?;
            let (tx, _rx) = tokio::sync::mpsc::channel(1);
            let conn = router.connections.get_mut(&0).unwrap();
            if lifetime_expired {
                conn.deadline = Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
            } else {
                conn.last_seen = Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
            }
            let last_seen = conn.last_seen;
            let initial_key_dcid = conn.initial_key_dcid.clone();
            let cids = conn.cids.clone();
            assert!(conn.expired(Instant::now(), router.idle_timeout));

            // A known destination CID must not bypass expiry or learn its SCID.
            let mut packet = long_packet_with_cids(b"original", b"client01");
            packet[0] = 0xe0;
            router.handle_datagram(peer, &packet, &tx).await?;
            assert_backend_empty(&backend);
            assert!(router.connections[&0].backend_writer.is_none());

            // An expired backend reply must not refresh activity, learn a CID,
            // update Retry keys, or enter the client send queue.
            let mut sockets = ProxySockets::new("127.0.0.1:0".parse()?)?;
            let mut retry = long_packet_with_cids(b"", b"retrycid");
            retry[0] = 0xf0;
            router.handle_backend_datagram(
                &mut sockets,
                BackendDatagram {
                    protocol: Protocol::Ipv4,
                    conn_id: 0,
                    packet: router.packet_pool.copy_packet(&retry),
                },
            )?;
            assert_backend_empty(&client);
            assert!(sockets.writer.is_none());
            let conn = &router.connections[&0];
            assert_eq!(conn.last_seen, last_seen);
            assert_eq!(conn.initial_key_dcid, initial_key_dcid);
            assert_eq!(conn.cids, cids);
            assert!(router.cid_routes.get(b"client01").is_none());
            assert!(router.cid_routes.get(b"retrycid").is_none());
            assert_eq!(
                router
                    .metrics
                    .ipv4
                    .drops
                    .with_label_values(&["expired"])
                    .get(),
                2
            );

            // In particular, idle state must remain eligible for cleanup.
            router.cleanup();
            assert!(router.connections.is_empty());
            assert!(router.client_routes.is_empty());
            assert!(router.initial_routes.is_empty());
            assert_eq!(router.metrics.ipv4.active_paths.get(), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn backend_retry_updates_initial_key_dcid_for_affinity() -> Result<()> {
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let peer = client.local_addr()?;
        let (mut router, backend) = peer_fixture(peer).await?;
        let mut sockets = ProxySockets::new("127.0.0.1:0".parse()?)?;
        let mut retry = long_packet_with_cids(b"", b"retrycid");
        retry[0] = 0xf0;
        retry.extend_from_slice(b"token-and-tag-placeholder");
        router.handle_backend_datagram(
            &mut sockets,
            BackendDatagram {
                protocol: Protocol::Ipv4,
                conn_id: 0,
                packet: router.packet_pool.copy_packet(&retry),
            },
        )?;
        assert_eq!(receive_backend_packet(&client).await?, retry);
        assert_eq!(router.connections[&0].initial_key_dcid, b"retrycid");
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let packet =
            protected_initial_packet_with_key_dcid(b"rotated1", b"", &[0x01], b"retrycid", 1);
        router.handle_datagram(peer, &packet, &tx).await?;
        assert_eq!(receive_backend_packet(&backend).await?, packet);
        let old_keys =
            protected_initial_packet_with_key_dcid(b"rotated2", b"", &[0x01], b"original", 1);
        router.handle_datagram(peer, &old_keys, &tx).await?;
        assert_backend_empty(&backend);
        Ok(())
    }

    #[tokio::test]
    async fn h3_config_uses_proxy_addr_as_udp_backend() -> Result<()> {
        let config = make_config(
            r#"
rules: <
    regex: "www[.]example[.]com"
    backend: <
        proxy: <
            addr: "[::1]:8443"
        >
    >
>
default: <
    backend: <
        null: <>
    >
>
"#,
        )
        .await?;
        match &config.rules[0].backend {
            Backend::Udp { addr } => assert_eq!(addr.to_string(), "[::1]:8443"),
            Backend::Null | Backend::Host(_) => panic!("expected numeric backend"),
        }
        Ok(())
    }

    #[tokio::test]
    async fn h3_config_rejects_tcp_only_pass_backend() {
        let config = make_config(
            r#"
default: <
    backend: <
        pass: <
            path: "x.sock"
        >
    >
>
"#,
        )
        .await;
        assert!(config.is_err(), "unexpected config: {config:?}");
    }

    #[tokio::test]
    async fn default_acl_controls_fallback_routes() -> Result<()> {
        for (peer, source) in [
            ("127.0.0.1:12345", "127.0.0.0/8"),
            ("[::ffff:127.0.0.1]:12345", "127.0.0.0/8"),
            ("[::1]:12345", "::1/128"),
        ] {
            for (default_action, rule_action, allowed) in [
                ("DROP", None, false),
                ("CONTINUE", None, false),
                ("UNSPECIFIED", None, false),
                ("ACCEPT", None, true),
                ("DROP", Some("ACCEPT"), true),
                ("ACCEPT", Some("DROP"), false),
            ] {
                let rules = rule_action.map_or_else(String::new, |action| {
                    format!("rules: < source: {source:?} action: {action} >")
                });
                let config = make_config(&format!(
                    "default: < acl: < default_action: {default_action} {rules} >
                     backend: < proxy: < addr: \"127.0.0.1:443\" > > >"
                ))
                .await?;
                let router = Router::new(Arc::new(config), Duration::from_secs(60));
                for sni in [None, Some("unmatched.example.com".to_string())] {
                    let route = router.route_for_sni(peer.parse()?, sni);
                    let forwarded = route.is_ok_and(|r| matches!(r.backend, Backend::Udp { .. }));
                    assert_eq!(
                        forwarded, allowed,
                        "peer={peer} default={default_action} rule={rule_action:?}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn extracts_sni_from_tls_clienthello() -> Result<()> {
        let hello = minimal_clienthello_sni("www.example.com");
        assert_eq!(
            extract_tls_sni(&hello)?,
            Some("www.example.com".to_string())
        );
        Ok(())
    }

    #[test]
    fn shorter_crypto_retransmission_preserves_clienthello() -> Result<()> {
        let hello = minimal_clienthello_sni("www.example.com");
        let split = hello.len() / 2;
        let mut crypto = CryptoReassembly::default();
        crypto.insert(0, &hello[..split])?;
        crypto.insert(0, &hello[..split / 2])?;
        crypto.insert(u64::try_from(split)?, &hello[split..])?;
        assert_eq!(crypto.clienthello()?, Some(hello.as_slice()));
        Ok(())
    }

    #[test]
    fn crypto_reassembly_handles_gaps_overlaps_and_fragment_order() -> Result<()> {
        let hello = minimal_clienthello_sni("www.example.com");
        let cuts = [0, 10, 30, hello.len()];
        for order in [[0, 1, 2], [2, 0, 1], [1, 2, 0], [2, 1, 0]] {
            let mut crypto = CryptoReassembly::default();
            for (step, part) in order.into_iter().enumerate() {
                crypto.insert(
                    u64::try_from(cuts[part])?,
                    &hello[cuts[part]..cuts[part + 1]],
                )?;
                if step < 2 {
                    assert!(crypto.clienthello()?.is_none());
                }
            }
            assert_eq!(crypto.clienthello()?, Some(hello.as_slice()));
            assert_eq!(
                crypto.clienthello()?.unwrap().as_ptr(),
                crypto.bytes.as_ptr()
            );
            assert!(crypto.fragments.is_empty());
        }

        let mut crypto = CryptoReassembly::default();
        crypto.insert(20, &hello[20..50])?;
        crypto.insert(20, &hello[20..25])?;
        crypto.insert(10, &hello[10..30])?;
        crypto.insert(0, &hello[..15])?;
        assert_eq!(crypto.bytes, hello[..50]);
        crypto.insert(45, &hello[45..])?;
        crypto.insert(0, &hello[..10])?;
        assert_eq!(crypto.clienthello()?, Some(hello.as_slice()));
        crypto.insert(u64::MAX, b"sparse fragment")?;
        assert_eq!(crypto.bytes.len(), hello.len());
        Ok(())
    }

    #[test]
    fn crypto_frames_borrow_the_decrypted_payload() -> Result<()> {
        let payload = crypto_frame(0, b"hello");
        let frames = read_crypto_frames(&payload)?;
        assert_eq!(frames[0].1, b"hello");
        assert_eq!(frames[0].1.as_ptr(), payload[3..].as_ptr());
        assert!(read_crypto_frames(&payload[..payload.len() - 1]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn initial_and_established_packets_reach_backend_unchanged() -> Result<()> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let config = make_config(&format!(
            "default: < backend: < proxy: < addr: \"{}\" > > >",
            backend.local_addr()?
        ))
        .await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let peer = "127.0.0.1:12345".parse()?;
        let dcid = b"server01";
        let hello = minimal_clienthello_sni("www.example.com");
        let initial = protected_initial_packet(dcid, b"client01", &crypto_frame(0, &hello));
        router.handle_datagram(peer, &initial, &tx).await?;
        let mut buf = vec![0; MAX_DATAGRAM_SIZE];
        let len = tokio::time::timeout(Duration::from_secs(2), backend.recv(&mut buf)).await??;
        assert_eq!(&buf[..len], initial);
        let mut packet = vec![0x40];
        packet.extend_from_slice(dcid);
        packet.extend_from_slice(b"encrypted application bytes");
        router.handle_datagram(peer, &packet, &tx).await?;
        let len = tokio::time::timeout(Duration::from_secs(2), backend.recv(&mut buf)).await??;
        assert_eq!(&buf[..len], packet);
        for (_, connection) in router.connections.drain() {
            connection.backend_task.abort();
        }
        Ok(())
    }

    #[test]
    fn quic_v1_initial_key_derivation_matches_rfc9001() -> Result<()> {
        let dcid = hex_to_vec("8394c8f03e515708");
        let key_bytes = initial_key_bytes(&dcid)?;
        assert_eq!(
            key_bytes.key.to_vec(),
            hex_to_vec("1f369613dd76d5467730efcbe3b1a22d")
        );
        assert_eq!(
            key_bytes.iv.to_vec(),
            hex_to_vec("fa044b2f42a3fd3b46fb255c")
        );
        assert_eq!(
            key_bytes.hp.to_vec(),
            hex_to_vec("9f50449e04a0e810283a1e9933adedd2")
        );
        Ok(())
    }

    #[test]
    fn decrypts_synthetic_quic_initial_crypto_frame() -> Result<()> {
        let dcid = hex_to_vec("8394c8f03e515708");
        let scid = hex_to_vec("0001020304050607");
        let hello = minimal_clienthello_sni("www.example.com");
        let payload = crypto_frame(0, &hello);
        let packet = protected_initial_packet(&dcid, &scid, &payload);

        let decrypted = decrypt_initial_packet(&packet)?;
        assert_eq!(decrypted.dcid, dcid);
        let frames = read_crypto_frames(&decrypted.payload)?;
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, 0);
        assert_eq!(frames[0].1, hello);
        Ok(())
    }

    #[tokio::test]
    async fn backend_reply_from_ipv4_on_dual_stack_socket_routes_to_client() -> Result<()> {
        let mut sockets = ProxySockets::new("[::]:0".parse()?)?;
        let backend_addr = SocketAddr::from(([127, 0, 0, 1], 443));
        let backend_socket = Arc::new(connect_backend_socket(backend_addr).await?);
        let client_socket = UdpSocket::bind("[::1]:0").await?;
        let client_addr = client_socket.local_addr()?;

        let config = Arc::new(
            make_config(
                r"
default: <
    backend: <
        null: <>
    >
>
",
            )
            .await?,
        );
        let mut router = Router::new(config, Duration::from_secs(60));
        let conn_id = 7;
        let client_cid = b"client01".to_vec();
        router.cid_routes.insert(client_cid.clone(), conn_id);
        router.connections.insert(
            conn_id,
            Connection {
                backend_addr: "127.0.0.1:9".parse()?,
                hellos: AcceptedHellos::new(),
                backend_socket,
                backend_writer: None,
                backend_task: tokio::spawn(async {}),
                client_addr,
                initial_key_dcid: vec![],
                cids: HashSet::from([client_cid.clone()]),
                created: Instant::now(),
                last_seen: Instant::now(),
                deadline: None,
                sni: Some("www.example.com".to_string()),
            },
        );

        let packet = long_packet_with_cids(&client_cid, b"server01");
        router.handle_backend_datagram(
            &mut sockets,
            BackendDatagram {
                protocol: Protocol::Ipv4,
                conn_id,
                packet: router.packet_pool.copy_packet(&packet),
            },
        )?;

        let mut buf = [0u8; 2048];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(1), client_socket.recv_from(&mut buf))
                .await??;
        assert_eq!(&buf[..n], packet);
        Ok(())
    }

    #[tokio::test]
    async fn backend_reply_with_unknown_dcid_routes_by_unique_backend() -> Result<()> {
        let mut sockets = ProxySockets::new("127.0.0.1:0".parse()?)?;
        let backend_addr = SocketAddr::from(([127, 0, 0, 1], 443));
        let backend_socket = Arc::new(connect_backend_socket(backend_addr).await?);
        let client_socket = UdpSocket::bind("127.0.0.1:0").await?;
        let client_addr = client_socket.local_addr()?;

        let config = Arc::new(
            make_config(
                r"
default: <
    backend: <
        null: <>
    >
>
",
            )
            .await?,
        );
        let mut router = Router::new(config, Duration::from_secs(60));
        let conn_id = 9;
        router.connections.insert(
            conn_id,
            Connection {
                backend_addr: "127.0.0.1:9".parse()?,
                hellos: AcceptedHellos::new(),
                backend_socket,
                backend_writer: None,
                backend_task: tokio::spawn(async {}),
                client_addr,
                initial_key_dcid: vec![],
                cids: HashSet::new(),
                created: Instant::now(),
                last_seen: Instant::now(),
                deadline: None,
                sni: Some("www.example.com".to_string()),
            },
        );

        let server_cid = b"server01".to_vec();
        let packet = long_packet_with_cids(&[], &server_cid);
        router.handle_backend_datagram(
            &mut sockets,
            BackendDatagram {
                protocol: Protocol::Ipv4,
                conn_id,
                packet: router.packet_pool.copy_packet(&packet),
            },
        )?;

        let mut buf = [0u8; 2048];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(1), client_socket.recv_from(&mut buf))
                .await??;
        assert_eq!(&buf[..n], packet);
        assert_eq!(router.cid_routes.get(&server_cid), Some(&conn_id));
        Ok(())
    }

    #[tokio::test]
    async fn short_header_client_packet_with_no_cid_routes_by_client_addr() -> Result<()> {
        let backend_receiver = UdpSocket::bind("127.0.0.1:0").await?;
        let backend_addr = backend_receiver.local_addr()?;
        let backend_socket = Arc::new(connect_backend_socket(backend_addr).await?);
        let client_addr = SocketAddr::from(([127, 0, 0, 1], 49152));

        let config = Arc::new(
            make_config(
                r"
default: <
    backend: <
        null: <>
    >
>
",
            )
            .await?,
        );
        let mut router = Router::new(config, Duration::from_secs(60));
        let conn_id = 11;
        router
            .client_routes
            .insert(normalize_socket_addr(client_addr), HashSet::from([conn_id]));
        router.connections.insert(
            conn_id,
            Connection {
                backend_addr: "127.0.0.1:9".parse()?,
                hellos: AcceptedHellos::new(),
                backend_socket,
                backend_writer: None,
                backend_task: tokio::spawn(async {}),
                client_addr,
                initial_key_dcid: vec![],
                cids: HashSet::new(),
                created: Instant::now(),
                last_seen: Instant::now(),
                deadline: None,
                sni: Some("www.example.com".to_string()),
            },
        );

        let packet = vec![0x40, 0xde, 0xad, 0xbe, 0xef];
        let (backend_tx, _backend_rx) = tokio::sync::mpsc::channel::<BackendDatagram>(1);
        router
            .handle_datagram(client_addr, &packet, &backend_tx)
            .await?;

        let mut buf = [0u8; 2048];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(1), backend_receiver.recv_from(&mut buf))
                .await??;
        assert_eq!(&buf[..n], packet);
        Ok(())
    }
    #[tokio::test]
    async fn cleanup_preserves_newer_connection_from_same_client() -> Result<()> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let backend_addr = backend.local_addr()?;
        let config = make_config("default: < backend: < null: <> > >").await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let peer: SocketAddr = "127.0.0.1:40001".parse()?;
        for dcid in [b"old-cid1".to_vec(), b"new-cid2".to_vec()] {
            router
                .establish_and_flush(
                    PendingConnection::new(peer, dcid, Instant::now()),
                    Route {
                        backend: Backend::Udp { addr: backend_addr },
                        timeout: None,
                        sni: None,
                    },
                    &tx,
                )
                .await?;
        }
        let current_id = router.next_connection_id - 1;
        let old_id = *router
            .connections
            .keys()
            .find(|id| **id != current_id)
            .unwrap();
        router.connections.get_mut(&old_id).unwrap().last_seen =
            Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
        router.cleanup();
        assert!(router.connections.contains_key(&current_id));
        assert_eq!(
            router.client_routes.get(&peer),
            Some(&HashSet::from([current_id]))
        );
        Ok(())
    }

    #[tokio::test]
    async fn routing_regex_matches_entire_hostname() -> Result<()> {
        assert!(compile_full_match("example[.]com)|(?:evil").is_err());
        for (pattern, hostname, expected) in [
            ("example[.]com|example[.]com[.]au", "example.com.au", true),
            ("example[.]com|example[.]com[.]au", "example.com", true),
            (
                "example[.]com|example[.]com[.]au",
                "prefix.example.com",
                false,
            ),
            (
                "example[.]com|example[.]com[.]au",
                "example.com.au.evil",
                false,
            ),
            (".*?", "example.com", true),
            ("(?i)example[.]com", "EXAMPLE.COM", true),
            ("(?m)example[.]com", "example.com\nother", false),
            ("(?x)example [.] com # comment", "example.com", true),
            ("", "example.com", false),
            ("", "", true),
        ] {
            let rule = protos::Rule {
                regex: Some(pattern.into()),
                backend: Some(protos::Backend {
                    backend_type: Some(protos::backend::BackendType::Null(
                        protos::backend::Null::default(),
                    )),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let rule = load_rule(&rule, false)?;
            assert_eq!(
                rule.re.is_match(hostname),
                expected,
                "pattern={pattern:?} hostname={hostname:?}"
            );
        }
        Ok(())
    }

    fn routable_packet(codec: &quic_lb::Codec, server_id: u32, nonce: u8) -> Vec<u8> {
        let mut plaintext = [nonce; 16];
        plaintext[..4].copy_from_slice(&server_id.to_be_bytes());
        let mut packet = vec![0x40];
        packet.extend_from_slice(&codec.encrypt(plaintext));
        packet.extend_from_slice(b"encrypted application data");
        packet
    }

    #[tokio::test]
    async fn quic_lb_rotation_and_migration_preserve_paths() -> Result<()> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = backend.local_addr()?;
        let client_a = UdpSocket::bind("127.0.0.1:0").await?;
        let client_b = UdpSocket::bind("127.0.0.1:0").await?;
        let peer_a = client_a.local_addr()?;
        let peer_b = client_b.local_addr()?;
        let mut sockets = ProxySockets::new("127.0.0.1:0".parse()?)?;
        let mut config = make_config(&format!(
            "max_lifetime_ms: 60000 default: < max_lifetime_ms: 1000 backend: < proxy: < addr: \"{addr}\" > > >"
        )).await?;
        let codec = quic_lb::Codec::new(0, &[0x55; 16])?;
        config.quic_lb.push(LbConfig {
            codec: codec.clone(),
            servers: HashMap::from([(123, addr)]),
        });
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let initial = protected_initial_packet(
            b"initial1",
            b"client01",
            &crypto_frame(0, &minimal_clienthello_sni("localhost")),
        );
        router.handle_datagram(peer_a, &initial, &tx).await?;
        let mut buf = [0u8; 2048];
        let (len, upstream_a) =
            tokio::time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf)).await??;
        assert_eq!(&buf[..len], initial);
        let original_deadline = router.connections[&0].deadline.unwrap();
        for nonce in [1, 2] {
            let packet = routable_packet(&codec, 123, nonce);
            router.handle_datagram(peer_a, &packet, &tx).await?;
            let (len, upstream) =
                tokio::time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf)).await??;
            assert_eq!(upstream, upstream_a);
            assert_eq!(&buf[..len], packet);
        }
        assert_eq!(router.lb_paths.len(), 1);
        let migrated = routable_packet(&codec, 123, 3);
        router.handle_datagram(peer_b, &migrated, &tx).await?;
        let (len, upstream_b) =
            tokio::time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf)).await??;
        assert_ne!(upstream_a, upstream_b);
        assert_eq!(&buf[..len], migrated);
        assert_eq!(router.lb_paths.len(), 2);
        assert!(router.connections[&1].deadline.unwrap() > original_deadline);
        // Backend packets from either path still go to that path's client.
        for (upstream, client, response) in [
            (upstream_b, &client_b, b"\x40reply-b".as_slice()),
            (upstream_a, &client_a, b"\x40reply-a".as_slice()),
        ] {
            backend.send_to(response, upstream).await?;
            let datagram = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await?
                .unwrap();
            router.handle_backend_datagram(&mut sockets, datagram)?;
            let len = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf)).await??;
            assert_eq!(&buf[..len], response);
        }
        // Wrong server/config IDs and truncated packets cannot create paths.
        let peer_c = "127.0.0.1:40003".parse()?;
        let mut unknown_config = migrated.clone();
        unknown_config[1] = 0xf0;
        for packet in [
            routable_packet(&codec, 999, 4),
            unknown_config,
            migrated[..8].to_vec(),
        ] {
            router.handle_datagram(peer_c, &packet, &tx).await?;
        }
        assert_eq!(router.lb_paths.len(), 2);
        assert!(backend.try_recv_from(&mut buf).is_err());
        router.connections.get_mut(&0).unwrap().last_seen =
            Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
        router.cleanup();
        assert_eq!(router.lb_paths.len(), 1);
        assert_eq!(router.lb_paths.get(&(peer_b, addr)), Some(&1));
        for conn in router.connections.values() {
            conn.backend_task.abort();
        }
        Ok(())
    }

    #[tokio::test]
    async fn quic_lb_configuration_validation_and_rotation() -> Result<()> {
        let key = tempfile::NamedTempFile::new()?;
        std::fs::write(key.path(), "00000000000000000000000000000000\n")?;
        let entry = format!(
            "quic_lb: < config_id: 0 key_file: \"{}\" servers: < server_id: 0 addr: \"127.0.0.1:443\" > >",
            key.path().display()
        );
        let default = "default: < backend: < null: <> > >";
        let config = make_config(&format!(
            "{entry} {} {default}",
            entry.replace("config_id: 0", "config_id: 1")
        ))
        .await?;
        assert_eq!(config.quic_lb.len(), 2);
        assert!(
            make_config(&format!("{entry} {entry} {default}"))
                .await
                .is_err()
        );
        for invalid in [
            entry.replace("config_id: 0", "config_id: 7"),
            entry.replace("server_id: 0", ""),
            entry.replace("servers: < server_id: 0 addr: \"127.0.0.1:443\" >", ""),
            entry.replace(
                "servers: <",
                "servers: < server_id: 0 addr: \"127.0.0.1:444\" > servers: <",
            ),
        ] {
            assert!(make_config(&format!("{invalid} {default}")).await.is_err());
        }
        assert!(make_config(default).await?.quic_lb.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn quic_lb_shared_paths_and_reload_for_both_address_families() -> Result<()> {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let backend = UdpSocket::bind(bind).await?;
            let addr = backend.local_addr()?;
            let client = UdpSocket::bind(bind).await?;
            let peer = client.local_addr()?;
            let text = format!(
                "rules: < regex: \"short\" max_lifetime_ms: 1000 backend: < proxy: < addr: \"{addr}\" > > >
                 default: < max_lifetime_ms: 60000 backend: < proxy: < addr: \"{addr}\" > > >"
            );
            let old_codec = quic_lb::Codec::new(0, &[0x55; 16])?;
            let new_codec = quic_lb::Codec::new(1, &[0x66; 16])?;
            let old_config = || LbConfig {
                codec: old_codec.clone(),
                servers: HashMap::from([(123, addr)]),
            };
            let mut config = make_config(&text).await?;
            config.quic_lb.push(old_config());
            let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
            let (tx, _rx) = tokio::sync::mpsc::channel(16);
            let mut buf = [0; 2048];
            let mut upstream_addr = None;
            let mut old_deadline = None;
            for (dcid, sni) in [(b"initial1", "long"), (b"initial2", "short")] {
                let packet = protected_initial_packet(
                    dcid,
                    b"client01",
                    &crypto_frame(0, &minimal_clienthello_sni(sni)),
                );
                router.handle_datagram(peer, &packet, &tx).await?;
                let (len, upstream) =
                    tokio::time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf))
                        .await??;
                assert_eq!(&buf[..len], packet);
                if let Some(previous) = upstream_addr {
                    assert_eq!(upstream, previous);
                } else {
                    upstream_addr = Some(upstream);
                    old_deadline = router.connections[&0].deadline;
                }
            }
            assert_eq!(router.lb_paths.len(), 1);
            assert_eq!(router.connections.len(), 1);
            assert!(router.connections[&0].deadline < old_deadline);
            let deadline = router.connections[&0].deadline;
            assert_eq!(router.initial_routes.get(b"initial1".as_slice()), Some(&0));
            assert_eq!(router.initial_routes.get(b"initial2".as_slice()), Some(&0));
            let mut config = make_config(&text).await?;
            config.quic_lb.push(old_config());
            config.quic_lb.push(LbConfig {
                codec: new_codec.clone(),
                servers: HashMap::from([(123, addr)]),
            });
            router.set_config(Arc::new(config));
            let normalized_peer = match peer {
                SocketAddr::V4(v4) => {
                    SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
                }
                v6 @ SocketAddr::V6(_) => v6,
            };
            for codec in [&old_codec, &new_codec] {
                let short = routable_packet(codec, 123, 9);
                let long = long_packet_with_cids(&short[1..18], b"client02");
                for packet in [short, long] {
                    router
                        .handle_datagram(normalized_peer, &packet, &tx)
                        .await?;
                    let (len, upstream) =
                        tokio::time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf))
                            .await??;
                    assert_eq!(&buf[..len], packet);
                    assert_eq!(Some(upstream), upstream_addr);
                }
            }
            assert_eq!(router.connections[&0].deadline, deadline);
            assert_eq!(router.lb_paths.len(), 1);
            assert_eq!(router.metrics.for_peer(peer).paths.get(), 1);
            assert_eq!(router.metrics.for_peer(peer).active_paths.get(), 1);
            assert_eq!(
                router
                    .metrics
                    .for_peer(peer)
                    .routing_latency
                    .get_sample_count(),
                2
            );
            for conn in router.connections.values() {
                conn.backend_task.abort();
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn no_quic_lb_keeps_original_peer_restriction() -> Result<()> {
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = backend.local_addr()?;
        let config = make_config(&format!(
            "default: < backend: < proxy: < addr: \"{addr}\" > > >"
        ))
        .await?;
        let mut router = Router::new(Arc::new(config), Duration::from_secs(60));
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let original = "127.0.0.1:40001".parse()?;
        router
            .establish_and_flush(
                PendingConnection::new(original, b"original".to_vec(), Instant::now()),
                router.route_for_sni(original, None)?,
                &tx,
            )
            .await?;
        let packet = [b"\x40".as_slice(), b"original", b"payload"].concat();
        router
            .handle_datagram("127.0.0.1:40002".parse()?, &packet, &tx)
            .await?;
        assert_backend_empty(&backend);
        assert_eq!(router.connections[&0].client_addr, original);
        assert!(router.lb_paths.is_empty());
        router.connections[&0].backend_task.abort();
        Ok(())
    }
}
