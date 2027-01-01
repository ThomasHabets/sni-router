//! # SNI router.
//!
//! Server that snoops on TLS SNI from TCP connections, or from TCP file
//! descriptors received over a Unix datagram socket, and then passes the FD on
//! to another server, like [tarweb][tarweb]. Or if the other server doesn't
//! support FD passing, it proxies the connection via the PROXY v1 protocol.
//!
//! The idea here is to actually make different routing decisions based on SNI,
//! and depending on the match, either pass the FD, or do TCP level proxying.
//!
//! Optionally, the SNI router can also do the TLS handshake, and set up kTLS,
//! so that the other server can just treat the connection as plaintext. This is
//! called "frontend TLS".
//!
//! If you enable *both* proxying (i.e. not FD passing) and TLS handshaking,
//! then make sure that the path to the other server is not going over an
//! unencrypted channel, such as plain ethernet. You'll want it to be localhost,
//! or over some VPN, since the connection to the backend will not be encrypted.
//!
//! ## Notable
//!
//! * Under extremely heavy fd passing, `net.unix.max_dgram_qlen` could possibly
//!   become a factor.
//!
//! ## TODO
//!
//! * Think more about how to best degrade if `sendmsg()` passing the FD fails
//!   with `EMSGSIZE`. Queue? Drop?
//! * Maybe leave the unix socket connected, and only try to reconnect on error?
//! * Add a bunch of tests.
//!
//! [tarweb]: https://github.com/ThomasHabets/tarweb
// Disable overly pedantic pedantic-level clippy lints.
#![allow(clippy::similar_names)]

use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::{LazyLock, Mutex};

use prometheus::HistogramVec;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

mod config_loader;
mod downstream;
mod metrics_push;
mod privs;
mod resolver;
mod sni_labels;
use downstream::Protocol;
mod sni_match;
mod version;

use anyhow::anyhow;
use anyhow::{Context, Result, bail};
use clap::Parser;
use sni_match::compile_full_match;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixDatagram;
use tracing::Instrument;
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

// How much capacity to prepare for ClientHello and stuff.
const BUF_CAPACITY: usize = 2048;
const UDS_DGRAM_BUF_CAPACITY: usize = 64 * 1024;
const UDS_CMSG_FD_CAPACITY: usize = 253;
const UNKNOWN_SNI: &str = "<unknown>";
const MISSING_SNI: &str = "<missing>";

static REGISTRY: LazyLock<prometheus::Registry> = LazyLock::new(prometheus::Registry::new);

static ACCEPTS: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    let metric = prometheus::IntCounterVec::new(
        prometheus::Opts::new("tcp_accept", "Total TCP connects"),
        &["downstream_protocol"],
    )
    .unwrap();
    REGISTRY.register(Box::new(metric.clone())).unwrap();
    metric
});

static BLOCKED: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    let metric = prometheus::IntCounterVec::new(
        prometheus::Opts::new("blocked_total", "Routing or client authentication denials"),
        &["regex", "reason", "downstream_protocol"],
    )
    .unwrap();
    REGISTRY.register(Box::new(metric.clone())).unwrap();
    metric
});

static SNI: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    let metric = prometheus::IntCounterVec::new(
        prometheus::Opts::new("sni", "Clienthellos with SNI"),
        &["sni", "downstream_protocol"],
    )
    .unwrap();
    REGISTRY.register(Box::new(metric.clone())).unwrap();
    metric
});

// Separate budgets, since default routes put arbitrary names in
// `frontend_handshakes`, which must not displace names matching a rule.
static SNI_LABELS: LazyLock<Mutex<sni_labels::SniLabels>> = LazyLock::new(Mutex::default);
static HANDSHAKE_SNI_LABELS: LazyLock<Mutex<sni_labels::SniLabels>> = LazyLock::new(Mutex::default);

fn bounded_label<'a>(labels: &Mutex<sni_labels::SniLabels>, name: &'a str) -> &'a str {
    labels.lock().expect("SNI label lock poisoned").label(name)
}

static FRONTEND_OUTCOMES: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    let metric = prometheus::IntCounterVec::new(
        prometheus::Opts::new(
            "frontend_handshake_outcomes_total",
            "Frontend TLS handshake attempts by rule and outcome",
        ),
        &["regex", "error", "downstream_protocol"],
    )
    .unwrap();
    REGISTRY.register(Box::new(metric.clone())).unwrap();
    metric
});

static FRONTEND_HANDSHAKES: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    let metric = prometheus::IntCounterVec::new(
        prometheus::Opts::new("frontend_handshakes", "Frontend TLS handshakes performed."),
        &[
            "sni",
            "version",
            "handshake_kind",
            "cipher",
            "key_exchange",
            "downstream_protocol",
        ],
    )
    .unwrap();
    REGISTRY.register(Box::new(metric.clone())).unwrap();
    metric
});

static HANDSHAKE_LATENCY: LazyLock<HistogramVec> = LazyLock::new(|| {
    use prometheus::HistogramOpts;
    let metric = HistogramVec::new(
        HistogramOpts::new("handshake_latency_ms", "Handshake latency")
            .buckets(prometheus::exponential_buckets(1.0, 2.0f64.sqrt(), 40).unwrap()),
        &["downstream_protocol"],
    )
    .unwrap();
    REGISTRY.register(Box::new(metric.clone())).unwrap();
    metric
});

/// Load certificate chain from file.
///
/// # Errors
///
/// Probably file not readable or parsable.
fn load_certs<P: AsRef<std::path::Path>>(filename: P) -> Result<Vec<CertificateDer<'static>>> {
    let filename = filename.as_ref();
    let pem = CertificateDer::pem_file_iter(filename)
        .context(format!("Loading certs from {}", filename.display()))?;
    let r: Result<_, rustls::pki_types::pem::Error> = pem.collect();
    Ok(r?)
}

/// Load private key from file.
///
/// # Errors
///
/// Probably file not readable or parsable.
fn load_private_key<P: AsRef<std::path::Path>>(filename: P) -> Result<PrivateKeyDer<'static>> {
    let filename = filename.as_ref();
    PrivateKeyDer::from_pem_file(filename)
        .context(format!("Loading private key from {}", filename.display()))
}

/// Set TCP NODELAY via a standard sync call.
///
/// # Errors
///
/// System setsockopt errors.
fn set_nodelay(fd: libc::c_int) -> anyhow::Result<()> {
    let flag: libc::c_int = 1; // Enable TCP_NODELAY (disable Nagle)
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP, // Protocol
            libc::TCP_NODELAY, // Option
            (&raw const flag).cast::<libc::c_void>(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())?,
        )
    };

    if ret == -1 {
        return Err(std::io::Error::last_os_error().into());
    }

    Ok(())
}

fn parse_octal(s: &str) -> Result<u32, std::num::ParseIntError> {
    u32::from_str_radix(s, 8)
}

/// SNI router.
///
/// <https://github.com/ThomasHabets/sni-router>
#[derive(clap::Parser)]
#[clap(version)]
struct Opt {
    /// Allow running as root, acknowledging that this is discouraged.
    #[arg(long)]
    allow_root: bool,

    /// Verbosity level. Can be error, warn info, debug, or trace.
    #[arg(long, short, default_value = "info")]
    verbose: String,

    /// TCP address to listen to. Defaults to [::]:443.
    #[arg(long, short)]
    listen: Option<std::net::SocketAddr>,

    /// Unix datagram socket path to receive `SCM_RIGHTS` handoffs on instead of TCP accepts.
    #[arg(long, value_name = "PATH", conflicts_with = "listen")]
    listen_unix_datagram: Option<std::path::PathBuf>,

    /// Unix datagram socket path to receive `SCM_RIGHTS` handoffs on instead of TCP accepts.
    #[arg(long, value_name = "GROUP", conflicts_with = "listen")]
    unix_group: Option<String>,

    /// Unix datagram socket path to receive `SCM_RIGHTS` handoffs on instead of TCP accepts.
    #[arg(
        long,
        value_parser=parse_octal,
        value_name = "MODE",
        default_value = "660",
        conflicts_with = "listen"
    )]
    unix_perms: u32,

    /// Restrict router to only be able to read under this directory.
    #[arg(long, default_value = "/")]
    restrict_dirs: Vec<std::path::PathBuf>,

    /// Allow keylogging.
    #[arg(long)]
    allow_keylogging: bool,

    /// Asciiproto config.
    #[arg(long, short)]
    config: String,
}

fn load_root_store(path: &str) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();

    for cert in load_certs(path)? {
        roots
            .add(cert)
            .with_context(|| format!("add CA cert from {path}"))?;
    }

    Ok(roots)
}

#[derive(Debug)]
struct YoloVerifier {}

impl rustls::client::danger::ServerCertVerifier for YoloVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

fn load_backend_tls(
    pb: &protos::backend::BackendTls,
    allow_keylogging: bool,
) -> Result<Arc<rustls::ClientConfig>> {
    if pb.cert_file.is_empty() != pb.key_file.is_empty() {
        bail!("backend TLS client authentication requires both cert_file and key_file");
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?;
    let builder = if !pb.ca_file.is_empty() {
        if pb.insecure {
            bail!("backend TLS ca_file cannot be combined with insecure: true");
        }
        let roots = load_root_store(&pb.ca_file).context("loading backend TLS CA bundle")?;
        if roots.is_empty() {
            bail!("no CA certificates in backend TLS ca_file {}", pb.ca_file);
        }
        builder.with_root_certificates(roots)
    } else if pb.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(YoloVerifier {}))
    } else {
        let mut roots = rustls::RootCertStore::empty();
        let certs = rustls_native_certs::load_native_certs();
        roots.add_parsable_certificates(certs.certs);

        builder.with_root_certificates(roots)
    };
    let mut cfg = if pb.cert_file.is_empty() {
        builder.with_no_client_auth()
    } else {
        builder
            .with_client_auth_cert(load_certs(&pb.cert_file)?, load_private_key(&pb.key_file)?)
            .context("loading backend TLS client credentials")?
    };
    cfg.enable_secret_extraction = true;
    if allow_keylogging {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }
    // TODO: I guess we should forward ALPN protocols sometimes?
    Ok(Arc::new(cfg))
}

const MAX_FRONTEND_EARLY_DATA_SIZE: u32 = 16 * 1024;

/// Load TLS data from files as specified in the proto part.
#[allow(clippy::unnecessary_wraps)]
fn load_tls(
    pb: Option<&protos::backend::Tls>,
    allow_keylogging: bool,
) -> Result<Option<Arc<rustls::ServerConfig>>> {
    use protos::backend::tls::resumption::Mode;

    let Some(pb) = pb else {
        return Ok(None);
    };
    if pb.max_early_data_size > MAX_FRONTEND_EARLY_DATA_SIZE {
        bail!(
            "frontend TLS max_early_data_size must be at most {MAX_FRONTEND_EARLY_DATA_SIZE} bytes"
        );
    }
    let mode = pb
        .resumption
        .as_ref()
        .map(|resumption| {
            resumption
                .mode
                .as_ref()
                .context("missing frontend TLS resumption mode")
        })
        .transpose()?;
    match mode {
        Some(Mode::GeneratedTickets(_)) if pb.max_early_data_size != 0 => {
            bail!("frontend TLS generated_tickets cannot be combined with early data");
        }
        Some(Mode::Stateful(stateful)) if stateful.cache_entries == 0 => {
            bail!("frontend TLS stateful resumption requires positive cache_entries");
        }
        _ => {}
    }
    let certs = load_certs(&pb.cert_file)?;
    let key = load_private_key(&pb.key_file)?;
    Ok(Some(Arc::new({
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])?;
        let mut cfg = if pb.mtls_ca.is_empty() {
            cfg.with_no_client_auth()
        } else {
            let client_roots = Arc::new(load_root_store(&pb.mtls_ca)?);

            let verifier =
                rustls::server::WebPkiClientVerifier::builder_with_provider(client_roots, provider)
                    .build()
                    .context("build client cert verifier")?;

            cfg.with_client_cert_verifier(verifier)
        }
        .with_single_cert(certs, key)?;
        match mode {
            Some(Mode::Stateful(stateful)) => {
                cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(
                    usize::try_from(stateful.cache_entries)?,
                );
            }
            Some(Mode::GeneratedTickets(_)) => {
                cfg.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()
                    .context("creating frontend TLS ticketer")?;
                cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            }
            None => {}
        }
        cfg.max_early_data_size = pb.max_early_data_size;
        cfg.enable_secret_extraction = true;
        // Enable key log file to file named from env SSLKEYLOGFILE.
        if allow_keylogging {
            cfg.key_log = Arc::new(rustls::KeyLogFile::new());
        }
        cfg
    })))
}

/// Load ACL from the parsed proto.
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

/// Load backend config from the parsed proto.
///
/// This includes loading the TLS cert/key, so it's not just proto data
/// transformation.
fn load_backend(
    be: &protos::backend::BackendType,
    frontend_tls: Option<&protos::backend::Tls>,
    sorry: Option<&protos::Backend>,
    allow_keylogging: bool,
) -> Result<Backend> {
    if sorry.is_some_and(|s| s.sorry.is_some()) {
        return Err(anyhow!("sorry servers can't have sorry servers"));
    }
    let sorry = sorry
        .map(|s| {
            load_backend(
                s.backend_type.as_ref().context("empty sorry backend")?,
                s.frontend_tls.as_ref(),
                None,
                allow_keylogging,
            )
        })
        .transpose()?
        .map(Box::new);
    Ok(match be {
        protos::backend::BackendType::Null(_) => {
            if sorry.is_some() {
                return Err(anyhow!("null backend with sorry server not allowed"));
            }
            Backend::Null
        }
        protos::backend::BackendType::Proxy(p) => {
            if p.proxy_header && p.backend_tls.is_some() {
                return Err(anyhow!(
                    "backend TLS is currently not supported combined with proxy protocol"
                ));
            }
            Backend::Proxy {
                addr: p.addr.clone(),
                proxy_header: p.proxy_header,
                frontend_tls: load_tls(frontend_tls, allow_keylogging)?,
                backend_tls: p
                    .backend_tls
                    .as_ref()
                    .map(|pb| load_backend_tls(pb, allow_keylogging))
                    .transpose()?,
                sorry,
            }
        }
        protos::backend::BackendType::Pass(p) => Backend::Pass {
            path: p.path.clone().into(),
            frontend_tls: load_tls(frontend_tls, allow_keylogging)?,
            sorry,
        },
    })
}

/// Attempt to load the config from file. This transitively loads any TLS
/// cert/key too.
fn load_config(filename: &str, allow_keylogging: bool) -> Result<Config> {
    let pool = prost_reflect::DescriptorPool::decode(PROTO_DESCRIPTOR)?;
    let md = pool
        .get_message_by_name("sni_router.SNIConfig")
        .ok_or(anyhow!("Unable to reflect SNIConfig"))?;
    let cwd = std::env::current_dir().map_or("<unknown>".to_string(), |c| c.display().to_string());
    let txt = std::fs::read_to_string(filename)
        .context(anyhow!("opening {filename:?} from cwd {cwd:?}"))?;
    let dyn_msg = prost_reflect::DynamicMessage::parse_text_format(md, &txt)?;

    let protocfg: protos::SniConfig = dyn_msg.transcode_to()?;

    let mut config = Config {
        max_lifetime: if protocfg.max_lifetime_ms > 0 {
            Some(tokio::time::Duration::from_millis(protocfg.max_lifetime_ms))
        } else {
            None
        },
        prometheus: metrics_push::load(protocfg.prometheus, "sni-router")?,
        handshake_timeout: if protocfg.handshake_timeout_ms > 0 {
            Some(tokio::time::Duration::from_millis(
                protocfg.handshake_timeout_ms,
            ))
        } else {
            None
        },
        rules: vec![],
        default: {
            let rule = load_rule(
                &protocfg.default.ok_or(anyhow!("default rule is missing"))?,
                true,
                allow_keylogging,
            )?;
            if rule.re.as_str() != "" {
                return Err(anyhow!("default rule can't have regex"));
            }
            rule
        },
    };
    for rule in protocfg.rules {
        config
            .rules
            .push(load_rule(&rule, false, allow_keylogging)?);
    }
    Ok(config)
}

fn load_rule(rule: &protos::Rule, is_default: bool, allow_keylogging: bool) -> Result<Rule> {
    let re = if is_default {
        if let Some(r) = rule.regex.as_ref() {
            return Err(anyhow!("default rule can't have regex. Had {r}"));
        }
        ""
    } else {
        rule.regex
            .as_ref()
            .ok_or(anyhow!("No regex supplied in rule"))?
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
        timeout: {
            let t = rule.max_lifetime_ms;
            if t > 0 {
                Some(tokio::time::Duration::from_millis(t))
            } else {
                None
            }
        },
        backend: {
            let (be, frontend_tls, sorry) = rule
                .backend
                .as_ref()
                .map(|d| (&d.backend_type, d.frontend_tls.as_ref(), d.sorry.as_deref()))
                .ok_or(anyhow!("rule missing backend"))?;
            load_backend(
                be.as_ref()
                    .ok_or(anyhow!("backend missing actual backend"))?,
                frontend_tls,
                sorry,
                allow_keylogging,
            )?
        },
    })
}

/// If needed, read more bytes into `bytes`. If less than `len` can be read,
/// that's an error.
async fn ensure_bytes_available(
    stream: &mut tokio::net::TcpStream,
    bytes: &mut Vec<u8>,
    len: usize,
) -> Result<()> {
    if bytes.len() >= len {
        return Ok(());
    }
    let old_len = bytes.len();
    bytes.resize(len, 0);
    if let Err(e) = stream.read_exact(&mut bytes[old_len..]).await {
        bytes.truncate(old_len);
        return Err(e.into());
    }
    Ok(())
}

/// Read enough bytes from `stream` and `initial_bytes` to cover the entire TLS
/// `ClientHello` handshake (which may span multiple records). Returns the
/// handshake (type+len+body).
///
/// TLS record format:
///   - 5B header: `content_type(1)=22`, `legacy_version(2)`, length(2)
///   - payload: one or more handshake messages
///
/// Handshake header:
///   - `msg_type(1)=1(ClientHello)`
///   - length(3) = `body_len`
///
/// Return all bytes read or supplied, and clienthello bytes.
///
/// This function is mostly AI coded for the parsing parts. Seems to work, and
/// reviewing it it seems safe.
async fn read_tls_clienthello(
    stream: &mut tokio::net::TcpStream,
    initial_bytes: Vec<u8>,
) -> Result<(Vec<u8>, Result<Vec<u8>>)> {
    const REC_HDR_LEN: usize = 5;
    // Bound both payload storage and the work spent on tiny fragments.
    const MAX_HELLO_BYTES: usize = 64 * 1024;
    const MAX_RECORDS: usize = 256;
    let mut records = 0;
    let mut hello = Vec::with_capacity(BUF_CAPACITY);
    let mut bytes = initial_bytes;
    if bytes.capacity() < BUF_CAPACITY {
        bytes.reserve(BUF_CAPACITY - bytes.capacity());
    }
    let mut pos = 0;

    // We need at least first record to see handshake header (type + 3-byte len).
    // Loop records until we have full ClientHello bytes (4 + body_len).
    let mut needed: Option<usize> = None;

    while needed.is_none_or(|n| hello.len() < n) {
        if records >= MAX_RECORDS {
            bail!("ClientHello spans more than {MAX_RECORDS} TLS records");
        }
        records += 1;
        ensure_bytes_available(stream, &mut bytes, pos + REC_HDR_LEN)
            .await
            .context("reading TLS record header bytes")?;

        // Parse header.
        let rec_hdr = &bytes[pos..pos + REC_HDR_LEN];
        let content_type = rec_hdr[0];
        let _legacy_ver = u16::from_be_bytes([rec_hdr[1], rec_hdr[2]]);
        let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        pos += REC_HDR_LEN;

        // Confirm it's Handshake.
        if content_type != 22 {
            return Ok((
                bytes,
                Err(anyhow!(
                    "unexpected TLS content_type {content_type}, want 22 (handshake)"
                )),
            ));
        }
        if rec_len == 0 {
            return Ok((bytes, Err(anyhow!("zero-length TLS record"))));
        }

        if hello.len() + rec_len > MAX_HELLO_BYTES {
            bail!("ClientHello record payloads exceed {MAX_HELLO_BYTES} bytes");
        }
        ensure_bytes_available(stream, &mut bytes, pos + rec_len)
            .await
            .context("reading TLS record payload bytes")?;

        // Append to handshake buffer (could contain partial or full ClientHello).
        hello.extend_from_slice(&bytes[pos..pos + rec_len]);
        pos += rec_len;

        // If we haven't established how many bytes we need, try now.
        if needed.is_none() {
            if hello.len() < 4 {
                // Not enough to read handshake header yet; continue.
                continue;
            }
            let msg_type = hello[0];
            if msg_type != 1 {
                return Ok((
                    bytes,
                    Err(anyhow!(
                        "first handshake msg is type {msg_type}, expected 1 (ClientHello)"
                    )),
                ));
            }
            let body_len =
                ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | (hello[3] as usize);
            if 4 + body_len > MAX_HELLO_BYTES {
                bail!("declared ClientHello exceeds {MAX_HELLO_BYTES} bytes");
            }
            needed = Some(4 + body_len);
        }
    }

    // Truncate to exactly the ClientHello (in case next record started).
    // TODO: that's impossible, right? We only extend_from_slice'd the record as
    // its actual size is?
    let n = needed.unwrap();
    if hello.len() > n {
        error!(
            "Hello record became {} bytes, apparently. Expected {n}",
            hello.len()
        );
        hello.truncate(n);
    }
    Ok((bytes, Ok(hello)))
}

/// Send file descriptor and handshake data using `SCM_RIGHTS` on a Unix datagram.
async fn pass_fd_over_uds(
    stream: tokio::net::TcpStream,
    sock: UnixDatagram,
    bytes: Vec<u8>,
) -> Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};

    let fd = stream.as_raw_fd();
    let iov = [std::io::IoSlice::new(&bytes)];
    let cmsg = [ControlMessage::ScmRights(&[fd])];

    let sent = sock
        .async_io(tokio::io::Interest::WRITABLE, || {
            sendmsg::<()>(
                sock.as_raw_fd(),
                &iov,
                &cmsg,
                MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
                None,
            )
            .map_err(tokio::io::Error::from)
        })
        .await
        .context("sendmsg SCM_RIGHTS")?;
    if sent != bytes.len() {
        // This is not sorryable.
        return Err(anyhow!(
            "sendmsg: expected to send {} bytes, sent {sent}",
            bytes.len()
        ));
    }
    Ok(())
}

/// Convert a fd received over unix socket to tokio `TcpStream`.
fn tcp_stream_from_received_fd(fd: OwnedFd) -> std::io::Result<tokio::net::TcpStream> {
    use nix::sys::socket::{SockType, getsockopt, sockopt};
    use nix::sys::stat::{SFlag, fstat};

    if fstat(&fd)?.st_mode & SFlag::S_IFMT.bits() != SFlag::S_IFSOCK.bits() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "passed fd is not a socket",
        ));
    }
    if getsockopt(&fd, sockopt::SockType) != Ok(SockType::Stream) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "passed fd is not a stream socket",
        ));
    }
    let stream = unsafe { std::net::TcpStream::from_raw_fd(fd.into_raw_fd()) };
    stream.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(stream)
}

/// Tokio says reading will not block, so let's read a file descriptor and its
/// data.
///
/// This function is not subject to timeout, since the initial data comes
/// entirely in the sole datagram.
fn recv_fd_over_uds_now(sock: &UnixDatagram) -> std::io::Result<(tokio::net::TcpStream, Vec<u8>)> {
    use nix::errno::Errno;
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};

    let mut buf = vec![0u8; UDS_DGRAM_BUF_CAPACITY];

    let (bytes, flags, mut fds) = {
        let mut iov = [std::io::IoSliceMut::new(&mut buf)];
        let mut cmsgspace = nix::cmsg_space!([RawFd; UDS_CMSG_FD_CAPACITY]);
        let msg = match recvmsg::<()>(
            sock.as_raw_fd(),
            &mut iov,
            Some(&mut cmsgspace),
            MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_CMSG_CLOEXEC,
        ) {
            Ok(msg) => msg,
            Err(Errno::EAGAIN) => return Err(std::io::ErrorKind::WouldBlock.into()),
            Err(e) => return Err(std::io::Error::from_raw_os_error(e as i32)),
        };
        let mut fds = Vec::new();
        let cmsgs = msg
            .cmsgs()
            .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
        for cmsg in cmsgs {
            if let ControlMessageOwned::ScmRights(raw_fds) = cmsg {
                for fd in raw_fds {
                    fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
        }
        (msg.bytes, msg.flags, fds)
    };

    if flags.contains(nix::sys::socket::MsgFlags::MSG_TRUNC) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("UDS datagram data truncated at {UDS_DGRAM_BUF_CAPACITY} bytes"),
        ));
    }
    if flags.contains(nix::sys::socket::MsgFlags::MSG_CTRUNC) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "UDS datagram control data truncated".to_string(),
        ));
    }
    if fds.len() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("expected exactly one passed fd, got {}", fds.len()),
        ));
    }
    buf.truncate(bytes);
    let stream = tcp_stream_from_received_fd(fds.pop().unwrap())?;
    Ok((stream, buf))
}

async fn recv_fd_over_uds(sock: &UnixDatagram) -> Result<(tokio::net::TcpStream, Vec<u8>)> {
    sock.async_io(tokio::io::Interest::READABLE, || recv_fd_over_uds_now(sock))
        .await
        .context("recvmsg SCM_RIGHTS")
}

/// Extract SNI `host_name` from a TLS `ClientHello` (handshake header + body).
/// Returns the normalized Ok(Some(host)) if found, Ok(None) if no SNI extension exists.
///
/// This function is mostly jippitycoded. Seems to work, and reviewing it it seems
/// safe.
fn extract_sni(clienthello: &[u8]) -> Result<Option<String>> {
    // Handshake header: type(1)=1, len(3)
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
    // legacy_version(2) + random(32) + session_id_len(1)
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

    // cipher_suites: len(2) + entries (each 2 bytes)
    if body.len() < i + 2 {
        bail!("missing cipher_suites length");
    }
    let cs_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if body.len() < i + cs_len || !cs_len.is_multiple_of(2) {
        bail!("invalid cipher_suites vector");
    }
    i += cs_len;

    // compression_methods: len(1) + values
    if body.len() < i + 1 {
        bail!("missing compression_methods length");
    }
    let cmethod_len = body[i] as usize;
    i += 1;
    if body.len() < i + cmethod_len {
        bail!("invalid compression_methods vector");
    }
    i += cmethod_len;

    // optional extensions: len(2) + vector
    if i == body.len() {
        return Ok(None); // no extensions -> no SNI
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
            // server_name ext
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
                    let host_bytes = &ext[k..k + host_len];
                    // RFC 6066: ASCII, no trailing dot, no NULs. We’ll do a lossy UTF-8 just in case.
                    let host = String::from_utf8_lossy(host_bytes);
                    return Ok(Some(sni_match::normalize(&host)));
                }
                k += host_len;
            }
            // SNI ext present but no host_name item
            return Ok(None);
        }
        j += elen;
    }

    Ok(None)
}

/// In process backend config.
///
/// This is not just the proto because TLS configs are loaded too, and it
/// includes other TLS server configs set.
#[derive(Debug)]
enum Backend {
    // Just close the connection.
    Null,

    // Connect to a unix socket and pass in bytes read so far, and the file
    // descriptor to continue.
    Pass {
        path: std::path::PathBuf,
        frontend_tls: Option<Arc<rustls::ServerConfig>>,
        sorry: Option<Box<Backend>>,
    },

    // Proxy string. DNS resolved on every new connection.
    //
    // If a TlsConfig is provided then the handshake and kTLS setup is done by
    // the SNI router.
    Proxy {
        addr: String,
        proxy_header: bool,
        frontend_tls: Option<Arc<rustls::ServerConfig>>,
        backend_tls: Option<Arc<rustls::ClientConfig>>,
        sorry: Option<Box<Backend>>,
    },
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

#[derive(Debug)]
struct Rule {
    pattern: std::sync::Arc<str>,
    re: regex::Regex,
    backend: Backend,
    acl: Acl,
    timeout: Option<tokio::time::Duration>,
}

#[derive(Debug)]
struct Config {
    max_lifetime: Option<tokio::time::Duration>,
    handshake_timeout: Option<tokio::time::Duration>,
    prometheus: Option<metrics_push::Config>,
    rules: Vec<Rule>,
    default: Rule,
}

/// After going through rules, sorries and backups, we have finally found and
/// connected to the backend we're going to use.
///
/// The rule deadline includes time already spent connecting to the backend.
struct RoutedConnection {
    protocol: Protocol,
    pattern: Arc<str>,
    sni: Option<String>,
    backend: ConnectedBackend,
    deadline: Option<tokio::time::Instant>,
}

/// A successfull connect has happened, and just needs to do its thing.
enum ConnectedBackend {
    /// File descriptor passed to another process. Nothing more to do.
    Done,

    /// All the data needed to handshake with the backend and proxy the
    /// connection.
    ///
    /// Timeout is already applied to the reader of this at call time.
    Proxy {
        stream: tokio::net::TcpStream,
        bytes: Vec<u8>,
        conn: tokio::net::TcpStream,
        proxy_header: bool,
        frontend_tls: Option<Arc<rustls::ServerConfig>>,
    },
}

/// Length of one TLS record, including its five-byte header.
fn tls_record_len(bytes: &[u8]) -> Result<usize> {
    let header = bytes
        .get(..5)
        .context("incomplete pre-read TLS record header")?;
    Ok(5 + usize::from(u16::from_be_bytes([header[3], header[4]])))
}

/// Feed exactly one complete record to rustls, preserving its record boundary.
fn process_tls_record(
    tls: &mut rustls::ServerConnection,
    record: &[u8],
    plaintext: &mut Vec<u8>,
) -> Result<()> {
    use std::io::Read;

    let mut cursor = std::io::Cursor::new(record);
    while cursor.position() < record.len() as u64 {
        if tls.read_tls(&mut cursor).context("reading TLS")? == 0 {
            bail!("TLS handshake stopped consuming buffered input");
        }
        let io = match tls.process_new_packets() {
            Err(err @ rustls::Error::NoCertificatesPresented) => {
                return Err(anyhow::Error::new(err).context(ClientCertRejected::Missing));
            }
            Err(err @ rustls::Error::InvalidCertificate(_)) => {
                return Err(anyhow::Error::new(err).context(ClientCertRejected::Invalid));
            }
            result => result.context("processing TLS packets")?,
        };
        if let Some(mut early) = tls.early_data() {
            early
                .read_to_end(plaintext)
                .context("draining accepted TLS early data")?;
        }
        let count = io.plaintext_bytes_to_read();
        if count > 0 {
            let start = plaintext.len();
            plaintext.resize(start + count, 0);
            tls.reader()
                .read_exact(&mut plaintext[start..])
                .context("draining buffered TLS plaintext")?;
        }
    }
    Ok(())
}

/// Process only complete records already held in userspace. Never read the
/// socket after the handshake: later ciphertext belongs to the kernel.
fn process_buffered_tls_records(
    tls: &mut rustls::ServerConnection,
    mut bytes: &[u8],
    plaintext: &mut Vec<u8>,
) -> Result<()> {
    while !bytes.is_empty() {
        let len = tls_record_len(bytes)?;
        let record = bytes
            .get(..len)
            .context("incomplete pre-read TLS record payload")?;
        process_tls_record(tls, record, plaintext)?;
        bytes = &bytes[len..];
    }
    Ok(())
}

fn record_frontend_handshake(tls: &rustls::ServerConnection, protocol: Protocol) {
    let hs_sni = tls.server_name().map_or(MISSING_SNI, |name| {
        bounded_label(&HANDSHAKE_SNI_LABELS, name)
    });
    let hs_version = tls
        .protocol_version()
        .map_or_else(|| "<unknown>".to_string(), |k| format!("{k:?}"));
    let hs_kind = tls
        .handshake_kind()
        .map_or_else(|| "<unknown>".to_string(), |k| format!("{k:?}"));
    let hs_cipher = tls
        .negotiated_cipher_suite()
        .map_or_else(|| "<unknown>".to_string(), |k| format!("{k:?}"));
    let (hs_key_exchange_full, hs_key_exchange) = tls.negotiated_key_exchange_group().map_or_else(
        || ("<unknown>".to_string(), "<unknown>".to_string()),
        |k| {
            (
                format!("{k:?}"),
                k.name().as_str().unwrap_or("<bad group>").to_string(),
            )
        },
    );
    FRONTEND_HANDSHAKES
        .with_label_values(&[
            hs_sni,
            &hs_version,
            &hs_kind,
            &hs_cipher,
            &hs_key_exchange,
            protocol.label(),
        ])
        .inc();
    debug!(
        "Handshake done using version {hs_version}, handshake kind {hs_kind}, cipher {hs_cipher}, kx {hs_key_exchange_full}"
    );
}

// Keep only enum names for payloads containing peer data, certificate
// names, timestamps, or arbitrary error strings.
fn variant_name(value: &impl std::fmt::Debug) -> String {
    let mut name = format!("{value:?}");
    if let Some(end) = name.find(['(', ' ', '{']) {
        name.truncate(end);
    }
    name
}

fn handshake_error(err: &anyhow::Error) -> String {
    use rustls::{Error, InvalidMessage};
    if let Some(err) = err.downcast_ref::<Error>() {
        return match err {
            Error::InvalidCertificate(reason) => {
                format!("InvalidCertificate({})", variant_name(reason))
            }
            Error::InvalidCertRevocationList(reason) => {
                format!("InvalidCertRevocationList({})", variant_name(reason))
            }
            Error::PeerIncompatible(reason) => {
                format!("PeerIncompatible({})", variant_name(reason))
            }
            Error::AlertReceived(alert) => format!("AlertReceived({})", variant_name(alert)),
            Error::InvalidMessage(InvalidMessage::DuplicateExtension(_)) => {
                "InvalidMessage(DuplicateExtension)".into()
            }
            Error::InvalidMessage(InvalidMessage::UnsupportedKeyExchangeAlgorithm(alg)) => format!(
                "InvalidMessage(UnsupportedKeyExchangeAlgorithm({}))",
                variant_name(alg)
            ),
            Error::InappropriateMessage {
                expect_types,
                got_type,
            } => format!(
                "InappropriateMessage(expected={expect_types:?}, got={})",
                variant_name(got_type)
            ),
            Error::InappropriateHandshakeMessage {
                expect_types,
                got_type,
            } => format!(
                "InappropriateHandshakeMessage(expected={expect_types:?}, got={})",
                variant_name(got_type)
            ),
            Error::InvalidMessage(_)
            | Error::PeerMisbehaved(_)
            | Error::InvalidEncryptedClientHello(_)
            | Error::InconsistentKeys(_) => format!("{err:?}"),
            _ => variant_name(err),
        };
    }
    if let Some(io) = err.downcast_ref::<std::io::Error>() {
        return format!("IO({:?})", io.kind());
    }
    "InternalError".into()
}

#[derive(Clone, Copy)]
struct RouteLabels<'a> {
    pattern: &'a str,
    protocol: Protocol,
}

// Outer handshake and lifetime deadlines can drop the future at any await.
struct HandshakeOutcome<'a> {
    labels: RouteLabels<'a>,
    error: std::borrow::Cow<'static, str>,
}

impl Drop for HandshakeOutcome<'_> {
    fn drop(&mut self) {
        FRONTEND_OUTCOMES
            .with_label_values(&[
                self.labels.pattern,
                self.error.as_ref(),
                self.labels.protocol.label(),
            ])
            .inc();
    }
}

const TLS_ALERT_FLUSH_TIMEOUT: tokio::time::Duration = tokio::time::Duration::from_secs(1);

async fn flush_frontend_tls(
    stream: &mut tokio::net::TcpStream,
    tls: &mut rustls::ServerConnection,
) -> Result<()> {
    let mut output = Vec::new();
    while tls.wants_write() {
        output.clear();
        tls.write_tls(&mut output).context("writing TLS")?;
        stream
            .write_all(&output)
            .await
            .context("writing as part of handshake")?;
    }
    Ok(())
}

async fn frontend_handshake(
    stream: &mut tokio::net::TcpStream,
    mut bytes: Vec<u8>,
    cfg: Arc<rustls::ServerConfig>,
    protocol: Protocol,
) -> Result<(rustls::ServerConnection, Vec<u8>)> {
    debug!("Handshaking…");
    let handshake_start = std::time::Instant::now();

    // If this fails, we could actually still continue with a sorry server in
    // the caller, but it seems like a very unlikely case, so let's just fail.
    //
    // Anything after creating the config is unsafe to go to sorry-server.
    let mut tls = rustls::ServerConnection::new(cfg)
        .context("creating TLS server config: This is sorry-able, but is not implemented")?;
    let mut plaintext = Vec::new();
    loop {
        // Read no further than the next record. In particular, receiving
        // Finished must not pull a prefix of application data out of the socket.
        ensure_bytes_available(stream, &mut bytes, 5)
            .await
            .context("reading TLS handshake record header")?;
        let len = tls_record_len(&bytes)?;
        ensure_bytes_available(stream, &mut bytes, len)
            .await
            .context("reading TLS handshake record payload")?;
        let processed =
            process_tls_record(&mut tls, &bytes[..len], &mut plaintext).and_then(|()| {
                if !tls.is_handshaking() {
                    process_buffered_tls_records(&mut tls, &bytes[len..], &mut plaintext)?;
                }
                Ok(())
            });
        if let Err(err) = processed {
            // rustls can queue a fatal alert before returning an error. Never
            // let a failed alert write mask the original handshake failure.
            let _ = tokio::time::timeout(
                TLS_ALERT_FLUSH_TIMEOUT,
                flush_frontend_tls(stream, &mut tls),
            )
            .await;
            return Err(err);
        }
        bytes.drain(..len);
        flush_frontend_tls(stream, &mut tls).await?;
        let still_handshaking = tls.is_handshaking();
        if !still_handshaking {
            HANDSHAKE_LATENCY
                .with_label_values(&[protocol.label()])
                .observe(handshake_start.elapsed().as_secs_f64() * 1000.0);

            record_frontend_handshake(&tls, protocol);
            return Ok((tls, plaintext));
        }
    }
}

/// Complete frontend TLS before installing the negotiated keys in kTLS.
async fn tls_handshake(
    mut stream: tokio::net::TcpStream,
    bytes: Vec<u8>,
    cfg: Arc<rustls::ServerConfig>,
    labels: RouteLabels<'_>,
) -> Result<(tokio::net::TcpStream, Vec<u8>)> {
    let mut outcome = HandshakeOutcome {
        labels,
        error: "Cancelled".into(),
    };
    let result = frontend_handshake(&mut stream, bytes, cfg, labels.protocol).await;
    outcome.error = match &result {
        Ok(_) => "OK".into(),
        Err(err) => handshake_error(err).into(),
    };
    drop(outcome);
    let (tls, plaintext) = result?;
    // Enable initial TLS option.
    let ulp_name = b"tls\0";
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_TCP,
            libc::TCP_ULP,
            ulp_name.as_ptr().cast(),
            ulp_name.len().try_into()?,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return Err(anyhow!("setsockopt(SOL_TCP/TCP_ULP)=>{rc}: {err}"));
    }

    // Hand over keys.
    let suite = tls
        .negotiated_cipher_suite()
        .ok_or(anyhow!("failed to get negotiated cipher suite"))?;
    let keys = tls.dangerous_extract_secrets().context("extracting keys")?;
    let tls_rx = ktls::CryptoInfo::from_rustls(suite, keys.rx).context("extracting rx keys")?;
    let tls_tx = ktls::CryptoInfo::from_rustls(suite, keys.tx).context("extracting tx keys")?;
    for (name, s) in [(libc::TLS_RX, tls_rx), (libc::TLS_TX, tls_tx)] {
        let rc = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_TLS,
                name,
                s.as_ptr(),
                s.size().try_into()?,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(anyhow!("setsockopt(SOL_TLS)=>{rc}: {err}"));
        }
    }
    Ok((stream, plaintext))
}

fn split_host_port(addr: &str) -> Option<(&str, u16)> {
    let (host, port) = addr.rsplit_once(':')?;
    let port = port.parse().ok()?;
    if host.starts_with('[') && host.ends_with(']') {
        // Raw IPv6.
        Some((&host[1..host.len() - 1], port))
    } else if host.contains(':') {
        // Invalid.
        None
    } else {
        // Name or IPv4.
        Some((host, port))
    }
}

/// Do a connect for proxied connections.
///
/// This is called under handshake timeout, and failure will fall back to sorry
/// server.
async fn connect_for_proxy(
    id: usize,
    addr: &str,
    backend_tls: Option<Arc<rustls::ClientConfig>>,
) -> Result<tokio::net::TcpStream> {
    let addrs = resolver::lookup_host(addr)
        .await
        .context(format!("parsing backend address {addr}"))?;
    let mut conn = None;
    for addr in addrs {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(ok) => {
                trace!("id={id} Connected to backend {addr}");
                conn = Some(ok);
                break;
            }
            Err(e) => {
                debug!("id={id} Failed to connect to backend {addr:?}: {e}");
            }
        }
    }

    let Some(conn) = conn else {
        return Err(anyhow!(
            "failed to connect to any backend with address {addr}"
        ));
    };
    let Some(tls_config) = backend_tls else {
        trace!("Backend is plaintext. No TLS handshake");
        return Ok(conn);
    };

    trace!("Handshaking with backend");
    let connector = tokio_rustls::TlsConnector::from(tls_config);

    // The server name cannot be a hostport. It has to be something that looks
    // like a server name or address without port.
    let (host, _port) = split_host_port(addr).unwrap_or_else(|| {
        debug!("Failed to split backend hostport {addr}");
        ("placeholder", 0)
    });
    let sni = rustls::pki_types::ServerName::try_from(host.to_string())?;

    // TLS handshake.
    let conn = ktls::CorkStream::new(conn);
    let tls = connector.connect(sni, conn).await?;

    let t = ktls::config_ktls_client(tls).await?;
    let (data, conn) = t.into_raw();
    debug_assert!(data.is_none());
    if let Some(data) = data {
        // TODO: For non-HTTPS protocols there's nothing wrong with that. So we
        // should handle it.
        return Err(anyhow!(
            "backend sent {} bytes of payload before client sent anything",
            data.len()
        ));
    }
    trace!("kTLS with backend set up");
    Ok(conn)
}

/// Finish frontend TLS under the handshake deadline, then run proxying.
///
/// Any failure here will NOT fall back to sorry servers, as we're already
/// connected.
async fn handle_connected_backend(
    id: usize,
    backend: ConnectedBackend,
    labels: RouteLabels<'_>,
    handshake_deadline: Option<tokio::time::Instant>,
) -> Result<()> {
    match backend {
        // No proxying needed if fd was passed.
        ConnectedBackend::Done => Ok(()),

        ConnectedBackend::Proxy {
            stream,
            bytes,
            conn,
            proxy_header,
            frontend_tls,
        } => {
            handle_connected_proxy(
                id,
                stream,
                bytes,
                conn,
                proxy_header,
                frontend_tls.map(|tls| (tls, labels)),
                handshake_deadline,
            )
            .await
        }
    }
}

/// Do any frontend TLS and work with the already connected backend proxy.
///
/// Any failure here will NOT fall back to sorry servers, as we're already
/// connected.
async fn handle_connected_proxy(
    id: usize,
    stream: tokio::net::TcpStream,
    bytes: Vec<u8>,
    mut conn: tokio::net::TcpStream,
    proxy_header: bool,
    tls: Option<(Arc<rustls::ServerConfig>, RouteLabels<'_>)>,
    handshake_deadline: Option<tokio::time::Instant>,
) -> Result<()> {
    let (mut stream, bytes) = if let Some((tls, labels)) = tls {
        let handshake = tls_handshake(stream, bytes, tls, labels);
        match handshake_deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, handshake)
                .await
                .context("handshake timeout during frontend TLS")??,
            None => handshake.await?,
        }
    } else {
        (stream, bytes)
    };
    let (mut up_r, mut up_w) = conn.split();
    let (mut down_r, mut down_w) = stream.split();
    let upstream = async {
        if proxy_header {
            let me = down_r.local_addr().context("getting local address")?;
            let peer = down_r.peer_addr().context("getting peer address")?;
            let src_port = peer.port();
            let src_addr = peer.ip().to_string();
            let proto = if peer.is_ipv4() {
                "TCP4"
            } else if peer.is_ipv6() {
                "TCP6"
            } else {
                "UNKNOWN"
            };
            let dst_addr = me.ip().to_string();
            let dst_port = me.port();
            up_w.write_all(
                format!("PROXY {proto} {src_addr} {dst_addr} {src_port} {dst_port}\r\n").as_bytes(),
            )
            .await
            .context("writing proxy line")?;
        }
        // Re-write ClientHello or anything else pre-read.
        up_w.write_all(&bytes)
            .await
            .context("writing preamble to proxied backend")?;
        tokio::io::copy(&mut down_r, &mut up_w)
            .await
            .context("upstream copying")?;
        up_w.shutdown()
            .await
            .context("failed to shut down upstream writer")?;
        trace!("id={id} Upstream write completed");
        Ok::<_, anyhow::Error>(())
    };
    let downstream = async {
        tokio::io::copy(&mut up_r, &mut down_w)
            .await
            .context("downstream copying")?;
        down_w
            .shutdown()
            .await
            .context("failed to shut down downstream writer")?;
        trace!("id={id} Downstream write completed");
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(upstream, downstream)?;
    Ok(())
}

/// Having found a matching backend config (incl sorry server fallback), we try
/// to connect to it.
///
/// TODO: Document why this creates a box pinned future instead of just being
/// async. IIRC it had something to do with circular references or something.
fn connect_or_handoff_backend<'a>(
    id: usize,
    stream: tokio::net::TcpStream,
    bytes: Vec<u8>,
    backend: &'a Backend,
    labels: RouteLabels<'a>,
) -> Pin<Box<dyn std::future::Future<Output = Result<ConnectedBackend>> + Send + 'a>> {
    Box::pin(async move {
        match backend {
            Backend::Null => {
                trace!("id={id} Null backend. Closing");
                Ok(ConnectedBackend::Done)
            }
            Backend::Pass {
                path,
                frontend_tls,
                sorry,
            } => {
                // Connecting to a UnixDatagram should be cheap, and not at all be
                // visible to the backend. It's only when we SendMsg that it can
                // cause any load. So we first do this connect, so that we don't
                // needlessly do a handshake only to then never connect to anything.
                //
                // Besides, perhaps the sorry server doesn't have frontend TLS
                // enabled.
                let sock = tokio::net::UnixDatagram::unbound().context("create UnixDatagram")?;
                if let Err(e) = sock
                    .connect(path)
                    .with_context(|| format!("connect to {:?}", path.display()))
                {
                    info!("Primary backend ({}) connect failure: {e}", path.display());
                    if let Some(s) = sorry {
                        return connect_or_handoff_backend(id, stream, bytes, s, labels).await;
                    }
                    return Err(e);
                }
                // This doesn't work, because we're using DGRAM. Maybe it works with
                // SEQPACKET?
                if false {
                    // While this error is sorry-able, but since it doesn't work
                    // anyway, shrug.
                    let ucred = nix::sys::socket::getsockopt(
                        &sock,
                        nix::sys::socket::sockopt::PeerCredentials,
                    )?;
                    debug!(
                        "id={id} peer pid={} uid={} gid={}",
                        ucred.pid(),
                        ucred.uid(),
                        ucred.gid()
                    );
                }
                let (stream, bytes) = if let Some(tls) = frontend_tls {
                    let (stream, plaintext) =
                        tls_handshake(stream, bytes, tls.clone(), labels).await?;
                    if plaintext.len() > UDS_DGRAM_BUF_CAPACITY {
                        bail!(
                            "buffered frontend TLS plaintext exceeds the Unix datagram handoff limit"
                        );
                    }
                    (stream, plaintext)
                } else {
                    (stream, bytes)
                };
                pass_fd_over_uds(stream, sock, bytes).await?;
                Ok(ConnectedBackend::Done)
            }
            Backend::Proxy {
                addr,
                proxy_header,
                frontend_tls,
                backend_tls,
                sorry,
            } => {
                let (stream, bytes, frontend_tls) = match (sorry, frontend_tls) {
                    (None, Some(tls)) => {
                        let (stream, bytes) =
                            tls_handshake(stream, bytes, tls.clone(), labels).await?;
                        (stream, bytes, None)
                    }
                    _ => (stream, bytes, frontend_tls.clone()),
                };
                let conn = match connect_for_proxy(id, addr, backend_tls.clone()).await {
                    Ok(c) => c,
                    Err(e) => {
                        info!("Primary backend ({addr}) connect failure: {e}");
                        return match sorry {
                            None => Err(e),
                            Some(s) => {
                                connect_or_handoff_backend(id, stream, bytes, s, labels).await
                            }
                        };
                    }
                };
                Ok(ConnectedBackend::Proxy {
                    stream,
                    bytes,
                    conn,
                    proxy_header: *proxy_header,
                    frontend_tls,
                })
            }
        }
    })
}

// Only mark frontend certificate errors. A backend TLS connection can
// produce the same rustls errors while verifying the upstream server.
#[derive(Debug)]
enum ClientCertRejected {
    Missing,
    Invalid,
}

impl std::fmt::Display for ClientCertRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("client certificate rejected")
    }
}

fn record_client_rejection(err: &anyhow::Error, labels: RouteLabels<'_>) {
    if let Some(rejection) = err.downcast_ref::<ClientCertRejected>() {
        let reason = match rejection {
            ClientCertRejected::Missing => "mtls_missing",
            ClientCertRejected::Invalid => "mtls_invalid",
        };
        BLOCKED
            .with_label_values(&[labels.pattern, reason, labels.protocol.label()])
            .inc();
    }
}

/// Start the rule lifetime once, before connecting or handing off the stream.
async fn connect_rule(
    id: usize,
    stream: tokio::net::TcpStream,
    bytes: Vec<u8>,
    rule: &Rule,
    protocol: Protocol,
    sni: Option<String>,
) -> Result<RoutedConnection> {
    let deadline = rule
        .timeout
        .map(|timeout| tokio::time::Instant::now() + timeout);
    let labels = RouteLabels {
        pattern: &rule.pattern,
        protocol,
    };
    let fut = connect_or_handoff_backend(id, stream, bytes, &rule.backend, labels);
    let backend = if let Some(deadline) = deadline {
        tokio::time::timeout_at(deadline, fut)
            .await
            .context("backend connect/handoff timeout")?
    } else {
        fut.await
    }
    .inspect_err(|err| record_client_rejection(err, labels))?;
    Ok(RoutedConnection {
        protocol,
        pattern: rule.pattern.clone(),
        sni,
        backend,
        deadline,
    })
}

fn acl_action(acl: &Acl, peer: &std::net::Ipv6Addr) -> protos::AclAction {
    for rule in &acl.rules {
        if rule.source.contains(peer) {
            return rule.action;
        }
    }
    acl.default_action
}

/// Find correct rule and connect to backend.
///
/// This is called under global `max_lifetime_ms` and `handshake_timeout_ms`
/// timeout.
async fn route_and_connect(
    id: usize,
    mut stream: tokio::net::TcpStream,
    initial_bytes: Vec<u8>,
    config: &Config,
) -> Result<RoutedConnection> {
    let addr = stream.peer_addr()?;
    let protocol = Protocol::of(addr);
    let peer = match addr.ip() {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        std::net::IpAddr::V6(v6) => v6,
    };
    // Read and validate a full TLS ClientHello.
    let (bytes, clienthello) = read_tls_clienthello(&mut stream, initial_bytes).await?;
    match clienthello {
        Ok(clienthello) => {
            debug!("id={id} ClientHello len={} bytes", clienthello.len());
            if let Some(sni) = extract_sni(&clienthello)? {
                tracing::Span::current().record("sni", sni.as_str());
                debug!("id={id} SNI: {sni:?}");
                for rule in &config.rules {
                    if !rule.re.is_match(&sni) {
                        continue;
                    }
                    trace!("id={id} SNI {sni:?} matched rule {rule:?}");
                    match acl_action(&rule.acl, &peer) {
                        protos::AclAction::Unspecified => {
                            error!("Loaded config with ACL with unspecified action");
                            return Err(anyhow!("unspecified ACL action"));
                        }
                        protos::AclAction::Continue => continue,
                        protos::AclAction::Drop => {
                            BLOCKED
                                .with_label_values(&[
                                    rule.pattern.as_ref(),
                                    "acl",
                                    protocol.label(),
                                ])
                                .inc();
                            return Err(anyhow!("rejected by ACL to {sni:?} (rule {})", rule.re));
                        }
                        protos::AclAction::Accept => {}
                    }
                    SNI.with_label_values(&[bounded_label(&SNI_LABELS, &sni), protocol.label()])
                        .inc();
                    return connect_rule(id, stream, bytes, rule, protocol, Some(sni)).await;
                }
                SNI.with_label_values(&[UNKNOWN_SNI, protocol.label()])
                    .inc();
            } else {
                SNI.with_label_values(&[MISSING_SNI, protocol.label()])
                    .inc();
                warn!("id={id} Failed to extract SNI");
            }
        }
        Err(e) => {
            warn!("id={id} Using default backend because no clienthello: {e}");
        }
    }
    match acl_action(&config.default.acl, &peer) {
        protos::AclAction::Accept => {}
        protos::AclAction::Unspecified => bail!("unspecified default ACL action"),
        protos::AclAction::Drop | protos::AclAction::Continue => {
            BLOCKED
                .with_label_values(&[config.default.pattern.as_ref(), "acl", protocol.label()])
                .inc();
            bail!("rejected by default ACL");
        }
    }
    connect_rule(id, stream, bytes, &config.default, protocol, None).await
}

/// Handle connection.
///
/// Called under `max_lifetime_ms` timeout.
async fn handle_conn(
    id: usize,
    stream: tokio::net::TcpStream,
    initial_bytes: Vec<u8>,
    config: &Config,
) -> Result<()> {
    // Keep one deadline across routing, backend connection, and frontend TLS.
    let handshake_deadline = config
        .handshake_timeout
        .map(|timeout| tokio::time::Instant::now() + timeout);
    let fut = route_and_connect(id, stream, initial_bytes, config);
    let routed = if let Some(deadline) = handshake_deadline {
        match tokio::time::timeout_at(deadline, fut).await {
            Ok(r) => r?,
            Err(e) => return Err(anyhow!("handshake timeout: {e}")),
        }
    } else {
        fut.await?
    };

    let labels = RouteLabels {
        pattern: &routed.pattern,
        protocol: routed.protocol,
    };
    let fut = handle_connected_backend(id, routed.backend, labels, handshake_deadline);
    if let Some(deadline) = routed.deadline {
        let to = tokio::time::sleep_until(deadline);
        tokio::select! {
            res = fut => { res },
            () = to => {
                Err(anyhow!("Connection to SNI {:?} timed out", routed.sni.as_deref().unwrap_or("<no SNI>")))
            }
        }
    } else {
        fut.await
    }.inspect_err(|err| record_client_rejection(err, labels))
}

/// An accepted connection. If it came from a TCP listener we expect the initial
/// bytes to be empty.
struct AcceptedConnection {
    stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    initial_bytes: Vec<u8>,
}

enum IngressListener {
    Tcp(tokio::net::TcpListener),
    UnixDatagram(UnixDatagram),
}

impl IngressListener {
    async fn accept(&self) -> Result<AcceptedConnection> {
        match self {
            Self::Tcp(listener) => {
                let (stream, peer) = listener.accept().await.context("accept TCP")?;
                Ok(AcceptedConnection {
                    stream,
                    peer,
                    initial_bytes: Vec::new(),
                })
            }
            Self::UnixDatagram(sock) => {
                let (stream, initial_bytes) = recv_fd_over_uds(sock).await?;
                let peer = stream
                    .peer_addr()
                    .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
                Ok(AcceptedConnection {
                    stream,
                    peer,
                    initial_bytes,
                })
            }
        }
    }
}

/// Preserve the retry deadline across cancellation for configuration reloads.
#[derive(Default)]
struct AcceptBackoff {
    delay: tokio::time::Duration,
    retry_at: Option<tokio::time::Instant>,
}

impl AcceptBackoff {
    fn failed(&mut self, error: &anyhow::Error) -> tokio::time::Duration {
        use std::io::ErrorKind;
        // Aborted accepts and consumed malformed handoff datagrams do not
        // indicate resource pressure. Back off on all other errors, including
        // EMFILE, ENFILE, ENOBUFS, ENOMEM, and unexpected persistent failures.
        let retry_immediately = error.downcast_ref::<std::io::Error>().is_some_and(|e| {
            matches!(
                e.kind(),
                ErrorKind::Interrupted
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionReset
                    | ErrorKind::InvalidData
            )
        });
        let delay = if retry_immediately {
            tokio::time::Duration::ZERO
        } else {
            self.delay = (self.delay * 2).clamp(
                tokio::time::Duration::from_millis(100),
                tokio::time::Duration::from_secs(1),
            );
            self.delay
        };
        self.retry_at = Some(tokio::time::Instant::now() + delay);
        delay
    }

    async fn accept<T, F, Fut>(&mut self, mut accept: F) -> T
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        loop {
            if let Some(deadline) = self.retry_at {
                tokio::time::sleep_until(deadline).await;
            }
            match accept().await {
                Ok(connection) => {
                    *self = Self::default();
                    return connection;
                }
                Err(error) => {
                    let delay = self.failed(&error);
                    error!(
                        "accept failed; retrying in {} ms: {error:#}",
                        delay.as_millis()
                    );
                }
            }
        }
    }
}

async fn mainloop(
    mut config: Arc<Config>,
    mut loader: config_loader::Loader<Config>,
    listener: IngressListener,
) -> Result<()> {
    let metrics = metrics_push::start(REGISTRY.clone(), config.prometheus.clone())?;
    let mut id = 0;
    let mut accept_backoff = AcceptBackoff::default();
    let mut hups = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .expect("Registering SIGHUP");
    loop {
        let conn = tokio::select! {
            r = accept_backoff.accept(|| listener.accept()) => r,
            _ = hups.recv() => {
                loader.request()?;
                continue;
            }
            loaded = loader.next() => {
                config = Arc::new(loaded?);
                metrics.send_replace(config.prometheus.clone());
                continue;
            }
        };
        ACCEPTS
            .with_label_values(&[Protocol::of(conn.peer).label()])
            .inc();
        let AcceptedConnection {
            stream,
            peer,
            initial_bytes,
        } = conn;
        debug!("id={id} fd={} Accepted {}", stream.as_raw_fd(), peer);
        let config = config.clone();
        tokio::spawn(async move {
            let peer_span = tracing::error_span!("peer", sni = tracing::field::Empty, "{peer}");
            // TODO: why is only the first span span actually used?
            // let id_span = tracing::info_span!("id", "{id}");
            async move {
                let fut = handle_conn(id, stream, initial_bytes, &config);
                let res = if let Some(timeout) = config.max_lifetime {
                    match tokio::time::timeout(timeout, fut).await {
                        Ok(o) => o,
                        Err(e) => Err(anyhow!("global connection timeout: {e}")),
                    }
                } else {
                    fut.await
                };
                if let Err(e) = res {
                    warn!("id={id} Handling connection: {e:#}");
                }
                debug!("id={id} Done");
            }
            .instrument(peer_span)
            .await;
        });
        id += 1;
    }
}

const PROTO_DESCRIPTOR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/descriptor.bin"));

/// Bind the listening TCP socket without needing a Tokio runtime.
fn bind_tcp_listener(addr: std::net::SocketAddr) -> Result<std::net::TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    // Same backlog as tokio::net::TcpListener::bind().
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Call before starting threads: bind has no directory-fd variant, so we
/// temporarily change the process working directory and creation mask.
fn bind_unix_listener(
    path: &std::path::Path,
    perms: u32,
    group_name: Option<&str>,
) -> Result<std::os::unix::net::UnixDatagram> {
    use nix::fcntl::{AtFlags, OFlag, open};
    use nix::sys::stat::{Mode, SFlag, fstat, fstatat, umask};
    use nix::unistd::{Group, UnlinkatFlags, fchdir, fchownat, geteuid, linkat, unlinkat};

    if perms & !0o777 != 0 {
        bail!("Unix perms must only set ugo (0777 maximum)");
    }
    let group = group_name
        .map(|name| Group::from_name(name)?.ok_or_else(|| anyhow!("group not found: {name}")))
        .transpose()?;
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let name = path.file_name().context("missing Unix socket name")?;
    let flags = OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_RDONLY;
    let cwd = open(".", flags, Mode::empty())?;
    let dest = open(parent, flags, Mode::empty())?;
    // Never recursively clean up a path that the parent owner can replace.
    fchdir(&dest)?;
    let staging = tempfile::Builder::new()
        .prefix(".s")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(".");
    fchdir(&cwd)?;
    let staging = staging?.keep();
    let staging_name = staging
        .file_name()
        .context("missing staging directory name")?;
    let result = (|| -> Result<_> {
        let dir = nix::fcntl::openat(
            &dest,
            staging_name,
            flags | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )?;
        let meta = fstat(&dir)?;
        if meta.st_uid != geteuid().as_raw() || meta.st_mode & 0o777 != 0o700 {
            bail!("unsafe Unix socket staging directory");
        }
        fchdir(&dir)?;
        let old = umask(Mode::from_bits_truncate(0o777 & !perms));
        let bound = std::os::unix::net::UnixDatagram::bind("s");
        umask(old);
        fchdir(&cwd)?;
        let listener = bound.context("binding Unix datagram socket")?;
        let publish = (|| -> Result<()> {
            listener.set_nonblocking(true)?;
            let nofollow = AtFlags::AT_SYMLINK_NOFOLLOW;
            // Inherited default ACLs can override the creation mask.
            if fstatat(&dir, "s", nofollow)?.st_mode & 0o777 != perms {
                bail!("Unix socket permissions differ from requested mode");
            }
            if let Some(group) = group {
                fchownat(&dir, "s", None, Some(group.gid), nofollow)?;
            }
            if let Ok(meta) = fstatat(&dest, name, nofollow)
                && meta.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFSOCK.bits()
            {
                unlinkat(&dest, name, UnlinkatFlags::NoRemoveDir)?;
            }
            linkat(&dir, "s", &dest, name, AtFlags::empty())?;
            Ok(())
        })();
        unlinkat(&dir, "s", UnlinkatFlags::NoRemoveDir)?;
        publish?;
        Ok(listener)
    })();
    if let Err(e) = unlinkat(&dest, staging_name, UnlinkatFlags::RemoveDir) {
        warn!(
            "Removing socket staging directory {}: {e}",
            staging.display()
        );
    }
    result.with_context(|| format!("setting up Unix socket {}", path.display()))
}

/// A bound listener, not yet registered with a Tokio runtime.
enum BoundListener {
    Tcp(std::net::TcpListener),
    UnixDatagram(std::os::unix::net::UnixDatagram),
}

// Not `#[tokio::main]`: that starts worker threads before the body runs, and
// privileges are dropped per thread.
fn main() -> Result<()> {
    let opt = Opt::parse();
    privs::check_root(opt.allow_root)?;

    // This is only needed for integration tests, that get multiple crypto
    // implementation features turned on, so we have to pick one.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .unwrap();

    tracing_subscriber::fmt()
        //.with_env_filter(format!("sni_router={}", opt.verbose))
        .with_env_filter(metrics_push::log_filter(&opt.verbose))
        .with_writer(std::io::stderr)
        .event_format(tracing_subscriber::fmt::format().with_ansi(false))
        .init();
    info!("SNI Router {}", version::version_string());
    let listener = if let Some(path) = opt.listen_unix_datagram.as_ref() {
        let listener = bind_unix_listener(path, opt.unix_perms, opt.unix_group.as_deref())?;
        debug!("Listening on unix datagram {}", path.display());
        BoundListener::UnixDatagram(listener)
    } else {
        let listen = opt
            .listen
            .unwrap_or_else(|| "[::]:443".parse().expect("valid default listen address"));
        let listener =
            bind_tcp_listener(listen).with_context(|| format!("listening to {listen}"))?;
        debug!("Listening on {}", listener.local_addr()?);
        set_nodelay(listener.as_raw_fd())?;
        BoundListener::Tcp(listener)
    };
    privs::sni_drop(
        &opt.restrict_dirs
            .iter()
            .map(std::path::PathBuf::as_path)
            .collect::<Vec<_>>(),
        opt.allow_keylogging,
    )?;
    // Every thread started from here on inherits the restrictions.
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting Tokio runtime")?
        .block_on(run(opt, listener))
}

/// Serve traffic. Privileges must already have been dropped.
async fn run(opt: Opt, listener: BoundListener) -> Result<()> {
    let listener = match listener {
        BoundListener::Tcp(l) => IngressListener::Tcp(tokio::net::TcpListener::from_std(l)?),
        BoundListener::UnixDatagram(l) => IngressListener::UnixDatagram(UnixDatagram::from_std(l)?),
    };
    resolver::start_hosts_reload()?;
    let (config, loader) = config_loader::Loader::start(opt.config, move |path| {
        load_config(path, opt.allow_keylogging)
    })
    .await?;

    let config = Arc::new(config);
    mainloop(config, loader, listener).await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::too_many_lines)]
    use super::*;
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;

    const MAX_TEST_CONNECTION_TIME: tokio::time::Duration = tokio::time::Duration::from_secs(5);

    async fn serve(config: Config, listener: IngressListener) -> Result<()> {
        let mut initial = Some(config);
        let (config, loader) = config_loader::Loader::start(String::new(), move |_| {
            initial.take().context("no test config to reload")
        })
        .await?;
        mainloop(Arc::new(config), loader, listener).await
    }

    fn make_config(s: &str) -> Result<Config> {
        let tmp_dir = tempfile::TempDir::new()?;
        let config_file = tmp_dir.path().join("config.cfg");
        std::fs::write(&config_file, s)?;
        load_config(config_file.to_str().unwrap(), false)
    }

    fn test_backend_tls_options(insecure: bool) -> protos::backend::BackendTls {
        protos::backend::BackendTls {
            cert_file: concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/localhost-cert.pem"
            )
            .to_owned(),
            key_file: concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/localhost-key.pem"
            )
            .to_owned(),
            insecure,
            ca_file: String::new(),
        }
    }

    #[test]
    fn backend_tls_validates_client_credentials_during_config_load() -> Result<()> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let directory = tempfile::tempdir()?;
        let empty = directory.path().join("empty.pem");
        let malformed = directory.path().join("malformed.pem");
        std::fs::write(&empty, "")?;
        std::fs::write(
            &malformed,
            "-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n",
        )?;
        for insecure in [false, true] {
            let options = test_backend_tls_options(insecure);
            assert!(
                load_backend_tls(&options, false)?
                    .client_auth_cert_resolver
                    .has_certs()
            );
            let anonymous = protos::backend::BackendTls {
                insecure,
                ..Default::default()
            };
            assert!(
                !load_backend_tls(&anonymous, false)?
                    .client_auth_cert_resolver
                    .has_certs()
            );
            let mut invalid = Vec::new();
            for (cert, key) in [
                (String::new(), options.key_file.clone()),
                (options.cert_file.clone(), String::new()),
                (
                    directory
                        .path()
                        .join("missing-cert.pem")
                        .display()
                        .to_string(),
                    options.key_file.clone(),
                ),
                (
                    options.cert_file.clone(),
                    directory
                        .path()
                        .join("missing-key.pem")
                        .display()
                        .to_string(),
                ),
                (empty.display().to_string(), options.key_file.clone()),
                (malformed.display().to_string(), options.key_file.clone()),
                (options.cert_file.clone(), empty.display().to_string()),
                (options.cert_file.clone(), malformed.display().to_string()),
                (
                    options.cert_file.clone(),
                    concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/tests/fixtures/mismatched-key.pem"
                    )
                    .to_owned(),
                ),
            ] {
                invalid.push(protos::backend::BackendTls {
                    cert_file: cert,
                    key_file: key,
                    insecure,
                    ca_file: String::new(),
                });
            }
            for invalid in invalid {
                let text = format!(
                    "default: < backend: < proxy: < addr: \"localhost:443\" backend_tls: < cert_file: {:?} key_file: {:?} insecure: {} > > > >",
                    invalid.cert_file, invalid.key_file, invalid.insecure
                );
                assert!(
                    make_config(&text).is_err(),
                    "invalid backend TLS credentials accepted"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn proxy_backend_tls_authenticates_with_configured_client_certificate() -> Result<()> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        for insecure in [false, true] {
            for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
                let mut options = test_backend_tls_options(insecure);
                if !insecure {
                    options.ca_file.clone_from(&options.cert_file);
                }
                let certs = load_certs(&options.cert_file)?;
                let mut roots = rustls::RootCertStore::empty();
                for cert in &certs {
                    roots.add(cert.clone())?;
                }
                let roots = Arc::new(roots);
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                    roots,
                    provider.clone(),
                )
                .build()?;
                let mut server_config =
                    rustls::ServerConfig::builder_with_provider(provider.clone())
                        .with_protocol_versions(&[version])?
                        .with_client_cert_verifier(verifier)
                        .with_single_cert(certs.clone(), load_private_key(&options.key_file)?)?;
                server_config.send_tls13_tickets = 0;
                let server_config = Arc::new(server_config);
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let addr = format!("localhost:{}", listener.local_addr()?.port());
                let client_config = load_backend_tls(&options, false)?;
                let server = async {
                    let (stream, _) = listener.accept().await?;
                    let mut tls = tokio_rustls::TlsAcceptor::from(server_config.clone())
                        .accept(stream)
                        .await?;
                    assert_eq!(tls.get_ref().1.peer_certificates().unwrap(), certs);
                    let mut request = [0; 4];
                    tls.read_exact(&mut request).await?;
                    assert_eq!(&request, b"ping");
                    tls.write_all(b"pong").await?;
                    tls.flush().await?;
                    Ok::<_, anyhow::Error>(())
                };
                let client = async {
                    let mut stream = connect_for_proxy(0, &addr, Some(client_config)).await?;
                    stream.write_all(b"ping").await?;
                    let mut response = [0; 4];
                    stream.read_exact(&mut response).await?;
                    assert_eq!(&response, b"pong");
                    Ok::<_, anyhow::Error>(())
                };
                tokio::time::timeout(MAX_TEST_CONNECTION_TIME, async {
                    tokio::try_join!(server, client)
                })
                .await??;

                // The same backend refuses clients that omit their certificate.
                let anonymous = load_backend_tls(
                    &protos::backend::BackendTls {
                        insecure: true,
                        ..Default::default()
                    },
                    false,
                )?;
                let server = async {
                    let (stream, _) = listener.accept().await?;
                    Ok::<_, anyhow::Error>(
                        tokio_rustls::TlsAcceptor::from(server_config)
                            .accept(stream)
                            .await
                            .is_err(),
                    )
                };
                let client = async {
                    let stream = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
                    Ok::<_, anyhow::Error>(
                        tokio_rustls::TlsConnector::from(anonymous)
                            .connect("localhost".try_into()?, stream)
                            .await,
                    )
                };
                let (rejected, _client) = tokio::time::timeout(MAX_TEST_CONNECTION_TIME, async {
                    tokio::try_join!(server, client)
                })
                .await??;
                assert!(rejected);
            }
        }
        Ok(())
    }

    fn test_tls_configs(
        version: &'static rustls::SupportedProtocolVersion,
    ) -> Result<(Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>)> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certs =
            CertificateDer::pem_slice_iter(include_bytes!("../tests/fixtures/localhost-cert.pem"))
                .collect::<std::result::Result<Vec<_>, _>>()?;
        let key =
            PrivateKeyDer::from_pem_slice(include_bytes!("../tests/fixtures/localhost-key.pem"))?;
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])?
            .with_no_client_auth()
            .with_single_cert(certs.clone(), key)?;
        server.enable_secret_extraction = true;
        let mut roots = rustls::RootCertStore::empty();
        for cert in certs {
            roots.add(cert)?;
        }
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok((Arc::new(server), Arc::new(client)))
    }

    async fn read_server_handshake(
        tls: &mut rustls::ClientConnection,
        stream: &mut tokio::net::TcpStream,
    ) -> Result<()> {
        let mut input = [0; 4096];
        while tls.is_handshaking() {
            let n = stream.read(&mut input).await?;
            if n == 0 {
                bail!("EOF during test client handshake");
            }
            let mut cursor = std::io::Cursor::new(&input[..n]);
            while cursor.position() < n as u64 {
                tls.read_tls(&mut cursor)?;
                tls.process_new_packets()?;
            }
            if tls.is_handshaking() && tls.wants_write() {
                let mut output = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut output)?;
                }
                stream.write_all(&output).await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn frontend_tls_leaves_application_ciphertext_on_socket_for_fd_handoff() -> Result<()> {
        for (version, payload_len) in [
            (&rustls::version::TLS13, 0),
            (&rustls::version::TLS13, UDS_DGRAM_BUF_CAPACITY * 4),
            (&rustls::version::TLS12, 0),
            (&rustls::version::TLS12, UDS_DGRAM_BUF_CAPACITY * 4),
        ] {
            let (server_config, client_config) = test_tls_configs(version)?;
            let mut tls = rustls::ClientConnection::new(client_config, "localhost".try_into()?)?;
            let mut hello = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut hello)?;
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let mut client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
            let (server, _) = listener.accept().await?;
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("handoff.sock");
            let receiver = UnixDatagram::bind(&path)?;
            let sender = UnixDatagram::unbound()?;
            sender.connect(&path)?;
            let task = tokio::spawn(async move {
                let (stream, plaintext) = tls_handshake(
                    server,
                    hello,
                    server_config,
                    RouteLabels {
                        pattern: "<default>",
                        protocol: Protocol::Ipv4,
                    },
                )
                .await?;
                assert!(
                    plaintext.is_empty(),
                    "application data must stay on the socket"
                );
                pass_fd_over_uds(stream, sender, plaintext).await
            });
            let result = tokio::time::timeout(MAX_TEST_CONNECTION_TIME, async {
                read_server_handshake(&mut tls, &mut client).await?;
                // Queue Finished and far more application data than fits in the
                // handoff datagram. Only Finished should be read by userspace.
                let payload = vec![42; payload_len];
                let send = async {
                    let mut offset = 0;
                    while offset < payload.len() {
                        let n = std::io::Write::write(&mut tls.writer(), &payload[offset..])?;
                        offset += n;
                        let mut output = Vec::new();
                        while tls.wants_write() {
                            tls.write_tls(&mut output)?;
                        }
                        client.write_all(&output).await?;
                    }
                    let mut output = Vec::new();
                    while tls.wants_write() {
                        tls.write_tls(&mut output)?;
                    }
                    client.write_all(&output).await?;
                    Ok::<_, anyhow::Error>(())
                };
                let receive = async {
                    let (mut handed_stream, initial) = recv_fd_over_uds(&receiver).await?;
                    assert_eq!(initial, b"");
                    let mut received = vec![0; payload.len()];
                    handed_stream.read_exact(&mut received).await?;
                    assert_eq!(received, payload);
                    Ok::<_, anyhow::Error>(())
                };
                tokio::try_join!(send, receive)?;
                Ok::<_, anyhow::Error>(())
            })
            .await;
            if result.is_err() || result.as_ref().is_ok_and(std::result::Result::is_err) {
                task.abort();
            }
            result??;
            task.await??;
        }
        Ok(())
    }

    async fn seed_early_data_ticket(
        server: Arc<rustls::ServerConfig>,
        client: Arc<rustls::ClientConfig>,
    ) -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let stream = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (mut accepted, _) = listener.accept().await?;
        let connect = async {
            let mut stream = tokio_rustls::TlsConnector::from(client)
                .connect("localhost".try_into()?, stream)
                .await?;
            // The server sends tickets after receiving Finished.
            assert_eq!(stream.read(&mut [0]).await?, 0);
            Ok::<_, anyhow::Error>(())
        };
        let accept = async {
            let (mut tls, _) =
                frontend_handshake(&mut accepted, Vec::new(), server, Protocol::Ipv4).await?;
            tls.send_close_notify();
            flush_frontend_tls(&mut accepted, &mut tls).await?;
            accepted.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(connect, accept)?;
        Ok(())
    }

    #[tokio::test]
    async fn frontend_tls_early_data_reaches_proxy_and_handoff_in_order() -> Result<()> {
        use std::io::Write;
        for (handoff, enabled, fail_handshake) in [
            (false, true, false),
            (true, true, false),
            (false, false, false),
            (false, true, true),
            (true, true, true),
        ] {
            tokio::time::timeout(MAX_TEST_CONNECTION_TIME, async {
                let (mut server, mut client) = test_tls_configs(&rustls::version::TLS13)?;
                Arc::get_mut(&mut server).unwrap().max_early_data_size =
                    MAX_FRONTEND_EARLY_DATA_SIZE;
                Arc::get_mut(&mut client).unwrap().enable_early_data = true;
                seed_early_data_ticket(server.clone(), client.clone()).await?;
                if !enabled {
                    Arc::get_mut(&mut server).unwrap().max_early_data_size = 0;
                }

                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let mut stream = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
                let (accepted, _) = listener.accept().await?;
                let directory = tempfile::tempdir()?;
                let path = directory.path().join("early.sock");
                let receiver = UnixDatagram::bind(&path)?;
                let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let backend = if handoff {
                    Backend::Pass {
                        path,
                        frontend_tls: Some(server),
                        sorry: None,
                    }
                } else {
                    Backend::Proxy {
                        addr: upstream.local_addr()?.to_string(),
                        proxy_header: false,
                        frontend_tls: Some(server),
                        backend_tls: None,
                        sorry: None,
                    }
                };
                let mut config = make_config("default: < backend: < null: <> > >")?;
                config.default.backend = backend;
                let drive = async {
                    let mut tls = rustls::ClientConnection::new(client, "localhost".try_into()?)?;
                    let mut early = tls.early_data().context("missing early data ticket")?;
                    early.write_all(b"early")?;
                    let mut flight = Vec::new();
                    while tls.wants_write() {
                        tls.write_tls(&mut flight)?;
                    }
                    stream.write_all(&flight).await?;
                    if fail_handshake {
                        stream.shutdown().await?;
                        return Ok::<_, anyhow::Error>(());
                    }
                    read_server_handshake(&mut tls, &mut stream).await?;
                    assert_eq!(tls.is_early_data_accepted(), enabled);
                    tls.writer().write_all(b"later")?;
                    flight.clear();
                    while tls.wants_write() {
                        tls.write_tls(&mut flight)?;
                    }
                    stream.write_all(&flight).await?;
                    let expected: &[u8] = if enabled { b"earlylater" } else { b"later" };
                    if handoff {
                        let (mut backend, initial) = recv_fd_over_uds(&receiver).await?;
                        assert_eq!(initial, b"early");
                        let mut later = [0; 5];
                        backend.read_exact(&mut later).await?;
                        assert_eq!(&later, b"later");
                        stream.shutdown().await?;
                        assert_eq!(backend.read(&mut [0]).await?, 0);
                    } else {
                        let (mut backend, _) = upstream.accept().await?;
                        let mut bytes = vec![0; expected.len()];
                        backend.read_exact(&mut bytes).await?;
                        assert_eq!(bytes, expected);
                        stream.shutdown().await?;
                        assert_eq!(backend.read(&mut [0]).await?, 0);
                        backend.shutdown().await?;
                    }
                    Ok(())
                };
                let (result, client_result) =
                    tokio::join!(handle_conn(0, accepted, Vec::new(), &config), drive);
                if fail_handshake {
                    assert!(result.is_err());
                    if handoff {
                        assert_eq!(
                            receiver.try_recv(&mut [0]).unwrap_err().kind(),
                            std::io::ErrorKind::WouldBlock
                        );
                    } else {
                        std::future::poll_fn(|cx| {
                            assert!(upstream.poll_accept(cx).is_pending());
                            std::task::Poll::Ready(())
                        })
                        .await;
                    }
                } else {
                    result?;
                }
                client_result?;
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[test]
    fn frontend_tls_rejects_an_oversized_early_data_limit() {
        let settings = protos::backend::Tls {
            max_early_data_size: MAX_FRONTEND_EARLY_DATA_SIZE + 1,
            ..Default::default()
        };
        let error = load_tls(Some(&settings), false).unwrap_err();
        assert!(error.to_string().contains("max_early_data_size"));
    }

    #[test]
    fn buffered_tls_records_preserve_all_plaintext_and_reject_partial_input() -> Result<()> {
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let (server_config, client_config) = test_tls_configs(version)?;
            let mut server = rustls::ServerConnection::new(server_config)?;
            let mut client = rustls::ClientConnection::new(client_config, "localhost".try_into()?)?;
            let mut plaintext = Vec::new();
            while server.is_handshaking()
                || client.is_handshaking()
                || client.wants_write()
                || server.wants_write()
            {
                let mut flight = Vec::new();
                while client.wants_write() {
                    client.write_tls(&mut flight)?;
                }
                process_buffered_tls_records(&mut server, &flight, &mut plaintext)?;
                assert_eq!(plaintext, b"");
                flight.clear();
                while server.wants_write() {
                    server.write_tls(&mut flight)?;
                }
                let mut cursor = std::io::Cursor::new(&flight);
                while cursor.position() < flight.len() as u64 {
                    client.read_tls(&mut cursor)?;
                    client.process_new_packets()?;
                }
            }
            let mut ciphertext = Vec::new();
            let mut expected = b"already drained:".to_vec();
            for payload in [b"first".to_vec(), vec![42; 32_000], b"last".to_vec()] {
                std::io::Write::write_all(&mut client.writer(), &payload)?;
                while client.wants_write() {
                    client.write_tls(&mut ciphertext)?;
                }
                expected.extend(payload);
            }
            plaintext.extend(b"already drained:");
            // Neither a partial header nor a partial record may be silently
            // discarded at handoff. This helper has no socket to read ahead.
            assert!(
                process_buffered_tls_records(&mut server, &ciphertext[..4], &mut plaintext)
                    .is_err()
            );
            let first_record_len = tls_record_len(&ciphertext)?;
            assert!(
                process_buffered_tls_records(
                    &mut server,
                    &ciphertext[..first_record_len - 1],
                    &mut plaintext
                )
                .is_err()
            );
            assert_eq!(plaintext, b"already drained:");
            process_buffered_tls_records(&mut server, &ciphertext, &mut plaintext)?;
            assert_eq!(plaintext, expected);
            assert!(!server.is_handshaking());
            // Secret extraction must reflect all records decrypted in userspace.
            assert!(server.dangerous_extract_secrets()?.rx.0 > 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn frontend_tls_processes_large_preread_clienthello_without_more_input() -> Result<()> {
        #[derive(Debug)]
        struct HelloResolver(Arc<std::sync::atomic::AtomicBool>);

        impl rustls::server::ResolvesServerCert for HelloResolver {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                self.0.store(true, Ordering::Relaxed);
                // Stop after parsing ClientHello, before certificate and kTLS
                // setup, so this regression needs neither keys nor kernel TLS.
                None
            }
        }

        for max_fragment_size in [None, Some(1024)] {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let resolved = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(HelloResolver(resolved.clone())));
            let mut client_config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            client_config.max_fragment_size = max_fragment_size;
            client_config.alpn_protocols = (0..40)
                .map(|n| {
                    let mut protocol = format!("protocol-{n}-").into_bytes();
                    protocol.resize(200, b'x');
                    protocol
                })
                .collect();
            let mut tls =
                rustls::ClientConnection::new(Arc::new(client_config), "localhost".try_into()?)?;
            let mut initial = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut initial)?;
            }
            assert!(initial.len() > 8192);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let _client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
            let (mut server, _) = listener.accept().await?;
            let (initial, hello) = read_tls_clienthello(&mut server, initial).await?;
            assert_eq!(extract_sni(&hello?)?.as_deref(), Some("localhost"));
            // Keep the client open without sending anything else. The complete
            // ClientHello is already buffered and must reach certificate lookup.
            let result = tokio::time::timeout(
                MAX_TEST_CONNECTION_TIME,
                tls_handshake(
                    server,
                    initial,
                    Arc::new(server_config),
                    RouteLabels {
                        pattern: "<default>",
                        protocol: Protocol::Ipv4,
                    },
                ),
            )
            .await
            .context("frontend TLS stalled despite a complete pre-read ClientHello")?;
            assert!(resolved.load(Ordering::Relaxed));
            assert!(
                result.is_err(),
                "test resolver deliberately supplies no certificate"
            );
        }
        Ok(())
    }

    #[test]
    fn config_loads_handshake_timeout() -> Result<()> {
        let config = make_config(
            r"
default: <
        backend: <
            null: <>
        >
>
handshake_timeout_ms: 1234
",
        )?;
        assert_eq!(
            config.handshake_timeout,
            Some(tokio::time::Duration::from_millis(1234))
        );
        Ok(())
    }

    #[test]
    fn config_rejects_empty_sorry_backend() {
        let config =
            make_config(r#"default: < backend: < proxy: < addr: "localhost:443" > sorry: <> > >"#);
        assert!(config.is_err(), "unexpected config: {config:?}");
    }

    /// A `ClientHello` record with only an SNI extension.
    fn clienthello_record(sni: &str) -> Vec<u8> {
        fn prefixed(body: &[u8]) -> Vec<u8> {
            let len = u16::try_from(body.len()).unwrap();
            [&len.to_be_bytes(), body].concat()
        }
        let names = prefixed(&[&[0], prefixed(sni.as_bytes()).as_slice()].concat());
        let extensions = prefixed(&[&[0, 0], prefixed(&names).as_slice()].concat());
        let mut body = vec![3, 3];
        body.extend([0; 32]); // Random.
        body.push(0); // Session ID.
        body.extend([0, 2, 0x13, 1]); // Cipher suites.
        body.extend([1, 0]); // Compression methods.
        body.extend(extensions);
        let hello = [&[1, 0], prefixed(&body).as_slice()].concat();
        [&[22, 3, 1], prefixed(&hello).as_slice()].concat()
    }

    /// Route a connection that sent the given `ClientHello`.
    async fn route_sni(config: &Config, sni: &str) -> Result<RoutedConnection> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let _client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (stream, _) = listener.accept().await?;
        route_and_connect(0, stream, clienthello_record(sni), config).await
    }

    #[tokio::test]
    async fn acl_rejection_escapes_client_supplied_sni() -> Result<()> {
        let config = make_config(
            r#"
rules: < regex: "[^.]+[.]example" acl: < default_action: DROP > backend: < null: <> > >
default: < backend: < null: <> > >
"#,
        )?;
        let Err(error) = route_sni(&config, "x\r\nforged log line.example").await else {
            panic!("ACL accepted connection");
        };
        let error = format!("{error:#}");
        assert!(error.contains(r"x\r\nforged"), "{error}");
        assert!(!error.contains(['\r', '\n']), "{error}");
        Ok(())
    }

    #[tokio::test]
    async fn equivalent_sni_spellings_cannot_dodge_acl() -> Result<()> {
        let config = make_config(
            r#"
rules: < regex: "admin[.]example" acl: < default_action: DROP > backend: < null: <> > >
default: < backend: < null: <> > >
"#,
        )?;
        for sni in ["admin.example", "ADMIN.example", "admin.example."] {
            assert!(route_sni(&config, sni).await.is_err(), "{sni} accepted");
        }
        assert!(route_sni(&config, "www.example").await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn oversized_sni_is_not_used_as_metric_label() -> Result<()> {
        let config = make_config(
            r#"
rules: < regex: ".*[.]oversized[.]example" backend: < null: <> > >
default: < backend: < null: <> > >
"#,
        )?;
        let long = format!("{}.oversized.example", "x".repeat(10_000));
        for sni in ["www.oversized.example", &long] {
            assert_eq!(route_sni(&config, sni).await?.sni.as_deref(), Some(sni));
        }
        let families = REGISTRY.gather();
        let labels: Vec<_> = families
            .iter()
            .find(|family| family.name() == "sni")
            .unwrap()
            .get_metric()
            .iter()
            .map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == "sni")
                    .unwrap()
                    .value()
                    .to_owned()
            })
            .collect();
        assert!(labels.iter().any(|l| l == "www.oversized.example"));
        assert!(labels.iter().any(|l| l == "<other>"));
        assert!(!labels.contains(&long));
        Ok(())
    }

    #[tokio::test]
    async fn default_acl_controls_fallback_connections() -> Result<()> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut hellos = vec![vec![23, 3, 3, 0, 0]];
        for enable_sni in [true, false] {
            let mut tls_config = tls_config.clone();
            tls_config.enable_sni = enable_sni;
            let mut client = rustls::ClientConnection::new(
                Arc::new(tls_config),
                "unmatched.example.com".try_into()?,
            )?;
            let mut hello = Vec::new();
            client.write_tls(&mut hello)?;
            hellos.push(hello);
        }
        for (listen, source) in [("127.0.0.1:0", "127.0.0.0/8"), ("[::1]:0", "::1/128")] {
            let listener = tokio::net::TcpListener::bind(listen).await?;
            let backend = tokio::net::TcpListener::bind(listen).await?;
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
                     backend: < proxy: < addr: \"{}\" > > >",
                    backend.local_addr()?
                ))?;
                for hello in &hellos {
                    let _client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
                    let (stream, _) = listener.accept().await?;
                    let result = route_and_connect(0, stream, hello.clone(), &config).await;
                    assert_eq!(
                        result.is_ok(),
                        allowed,
                        "listen={listen} default={default_action} rule={rule_action:?}"
                    );
                    if allowed {
                        backend.accept().await?;
                    } else {
                        assert!(
                            tokio::time::timeout(
                                tokio::time::Duration::from_millis(10),
                                backend.accept()
                            )
                            .await
                            .is_err(),
                            "denied client reached the backend"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn default_client() -> Result<()> {
        if false {
            tracing_subscriber::fmt()
                .with_env_filter("trace")
                .with_writer(std::io::stderr)
                .init();
        }
        for curl_opt in ["--tlsv1", "--tlsv1.1", "--tls1.2", "--tls1.3"] {
            for sni in ["foo", "bar", "bar2", "socket"] {
                info!("TESTING: sni={sni} opt={curl_opt}");

                let tmp_dir = tempfile::TempDir::new()?;
                let hit_something = std::sync::atomic::AtomicBool::new(false);
                let listener =
                    tokio::net::TcpListener::bind("[::1]:0".parse::<SocketAddr>()?).await?;
                let listener_port = listener.local_addr()?.port();

                // Backends.
                let backend_bar =
                    tokio::net::TcpListener::bind("[::1]:0".parse::<SocketAddr>()?).await?;
                let backend_bar_port = backend_bar.local_addr()?.port();
                let backend_baz =
                    tokio::net::TcpListener::bind("[::1]:0".parse::<SocketAddr>()?).await?;
                let backend_baz_port = backend_baz.local_addr()?.port();

                let sockfile = tmp_dir.path().join("tarweb-testing.sock");
                let backend_sock = tokio::net::UnixDatagram::bind(&sockfile)?;

                // Test config.
                let config = make_config(&format!(
                    r#"
                max_lifetime_ms: {}
                rules: <
                    regex: "foo"
                    backend: <
                        null: <>
                    >
                >
                rules: <
                    regex: "socket"
                    backend: <
                        pass: <
                            path: "{}"
                        >
                    >
                >
                rules: <
                    regex: "bar"
                    backend: <
                        proxy: <
                            addr: "[::1]:{backend_bar_port}"
                        >
                    >
                >
                default: <
                    backend: <
                        proxy: <
                            addr: "[::1]:{backend_baz_port}"
                        >
                    >
                >
                "#,
                    MAX_TEST_CONNECTION_TIME.as_millis(),
                    sockfile.display()
                ))?;
                let _main = tokio::task::spawn(async move {
                    serve(config, IngressListener::Tcp(listener)).await
                });

                let (done_tx1, mut done_rx_bar) = tokio::sync::mpsc::channel::<()>(1);
                let (done_tx2, mut done_rx_baz) = tokio::sync::mpsc::channel::<()>(1);
                let (done_tx3, mut done_rx_sock) = tokio::sync::mpsc::channel::<()>(1);
                let client = async {
                    // Expect failure because our backend immediately disconnects.
                    let _status = tokio::process::Command::new("curl")
                        .arg("-S")
                        .arg("--no-progress-meter")
                        .arg("--connect-to")
                        .arg(format!("foo:443:[::1]:{listener_port}"))
                        .arg("--connect-to")
                        .arg(format!("bar:443:[::1]:{listener_port}"))
                        .arg("--connect-to")
                        .arg(format!("socket:443:[::1]:{listener_port}"))
                        .arg("--connect-to")
                        .arg(format!("bar2:443:[::1]:{listener_port}"))
                        .arg(format!("https://{sni}/"))
                        .spawn()?
                        .wait()
                        .await?;
                    drop(done_tx1);
                    drop(done_tx2);
                    drop(done_tx3);
                    Ok::<(), anyhow::Error>(())
                };
                let backend_bar = async {
                    if sni == "bar" {
                        info!("COVERED: bar");
                        hit_something.store(true, Ordering::Relaxed);
                        tokio::select! {
                            _ = backend_bar.accept() => Ok(()),
                            _ = done_rx_bar.recv() => Err(anyhow!("nobody connected to backend")),
                        }
                    } else {
                        Ok(())
                    }
                };
                let backend_baz = async {
                    if sni == "bar2" {
                        info!("COVERED: default");
                        hit_something.store(true, Ordering::Relaxed);
                        tokio::select! {
                            _ = backend_baz.accept() => Ok(()),
                            _ = done_rx_baz.recv() => Err(anyhow!("nobody connected to backend")),
                        }
                    } else {
                        Ok(())
                    }
                };
                let backend_sock = async {
                    if sni == "socket" {
                        info!("COVERED: socket");
                        hit_something.store(true, Ordering::Relaxed);
                        let mut buf = [0u8; 2048];
                        tokio::select! {
                            _ = backend_sock.recv(&mut buf) => Ok(()),
                            _ = done_rx_sock.recv() => Err(anyhow!("nobody connected to backend")),
                        }
                    } else {
                        Ok(())
                    }
                };
                if sni == "foo" {
                    // Connected to nothing.
                    hit_something.store(true, Ordering::Relaxed);
                }
                tokio::time::timeout(MAX_TEST_CONNECTION_TIME, async {
                    tokio::try_join!(client, backend_bar, backend_baz, backend_sock,)
                })
                .await??;
                assert!(
                    hit_something.load(Ordering::Relaxed),
                    "SNI {sni:?} and opts {curl_opt:?} did not do anything"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn unix_datagram_listener_can_receive_passed_fd_and_route_sni() -> Result<()> {
        let tmp_dir = tempfile::TempDir::new()?;
        let handoff_sockfile = tmp_dir.path().join("handoff.sock");
        let handoff_listener = tokio::net::UnixDatagram::bind(&handoff_sockfile)?;

        let frontend_listener =
            tokio::net::TcpListener::bind("[::1]:0".parse::<SocketAddr>()?).await?;
        let frontend_port = frontend_listener.local_addr()?.port();

        let routed_backend =
            tokio::net::TcpListener::bind("[::1]:0".parse::<SocketAddr>()?).await?;
        let routed_backend_port = routed_backend.local_addr()?.port();

        let frontend_config = make_config(&format!(
            r#"
        max_lifetime_ms: {}
        default: <
            backend: <
                pass: <
                    path: "{}"
                >
            >
        >
        "#,
            MAX_TEST_CONNECTION_TIME.as_millis(),
            handoff_sockfile.display()
        ))?;
        let backend_config = make_config(&format!(
            r#"
        max_lifetime_ms: {}
        rules: <
            regex: "socket"
            backend: <
                proxy: <
                    addr: "[::1]:{routed_backend_port}"
                >
            >
        >
        default: <
            backend: <
                null: <>
            >
        >
        "#,
            MAX_TEST_CONNECTION_TIME.as_millis()
        ))?;

        let _frontend = tokio::task::spawn(async move {
            serve(frontend_config, IngressListener::Tcp(frontend_listener)).await
        });
        let _backend = tokio::task::spawn(async move {
            serve(
                backend_config,
                IngressListener::UnixDatagram(handoff_listener),
            )
            .await
        });

        let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<()>(1);
        let client = async {
            let _status = tokio::process::Command::new("curl")
                .arg("-S")
                .arg("--no-progress-meter")
                .arg("--max-time")
                .arg("2")
                .arg("--connect-to")
                .arg(format!("socket:443:[::1]:{frontend_port}"))
                .arg("https://socket/")
                .spawn()?
                .wait()
                .await?;
            drop(done_tx);
            Ok::<(), anyhow::Error>(())
        };
        let backend = async {
            let (mut stream, _) = tokio::select! {
                r = routed_backend.accept() => r.context("accepting routed backend"),
                _ = done_rx.recv() => Err(anyhow!("routed backend was not hit")),
            }?;
            let mut got = [0u8; 5];
            stream
                .read_exact(&mut got)
                .await
                .context("reading routed ClientHello record header")?;
            if got[0] != 22 {
                return Err(anyhow!("backend got unexpected first TLS byte: {got:?}"));
            }
            Ok::<(), anyhow::Error>(())
        };

        tokio::time::timeout(MAX_TEST_CONNECTION_TIME, async {
            tokio::try_join!(client, backend)
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn frontend_mtls_failure_logs_sni_for_matched_and_default_routes() -> Result<()> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        // Keep two dispatchers registered: tracing's single-dispatcher
        // optimization otherwise caches callsites as disabled when another
        // test first reaches them without a thread-local subscriber.
        let _baseline = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        for matched in [false, true] {
            let directory = tempfile::tempdir()?;
            let log_path = directory.path().join("router.log");
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .without_time()
                .with_writer(std::sync::Mutex::new(std::fs::File::create(&log_path)?))
                .finish();
            // Tokio's default test runtime keeps all these tasks on this thread.
            let _subscriber = tracing::subscriber::set_default(subscriber);
            let options = test_backend_tls_options(false);
            let certs = load_certs(&options.cert_file)?;
            let mut roots = rustls::RootCertStore::empty();
            for cert in &certs {
                roots.add(cert.clone())?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            )
            .build()?;
            let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()?
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, load_private_key(&options.key_file)?)?;
            let (_, client_config) = test_tls_configs(&rustls::version::TLS13)?;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let rule = format!(
                "backend: < proxy: < addr: {:?} > >",
                backend.local_addr()?.to_string()
            );
            let mut config = make_config(&if matched {
                format!("rules: < regex: \"localhost\" {rule} > default: < backend: < null: <> > >")
            } else {
                format!("default: < {rule} >")
            })?;
            let selected = if matched {
                &mut config.rules[0]
            } else {
                &mut config.default
            };
            match &mut selected.backend {
                Backend::Proxy { frontend_tls, .. } => {
                    *frontend_tls = Some(Arc::new(server_config));
                }
                _ => unreachable!(),
            }
            let router =
                tokio::spawn(async move { serve(config, IngressListener::Tcp(listener)).await });
            let result = tokio::time::timeout(MAX_TEST_CONNECTION_TIME, async {
                let stream = tokio::net::TcpStream::connect(addr).await?;
                let connector = tokio_rustls::TlsConnector::from(client_config);
                // TLS 1.3 clients can finish locally before the server rejects
                // their missing certificate, so also wait for the socket to close.
                if let Ok(mut client) = connector.connect("localhost".try_into()?, stream).await {
                    let mut byte = [0];
                    assert!(!matches!(client.read(&mut byte).await, Ok(n) if n > 0));
                }
                loop {
                    let log = std::fs::read_to_string(&log_path)?;
                    if let Some(line) = log
                        .lines()
                        .find(|line| line.contains("peer sent no certificates"))
                    {
                        assert!(
                            line.contains("sni=\"localhost\""),
                            "SNI missing from error (matched={matched}): {log}"
                        );
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                Ok::<(), anyhow::Error>(())
            })
            .await;
            router.abort();
            let _ = router.await;
            result??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn handshake_timeout_covers_frontend_tls_but_not_established_connection() -> Result<()> {
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            for pass in [false, true] {
                for stall in [false, true] {
                    let (server_config, client_config) = test_tls_configs(version)?;
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                    let directory = tempfile::tempdir()?;
                    let path = directory.path().join("handoff.sock");
                    let receiver = UnixDatagram::bind(&path)?;
                    let backend_text = if pass {
                        format!("pass: < path: {:?} >", path.to_str().unwrap())
                    } else {
                        format!("proxy: < addr: {:?} >", backend.local_addr()?.to_string())
                    };
                    // No lifetime limit: the handshake timeout must close a
                    // client stalled after ClientHello, even for proxy backends.
                    let mut config = make_config(&format!(
                        "handshake_timeout_ms: 600
                         default: < backend: < {backend_text} > >"
                    ))?;
                    match &mut config.default.backend {
                        Backend::Proxy { frontend_tls, .. }
                        | Backend::Pass { frontend_tls, .. } => {
                            *frontend_tls = Some(server_config);
                        }
                        Backend::Null => unreachable!(),
                    }
                    let mut client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
                    let (server, _) = listener.accept().await?;
                    let mut task =
                        tokio::spawn(
                            async move { handle_conn(0, server, Vec::new(), &config).await },
                        );
                    let result = tokio::time::timeout(MAX_TEST_CONNECTION_TIME, async {
                        if stall {
                            let mut tls = rustls::ClientConnection::new(
                                client_config,
                                "localhost".try_into()?,
                            )?;
                            let mut hello = Vec::new();
                            while tls.wants_write() {
                                tls.write_tls(&mut hello)?;
                            }
                            // Spend most of the budget before routing. TLS must
                            // use the remaining budget, not start a fresh one.
                            tokio::time::sleep(tokio::time::Duration::from_millis(400)).await;
                            client.write_all(&hello).await?;
                            // Never send Finished. The router must cancel the
                            // handshake without handing off the client FD.
                            let error = tokio::time::timeout(
                                tokio::time::Duration::from_millis(350),
                                &mut task,
                            )
                            .await??
                            .expect_err("stalled handshake succeeded");
                            assert!(
                                format!("{error:#}").contains("handshake timeout"),
                                "unexpected error: {error:#}"
                            );
                            if pass {
                                let mut bytes = [0; 1];
                                assert!(matches!(receiver.try_recv(&mut bytes),
                                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
                            }
                        } else {
                            let connector = tokio_rustls::TlsConnector::from(client_config);
                            let mut client =
                                connector.connect("localhost".try_into()?, client).await?;
                            let mut upstream = if pass {
                                let (stream, initial) = recv_fd_over_uds(&receiver).await?;
                                assert_eq!(initial, b"");
                                (&mut task).await??;
                                stream
                            } else {
                                backend.accept().await?.0
                            };
                            // Established traffic must outlive the TLS deadline.
                            tokio::time::sleep(tokio::time::Duration::from_millis(750)).await;
                            client.write_all(b"ping").await?;
                            let mut bytes = [0; 4];
                            upstream.read_exact(&mut bytes).await?;
                            assert_eq!(&bytes, b"ping");
                            upstream.write_all(b"pong").await?;
                            client.read_exact(&mut bytes).await?;
                            assert_eq!(&bytes, b"pong");
                            if !pass {
                                task.abort();
                                assert!((&mut task).await.unwrap_err().is_cancelled());
                            }
                        }
                        Ok::<(), anyhow::Error>(())
                    })
                    .await;
                    if result.is_err() || result.as_ref().is_ok_and(std::result::Result::is_err) {
                        task.abort();
                    }
                    result??;
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn accept_backoff_classifies_errors_and_caps_delay() {
        let mut backoff = AcceptBackoff::default();
        for errno in [
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::EBADF,
        ] {
            let error =
                anyhow::Error::from(std::io::Error::from_raw_os_error(errno)).context("accept TCP");
            for expected in [100, 200, 400, 800, 1000, 1000] {
                assert_eq!(
                    backoff.failed(&error),
                    tokio::time::Duration::from_millis(expected)
                );
            }
            backoff = AcceptBackoff::default();
        }
        for kind in [
            std::io::ErrorKind::Interrupted,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::InvalidData,
        ] {
            let error = anyhow::Error::from(std::io::Error::from(kind)).context("accept ingress");
            assert_eq!(backoff.failed(&error), tokio::time::Duration::ZERO);
        }
        assert_eq!(
            backoff.failed(&anyhow!("unexpected accept failure")),
            tokio::time::Duration::from_millis(100)
        );
    }

    #[tokio::test]
    async fn accept_backoff_survives_cancellation_and_recovers() -> Result<()> {
        async fn cancel_pending(future: impl std::future::Future) {
            tokio::pin!(future);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(future.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let mut backoff = AcceptBackoff::default();
        let mut attempts = 0;
        // Cancel the accept future while backing off, as SIGHUP does. The
        // deadline and exponential delay must survive that cancellation.
        cancel_pending(backoff.accept(|| {
            attempts += 1;
            std::future::ready(if attempts == 1 {
                Err(std::io::Error::from_raw_os_error(libc::EMFILE).into())
            } else {
                Ok(())
            })
        }))
        .await;
        assert_eq!(attempts, 1);
        let retry_at = backoff.retry_at.unwrap();
        cancel_pending(backoff.accept(|| {
            attempts += 1;
            std::future::ready(Ok(()))
        }))
        .await;
        assert_eq!(
            attempts, 1,
            "cancellation must not bypass the retry deadline"
        );
        assert_eq!(backoff.retry_at, Some(retry_at));

        let (mut accepted, _) = tokio::time::timeout(
            MAX_TEST_CONNECTION_TIME,
            backoff.accept(|| {
                attempts += 1;
                let fail = attempts == 2;
                let listener = &listener;
                async move {
                    if fail {
                        return Err(std::io::Error::from_raw_os_error(libc::ENFILE).into());
                    }
                    Ok(listener.accept().await?)
                }
            }),
        )
        .await?;
        assert_eq!(attempts, 3);
        assert_eq!(backoff.delay, tokio::time::Duration::ZERO);
        assert!(backoff.retry_at.is_none());
        client.write_all(b"ok").await?;
        let mut bytes = [0; 2];
        accepted.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"ok");
        let error = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EMFILE));
        assert_eq!(
            backoff.failed(&error),
            tokio::time::Duration::from_millis(100)
        );
        Ok(())
    }

    #[tokio::test]
    async fn handshake_timeout_closes_idle_preroute_client() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("[::1]:0".parse::<SocketAddr>()?).await?;
        let listener_port = listener.local_addr()?.port();
        let config = make_config(&format!(
            r"
        max_lifetime_ms: {}
        handshake_timeout_ms: 50
        default: <
            backend: <
                null: <>
            >
        >
        ",
            MAX_TEST_CONNECTION_TIME.as_millis()
        ))?;
        let _main =
            tokio::task::spawn(async move { serve(config, IngressListener::Tcp(listener)).await });

        let mut stream = tokio::net::TcpStream::connect(format!("[::1]:{listener_port}")).await?;
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(MAX_TEST_CONNECTION_TIME, stream.read(&mut buf)).await?;
        match read {
            Ok(0) => Ok(()),
            Ok(n) => Err(anyhow!("idle preroute client read unexpected {n} bytes")),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    #[test]
    fn default_cant_have_regex() {
        let c = make_config(
            r#"
default: <
        regex: "xxx"
        backend: <
            null: <>
        >
>
"#,
        );
        assert!(c.is_err(), "Got config: {c:?}");
    }

    #[test]
    fn default_cant_have_regex_even_empty() {
        let c = make_config(
            r#"
default: <
        regex: ""
        backend: <
            null: <>
        >
>
"#,
        );
        assert!(c.is_err(), "Got config: {c:?}");
    }

    #[tokio::test]
    async fn handshake_timeout_stops_after_proxy_backend_connects() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("[::1]:0".parse::<SocketAddr>()?).await?;
        let listener_port = listener.local_addr()?.port();
        let backend = tokio::net::TcpListener::bind("[::1]:0".parse::<SocketAddr>()?).await?;
        let backend_port = backend.local_addr()?.port();
        let config = make_config(&format!(
            r#"
        max_lifetime_ms: {}
        handshake_timeout_ms: 10000
        default: <
            backend: <
                proxy: <
                    addr: "[::1]:{backend_port}"
                >
            >
        >
        "#,
            MAX_TEST_CONNECTION_TIME.as_millis()
        ))?;
        let _main =
            tokio::task::spawn(async move { serve(config, IngressListener::Tcp(listener)).await });

        let backend = tokio::spawn(async move {
            let (mut stream, _) = backend.accept().await?;
            let mut got = [0u8; 5];
            stream.read_exact(&mut got).await?;
            if got != *b"abcde" {
                return Err(anyhow!("backend got unexpected bytes: {got:?}"));
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(150)).await;
            stream.write_all(b"ok").await?;
            stream.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        });

        let mut stream = tokio::net::TcpStream::connect(format!("[::1]:{listener_port}")).await?;

        // Write invalid TLS records, forcing router to pick the default
        // backend.
        stream.write_all(b"abcde").await?;

        let mut got = Vec::new();
        tokio::time::timeout(MAX_TEST_CONNECTION_TIME, stream.read_to_end(&mut got)).await??;
        backend.await??;
        assert_eq!(got, b"ok");
        Ok(())
    }

    #[test]
    fn routing_regex_matches_entire_hostname() -> Result<()> {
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
            let rule = load_rule(&rule, false, false)?;
            assert_eq!(
                rule.re.is_match(hostname),
                expected,
                "pattern={pattern:?} hostname={hostname:?}"
            );
        }
        Ok(())
    }
}
