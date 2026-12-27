//! QUIC proxy observations. These do not imply completed TLS handshakes.

use crate::downstream::Protocol;
use prometheus::{Histogram, HistogramOpts, IntCounter, IntCounterVec, IntGauge, Opts, Registry};

pub(crate) struct Metrics {
    pub registry: Registry,
    pub errors: IntCounterVec,
    pub ipv4: ByProtocol,
    pub ipv6: ByProtocol,
}

pub(crate) struct ByProtocol {
    pub paths: IntCounter,
    pub active_paths: IntGauge,
    pub pending: IntGauge,
    pub pending_bytes: IntGauge,
    pub blocked: IntCounterVec,
    pub sni: IntCounterVec,
    pub routing_latency: Histogram,
    pub client: Traffic,
    pub backend: Traffic,
    pub drops: IntCounterVec,
    pub cid_limit: IntCounter,
}

pub(crate) struct Traffic {
    pub datagrams: IntCounter,
    pub bytes: IntCounter,
}

impl Traffic {
    pub fn received(&self, bytes: usize) {
        self.datagrams.inc();
        self.bytes.inc_by(bytes as u64);
    }
}

impl Default for Metrics {
    fn default() -> Self {
        let registry = Registry::new();
        let errors = IntCounterVec::new(
            Opts::new("quic_errors_total", "Datagram handling and receive errors"),
            &["source"],
        )
        .unwrap();
        registry.register(Box::new(errors.clone())).unwrap();
        Self {
            ipv4: ByProtocol::new(&registry, Protocol::Ipv4),
            ipv6: ByProtocol::new(&registry, Protocol::Ipv6),
            registry,
            errors,
        }
    }
}

impl Metrics {
    pub fn for_peer(&self, peer: std::net::SocketAddr) -> &ByProtocol {
        self.for_protocol(Protocol::of(peer))
    }

    pub fn for_protocol(&self, protocol: Protocol) -> &ByProtocol {
        match protocol {
            Protocol::Ipv4 => &self.ipv4,
            Protocol::Ipv6 => &self.ipv6,
        }
    }
}

impl ByProtocol {
    fn new(registry: &Registry, protocol: Protocol) -> Self {
        let opts = |name: &str, help: &str| {
            Opts::new(name, help).const_label("downstream_protocol", protocol.label())
        };
        macro_rules! register {
            ($metric:expr) => {{
                let metric = $metric.unwrap();
                registry.register(Box::new(metric.clone())).unwrap();
                metric
            }};
        }
        let datagrams = register!(IntCounterVec::new(
            opts(
                "quic_received_datagrams_total",
                "UDP datagrams received by the router"
            ),
            &["source"]
        ));
        let bytes = register!(IntCounterVec::new(
            opts(
                "quic_received_bytes_total",
                "UDP payload bytes received by the router"
            ),
            &["source"]
        ));
        Self {
            paths: register!(IntCounter::with_opts(opts(
                "quic_paths_total",
                "UDP backend paths created"
            ))),
            active_paths: register!(IntGauge::with_opts(opts(
                "quic_active_paths",
                "Retained UDP backend paths"
            ))),
            pending: register!(IntGauge::with_opts(opts(
                "quic_pending_initials",
                "ClientHello reassemblies awaiting routing"
            ))),
            pending_bytes: register!(IntGauge::with_opts(opts(
                "quic_pending_initial_bytes",
                "Buffered Initial datagram bytes across pending handshakes"
            ))),
            blocked: register!(IntCounterVec::new(
                opts("blocked_total", "Routing or client authentication denials"),
                &["regex", "reason"]
            )),
            sni: register!(IntCounterVec::new(
                opts(
                    "sni",
                    "Routed ClientHellos by configured SNI, <unknown>, <missing>, or <other>"
                ),
                &["sni"]
            )),
            routing_latency: register!(Histogram::with_opts(
                HistogramOpts::new(
                    "quic_routing_latency_ms",
                    "Time from first buffered Initial to SNI routing; not TLS handshake latency"
                )
                .const_label("downstream_protocol", protocol.label())
                .buckets(prometheus::exponential_buckets(1.0, 2.0f64.sqrt(), 40).unwrap())
            )),
            client: Traffic {
                datagrams: datagrams.with_label_values(&["client"]),
                bytes: bytes.with_label_values(&["client"]),
            },
            backend: Traffic {
                datagrams: datagrams.with_label_values(&["backend"]),
                bytes: bytes.with_label_values(&["backend"]),
            },
            drops: register!(IntCounterVec::new(
                opts(
                    "quic_routing_dropped_datagrams_total",
                    "Datagrams discarded by routing; excludes socket and send queue losses"
                ),
                &["reason"]
            )),
            cid_limit: register!(IntCounter::with_opts(opts(
                "quic_cid_limit_total",
                "CID registration attempts rejected by the per-path limit"
            ))),
        }
    }

    pub fn remove_pending(&self, bytes: usize) {
        self.pending.dec();
        self.pending_bytes
            .sub(i64::try_from(bytes).expect("pending bytes fit i64"));
    }

    pub fn dropped(&self, reason: &str, count: usize) {
        self.drops.with_label_values(&[reason]).inc_by(count as u64);
    }
}
