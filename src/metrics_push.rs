//! Shared Pushgateway export for both router binaries.

use std::collections::HashMap;

use anyhow::{Context, Result};
use prometheus_push::prometheus_crate::PrometheusMetricsPusherBlocking as Pusher;

static HOSTNAME: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .map_or_else(|_| "unknown".to_owned(), |name| name.trim_end().to_owned())
        })
});

#[derive(Clone, Debug)]
pub(crate) struct Config {
    pub(crate) url: String,
    job: String,
    identity: Option<reqwest::Identity>,
}

pub(crate) fn load(
    settings: Option<crate::protos::PrometheusConfig>,
    default_job: &str,
) -> Result<Option<Config>> {
    let Some(settings) = settings else {
        return Ok(None);
    };
    let identity = match (settings.cert_file.is_empty(), settings.key_file.is_empty()) {
        (true, true) => None,
        (false, false) => {
            anyhow::ensure!(
                reqwest::Url::parse(&settings.url).is_ok_and(|url| url.scheme() == "https"),
                "Prometheus client authentication requires an HTTPS URL"
            );
            let mut pem = std::fs::read(&settings.cert_file).with_context(|| {
                format!("reading Prometheus certificate {}", settings.cert_file)
            })?;
            pem.push(b'\n');
            pem.extend(
                std::fs::read(&settings.key_file)
                    .with_context(|| format!("reading Prometheus key {}", settings.key_file))?,
            );
            Some(reqwest::Identity::from_pem(&pem).context("loading Prometheus client identity")?)
        }
        _ => anyhow::bail!("set both prometheus.cert_file and prometheus.key_file, or neither"),
    };
    if settings.url.is_empty() {
        return Ok(None);
    }
    Ok(Some(Config {
        url: settings.url,
        job: if settings.job.is_empty() {
            default_job.to_owned()
        } else {
            settings.job
        },
        identity,
    }))
}

fn make_pusher(url: &str, identity: Option<&reqwest::Identity>) -> Result<Pusher> {
    // Pushgateway accepts bare host:port addresses. The pusher joins relative
    // paths, so preserve the last component of a reverse proxy prefix.
    let base = if url.contains("://") {
        url.to_owned()
    } else {
        format!("http://{url}")
    };
    let mut base = reqwest::Url::parse(&base)?;
    if !base.path().ends_with('/') {
        base.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("invalid Pushgateway URL"))?
            .push("");
    }
    let mut builder = reqwest::blocking::Client::builder();
    if let Some(identity) = identity {
        builder = builder
            .identity(identity.clone())
            .redirect(reqwest::redirect::Policy::none());
    }
    let client = builder
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    Ok(Pusher::from(client, &base)?)
}

fn push(registry: &prometheus::Registry, job: &str, pusher: &Pusher) -> Result<()> {
    pusher.push_all(
        job,
        &HashMap::from([("instance", HOSTNAME.as_str())]),
        registry.gather(),
    )?;
    Ok(())
}

// The crate logs its own untimed success message in handle_response.
pub(crate) fn log_filter(verbose: &str) -> tracing_subscriber::EnvFilter {
    tracing_subscriber::EnvFilter::new(verbose)
        .add_directive("prometheus_push::utils=warn".parse().unwrap())
}

fn push_once(
    registry: &prometheus::Registry,
    config: &Config,
    pusher: &mut Option<Pusher>,
) -> Result<()> {
    let client = match pusher {
        Some(client) => client,
        None => pusher.insert(
            make_pusher(&config.url, config.identity.as_ref())
                .context("initializing Prometheus pusher")?,
        ),
    };
    push(registry, &config.job, client)
}

pub(crate) fn start(
    registry: prometheus::Registry,
    initial: Option<Config>,
) -> Result<tokio::sync::watch::Sender<Option<Config>>> {
    let (updates, mut settings) = tokio::sync::watch::channel(initial);
    let runtime = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("prometheus-pusher".to_owned())
        .spawn(move || {
            let interval = std::time::Duration::from_mins(1);
            loop {
                // Release the watch lock before any blocking HTTP work.
                let current = settings.borrow_and_update().clone();
                let Some(config) = current else {
                    if runtime.block_on(settings.changed()).is_err() {
                        return;
                    }
                    continue;
                };
                let mut pusher = None;
                loop {
                    let start = std::time::Instant::now();
                    let result = push_once(&registry, &config, &mut pusher);
                    let elapsed_ms = start.elapsed().as_millis();
                    match result {
                        Ok(()) => tracing::info!(elapsed_ms, "Pushed Prometheus metrics"),
                        Err(err) => {
                            let error = format!("{err:#}").replace(['\r', '\n'], " ");
                            tracing::error!(
                                elapsed_ms,
                                "Failed to push Prometheus metrics: {error}"
                            );
                        }
                    }
                    match runtime.block_on(async {
                        tokio::time::timeout(interval, settings.changed()).await
                    }) {
                        Ok(Ok(())) => break,
                        Ok(Err(_)) => return,
                        Err(_) => {}
                    }
                }
            }
        })
        .context("spawn prometheus pusher thread")?;
    Ok(updates)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::time::Duration;

    use prometheus::Encoder;

    use super::*;

    #[test]
    fn pushes_registry_with_job_and_instance_and_reports_http_errors() -> Result<()> {
        let registry = prometheus::Registry::new();
        let counter = prometheus::IntCounter::new("test_packets_total", "Packets")?;
        registry.register(Box::new(counter.clone()))?;
        counter.inc_by(7);
        let mut expected = Vec::new();
        prometheus::ProtobufEncoder::new().encode(&registry.gather(), &mut expected)?;

        for status in ["200 OK", "202 Accepted", "503 Service Unavailable"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            let listener_addr = listener.local_addr()?;
            let url = format!("http://{listener_addr}");
            let server = std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut socket = loop {
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(std::time::Instant::now() < deadline, "no metrics request");
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => panic!("accept: {e}"),
                    }
                };
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    header.push(byte[0]);
                }
                let header = String::from_utf8(header).unwrap();
                let length: usize = header
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().unwrap())
                    })
                    .unwrap();
                let mut body = vec![0; length];
                socket.read_exact(&mut body).unwrap();
                write!(
                    socket,
                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
                (header, body)
            });
            let (url, prefix) = if status == "202 Accepted" {
                (format!("{listener_addr}/gateway"), "/gateway")
            } else {
                (url, "")
            };
            let result = push(&registry, "h3-test", &make_pusher(&url, None)?);
            let (header, body) = server.join().unwrap();
            assert!(header.starts_with(&format!("PUT {prefix}/metrics/job/h3-test/instance/")));
            assert_eq!(body, expected);
            assert_eq!(result.is_ok(), status != "503 Service Unavailable");
        }
        Ok(())
    }
}
