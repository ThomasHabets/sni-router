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

fn make_pusher(url: &str) -> Result<Pusher> {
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
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    Ok(Pusher::from(client, &base)?)
}

fn push(registry: &prometheus::Registry, job: &str, pusher: &Pusher) -> Result<()> {
    tracing::info!("Pushing metrics");
    pusher.push_all(
        job,
        &HashMap::from([("instance", HOSTNAME.as_str())]),
        registry.gather(),
    )?;
    Ok(())
}

pub(crate) fn start(registry: prometheus::Registry, job: String, url: String) -> Result<()> {
    std::thread::Builder::new()
        .name("prometheus-pusher".to_owned())
        .spawn(move || {
            let interval = std::time::Duration::from_mins(1);
            let pusher = loop {
                match make_pusher(&url) {
                    Ok(pusher) => break pusher,
                    Err(err) => {
                        eprintln!("failed to initialize prometheus pusher: {err}");
                        std::thread::sleep(interval);
                    }
                }
            };
            loop {
                if let Err(err) = push(&registry, &job, &pusher) {
                    eprintln!("failed to push prometheus metrics: {err}");
                }
                std::thread::sleep(interval);
            }
        })
        .context("spawn prometheus pusher thread")?;
    Ok(())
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
            let result = push(&registry, "h3-test", &make_pusher(&url)?);
            let (header, body) = server.join().unwrap();
            assert!(header.starts_with(&format!("PUT {prefix}/metrics/job/h3-test/instance/")));
            assert_eq!(body, expected);
            assert_eq!(result.is_ok(), status != "503 Service Unavailable");
        }
        Ok(())
    }
}
