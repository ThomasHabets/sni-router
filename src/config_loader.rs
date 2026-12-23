//! Start after privilege dropping so the worker inherits Landlock restrictions.
use anyhow::{Context, Result};
use std::time::Instant;
use tokio::sync::mpsc;
use tracing::{error, info};

pub(crate) struct Loader<T> {
    requests: mpsc::Sender<()>,
    results: mpsc::Receiver<Result<T>>,
}

impl<T: Send + 'static> Loader<T> {
    pub(crate) async fn start(
        filename: String,
        mut load: impl FnMut(&str) -> Result<T> + Send + 'static,
    ) -> Result<(T, Self)> {
        let (requests, mut pending) = mpsc::channel(1);
        let (completed, results) = mpsc::channel(1);
        std::thread::Builder::new()
            .name("config-loader".into())
            .spawn(move || {
                let mut initial = true;
                while pending.blocking_recv().is_some() {
                    let start = Instant::now();
                    let result = load(&filename);
                    let elapsed_ms = start.elapsed().as_millis();
                    match &result {
                        Ok(_) => info!(elapsed_ms, "Loaded config {filename:?}"),
                        Err(e) if initial => {
                            error!(elapsed_ms, "Failed to load config {filename:?}: {e:#}");
                        }
                        Err(e) => error!(
                            elapsed_ms,
                            "Failed to reload config {filename:?}, keeping previous config: {e:#}"
                        ),
                    }
                    initial = false;
                    if completed.blocking_send(result).is_err() {
                        break;
                    }
                }
            })
            .context("starting config loader")?;
        let mut loader = Self { requests, results };
        loader
            .requests
            .try_send(())
            .context("requesting initial config")?;
        let config = loader
            .results
            .recv()
            .await
            .context("config loader stopped during startup")??;
        Ok((config, loader))
    }

    pub(crate) fn request(&self) -> Result<()> {
        match self.requests.try_send(()) {
            Ok(()) => info!("Requested config reload"),
            Err(mpsc::error::TrySendError::Full(())) => {
                info!("Requested config reload while already in progress");
            }
            Err(mpsc::error::TrySendError::Closed(())) => anyhow::bail!("config loader stopped"),
        }
        Ok(())
    }

    pub(crate) async fn next(&mut self) -> Result<T> {
        loop {
            if let Ok(config) = self.results.recv().await.context("config loader stopped")? {
                return Ok(config);
            }
            // The worker logged the failure. Keep serving the active config.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_reload_coalesces_requests_and_recovers_from_failure() -> Result<()> {
        let (started, waiting) = tokio::sync::oneshot::channel();
        let mut started = Some(started);
        let (release, gate) = std::sync::mpsc::channel();
        let mut attempt = 0;
        let (initial, mut loader) = Loader::start("test".into(), move |_| {
            attempt += 1;
            if attempt == 2 {
                started.take().unwrap().send(()).unwrap();
                gate.recv_timeout(std::time::Duration::from_secs(5))?;
                anyhow::bail!("invalid config");
            }
            Ok(attempt)
        })
        .await?;
        assert_eq!(initial, 1);
        loader.request()?;
        waiting.await?;
        for _ in 0..10 {
            loader.request()?;
        }
        release.send(())?;
        let loaded =
            tokio::time::timeout(std::time::Duration::from_secs(5), loader.next()).await??;
        assert_eq!(loaded, 3);
        assert!(loader.results.try_recv().is_err());
        Ok(())
    }
}
