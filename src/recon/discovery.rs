#![deny(unsafe_code)]

use crate::cli::output::progress;
use crate::{
    engine::orchestrator::{Engine, EngineConfig},
    http::client::HttpClient,
    recon::parameter::ParameterCandidate,
    session::state::Finding,
};
use futures::StreamExt as _;
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryReport {
    pub candidates_tested: usize,
    pub findings: Vec<Finding>,
    pub request_count: u64,
    pub errors: Vec<String>,
}

impl DiscoveryReport {
    /// Scrubbed clone for CLI / MCP output.
    #[must_use]
    pub fn scrubbed(&self, scrubber: &crate::session::scrubber::Scrubber) -> Self {
        Self {
            candidates_tested: self.candidates_tested,
            findings: self.findings.iter().map(|f| f.scrubbed(scrubber)).collect(),
            request_count: self.request_count,
            errors: self.errors.iter().map(|e| scrubber.scrub(e)).collect(),
        }
    }
}

pub async fn scan_candidates(
    candidates: Vec<ParameterCandidate>,
    config: EngineConfig,
    client: HttpClient,
    cancel: CancellationToken,
) -> DiscoveryReport {
    // Attribution boundary: the shared client may carry extra wire
    // requests (retries / redirect hops) from an earlier phase on the
    // same client — typically the recon crawl that produced these
    // candidates. Drain and discard them here so the aggregate below
    // only counts requests this scan phase emitted. Detectability
    // counters get the same treatment for the same reason.
    let stale_extra = client.take_extra_wire_requests();
    let (stale_403, stale_429) = client.take_detectability_counts();
    if stale_extra != 0 || stale_403 != 0 || stale_429 != 0 {
        tracing::info!(
            stale_extra,
            stale_403,
            stale_429,
            "recon scan: discarded pre-scan client counters (crawl phase)"
        );
    }
    let concurrency = config.budget.threads.clamp(1, 8);
    let total = candidates.len();
    let findings = Arc::new(Mutex::new(Vec::new()));
    let errors = Arc::new(Mutex::new(Vec::new()));
    let requests = Arc::new(Mutex::new(0u64));
    let baseline_cache = Arc::new(crate::recon::BaselineCache::new());
    // Global progress across all candidates: per-engine bars are suppressed
    // for single-param runs, so without this a bulk scan looks hung for its
    // whole duration. Hidden when stderr is not a TTY (MCP stdio, pipes, CI).
    let bar = Arc::new(progress::bar(total as u64, "recon", config.quiet));
    futures::stream::iter(candidates)
        .for_each_concurrent(concurrency, |candidate| {
            let config = config.clone();
            let client = client.clone();
            let cancel = cancel.clone();
            let findings = Arc::clone(&findings);
            let errors = Arc::clone(&errors);
            let requests = Arc::clone(&requests);
            let baseline_cache = Arc::clone(&baseline_cache);
            let bar = Arc::clone(&bar);
            async move {
                if cancel.is_cancelled() {
                    return;
                }
                // Shared client: per-engine detectability drains are skipped
                // (they would race); the aggregate is drained once below.
                let engine = Engine::new(config, client, cancel.clone())
                    .with_baseline_cache(baseline_cache)
                    .with_shared_client();
                if let Err(error) = engine.run_candidate(&candidate).await {
                    errors.lock().await.push(format!(
                        "{} {} {}: {error}",
                        candidate.method, candidate.url, candidate.param_name
                    ));
                } else {
                    let state = engine.state_handle();
                    let state = state.read().await;
                    findings.lock().await.extend_from_slice(state.findings());
                    let mut count = requests.lock().await;
                    *count = count.saturating_add(state.request_count());
                }
                bar.inc(1);
            }
        })
        .await;
    bar.finish_with_message("recon scan done");
    // Single drain of the shared client's throttle counters: run-wide
    // aggregate (per-engine attribution is meaningless under concurrency).
    // Shared-client extra wire requests (retries + redirect hops):
    // per-engine states counted logical sends only, so the aggregate
    // total needs the drained extras to equal requests emitted.
    {
        let extra = client.take_extra_wire_requests();
        let mut count = requests.lock().await;
        *count = count.saturating_add(extra);
    }
    let (detect_403, detect_429) = client.take_detectability_counts();
    if detect_403 != 0 || detect_429 != 0 {
        tracing::info!(
            count_403 = detect_403,
            count_429 = detect_429,
            "recon scan detectability (shared client aggregate)"
        );
    }
    let mut findings = findings.lock().await.clone();
    findings.sort_by(|left, right| {
        left.target
            .cmp(&right.target)
            .then_with(|| left.parameter.cmp(&right.parameter))
    });
    let report = DiscoveryReport {
        candidates_tested: total,
        findings,
        request_count: *requests.lock().await,
        errors: errors.lock().await.clone(),
    };
    tracing::info!(
        tested = report.candidates_tested,
        findings = report.findings.len(),
        errors = report.errors.len(),
        requests = report.request_count,
        "recon scan done"
    );
    report
}

// (le builder partagé stylé vit dans `crate::cli::output::progress::bar` —
// même contrat TTY, template enrichi)
