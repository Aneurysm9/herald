use crate::backend::{Backend, Change};
use crate::provider::{DesiredRecord, EnrichedRecord, Provider};
use crate::telemetry::Metrics;
use crate::zone_util;
use anyhow::Result;
use opentelemetry::KeyValue;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

/// The reconciler diffs desired state (from providers) against actual state
/// (from backends) and produces a set of changes to converge.
pub(crate) struct Reconciler {
    dry_run: bool,
    metrics: Metrics,
}

/// Outcome of collecting desired records: the merged records and whether every
/// provider reported its full desired state. `complete == false` triggers the
/// reconciler's delete-guard.
struct DesiredCollection {
    records: Vec<DesiredRecord>,
    complete: bool,
}

/// What a reconciliation pass that ran to completion achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunOutcome {
    /// Every provider reported in full, every record was routed, every
    /// backend was read and every change (if any) was applied.
    Success,
    /// The pass completed, but something was skipped or failed along the way.
    Partial,
}

impl Reconciler {
    /// Creates a new reconciler with the given settings.
    ///
    /// # Arguments
    ///
    /// * `dry_run` - If true, changes are logged but not applied to the backend
    /// * `metrics` - OpenTelemetry metrics instruments for observability
    pub(crate) fn new(dry_run: bool, metrics: Metrics) -> Self {
        Self { dry_run, metrics }
    }

    /// Run a single reconciliation pass.
    ///
    /// This method:
    /// 1. Collects desired records from all providers
    /// 2. Routes each record to a backend in its view and derives its zone
    ///    (longest-suffix matching); unroutable records are skipped
    /// 3. Fetches actual records from all backends
    /// 4. Diffs desired vs actual per backend, producing changes (create/update/delete)
    /// 5. Applies each change to the backend it was computed against
    ///
    /// The reconciler only touches records tagged with `managed: true` at the
    /// backends. Unmanaged records (created manually) are never modified or deleted.
    ///
    /// Provider errors are logged but don't halt reconciliation — healthy
    /// providers continue contributing records.
    ///
    /// Backend failures during record fetching are logged and that backend's records
    /// are skipped, but reconciliation continues with healthy backends.
    ///
    /// A desired record that no backend in its view can take is skipped and
    /// marks the cycle incomplete, which suppresses deletions (delete-guard).
    ///
    /// Every run is counted once in `reconciliation_runs` with `status` set to:
    /// - `success`: every provider reported in full, every record was routed,
    ///   every backend was read and every change was applied (or, in dry-run,
    ///   only logged);
    /// - `partial`: the pass completed but a provider failed or reported
    ///   issues, a record was unroutable, a backend could not be read, or a
    ///   change failed to apply;
    /// - `failure`: the pass returned an error.
    ///
    /// The run's duration is recorded once, whatever the status.
    ///
    /// # Errors
    ///
    /// Returns an error only if no backends are configured.
    #[tracing::instrument(skip(self, providers, backends))]
    pub(crate) async fn reconcile(
        &self,
        providers: &[Arc<dyn Provider>],
        backends: &[Arc<dyn Backend>],
    ) -> Result<()> {
        let start = Instant::now();
        let result = self.reconcile_inner(providers, backends).await;
        let status = match &result {
            Ok(RunOutcome::Success) => "success",
            Ok(RunOutcome::Partial) => "partial",
            Err(_) => "failure",
        };
        self.metrics
            .reconciliation_runs
            .add(1, &[KeyValue::new("status", status)]);
        self.metrics
            .reconciliation_duration
            .record(start.elapsed().as_secs_f64(), &[]);
        result.map(|_| ())
    }

    async fn reconcile_inner(
        &self,
        providers: &[Arc<dyn Provider>],
        backends: &[Arc<dyn Backend>],
    ) -> Result<RunOutcome> {
        if backends.is_empty() {
            anyhow::bail!("no backends configured");
        }

        // 1. Collect desired records from all providers
        let collected = self.collect_desired_records(providers).await;

        // 2. Route records to backends and derive their zones. A record no
        // backend can take makes the desired state incomplete.
        let (desired, unroutable) = Self::enrich_zones(collected.records, backends);
        if unroutable > 0 {
            self.metrics.reconciliation_unroutable.add(unroutable, &[]);
        }
        let complete = collected.complete && unroutable == 0;

        // 3. Get existing records from all backends
        let (all_existing, fetch_failed) = self.collect_existing_records(backends).await;

        // Anything skipped or failed so far makes the run partial, whether or
        // not there turn out to be changes to apply.
        let mut outcome = if complete && !fetch_failed {
            RunOutcome::Success
        } else {
            RunOutcome::Partial
        };

        // 4. Diff to compute changes
        let mut changes = Self::diff(&desired, &all_existing);

        // 4a. Safety guard: if any provider failed to report its full desired
        // state, or any desired record could not be routed, suppress deletions
        // this cycle (on every backend). A record missing from an
        // incomplete desired set may simply reflect a provider error rather than
        // genuine deletion intent; deleting it would be destructive. Creates and
        // updates still proceed. Deletions resume once all providers are healthy.
        if !complete {
            let before = changes.len();
            let mut suppressed = 0_u64;
            changes.retain(|(_, change)| {
                if matches!(change, Change::Delete(_)) {
                    tracing::warn!(%change, "suppressing deletion (desired state incomplete)");
                    suppressed += 1;
                    false
                } else {
                    true
                }
            });
            if suppressed > 0 {
                self.metrics.deletions_suppressed.add(suppressed, &[]);
                tracing::warn!(
                    suppressed,
                    remaining = changes.len(),
                    original = before,
                    "delete-guard active: desired state incomplete"
                );
            }
        }

        self.metrics
            .reconciliation_drift
            .record(changes.len() as u64, &[]);

        if changes.is_empty() {
            tracing::info!("no changes needed");
            return Ok(outcome);
        }

        // 5. Group changes by backend and record metrics
        let changes_by_backend = Self::partition_changes_by_backend(&changes);
        self.record_change_metrics(&changes);

        // 6. Log and apply changes
        for (idx, change) in &changes {
            tracing::info!(backend = backends[*idx].name(), %change, "planned change");
        }

        if self.dry_run {
            tracing::info!(count = changes.len(), "dry-run: changes not applied");
        } else if self.apply_changes(changes_by_backend, backends).await {
            outcome = RunOutcome::Partial;
        }

        Ok(outcome)
    }

    /// Collect desired records from all providers.
    ///
    /// Continues on provider errors to ensure one failing provider doesn't block others.
    async fn collect_desired_records(&self, providers: &[Arc<dyn Provider>]) -> DesiredCollection {
        let mut desired = Vec::new();
        let mut complete = true;
        for provider in providers {
            match provider.records().await {
                Ok(report) => {
                    tracing::debug!(
                        provider = provider.name(),
                        count = report.records.len(),
                        "collected records"
                    );
                    self.metrics.provider_records.record(
                        report.records.len() as u64,
                        &[KeyValue::new("provider", provider.name().to_string())],
                    );
                    if !report.is_complete() {
                        complete = false;
                    }
                    for issue in &report.issues {
                        let kind = match issue.kind {
                            crate::provider::IssueKind::Transient => "transient",
                            crate::provider::IssueKind::Permanent => "permanent",
                        };
                        tracing::warn!(
                            provider = provider.name(),
                            kind,
                            issue = %issue.message,
                            "provider reported an issue"
                        );
                        self.metrics.provider_errors.add(
                            1,
                            &[
                                KeyValue::new("provider", provider.name().to_string()),
                                KeyValue::new("kind", kind),
                            ],
                        );
                    }
                    desired.extend(report.records);
                }
                Err(e) => {
                    complete = false;
                    tracing::error!(provider = provider.name(), error = %e, "failed to collect records");
                    self.metrics.provider_errors.add(
                        1,
                        &[
                            KeyValue::new("provider", provider.name().to_string()),
                            KeyValue::new("kind", "transient"),
                        ],
                    );
                }
            }
        }
        DesiredCollection {
            records: desired,
            complete,
        }
    }

    /// Route each desired record to a backend and derive its zone.
    ///
    /// A record that no backend in its view can take is logged and skipped
    /// rather than failing the cycle: one bad record must not stop every other
    /// record (ACME challenges, dynamic updates) from being published. The
    /// caller treats any skip as incomplete desired state.
    fn enrich_zones(
        records: Vec<DesiredRecord>,
        backends: &[Arc<dyn Backend>],
    ) -> (Vec<(usize, EnrichedRecord)>, u64) {
        let mut routed = Vec::with_capacity(records.len());
        let mut skipped = 0_u64;
        for record in records {
            match zone_util::derive_zone(&record.name, &record.view, backends) {
                Ok((zone, backend_idx)) => routed.push((
                    backend_idx,
                    EnrichedRecord {
                        zone,
                        name: record.name,
                        value: record.value,
                        ttl: record.ttl,
                    },
                )),
                Err(e) => {
                    tracing::error!(record = %record, view = %record.view, error = %e, "skipping unroutable record");
                    skipped += 1;
                }
            }
        }
        (routed, skipped)
    }

    /// Collect existing records from all backends, each tagged with the index
    /// of the backend it came from.
    ///
    /// Continues on backend errors to ensure one failing backend doesn't block others.
    /// The returned flag is `true` if any backend's fetch failed.
    async fn collect_existing_records(
        &self,
        backends: &[Arc<dyn Backend>],
    ) -> (Vec<(usize, crate::backend::ExistingRecord)>, bool) {
        let mut all_existing = Vec::new();
        let mut fetch_failed = false;
        for (idx, backend) in backends.iter().enumerate() {
            match backend.get_records().await {
                Ok(existing) => {
                    tracing::debug!(
                        backend = backend.name(),
                        count = existing.len(),
                        "fetched existing records"
                    );
                    all_existing.extend(existing.into_iter().map(|record| (idx, record)));
                }
                Err(e) => {
                    fetch_failed = true;
                    tracing::error!(
                        backend = backend.name(),
                        error = %e,
                        "failed to get records from backend"
                    );
                    self.metrics
                        .provider_errors
                        .add(1, &[KeyValue::new("provider", backend.name().to_string())]);
                }
            }
        }
        (all_existing, fetch_failed)
    }

    /// Group changes by the backend they were computed against.
    fn partition_changes_by_backend(changes: &[(usize, Change)]) -> HashMap<usize, Vec<&Change>> {
        let mut by_backend: HashMap<usize, Vec<&Change>> = HashMap::new();
        for (backend_idx, change) in changes {
            by_backend.entry(*backend_idx).or_default().push(change);
        }
        by_backend
    }

    /// Record per-change-type metrics.
    fn record_change_metrics(&self, changes: &[(usize, Change)]) {
        for (_, change) in changes {
            let change_type = match change {
                Change::Create(_) => "create",
                Change::Update { .. } => "update",
                Change::Delete(_) => "delete",
            };
            self.metrics
                .reconciliation_changes
                .add(1, &[KeyValue::new("change_type", change_type)]);
        }
    }

    /// Apply changes to backends.
    ///
    /// A failed change is logged and the rest (on this and every other
    /// backend) are still attempted. Returns `true` if any change failed.
    async fn apply_changes(
        &self,
        changes_by_backend: HashMap<usize, Vec<&Change>>,
        backends: &[Arc<dyn Backend>],
    ) -> bool {
        let mut apply_failed = false;
        for (backend_idx, backend_changes) in changes_by_backend {
            let backend = &backends[backend_idx];
            tracing::info!(
                backend = backend.name(),
                changes = backend_changes.len(),
                "applying changes to backend"
            );

            for change in backend_changes {
                if let Err(e) = backend.apply_change(change).await {
                    apply_failed = true;
                    tracing::error!(%change, error = %e, "failed to apply change");
                }
            }
        }
        tracing::info!("changes applied");
        apply_failed
    }

    /// Diff desired records against existing records, producing a list of changes.
    ///
    /// This function supports multi-value DNS records (e.g., round-robin A records,
    /// multiple MX records) by grouping records into sets by (backend, zone, name,
    /// type) and performing set-based comparison. The backend is part of the key,
    /// so each change is computed against, and tagged with, a single backend.
    ///
    /// Algorithm:
    /// 1. Group desired and existing records by (backend, zone, name, type) key
    /// 2. For each key, compare the multi-value record sets:
    ///    - Match records by (value, ttl)
    ///    - Create missing desired records (prefer UPDATE if managed record available)
    ///    - Delete managed existing records not in desired set
    /// 3. Handle unmanaged conflicts (warn, don't modify)
    fn diff(
        desired: &[(usize, EnrichedRecord)],
        existing: &[(usize, crate::backend::ExistingRecord)],
    ) -> Vec<(usize, Change)> {
        use std::collections::HashSet;

        // (backend, zone, name, type_str). The backend is part of a record's
        // identity: two backends may hold the same zone in different views.
        type RecordKey = (usize, String, String, String);

        // Group desired records by key → Vec<EnrichedRecord>
        let mut desired_map: HashMap<RecordKey, Vec<EnrichedRecord>> = HashMap::new();
        for (backend, record) in desired {
            let key = (
                *backend,
                record.zone.clone(),
                record.name.clone(),
                record.value.type_str().to_string(),
            );
            desired_map.entry(key).or_default().push(record.clone());
        }

        // Group existing records by key → Vec<ExistingRecord>
        let mut existing_map: HashMap<RecordKey, Vec<crate::backend::ExistingRecord>> =
            HashMap::new();
        for (backend, record) in existing {
            let key = (
                *backend,
                record.record.zone.clone(),
                record.record.name.clone(),
                record.record.value.type_str().to_string(),
            );
            existing_map.entry(key).or_default().push(record.clone());
        }

        let mut changes = Vec::new();

        // Collect all unique keys from both maps
        let all_keys: HashSet<RecordKey> = desired_map
            .keys()
            .chain(existing_map.keys())
            .cloned()
            .collect();

        // For each key, compare multi-value record sets
        for key in all_keys {
            let desired_set = desired_map.get(&key).cloned().unwrap_or_default();
            let existing_set = existing_map.get(&key).cloned().unwrap_or_default();

            // Track which existing records have been matched to desired records
            let mut matched_existing: HashSet<usize> = HashSet::new();

            // First pass: find exact matches (same value + ttl)
            for desired_rec in &desired_set {
                if let Some((idx, _)) = existing_set.iter().enumerate().find(|(idx, e)| {
                    !matched_existing.contains(idx)
                        && e.record.value == desired_rec.value
                        && e.record.ttl == desired_rec.ttl
                }) {
                    // Exact match found — mark as matched
                    matched_existing.insert(idx);
                }
            }

            // Check if there are ANY unmanaged records in this set
            // If so, be conservative and skip creates (but allow managed updates/deletes)
            let has_unmanaged_records = existing_set.iter().any(|e| !e.managed);

            // Second pass: create or update records not matched
            for desired_rec in &desired_set {
                // Check if this desired record was already matched
                let already_matched = existing_set.iter().enumerate().any(|(idx, e)| {
                    matched_existing.contains(&idx)
                        && e.record.value == desired_rec.value
                        && e.record.ttl == desired_rec.ttl
                });

                if already_matched {
                    continue; // Already in sync
                }

                // Need to create or update
                // Prefer updating an unmatched managed record
                if let Some((idx, existing_rec)) = existing_set
                    .iter()
                    .enumerate()
                    .find(|(idx, e)| e.managed && !matched_existing.contains(idx))
                {
                    // Update this managed record
                    changes.push((
                        key.0,
                        Change::Update {
                            id: existing_rec.id.clone(),
                            old: existing_rec.record.clone(),
                            new: desired_rec.clone(),
                        },
                    ));
                    matched_existing.insert(idx);
                } else if has_unmanaged_records {
                    // Unmanaged records exist for this key — be conservative, skip create
                    tracing::warn!(
                        name = %desired_rec.name,
                        record_type = desired_rec.value.type_str(),
                        value = %desired_rec.value,
                        "skipping create due to unmanaged records at this key"
                    );
                } else {
                    // No managed record to update, no unmanaged conflicts — create new
                    changes.push((key.0, Change::Create(desired_rec.clone())));
                }
            }

            // Third pass: delete unmatched managed records
            for (idx, existing_rec) in existing_set.iter().enumerate() {
                if existing_rec.managed && !matched_existing.contains(&idx) {
                    changes.push((key.0, Change::Delete(existing_rec.clone())));
                }
            }
        }

        changes
    }
}

#[cfg(test)]
mod tests {
    #[allow(clippy::wildcard_imports)]
    use super::*;
    use crate::backend::ExistingRecord;
    use crate::provider::{Named, ProviderReport, RecordValue};
    use crate::telemetry::Metrics;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    fn desired(name: &str, rtype: &str, value: &str) -> DesiredRecord {
        DesiredRecord {
            name: name.to_string(),
            value: RecordValue::parse(rtype, value).unwrap(),
            ttl: 300,
            view: crate::zone_util::DEFAULT_VIEW.to_string(),
        }
    }

    fn desired_in(view: &str, name: &str, rtype: &str, value: &str) -> DesiredRecord {
        DesiredRecord {
            view: view.to_string(),
            ..desired(name, rtype, value)
        }
    }

    fn enriched(name: &str, rtype: &str, value: &str) -> EnrichedRecord {
        EnrichedRecord {
            zone: "example.com".to_string(),
            name: name.to_string(),
            value: RecordValue::parse(rtype, value).unwrap(),
            ttl: 300,
        }
    }

    fn managed(id: &str, name: &str, rtype: &str, value: &str) -> ExistingRecord {
        ExistingRecord {
            id: id.to_string(),
            record: enriched(name, rtype, value),
            managed: true,
        }
    }

    fn unmanaged(id: &str, name: &str, rtype: &str, value: &str) -> ExistingRecord {
        ExistingRecord {
            id: id.to_string(),
            record: enriched(name, rtype, value),
            managed: false,
        }
    }

    struct StubProvider {
        label: &'static str,
        desired: Vec<DesiredRecord>,
        fail: bool,
    }

    impl Named for StubProvider {
        fn name(&self) -> &str {
            self.label
        }
    }

    impl Provider for StubProvider {
        fn records(&self) -> Pin<Box<dyn Future<Output = Result<ProviderReport>> + Send + '_>> {
            let fail = self.fail;
            let desired = self.desired.clone();
            Box::pin(async move {
                if fail {
                    anyhow::bail!("stub provider error");
                }
                Ok(ProviderReport::ok(desired))
            })
        }
    }

    struct PartialProvider {
        label: &'static str,
        desired: Vec<DesiredRecord>,
    }

    impl Named for PartialProvider {
        fn name(&self) -> &str {
            self.label
        }
    }

    impl Provider for PartialProvider {
        fn records(&self) -> Pin<Box<dyn Future<Output = Result<ProviderReport>> + Send + '_>> {
            let desired = self.desired.clone();
            Box::pin(async move {
                Ok(ProviderReport {
                    records: desired,
                    issues: vec![crate::provider::ProviderIssue::transient("partial fetch")],
                })
            })
        }
    }

    struct StubBackend {
        zones: Vec<String>,
        existing: Vec<ExistingRecord>,
        apply_count: Arc<Mutex<usize>>,
        view: String,
        fail_fetch: bool,
        fail_apply: bool,
    }

    impl StubBackend {
        fn new(zones: Vec<String>, existing: Vec<ExistingRecord>) -> (Self, Arc<Mutex<usize>>) {
            let count = Arc::new(Mutex::new(0_usize));
            (
                Self {
                    zones,
                    existing,
                    apply_count: Arc::clone(&count),
                    view: zone_util::DEFAULT_VIEW.to_string(),
                    fail_fetch: false,
                    fail_apply: false,
                },
                count,
            )
        }

        fn in_view(mut self, view: &str) -> Self {
            self.view = view.to_string();
            self
        }

        /// Make `get_records` fail.
        fn failing_fetch(mut self) -> Self {
            self.fail_fetch = true;
            self
        }

        /// Make every `apply_change` fail (attempts are still counted).
        fn failing_apply(mut self) -> Self {
            self.fail_apply = true;
            self
        }
    }

    impl Named for StubBackend {
        fn name(&self) -> &str {
            "stub"
        }
    }

    impl Backend for StubBackend {
        fn zones(&self) -> Vec<String> {
            self.zones.clone()
        }

        fn view(&self) -> &str {
            &self.view
        }

        fn get_records(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ExistingRecord>>> + Send + '_>> {
            let existing = self.existing.clone();
            let fail = self.fail_fetch;
            Box::pin(async move {
                if fail {
                    anyhow::bail!("stub backend fetch error");
                }
                Ok(existing)
            })
        }

        fn apply_change<'a>(
            &'a self,
            _change: &'a Change,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
            Box::pin(async move {
                *self.apply_count.lock().unwrap() += 1;
                if self.fail_apply {
                    anyhow::bail!("stub backend apply error");
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn test_create_new_record() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired("www.example.com", "A", "1.2.3.4")],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_no_changes_when_in_sync() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired("www.example.com", "A", "1.2.3.4")],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("rec1", "www.example.com", "A", "1.2.3.4")],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*apply_count.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_update_changed_value() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired("www.example.com", "A", "2.2.2.2")],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("rec1", "www.example.com", "A", "1.1.1.1")],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_update_changed_ttl() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let desired_rec = DesiredRecord {
            ttl: 600,
            ..desired("www.example.com", "A", "1.2.3.4")
        };
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired_rec],
            fail: false,
        });
        // Existing record has ttl=300 (default from helper)
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("rec1", "www.example.com", "A", "1.2.3.4")],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_delete_stale_managed() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        // No desired records
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![],
            fail: false,
        });
        // But a managed record exists at the backend
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("rec1", "old.example.com", "A", "1.1.1.1")],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_skip_unmanaged_delete() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![],
            fail: false,
        });
        // Unmanaged record exists — should NOT be deleted
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![unmanaged("rec1", "manual.example.com", "A", "1.1.1.1")],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*apply_count.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_skip_unmanaged_conflict() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        // Desired record that conflicts with an unmanaged existing record
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired("manual.example.com", "A", "2.2.2.2")],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![unmanaged("rec1", "manual.example.com", "A", "1.1.1.1")],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // No create (record exists) and no update (unmanaged) → empty
        assert_eq!(*apply_count.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_dry_run_skips_apply() {
        let reconciler = Reconciler::new(true, Metrics::noop()); // dry_run = true
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired("new.example.com", "A", "1.2.3.4")],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // Changes are computed but never applied
        assert_eq!(*apply_count.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_provider_error_continues() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let failing: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "failing",
            desired: vec![],
            fail: true,
        });
        let healthy: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "healthy",
            desired: vec![desired("ok.example.com", "A", "1.2.3.4")],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler
            .reconcile(&[failing, healthy], backends)
            .await
            .unwrap();

        // The healthy provider's record still produces a Create
        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_same_name_different_zones_coexist() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("www.example.com", "A", "1.1.1.1"),
                desired("www.example.org", "A", "2.2.2.2"),
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string(), "example.org".to_string()],
            vec![],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // Both records should be created (different zones)
        assert_eq!(*apply_count.lock().unwrap(), 2);
    }

    // ========== Multi-Value Record Tests ==========

    #[tokio::test]
    async fn test_round_robin_a_records_create() {
        // Test creating multiple A records for the same name (round-robin DNS)
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("lb.example.com", "A", "1.1.1.1"),
                desired("lb.example.com", "A", "2.2.2.2"),
                desired("lb.example.com", "A", "3.3.3.3"),
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // All 3 A records should be created
        assert_eq!(*apply_count.lock().unwrap(), 3);
    }

    #[tokio::test]
    async fn test_round_robin_no_changes_when_in_sync() {
        // Test that multiple A records already in sync produce no changes
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("lb.example.com", "A", "1.1.1.1"),
                desired("lb.example.com", "A", "2.2.2.2"),
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![
                managed("rec1", "lb.example.com", "A", "1.1.1.1"),
                managed("rec2", "lb.example.com", "A", "2.2.2.2"),
            ],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // No changes needed
        assert_eq!(*apply_count.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_round_robin_add_one_ip() {
        // Test adding one more IP to existing round-robin set
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("lb.example.com", "A", "1.1.1.1"),
                desired("lb.example.com", "A", "2.2.2.2"),
                desired("lb.example.com", "A", "3.3.3.3"), // New
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![
                managed("rec1", "lb.example.com", "A", "1.1.1.1"),
                managed("rec2", "lb.example.com", "A", "2.2.2.2"),
            ],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // 1 create for the new IP
        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_round_robin_remove_one_ip() {
        // Test removing one IP from existing round-robin set
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("lb.example.com", "A", "1.1.1.1"),
                // 2.2.2.2 removed
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![
                managed("rec1", "lb.example.com", "A", "1.1.1.1"),
                managed("rec2", "lb.example.com", "A", "2.2.2.2"), // Should be deleted
            ],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // 1 delete for the removed IP
        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_round_robin_update_one_ip() {
        // Test updating one IP in a round-robin set
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("lb.example.com", "A", "1.1.1.1"),
                desired("lb.example.com", "A", "9.9.9.9"), // Changed from 2.2.2.2
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![
                managed("rec1", "lb.example.com", "A", "1.1.1.1"),
                managed("rec2", "lb.example.com", "A", "2.2.2.2"),
            ],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // 1 update: rec2 gets updated from 2.2.2.2 to 9.9.9.9
        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_multiple_mx_records() {
        // Test multiple MX records with different priorities
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("example.com", "MX", "10:mail1.example.com"),
                desired("example.com", "MX", "20:mail2.example.com"),
                desired("example.com", "MX", "30:mail3.example.com"),
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // All 3 MX records should be created
        assert_eq!(*apply_count.lock().unwrap(), 3);
    }

    #[tokio::test]
    async fn test_multiple_txt_records() {
        // Test multiple TXT records (e.g., SPF + DKIM + DMARC)
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("example.com", "TXT", "v=spf1 include:_spf.example.com ~all"),
                desired("example.com", "TXT", "v=DKIM1; k=rsa; p=MIGfMA0GCS..."),
                desired(
                    "example.com",
                    "TXT",
                    "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com",
                ),
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // All 3 TXT records should be created
        assert_eq!(*apply_count.lock().unwrap(), 3);
    }

    #[tokio::test]
    async fn test_multi_value_mixed_operations() {
        // Test mixed create/update/delete in multi-value set
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("lb.example.com", "A", "1.1.1.1"), // Keep
                desired("lb.example.com", "A", "2.2.2.2"), // Keep
                desired("lb.example.com", "A", "4.4.4.4"), // New value
                                                           // 3.3.3.3 will be removed
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![
                managed("rec1", "lb.example.com", "A", "1.1.1.1"), // Keep
                managed("rec2", "lb.example.com", "A", "2.2.2.2"), // Keep
                managed("rec3", "lb.example.com", "A", "3.3.3.3"), // Will be updated
            ],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // Algorithm prefers UPDATE over CREATE+DELETE:
        // rec3 gets updated from 3.3.3.3 → 4.4.4.4 (more efficient than delete+create)
        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_multi_value_replace_all() {
        // Test replacing entire multi-value set
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("lb.example.com", "A", "10.0.0.1"),
                desired("lb.example.com", "A", "10.0.0.2"),
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![
                managed("rec1", "lb.example.com", "A", "1.1.1.1"),
                managed("rec2", "lb.example.com", "A", "2.2.2.2"),
            ],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // 2 updates: rec1→10.0.0.1, rec2→10.0.0.2
        assert_eq!(*apply_count.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn test_multi_value_with_unmanaged_conflict() {
        // Test that unmanaged records in multi-value set are not touched
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("lb.example.com", "A", "1.1.1.1"),
                desired("lb.example.com", "A", "2.2.2.2"), // Conflicts with unmanaged
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![
                managed("rec1", "lb.example.com", "A", "9.9.9.9"), // Will be updated to 1.1.1.1
                unmanaged("rec2", "lb.example.com", "A", "2.2.2.2"), // Conflict - skip create
            ],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // 1 update (rec1), 2.2.2.2 skipped due to unmanaged conflict
        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_multi_value_true_create_and_delete() {
        // Test that algorithm can still do CREATE+DELETE when needed
        // (all existing managed records are already matched)
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("lb.example.com", "A", "1.1.1.1"), // Keep
                desired("lb.example.com", "A", "2.2.2.2"), // Keep
                desired("lb.example.com", "A", "4.4.4.4"), // Create (new)
                desired("lb.example.com", "A", "5.5.5.5"), // Create (new)
                                                           // 3.3.3.3 will be deleted
            ],
            fail: false,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![
                managed("rec1", "lb.example.com", "A", "1.1.1.1"), // Keep
                managed("rec2", "lb.example.com", "A", "2.2.2.2"), // Keep
                managed("rec3", "lb.example.com", "A", "3.3.3.3"), // Delete
            ],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // 1 update (rec3 → 4.4.4.4) + 1 create (5.5.5.5) + 0 delete = 2 changes
        // Note: rec3 gets updated to accommodate one of the new values
        assert_eq!(*apply_count.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn test_incomplete_provider_suppresses_deletes() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        // Provider returns NO records but is incomplete (issue present).
        let provider: Arc<dyn Provider> = Arc::new(PartialProvider {
            label: "partial",
            desired: vec![],
        });
        // A managed record exists at the backend that would otherwise be deleted.
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("rec1", "old.example.com", "A", "1.1.1.1")],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // Delete suppressed because desired state was incomplete.
        assert_eq!(*apply_count.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_incomplete_provider_still_applies_creates() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        // Incomplete provider that DOES contribute a record needing creation.
        let provider: Arc<dyn Provider> = Arc::new(PartialProvider {
            label: "partial",
            desired: vec![desired("new.example.com", "A", "1.2.3.4")],
        });
        // Backend also has a stale managed record that would be deleted.
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("rec1", "old.example.com", "A", "1.1.1.1")],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[provider], backends).await.unwrap();

        // Create applied (1), delete suppressed -> exactly 1 change applied.
        assert_eq!(*apply_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_err_provider_suppresses_deletes() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        // A provider that errors entirely makes the cycle incomplete.
        let failing: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "failing",
            desired: vec![],
            fail: true,
        });
        let (backend, apply_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("rec1", "old.example.com", "A", "1.1.1.1")],
        );

        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];
        reconciler.reconcile(&[failing], backends).await.unwrap();

        // Delete suppressed because a provider failed.
        assert_eq!(*apply_count.lock().unwrap(), 0);
    }

    // ========== View / Split-Horizon Tests ==========

    #[tokio::test]
    async fn test_same_name_in_two_views_does_not_cross_talk() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("app.example.com", "CNAME", "public.example.net"),
                desired_in(
                    "internal",
                    "app.example.com",
                    "CNAME",
                    "proxy.home.example.com",
                ),
            ],
            fail: false,
        });
        // Each backend already holds exactly its own record.
        let (public, public_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed(
                "p1",
                "app.example.com",
                "CNAME",
                "public.example.net",
            )],
        );
        let (internal, internal_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed(
                "i1",
                "app.example.com",
                "CNAME",
                "proxy.home.example.com",
            )],
        );
        let backends: &[Arc<dyn Backend>] = &[
            Arc::new(public) as Arc<dyn Backend>,
            Arc::new(internal.in_view("internal")) as Arc<dyn Backend>,
        ];

        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(
            *public_count.lock().unwrap(),
            0,
            "public backend must be in sync"
        );
        assert_eq!(
            *internal_count.lock().unwrap(),
            0,
            "internal backend must be in sync"
        );
    }

    #[tokio::test]
    async fn test_record_absent_from_one_view_is_not_deleted_from_the_other() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired("app.example.com", "A", "203.0.113.1")],
            fail: false,
        });
        let (public, public_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("p1", "app.example.com", "A", "203.0.113.1")],
        );
        let (internal, internal_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let backends: &[Arc<dyn Backend>] = &[
            Arc::new(public) as Arc<dyn Backend>,
            Arc::new(internal.in_view("internal")) as Arc<dyn Backend>,
        ];

        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*public_count.lock().unwrap(), 0);
        assert_eq!(*internal_count.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_changes_go_to_the_backend_that_owns_the_view() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired_in("internal", "app.example.com", "A", "10.0.0.1")],
            fail: false,
        });
        let (public, public_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let (internal, internal_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let backends: &[Arc<dyn Backend>] = &[
            Arc::new(public) as Arc<dyn Backend>,
            Arc::new(internal.in_view("internal")) as Arc<dyn Backend>,
        ];

        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*public_count.lock().unwrap(), 0);
        assert_eq!(*internal_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_unroutable_record_is_skipped_and_cycle_continues() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("www.example.com", "A", "203.0.113.1"),
                desired_in("nonexistent", "x.example.com", "A", "203.0.113.2"),
            ],
            fail: false,
        });
        let (backend, count) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];

        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(
            *count.lock().unwrap(),
            1,
            "the routable record must still be created"
        );
    }

    #[tokio::test]
    async fn test_unroutable_record_suppresses_deletes() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired_in(
                "nonexistent",
                "x.example.com",
                "A",
                "203.0.113.2",
            )],
            fail: false,
        });
        // A managed record that is no longer desired would normally be deleted.
        let (backend, count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("s1", "stale.example.com", "A", "203.0.113.9")],
        );
        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];

        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(
            *count.lock().unwrap(),
            0,
            "delete-guard must hold while a record is unroutable"
        );
    }

    #[tokio::test]
    async fn test_stale_record_is_deleted_from_its_own_backend() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired("app.example.com", "A", "203.0.113.1")],
            fail: false,
        });
        let (public, public_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("p1", "app.example.com", "A", "203.0.113.1")],
        );
        // Nothing desires this record in the internal view.
        let (internal, internal_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("i1", "app.example.com", "A", "203.0.113.1")],
        );
        let backends: &[Arc<dyn Backend>] = &[
            Arc::new(public) as Arc<dyn Backend>,
            Arc::new(internal.in_view("internal")) as Arc<dyn Backend>,
        ];

        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*public_count.lock().unwrap(), 0, "public is in sync");
        assert_eq!(
            *internal_count.lock().unwrap(),
            1,
            "the delete must go to the internal backend"
        );
    }

    #[tokio::test]
    async fn test_swapped_values_are_corrected_per_backend() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![
                desired("app.example.com", "A", "203.0.113.1"),
                desired_in("internal", "app.example.com", "A", "10.0.0.1"),
            ],
            fail: false,
        });
        // Each backend holds the value the other one should have.
        let (public, public_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("p1", "app.example.com", "A", "10.0.0.1")],
        );
        let (internal, internal_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("i1", "app.example.com", "A", "203.0.113.1")],
        );
        let backends: &[Arc<dyn Backend>] = &[
            Arc::new(public) as Arc<dyn Backend>,
            Arc::new(internal.in_view("internal")) as Arc<dyn Backend>,
        ];

        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*public_count.lock().unwrap(), 1);
        assert_eq!(*internal_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_unroutable_record_suppresses_deletes_on_every_backend() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "test",
            desired: vec![desired_in(
                "nonexistent",
                "x.example.com",
                "A",
                "203.0.113.2",
            )],
            fail: false,
        });
        let (public, public_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("p1", "stale.example.com", "A", "203.0.113.9")],
        );
        let (internal, internal_count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("i1", "old.example.com", "A", "10.0.0.9")],
        );
        let backends: &[Arc<dyn Backend>] = &[
            Arc::new(public) as Arc<dyn Backend>,
            Arc::new(internal.in_view("internal")) as Arc<dyn Backend>,
        ];

        reconciler.reconcile(&[provider], backends).await.unwrap();

        assert_eq!(*public_count.lock().unwrap(), 0);
        assert_eq!(*internal_count.lock().unwrap(), 0);
    }

    fn stub_provider(desired: Vec<DesiredRecord>) -> Arc<dyn Provider> {
        Arc::new(StubProvider {
            label: "test",
            desired,
            fail: false,
        })
    }

    #[tokio::test]
    async fn test_outcome_success_when_in_sync() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider = stub_provider(vec![desired("www.example.com", "A", "1.2.3.4")]);
        let (backend, count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("1", "www.example.com", "A", "1.2.3.4")],
        );
        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];

        let outcome = reconciler
            .reconcile_inner(&[provider], backends)
            .await
            .unwrap();

        assert_eq!(outcome, RunOutcome::Success);
        assert_eq!(*count.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_outcome_success_when_changes_apply_cleanly() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider = stub_provider(vec![desired("www.example.com", "A", "1.2.3.4")]);
        let (backend, count) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];

        let outcome = reconciler
            .reconcile_inner(&[provider], backends)
            .await
            .unwrap();

        assert_eq!(outcome, RunOutcome::Success);
        assert_eq!(*count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_outcome_partial_when_provider_fails() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let failing: Arc<dyn Provider> = Arc::new(StubProvider {
            label: "failing",
            desired: vec![],
            fail: true,
        });
        let healthy = stub_provider(vec![desired("www.example.com", "A", "1.2.3.4")]);
        let (backend, count) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];

        let outcome = reconciler
            .reconcile_inner(&[failing, healthy], backends)
            .await
            .unwrap();

        assert_eq!(outcome, RunOutcome::Partial);
        assert_eq!(*count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_outcome_partial_when_record_is_unroutable() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        // In sync apart from the unroutable record: the no-changes path must
        // still report Partial.
        let provider = stub_provider(vec![
            desired("www.example.com", "A", "1.2.3.4"),
            desired_in("nonexistent", "x.example.com", "A", "203.0.113.2"),
        ]);
        let (backend, count) = StubBackend::new(
            vec!["example.com".to_string()],
            vec![managed("1", "www.example.com", "A", "1.2.3.4")],
        );
        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];

        let outcome = reconciler
            .reconcile_inner(&[provider], backends)
            .await
            .unwrap();

        assert_eq!(outcome, RunOutcome::Partial);
        assert_eq!(*count.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn test_outcome_partial_when_backend_fetch_fails() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider = stub_provider(vec![
            desired("www.example.com", "A", "1.2.3.4"),
            desired_in("internal", "www.example.com", "A", "10.0.0.1"),
        ]);
        let (broken, _) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let (healthy, healthy_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let backends: &[Arc<dyn Backend>] = &[
            Arc::new(broken.failing_fetch()) as Arc<dyn Backend>,
            Arc::new(healthy.in_view("internal")) as Arc<dyn Backend>,
        ];

        let outcome = reconciler
            .reconcile_inner(&[provider], backends)
            .await
            .unwrap();

        assert_eq!(outcome, RunOutcome::Partial);
        assert_eq!(
            *healthy_count.lock().unwrap(),
            1,
            "a failing backend must not stop the healthy one"
        );
    }

    #[tokio::test]
    async fn test_outcome_partial_when_apply_fails() {
        let reconciler = Reconciler::new(false, Metrics::noop());
        let provider = stub_provider(vec![
            desired("www.example.com", "A", "1.2.3.4"),
            desired_in("internal", "www.example.com", "A", "10.0.0.1"),
        ]);
        let (broken, broken_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let (healthy, healthy_count) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let backends: &[Arc<dyn Backend>] = &[
            Arc::new(broken.failing_apply()) as Arc<dyn Backend>,
            Arc::new(healthy.in_view("internal")) as Arc<dyn Backend>,
        ];

        let outcome = reconciler
            .reconcile_inner(&[provider], backends)
            .await
            .unwrap();

        assert_eq!(outcome, RunOutcome::Partial);
        assert_eq!(*broken_count.lock().unwrap(), 1);
        assert_eq!(
            *healthy_count.lock().unwrap(),
            1,
            "a failing backend must not stop the healthy one"
        );
    }

    #[tokio::test]
    async fn test_outcome_success_on_clean_dry_run() {
        let reconciler = Reconciler::new(true, Metrics::noop());
        let provider = stub_provider(vec![desired("www.example.com", "A", "1.2.3.4")]);
        let (backend, count) = StubBackend::new(vec!["example.com".to_string()], vec![]);
        let backends: &[Arc<dyn Backend>] = &[Arc::new(backend) as Arc<dyn Backend>];

        let outcome = reconciler
            .reconcile_inner(&[provider], backends)
            .await
            .unwrap();

        assert_eq!(outcome, RunOutcome::Success);
        assert_eq!(*count.lock().unwrap(), 0);
    }
}
