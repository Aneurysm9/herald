use anyhow::Result;
use opentelemetry::metrics::{Counter, Gauge, Histogram, Meter, UpDownCounter};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::metrics::{
    Aggregation, Instrument, InstrumentKind, SdkMeterProvider, Stream,
};
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct TelemetryConfig {
    /// Whether OpenTelemetry metrics export is enabled.
    #[serde(default)]
    pub enabled: bool,

    /// OTLP endpoint (e.g., `http://localhost:4318`).
    /// Falls back to `OTEL_EXPORTER_OTLP_ENDPOINT` env var if unset.
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
}

/// Holds all OpenTelemetry metric instruments for Herald.
///
/// All OpenTelemetry instrument types are internally `Arc`-based, so cloning is cheap.
/// When no `MeterProvider` has been configured globally, every instrument
/// silently discards recorded values (noop behavior).
#[derive(Clone)]
pub(crate) struct Metrics {
    // Reconciliation
    pub reconciliation_runs: Counter<u64>,
    pub reconciliation_duration: Histogram<f64>,
    pub reconciliation_changes: Counter<u64>,

    // Provider
    pub provider_records: Gauge<u64>,
    pub provider_errors: Counter<u64>,

    // ACME
    pub acme_challenges_active: UpDownCounter<i64>,
    pub acme_operations: Counter<u64>,
    pub acme_challenges_expired: Counter<u64>,

    // Dynamic DNS
    pub dynamic_operations: Counter<u64>,
    pub dynamic_records_active: Gauge<u64>,

    // Backend
    pub backend_api_calls: Counter<u64>,
    pub backend_api_duration: Histogram<f64>,

    // DNS UPDATE receiver
    pub dns_server_requests: Counter<u64>,
    pub dns_server_duration: Histogram<f64>,

    // HTTP API
    pub http_requests: Counter<u64>,
    pub http_duration: Histogram<f64>,

    // Reconciliation drift
    pub reconciliation_drift: Gauge<u64>,

    // Delete-guard
    pub deletions_suppressed: Counter<u64>,

    /// Desired records skipped because no backend in their view owns a matching zone.
    pub reconciliation_unroutable: Counter<u64>,

    // Rate limiting
    pub rate_limit_rejected: Counter<u64>,
}

/// Maximum number of buckets per exponential histogram (the OpenTelemetry default).
const EXPONENTIAL_HISTOGRAM_MAX_SIZE: u32 = 160;

/// Maximum resolution of an exponential histogram (the OpenTelemetry default).
const EXPONENTIAL_HISTOGRAM_MAX_SCALE: i8 = 20;

/// View registered on the meter provider: every histogram instrument is
/// aggregated as a base-2 exponential histogram, never with fixed bucket
/// bounds. The SDK's default explicit bounds (0, 5, 10, 25, ...) put every
/// sub-second observation in the first bucket, which makes percentiles of
/// durations measured in seconds meaningless.
///
/// Matching on the instrument kind rather than on names covers histograms
/// added later. Every other instrument kind returns `None` and keeps its
/// default aggregation.
fn exponential_histogram_view(instrument: &Instrument) -> Option<Stream> {
    if instrument.kind() != InstrumentKind::Histogram {
        return None;
    }

    let stream = Stream::builder()
        .with_aggregation(Aggregation::Base2ExponentialHistogram {
            max_size: EXPONENTIAL_HISTOGRAM_MAX_SIZE,
            max_scale: EXPONENTIAL_HISTOGRAM_MAX_SCALE,
            // Temporality is cumulative (the exporter default, and what
            // Prometheus stores), so min and max would be since process
            // start: they only ever widen and say nothing about a recent
            // window. Prometheus native histograms do not carry them either.
            record_min_max: false,
        })
        .build()
        // Only the constants above are validated, so this cannot fail at
        // runtime. Falling back to `None` here would silently restore the
        // explicit buckets this view exists to remove.
        .expect("exponential histogram stream parameters are valid");

    Some(stream)
}

/// Initialize the OTLP meter provider and set it as the global provider.
///
/// Returns the `SdkMeterProvider` handle — the caller must hold it and call
/// `shutdown()` on graceful exit to flush buffered metrics.
pub(crate) fn init_meter_provider(config: &TelemetryConfig) -> Result<SdkMeterProvider> {
    let mut builder = opentelemetry_otlp::MetricExporter::builder().with_http();

    if let Some(ref endpoint) = config.otlp_endpoint {
        builder = builder.with_endpoint(endpoint);
    }

    let exporter = builder.build()?;

    let provider = SdkMeterProvider::builder()
        .with_periodic_exporter(exporter)
        .with_view(exponential_histogram_view)
        .build();

    opentelemetry::global::set_meter_provider(provider.clone());
    Ok(provider)
}

impl Metrics {
    /// Create metrics instruments from the current global meter.
    ///
    /// If `init_meter_provider` was called beforehand, instruments will
    /// export real data. Otherwise they behave as noops.
    pub(crate) fn new() -> Self {
        let meter = opentelemetry::global::meter("herald");
        Self::from_meter(&meter)
    }

    /// Create noop metrics instruments (for tests and disabled telemetry).
    ///
    /// Equivalent to `new()` when no provider has been set, but the distinct
    /// name makes intent clear at call sites.
    #[cfg(test)]
    pub(crate) fn noop() -> Self {
        let meter = opentelemetry::global::meter("herald");
        Self::from_meter(&meter)
    }

    fn from_meter(meter: &Meter) -> Self {
        Self {
            reconciliation_runs: meter
                .u64_counter("herald.reconciliation.runs")
                .with_description("Number of reconciliation passes")
                .build(),
            reconciliation_duration: meter
                .f64_histogram("herald.reconciliation.duration")
                .with_description("Duration of reconciliation passes")
                .with_unit("s")
                .build(),
            reconciliation_changes: meter
                .u64_counter("herald.reconciliation.changes")
                .with_description("Number of changes produced by reconciliation")
                .build(),
            provider_records: meter
                .u64_gauge("herald.provider.records")
                .with_description("Number of records from each provider")
                .build(),
            provider_errors: meter
                .u64_counter("herald.provider.errors")
                .with_description("Number of provider errors")
                .build(),
            acme_challenges_active: meter
                .i64_up_down_counter("herald.acme.challenges.active")
                .with_description("Number of active ACME challenges")
                .build(),
            acme_operations: meter
                .u64_counter("herald.acme.operations")
                .with_description("Number of ACME operations")
                .build(),
            acme_challenges_expired: meter
                .u64_counter("herald.acme.challenges.expired")
                .with_description("Challenges expired without being cleared by the client")
                .build(),
            dynamic_operations: meter
                .u64_counter("herald.dynamic.operations")
                .with_description("Number of dynamic DNS operations")
                .build(),
            dynamic_records_active: meter
                .u64_gauge("herald.dynamic.records.active")
                .with_description("Number of active dynamic DNS records")
                .build(),
            backend_api_calls: meter
                .u64_counter("herald.backend.api_calls")
                .with_description("Number of backend API calls")
                .build(),
            backend_api_duration: meter
                .f64_histogram("herald.backend.api_duration")
                .with_description("Duration of backend API calls")
                .with_unit("s")
                .build(),
            dns_server_requests: meter
                .u64_counter("herald.dns_server.requests")
                .with_description("DNS UPDATE messages received")
                .build(),
            dns_server_duration: meter
                .f64_histogram("herald.dns_server.duration")
                .with_description("Duration of DNS UPDATE message handling")
                .with_unit("s")
                .build(),
            http_requests: meter
                .u64_counter("herald.http.requests")
                .with_description("HTTP API requests")
                .build(),
            http_duration: meter
                .f64_histogram("herald.http.duration")
                .with_description("HTTP API request duration")
                .with_unit("s")
                .build(),
            reconciliation_drift: meter
                .u64_gauge("herald.reconciliation.drift")
                .with_description("Number of changes needed to converge (0 = converged)")
                .build(),
            deletions_suppressed: meter
                .u64_counter("herald.reconciliation.deletions_suppressed")
                .with_description("Deletions skipped because desired state was incomplete")
                .build(),
            reconciliation_unroutable: meter
                .u64_counter("herald.reconciliation.unroutable")
                .with_description("Desired records skipped because no backend could take them")
                .build(),
            rate_limit_rejected: meter
                .u64_counter("herald.rate_limit.rejected")
                .with_description("Requests rejected by rate limiting")
                .build(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{
        AggregatedMetrics, MetricData, ResourceMetrics, ScopeMetrics,
    };
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader};

    /// Every histogram Herald exports must be a base-2 exponential histogram;
    /// the SDK's default explicit bounds (0, 5, 10, ...) put every sub-second
    /// observation in one bucket.
    #[test]
    fn histograms_are_exported_as_exponential_histograms() {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .with_view(exponential_histogram_view)
            .build();
        let metrics = Metrics::from_meter(&provider.meter("herald"));

        let samples = [0.004, 0.020, 0.150, 0.800];
        for histogram in [
            &metrics.reconciliation_duration,
            &metrics.backend_api_duration,
            &metrics.dns_server_duration,
            &metrics.http_duration,
        ] {
            for value in samples {
                histogram.record(value, &[]);
            }
        }
        // Non-histogram instruments must keep their default aggregation.
        metrics.reconciliation_runs.add(1, &[]);
        metrics.provider_records.record(3, &[]);
        metrics.acme_challenges_active.add(1, &[]);

        provider.force_flush().expect("flush metrics");
        let finished = exporter.get_finished_metrics().expect("exported metrics");

        let mut exponential = Vec::new();
        for metric in finished
            .iter()
            .flat_map(ResourceMetrics::scope_metrics)
            .flat_map(ScopeMetrics::metrics)
        {
            match metric.data() {
                AggregatedMetrics::F64(MetricData::ExponentialHistogram(histogram)) => {
                    let points: Vec<_> = histogram.data_points().collect();
                    assert_eq!(points.len(), 1, "{}: one data point", metric.name());
                    let point = points[0];
                    assert_eq!(point.count(), samples.len(), "{}", metric.name());
                    assert_eq!(point.min(), None, "{}: min not recorded", metric.name());
                    assert_eq!(point.max(), None, "{}: max not recorded", metric.name());
                    // Four distinct sub-second values land in four distinct
                    // buckets, which the default explicit bounds cannot do.
                    let populated = point
                        .positive_bucket()
                        .counts()
                        .filter(|count| *count > 0)
                        .count();
                    assert_eq!(populated, samples.len(), "{}", metric.name());
                    exponential.push(metric.name().to_owned());
                }
                AggregatedMetrics::F64(MetricData::Histogram(_)) => {
                    panic!("{} exported with explicit buckets", metric.name())
                }
                AggregatedMetrics::U64(MetricData::Sum(_) | MetricData::Gauge(_))
                | AggregatedMetrics::I64(MetricData::Sum(_)) => {}
                other => panic!("{}: unexpected aggregation {other:?}", metric.name()),
            }
        }

        exponential.sort();
        assert_eq!(
            exponential,
            [
                "herald.backend.api_duration",
                "herald.dns_server.duration",
                "herald.http.duration",
                "herald.reconciliation.duration",
            ]
        );

        provider.shutdown().expect("shutdown provider");
    }
}
