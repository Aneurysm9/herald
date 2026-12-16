pub(crate) mod acme;
pub(crate) mod dynamic;
pub(crate) mod record_value;
pub(crate) mod r#static;

pub(crate) use record_value::RecordValue;

use anyhow::Result;
use serde::Serialize;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// A desired DNS record as emitted by providers (before zone enrichment).
///
/// Providers specify only the FQDN, type, value, and TTL. The reconciler derives
/// the zone using longest-suffix matching against backend zone declarations.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct DesiredRecord {
    /// Fully qualified domain name (e.g., "www.example.com")
    pub name: String,
    /// Record type and value combined
    pub value: RecordValue,
    /// TTL in seconds
    pub ttl: u32,
    /// View this record is published in (see `Backend::view`).
    pub view: String,
}

impl fmt::Display for DesiredRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} (ttl={})",
            self.name,
            self.value.type_str(),
            self.value,
            self.ttl
        )?;
        if self.view != crate::zone_util::DEFAULT_VIEW {
            write!(f, " view={}", self.view)?;
        }
        Ok(())
    }
}

/// Serializes to a flat JSON format for API compatibility:
/// `{"name": "...", "record_type": "A", "value": "...", "ttl": 300}`
///
/// A record in a non-default view carries an additional `"view": "..."` key.
/// The key is omitted for the default view, so the shape is unchanged for
/// deployments that do not use views.
impl Serialize for DesiredRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let non_default = self.view != crate::zone_util::DEFAULT_VIEW;
        let mut s =
            serializer.serialize_struct("DesiredRecord", if non_default { 5 } else { 4 })?;
        s.serialize_field("name", &self.name)?;
        s.serialize_field("record_type", self.value.type_str())?;
        s.serialize_field("value", &self.value.value_str())?;
        s.serialize_field("ttl", &self.ttl)?;
        if non_default {
            s.serialize_field("view", &self.view)?;
        }
        s.end()
    }
}

/// An enriched DNS record with zone information (after zone derivation).
///
/// The reconciler enriches `DesiredRecord` into `EnrichedRecord` by deriving the
/// zone field. This ensures that all records reaching backends have a guaranteed
/// zone, preventing runtime errors.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct EnrichedRecord {
    /// Which DNS zone this record belongs to (derived from FQDN using
    /// longest-suffix matching against backend zone declarations)
    pub zone: String,
    /// Fully qualified domain name (e.g., "www.example.com")
    pub name: String,
    /// Record type and value combined
    pub value: RecordValue,
    /// TTL in seconds
    pub ttl: u32,
}

impl fmt::Display for EnrichedRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} {} {} (ttl={})",
            self.zone,
            self.name,
            self.value.type_str(),
            self.value,
            self.ttl
        )
    }
}

/// Classification of a provider issue, used to route future retry/alerting.
// Variants are used in tests and will be matched in the delete-guard (Task 4).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IssueKind {
    /// Likely recoverable on a later cycle (e.g., network timeout).
    Transient,
    /// Requires operator attention (e.g., invalid stored record, bad config).
    Permanent,
}

/// A non-fatal problem a provider hit while producing records.
///
/// Issues are surfaced as warnings (API) and logged/counted (reconciler).
/// Their presence marks a provider's report as incomplete, which suppresses
/// deletions for that reconciliation cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProviderIssue {
    // `kind` is matched in tests and will be used for routing in Task 4.
    #[allow(dead_code)]
    pub kind: IssueKind,
    pub message: String,
}

impl ProviderIssue {
    /// A transient (likely recoverable) issue.
    // Constructors are used in tests; Task 3 will call them in production code.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn transient(message: impl Into<String>) -> Self {
        Self {
            kind: IssueKind::Transient,
            message: message.into(),
        }
    }

    /// A permanent issue requiring operator attention.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn permanent(message: impl Into<String>) -> Self {
        Self {
            kind: IssueKind::Permanent,
            message: message.into(),
        }
    }
}

/// A provider's contribution to desired state, plus any issues it hit.
///
/// A report with no issues means the provider reported its *full* desired
/// state. A report with issues is "incomplete": the reconciler must not treat
/// records absent from it as deletion intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProviderReport {
    pub records: Vec<DesiredRecord>,
    pub issues: Vec<ProviderIssue>,
}

impl ProviderReport {
    /// A complete report with no issues.
    #[must_use]
    pub(crate) fn ok(records: Vec<DesiredRecord>) -> Self {
        Self {
            records,
            issues: Vec::new(),
        }
    }

    /// True when the provider reported its full desired state (no issues).
    // Used in tests; Task 4 (delete-guard) will call this in production code.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn is_complete(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Shared sub-trait for named components (providers and backends).
pub(crate) trait Named {
    /// Returns the name of this component (for logging and diagnostics).
    fn name(&self) -> &str;
}

/// Trait that all record providers must implement.
///
/// Each provider contributes records to a unified desired-state set.
/// Providers are independent and composable.
pub(crate) trait Provider: Named + Send + Sync {
    /// Returns the current set of desired DNS records from this provider.
    fn records(&self) -> Pin<Box<dyn Future<Output = Result<ProviderReport>> + Send + '_>>;
}

/// Check that a client is allowed to manage records for the given FQDN.
///
/// Matches `fqdn` against the provided `allowed_domains` patterns.
/// Supports wildcard matching: `*.example.org` matches `host.example.org`,
/// `deep.sub.example.org`, etc.
///
/// # Errors
///
/// Returns an error if the FQDN doesn't match any allowed domain pattern.
pub(crate) fn check_domain_permission(
    client: &str,
    fqdn: &str,
    allowed_domains: &[String],
) -> Result<()> {
    let allowed = allowed_domains.iter().any(|d| {
        let pattern = d.strip_prefix("*.").unwrap_or(d.as_str());
        fqdn.ends_with(pattern)
    });

    if !allowed {
        anyhow::bail!("client {client} is not allowed to manage records for {fqdn}");
    }

    Ok(())
}

impl<T: Named> Named for Arc<T> {
    fn name(&self) -> &str {
        T::name(self)
    }
}

/// Blanket impl so `Arc<T: Provider>` can be used as `Box<dyn Provider>`.
/// This is needed because `AcmeProvider` is shared between background tasks
/// and the provider list.
impl<T: Provider> Provider for Arc<T> {
    fn records(&self) -> Pin<Box<dyn Future<Output = Result<ProviderReport>> + Send + '_>> {
        T::records(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serialize_omits_default_view_and_includes_others() {
        let mut r = DesiredRecord {
            name: "app.example.com".to_string(),
            value: RecordValue::parse("A", "203.0.113.1").unwrap(),
            ttl: 300,
            view: crate::zone_util::DEFAULT_VIEW.to_string(),
        };
        let json = serde_json::to_value(&r).unwrap();
        assert!(
            json.get("view").is_none(),
            "default view must not change the API shape"
        );
        assert!(r.to_string().ends_with("(ttl=300)"), "got: {r}");

        r.view = "internal".to_string();
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["view"], "internal");
        assert!(r.to_string().ends_with("view=internal"), "got: {r}");
    }
}

#[cfg(test)]
mod report_tests {
    use super::*;

    #[test]
    fn ok_report_is_complete() {
        let report = ProviderReport::ok(vec![]);
        assert!(report.is_complete());
    }

    #[test]
    fn report_with_issue_is_incomplete() {
        let report = ProviderReport {
            records: vec![],
            issues: vec![ProviderIssue::permanent("bad record")],
        };
        assert!(!report.is_complete());
        assert_eq!(report.issues[0].kind, IssueKind::Permanent);
        assert_eq!(report.issues[0].message, "bad record");
    }

    #[test]
    fn transient_constructor_sets_kind() {
        let issue = ProviderIssue::transient("network blip");
        assert_eq!(issue.kind, IssueKind::Transient);
    }
}
