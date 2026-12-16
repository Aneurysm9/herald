pub(crate) mod cloudflare;
pub(crate) mod rfc2136;
pub(crate) mod technitium;
pub(crate) mod technitium_util;

use crate::provider::{EnrichedRecord, Named};
use anyhow::Result;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// Represents a DNS record as it exists at the backend.
#[derive(Debug, Clone)]
pub(crate) struct ExistingRecord {
    /// Backend-specific record ID (e.g., Cloudflare record ID)
    pub id: String,
    /// The DNS record data
    pub record: EnrichedRecord,
    /// Whether this record is managed by Herald (has the "managed-by: herald" comment tag)
    pub managed: bool,
}

/// A change to apply to the backend.
#[derive(Debug, Clone)]
pub(crate) enum Change {
    Create(EnrichedRecord),
    Update {
        id: String,
        old: EnrichedRecord,
        new: EnrichedRecord,
    },
    Delete(ExistingRecord),
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Change::Create(r) => write!(f, "CREATE {r}"),
            Change::Update { old, new, .. } => write!(f, "UPDATE {old} -> {new}"),
            Change::Delete(r) => write!(f, "DELETE {}", r.record),
        }
    }
}

/// Trait that all DNS backends must implement.
pub(crate) trait Backend: Named + Send + Sync {
    /// Returns the list of DNS zones this backend manages.
    ///
    /// Used by the reconciler to determine which backend should handle
    /// a given FQDN via longest suffix matching.
    fn zones(&self) -> Vec<String>;

    /// The view this backend belongs to. Records are routed only to backends
    /// in their own view, which is what lets one zone exist in two backends
    /// (split-horizon). Defaults to [`crate::zone_util::DEFAULT_VIEW`].
    fn view(&self) -> &str {
        crate::zone_util::DEFAULT_VIEW
    }

    /// Fetch all existing records managed by this backend.
    fn get_records(&self)
    -> Pin<Box<dyn Future<Output = Result<Vec<ExistingRecord>>> + Send + '_>>;

    /// Fetch records for a specific name from the backend.
    ///
    /// Used by the DNS UPDATE receiver to evaluate RFC 2136 prerequisites
    /// against actual backend state. Returns all record types for the given
    /// name within the specified zone.
    ///
    /// The default implementation filters `get_records()` by name. Backends
    /// should override this when a more efficient targeted query is available
    /// (e.g., Cloudflare API `?name=` filter, or direct DNS lookup for
    /// RFC 2136).
    fn get_records_by_name<'a>(
        &'a self,
        name: &'a str,
        _zone: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ExistingRecord>>> + Send + 'a>> {
        Box::pin(async move {
            let all = self.get_records().await?;
            Ok(all.into_iter().filter(|r| r.record.name == name).collect())
        })
    }

    /// Apply a single change.
    fn apply_change<'a>(
        &'a self,
        change: &'a Change,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
}
