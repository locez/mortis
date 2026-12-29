//! `FetchReport`: the result contract of `mortis fetch`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{PlanError, SCHEMA_VERSION};

/// Which manifest section an item came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// A source distfile.
    Distfile,
    /// A binary package.
    Binpkg,
}

/// Final state of one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Already present and verified; nothing downloaded.
    Present,
    /// Downloaded and verified.
    Fetched,
    /// Would be downloaded (dry run).
    Planned,
    /// `RESTRICT=fetch` and not present; user action required.
    Restricted,
    /// Every candidate failed size, digest or signature verification.
    Invalid,
    /// Every candidate failed (network / I/O).
    Failed,
}

/// Per-item result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemReport {
    /// Item section.
    pub kind: ItemKind,
    /// Distfile name or binpkg CPV.
    pub name: String,
    /// Final local path.
    pub path: PathBuf,
    /// Final state.
    pub outcome: Outcome,
    /// Bytes transferred in this run.
    #[serde(default)]
    pub bytes: u64,
    /// URI that succeeded (or was planned).
    #[serde(default)]
    pub uri: Option<String>,
    /// Human-readable detail (error chain, restriction notice).
    #[serde(default)]
    pub message: Option<String>,
}

/// Result of one fetch run, items in canonical (kind, name) order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchReport {
    /// Equals [`crate::SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Per-item results.
    #[serde(default)]
    pub items: Vec<ItemReport>,
}

impl FetchReport {
    /// Parses and schema-checks a JSON fetch report.
    pub fn from_json(text: &str) -> Result<Self, PlanError> {
        let report: Self = serde_json::from_str(text).map_err(PlanError::Json)?;
        if report.schema_version != SCHEMA_VERSION {
            return Err(PlanError::Schema {
                found: report.schema_version,
            });
        }
        Ok(report)
    }

    /// True when no item failed, is invalid, or is fetch-restricted and missing.
    pub fn is_success(&self) -> bool {
        self.items.iter().all(|i| {
            !matches!(
                i.outcome,
                Outcome::Failed | Outcome::Invalid | Outcome::Restricted
            )
        })
    }
}
