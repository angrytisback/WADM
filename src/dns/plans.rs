//! Server-side plan objects: what a wizard proposes, and what applying it did.

use super::planner::PlanItem;
use super::DnsRecord;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanKind {
    Panel,
    Mail,
    App,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    Pending,
    Applying,
    Applied,
    /// Some items were skipped (no consent for a conflict) or failed.
    Incomplete,
    Reverted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemState {
    Pending,
    Created {
        record_id: String,
    },
    /// An existing record was replaced; `removed` are duplicates that were deleted.
    Updated {
        record_id: String,
        previous: DnsRecord,
        removed: Vec<DnsRecord>,
    },
    /// A conflict the user did not agree to replace.
    Skipped,
    Failed {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredItem {
    #[serde(flatten)]
    pub item: PlanItem,
    pub state: ItemState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPlan {
    pub id: String,
    pub owner: String,
    pub zone_id: String,
    pub zone_name: String,
    pub kind: PlanKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    pub items: Vec<StoredItem>,
    pub status: PlanStatus,
    /// Unix seconds; a never-started plan cannot be applied after this.
    pub expires_at: i64,
}
