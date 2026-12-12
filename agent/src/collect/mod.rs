//! Read-only asset inventory: the "what is on this host" record, as opposed to
//! the checks' "does this control pass".
//!
//! The block is additive and versioned: an older dashboard ignores it, and a
//! newer one can tell "domain not collected here" from "the answer is empty"
//! because every domain reports a capability and every truncation is flagged.
//! Nothing in here writes to the host, spawns a network client, or reads a
//! secret worth redacting beyond what the scan already reads.
//!
//! Design: `docs/asset-management.md`.

pub mod linux;
pub mod linux_more;
pub mod windows;
pub mod windows_more;

use serde_json::{json, Map, Value};

use crate::env::Env;

pub const ASSETS_VERSION: u32 = 1;
/// Longest string kept per field; anything longer is clipped (paths, cmdlines).
pub const MAX_FIELD: usize = 512;

/// How much of the inventory to emit.
///
/// * `Off` - no block at all (the pre-asset report shape).
/// * `Summary` - counts and a bounded sample per domain.
/// * `Full` - the complete bounded arrays.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Detail {
    Off,
    Summary,
    Full,
}

impl Detail {
    pub fn parse(value: &str) -> Option<Detail> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Some(Detail::Off),
            "summary" | "short" => Some(Detail::Summary),
            "full" | "all" => Some(Detail::Full),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Detail::Off => "off",
            Detail::Summary => "summary",
            Detail::Full => "full",
        }
    }

    /// Item cap for list-shaped domains.
    pub fn items(self, full: usize, summary: usize) -> usize {
        match self {
            Detail::Off => 0,
            Detail::Summary => summary,
            Detail::Full => full,
        }
    }
}

/// Capability vocabulary. A domain is never silently empty.
pub const CAP_OK: &str = "ok";
pub const CAP_PARTIAL: &str = "partial";
pub const CAP_UNAVAILABLE: &str = "unavailable";
pub const CAP_DENIED: &str = "denied";
pub const CAP_NA: &str = "not_applicable";

/// Accumulates domain payloads plus the bookkeeping that makes gaps explicit.
pub struct Doc {
    capabilities: Map<String, Value>,
    counts: Map<String, Value>,
    truncated: Map<String, Value>,
    domains: Map<String, Value>,
    errors: Vec<String>,
}

impl Default for Doc {
    fn default() -> Self {
        Doc {
            capabilities: Map::new(),
            counts: Map::new(),
            truncated: Map::new(),
            domains: Map::new(),
            errors: Vec::new(),
        }
    }
}

impl Doc {
    pub fn cap(&mut self, domain: &str, state: &str) {
        self.capabilities.insert(domain.to_string(), json!(state));
    }

    /// Record a capability only if the domain has nothing better yet, so an
    /// `ok` from a primary source is not overwritten by a fallback's failure.
    pub fn cap_if_unset(&mut self, domain: &str, state: &str) {
        self.capabilities
            .entry(domain.to_string())
            .or_insert_with(|| json!(state));
    }

    pub fn count(&mut self, key: &str, value: usize) {
        self.counts.insert(key.to_string(), json!(value));
    }

    pub fn count_value(&mut self, key: &str, value: Value) {
        self.counts.insert(key.to_string(), value);
    }

    pub fn truncated(&mut self, key: &str) {
        self.truncated.insert(key.to_string(), json!(true));
    }

    pub fn put(&mut self, domain: &str, value: Value) {
        self.domains.insert(domain.to_string(), value);
    }

    pub fn error(&mut self, domain: &str, message: &str) {
        let clipped = clip(message);
        self.errors.push(format!("{domain}: {clipped}"));
    }

    pub fn finish(self, detail: Detail) -> Value {
        let mut out = Map::new();
        out.insert("version".into(), json!(ASSETS_VERSION));
        out.insert("detail".into(), json!(detail.as_str()));
        out.insert("capabilities".into(), Value::Object(self.capabilities));
        out.insert("counts".into(), Value::Object(self.counts));
        out.insert("truncated".into(), Value::Object(self.truncated));
        for (key, value) in self.domains {
            out.insert(key, value);
        }
        if !self.errors.is_empty() {
            out.insert("errors".into(), json!(self.errors));
        }
        Value::Object(out)
    }
}

/// Clip a value for the report: control characters stripped, length bounded.
pub fn clip(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= MAX_FIELD {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(MAX_FIELD - 3).collect();
        out.push_str("...");
        out
    }
}

/// Trim a list to `max` items. Returns true when something was dropped.
pub fn truncate(items: &mut Vec<Value>, max: usize) -> bool {
    if items.len() <= max {
        return false;
    }
    items.truncate(max);
    true
}

/// Parse `KEY=value` / `KEY="value"` files (`/etc/os-release`, `machine-info`).
pub fn parse_key_values(raw: &str) -> Map<String, Value> {
    let mut map = Map::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"').trim_matches('\'');
        map.insert(key.trim().to_ascii_lowercase(), json!(clip(value)));
    }
    map
}

/// Split whitespace-separated columns, bounded.
pub fn columns(line: &str) -> Vec<&str> {
    line.split_whitespace().take(32).collect()
}

/// Collect the inventory for this host, or `None` when disabled.
pub fn collect(env: &mut dyn Env, detail: Detail) -> Option<Value> {
    if detail == Detail::Off {
        return None;
    }
    let mut doc = Doc::default();
    #[cfg(windows)]
    {
        windows::collect(env, detail, &mut doc);
    }
    #[cfg(not(windows))]
    {
        linux::collect(env, detail, &mut doc);
    }
    Some(doc.finish(detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_parses_known_levels() {
        assert_eq!(Detail::parse("OFF"), Some(Detail::Off));
        assert_eq!(Detail::parse(" summary "), Some(Detail::Summary));
        assert_eq!(Detail::parse("full"), Some(Detail::Full));
        assert_eq!(Detail::parse("everything"), None);
        assert_eq!(Detail::Full.items(10, 3), 10);
        assert_eq!(Detail::Summary.items(10, 3), 3);
    }

    #[test]
    fn clip_bounds_and_strips_control_characters() {
        assert_eq!(clip("  sshd  "), "sshd");
        assert_eq!(clip("a\u{0}b"), "ab");
        let long = "x".repeat(MAX_FIELD + 40);
        let clipped = clip(&long);
        assert_eq!(clipped.chars().count(), MAX_FIELD);
        assert!(clipped.ends_with("..."));
    }

    #[test]
    fn truncate_reports_dropped_items() {
        let mut items: Vec<Value> = (0..5).map(|i| json!(i)).collect();
        assert!(truncate(&mut items, 2));
        assert_eq!(items.len(), 2);
        let mut fits: Vec<Value> = vec![json!(1)];
        assert!(!truncate(&mut fits, 2));
    }

    #[test]
    fn key_values_parse_os_release() {
        let map =
            parse_key_values("ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n# c\n");
        assert_eq!(map.get("id").unwrap(), "debian");
        assert_eq!(
            map.get("pretty_name").unwrap(),
            "Debian GNU/Linux 12 (bookworm)"
        );
    }

    #[test]
    fn finish_carries_the_bookkeeping_keys() {
        let mut doc = Doc::default();
        doc.cap("hardware", CAP_OK);
        doc.cap("gpo", CAP_DENIED);
        doc.count("software", 3);
        doc.truncated("connections");
        doc.error("gpo", "gpresult missing");
        let value = doc.finish(Detail::Full);
        assert_eq!(value["version"], 1);
        assert_eq!(value["detail"], "full");
        assert_eq!(value["capabilities"]["hardware"], "ok");
        assert_eq!(value["capabilities"]["gpo"], "denied");
        assert_eq!(value["counts"]["software"], 3);
        assert_eq!(value["truncated"]["connections"], true);
        assert_eq!(value["errors"][0], "gpo: gpresult missing");
    }
}
