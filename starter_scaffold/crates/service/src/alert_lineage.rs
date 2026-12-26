//! Session-only snapshots for the desktop's 50 most recent alert rows.
//! Always use the event's captured chain. A live PID may already be reused.
use crate::process_tree::{SharedProcessTreeGraph, MAX_LINEAGE_DEPTH};
use chrono::{DateTime, Utc};
use common::{AlertRecord, TelemetryEvent};
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use uuid::Uuid;

const ROWS: usize = 50;
const MAX_NAME_BYTES: usize = 256;

#[derive(Default)]
pub struct AlertLineages {
    rows: BTreeMap<i64, Snapshot>,
    graph: Weak<SharedProcessTreeGraph>,
}

struct Snapshot {
    event_id: Uuid,
    names: Vec<String>,
    lifetime: Option<(u32, DateTime<Utc>)>,
}

pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name.trim() == name
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\\', ':', '"', '<', '>', '|', '?', '*'])
        && !name.chars().any(|c| c.is_control() || matches!(c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'))
}

impl AlertLineages {
    pub(crate) fn bind(&mut self, graph: &Arc<SharedProcessTreeGraph>) {
        self.rows.clear();
        self.graph = Arc::downgrade(graph);
    }

    pub(crate) fn current_tree(&self, id: i64, event_id: &str) -> Option<common::ipc::AlertTree> {
        let row = self.rows.get(&id)?;
        if row.event_id != Uuid::parse_str(event_id).ok()? {
            return None;
        }
        let (pid, start) = row.lifetime?;
        self.graph
            .upgrade()?
            .alert_tree(pid, start, row.names.last()?)
    }

    pub(crate) fn record(&mut self, event: &TelemetryEvent, ids: &[i64]) {
        let chain = &event.process.lineage;
        // Omit the entire chain if incomplete or malformed. Removing a middle
        // node would make two unrelated generations appear directly linked.
        if ids.is_empty()
            || !(2..=MAX_LINEAGE_DEPTH).contains(&chain.len())
            || chain.last() != Some(&event.process.image_name)
            || !chain.iter().all(|name| valid_name(name))
        {
            return;
        }

        let lifetime = self
            .graph
            .upgrade()
            .and_then(|graph| graph.pin_alert(event));
        for &id in ids {
            self.rows.insert(
                id,
                Snapshot {
                    event_id: event.event_id,
                    names: chain.clone(),
                    lifetime,
                },
            );
            if self.rows.len() > ROWS {
                self.rows.pop_first();
            }
        }
    }

    pub(crate) fn attach(&self, alerts: &mut [AlertRecord]) {
        for alert in alerts.iter_mut().take(ROWS) {
            if let Some(row) = self.rows.get(&alert.id) {
                if Uuid::parse_str(&alert.event_id).ok() == Some(row.event_id)
                    && row.names.last() == alert.image_name.as_ref()
                {
                    alert.lineage.clone_from(&row.names);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_paths_control_characters_and_oversize_names() {
        for name in [
            "",
            ".",
            "..",
            r"C:\Users\private.exe",
            "/private/tool",
            "tool.exe:stream",
            "demo\n.exe",
            "tool\u{202e}exe",
            "<button>",
            &"é".repeat(129),
        ] {
            assert!(!valid_name(name));
        }
        assert!(valid_name("Example App.exe"));
        assert!(valid_name(&"é".repeat(128)));
    }

    #[test]
    fn snapshots_are_bounded_and_reject_invalid_chains() {
        let mut cache = AlertLineages::default();
        let mut event: TelemetryEvent = serde_json::from_value(serde_json::json!({
            "event_id": Uuid::new_v4(),
            "timestamp_utc": "2026-12-19T00:00:00Z",
            "event_type": "process_start",
            "process": {"pid": 123, "ppid": 42, "image_name": "demo.exe",
                "image_path": "demo.exe", "is_signed": true, "lineage": []}
        }))
        .unwrap();
        for names in [
            vec!["demo.exe"],
            vec!["root.exe", "wrong.exe"],
            vec!["root.exe", r"C:\private\app.exe", "demo.exe"],
            vec!["demo.exe"; MAX_LINEAGE_DEPTH + 1],
        ] {
            event.process.lineage = names.into_iter().map(String::from).collect();
            cache.record(&event, &[1]);
            assert!(cache.rows.is_empty());
        }
        event.process.lineage = vec!["demo.exe".into(); MAX_LINEAGE_DEPTH];
        for id in 1..=51 {
            cache.record(&event, &[id]);
        }
        assert_eq!(cache.rows.len(), ROWS);
        assert!(!cache.rows.contains_key(&1));
        assert!(cache.rows.contains_key(&51));
    }
}
