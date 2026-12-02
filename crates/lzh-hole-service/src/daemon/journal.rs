//! Daemon run log: one line per state transition, never per packet.
//!
//! The doctor snapshot answers "what is the state now"; this answers "when did
//! it change". Each housekeeping tick compares the published snapshot with what
//! was last logged and writes a line only for what actually changed: node
//! components, and per peer the session, the bilateral health pair, the
//! selected path, the verified candidates, ntfy and hole punching. Event-only
//! facts (sockets opening and closing, STUN mappings, signed records, ntfy
//! operations, lifecycle) are logged where they happen in the other modules.
//!
//! Volume stays bounded three ways: transitions only, recurring errors folded
//! by [`LogMemory::repeated`], and the rate limit inside [`crate::log`].

use std::collections::BTreeMap;

use lzh_hole_control::{ComponentStatus, OverlayHealth, PeerStatus};

use super::*;
use crate::log;

/// An unchanged recurring message is logged again at most this often.
const REPEAT_INTERVAL_MS: u64 = 10 * 60 * 1000;
/// Drop counter deltas are summarised this often, and only when non-zero.
const DROP_REPORT_INTERVAL_MS: u64 = 10 * 60 * 1000;
/// Bound on distinct recurring-message keys remembered at once.
const MAX_REPEAT_KEYS: usize = 64;

#[derive(Debug)]
struct Repeat {
    text: String,
    logged_ms: u64,
    folded: u64,
}

#[derive(Debug, Default)]
struct PeerMemory {
    session: Option<ComponentState>,
    health: Option<(Option<bool>, Option<bool>)>,
    path: Option<Option<String>>,
    candidates: Option<String>,
    ntfy: Option<ComponentState>,
    punch: Option<String>,
    punch_failure: Option<String>,
}

/// What the run log has already said, so it only speaks on change.
#[derive(Debug, Default)]
pub(super) struct LogMemory {
    components: BTreeMap<&'static str, ComponentState>,
    peers: BTreeMap<String, PeerMemory>,
    /// Last public mapping logged per transport.
    stun: BTreeMap<u64, Endpoint>,
    repeats: BTreeMap<String, Repeat>,
    node_drops: BTreeMap<String, u64>,
    peer_drops: BTreeMap<String, BTreeMap<String, u64>>,
    next_drop_report_ms: Option<u64>,
    /// Raw local NAT mapping verdict, its flips since the last summary and
    /// when the next summary is due.
    nat_verdict: Option<&'static str>,
    nat_flips: u64,
    next_nat_report_ms: u64,
}

impl LogMemory {
    /// Fold a recurring message: `Some(folded)` when it should be logged now,
    /// with how many identical occurrences were swallowed since it was last
    /// logged; `None` when it is an unchanged repeat inside the interval.
    pub(super) fn repeated(&mut self, key: &str, text: &str, now_ms: u64) -> Option<u64> {
        if let Some(entry) = self.repeats.get_mut(key) {
            if entry.text == text && now_ms.saturating_sub(entry.logged_ms) < REPEAT_INTERVAL_MS {
                entry.folded = entry.folded.saturating_add(1);
                return None;
            }
            let folded = std::mem::take(&mut entry.folded);
            entry.text = text.to_owned();
            entry.logged_ms = now_ms;
            return Some(folded);
        }
        if self.repeats.len() >= MAX_REPEAT_KEYS {
            self.repeats.clear();
        }
        self.repeats.insert(
            key.to_owned(),
            Repeat {
                text: text.to_owned(),
                logged_ms: now_ms,
                folded: 0,
            },
        );
        Some(0)
    }

    /// Forget a recurring message once its condition cleared, so the next
    /// occurrence is logged immediately. Returns whether it was active.
    pub(super) fn clear(&mut self, key: &str) -> bool {
        self.repeats.remove(key).is_some()
    }

    /// Whether `endpoint` is a new public mapping for `transport`.
    pub(super) fn stun_changed(&mut self, transport: u64, endpoint: Endpoint) -> bool {
        self.stun.insert(transport, endpoint) != Some(endpoint)
    }

    pub(super) fn forget_transport(&mut self, transport: u64) {
        self.stun.remove(&transport);
    }

    /// Track the raw local mapping verdict. Returns a line to log: the first
    /// verdict at once, then at most one flip summary per
    /// [`REPEAT_INTERVAL_MS`], and nothing while it is stable.
    pub(super) fn nat_verdict(&mut self, verdict: &'static str, now_ms: u64) -> Option<String> {
        let Some(previous) = self.nat_verdict.replace(verdict) else {
            self.next_nat_report_ms = now_ms.saturating_add(REPEAT_INTERVAL_MS);
            return Some(format!("local NAT mapping verdict {verdict}"));
        };
        if previous != verdict {
            self.nat_flips = self.nat_flips.saturating_add(1);
        }
        if self.nat_flips == 0 || now_ms < self.next_nat_report_ms {
            return None;
        }
        let flips = std::mem::take(&mut self.nat_flips);
        self.next_nat_report_ms = now_ms.saturating_add(REPEAT_INTERVAL_MS);
        Some(format!(
            "local NAT mapping verdict changed {flips} time(s) in the last {} min, now {verdict}; \
             only a known verdict that holds is re-advertised",
            REPEAT_INTERVAL_MS / 60_000
        ))
    }
}

/// Suffix noting how many identical lines were folded into this one.
pub(super) fn folded_suffix(folded: u64) -> String {
    if folded == 0 {
        String::new()
    } else {
        format!(" (repeated {folded} more times since last logged)")
    }
}

fn state_name(state: ComponentState) -> String {
    format!("{state:?}").to_lowercase()
}

fn health_name(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    }
}

fn emit_component(state: ComponentState, message: std::fmt::Arguments<'_>) {
    let level = match state {
        ComponentState::Failed => log::Level::Error,
        ComponentState::Degraded => log::Level::Warn,
        _ => log::Level::Info,
    };
    log::emit(level, message);
}

fn detail(status: &ComponentStatus) -> &str {
    status.detail.as_deref().unwrap_or("-")
}

/// `10.203.0.2(gzs398af)`: the overlay address with the peer key's short id.
pub(super) fn peer_label(vip: &str, key: &str) -> String {
    format!("{vip}({})", key.get(..8).unwrap_or(key))
}

fn path_text(peer: &PeerStatus) -> Option<String> {
    peer.current_path.as_ref().map(|path| {
        format!(
            "{} {} -> {} ({:?}, transport {})",
            path.interface, path.local_endpoint, path.remote_endpoint, path.kind, path.transport_id
        )
        .to_lowercase()
    })
}

fn candidates_text(peer: &PeerStatus) -> String {
    if peer.candidates.is_empty() {
        return "none".to_owned();
    }
    let mut remotes = peer
        .candidates
        .iter()
        .map(|candidate| format!("{}@t{}", candidate.remote_endpoint, candidate.transport_id))
        .collect::<Vec<_>>();
    remotes.sort();
    format!("{}: {}", remotes.len(), remotes.join(", "))
}

fn health_pair(overlay: &OverlayHealth) -> (Option<bool>, Option<bool>) {
    (overlay.direct_reachable, overlay.currently_healthy)
}

/// Non-zero counter growth since `previous`, as `reason+N` items.
fn drop_deltas(current: &BTreeMap<String, u64>, previous: &BTreeMap<String, u64>) -> Vec<String> {
    current
        .iter()
        .filter_map(|(reason, count)| {
            let delta = count.saturating_sub(previous.get(reason).copied().unwrap_or(0));
            (delta > 0).then(|| format!("{reason}+{delta}"))
        })
        .collect()
}

impl Daemon {
    /// Log every transition between the last logged state and the current
    /// snapshot. Called once per housekeeping tick, never per packet.
    pub(super) fn log_transitions(&mut self, now_ms: u64) {
        let Self {
            snapshot, journal, ..
        } = self;
        for (name, status) in [
            ("tun", &snapshot.tun),
            ("routes", &snapshot.routes),
            ("ntfy", &snapshot.ntfy),
            ("lan", &snapshot.lan),
            ("stun", &snapshot.stun),
        ] {
            let previous = journal.components.insert(name, status.state);
            if previous != Some(status.state) {
                emit_component(
                    status.state,
                    format_args!(
                        "{name}: {} -> {} ({})",
                        previous.map_or_else(|| "none".to_owned(), state_name),
                        state_name(status.state),
                        detail(status)
                    ),
                );
            }
        }

        for peer in &snapshot.peers {
            let label = peer_label(&peer.peer_vip, &peer.peer_key);
            let memory = journal
                .peers
                .entry(peer.relationship_id.clone())
                .or_default();

            if memory.session != Some(peer.session.state) {
                emit_component(
                    peer.session.state,
                    format_args!(
                        "peer {label}: session {} -> {} ({})",
                        memory.session.map_or_else(|| "none".to_owned(), state_name),
                        state_name(peer.session.state),
                        detail(&peer.session)
                    ),
                );
                memory.session = Some(peer.session.state);
            }

            let health = health_pair(&peer.overlay);
            if memory.health != Some(health) {
                let level = if health == (Some(true), Some(true)) {
                    log::Level::Info
                } else {
                    log::Level::Warn
                };
                log::emit(
                    level,
                    format_args!(
                        "peer {label}: direct_reachable={} currently_healthy={}",
                        health_name(health.0),
                        health_name(health.1)
                    ),
                );
                memory.health = Some(health);
            }

            let path = path_text(peer);
            if memory.path.as_ref() != Some(&path) {
                match &path {
                    Some(path) => log::info!("peer {label}: path {path}"),
                    None => log::warning!("peer {label}: no selected path"),
                }
                memory.path = Some(path);
            }

            let candidates = candidates_text(peer);
            if memory.candidates.as_deref() != Some(candidates.as_str()) {
                log::info!("peer {label}: verified candidates {candidates}");
                memory.candidates = Some(candidates);
            }

            if memory.ntfy != Some(peer.ntfy.state) {
                emit_component(
                    peer.ntfy.state,
                    format_args!(
                        "peer {label}: ntfy {} -> {} ({})",
                        memory.ntfy.map_or_else(|| "none".to_owned(), state_name),
                        state_name(peer.ntfy.state),
                        detail(&peer.ntfy)
                    ),
                );
                memory.ntfy = Some(peer.ntfy.state);
            }

            if memory.punch.as_deref() != Some(peer.punch.state.as_str()) {
                log::info!(
                    "peer {label}: punch {} -> {} (local {}, peer {})",
                    memory.punch.as_deref().unwrap_or("none"),
                    peer.punch.state,
                    peer.punch.local_mapping,
                    peer.punch.peer_mapping
                );
                memory.punch = Some(peer.punch.state.clone());
            }
            if peer.punch.last_failure.is_some() && memory.punch_failure != peer.punch.last_failure
            {
                log::warning!(
                    "peer {label}: punch failed: {}",
                    peer.punch.last_failure.as_deref().unwrap_or("-")
                );
            }
            memory.punch_failure = peer.punch.last_failure.clone();
        }

        Self::log_drop_deltas(snapshot, journal, now_ms);
    }

    /// Summarise counter growth every [`DROP_REPORT_INTERVAL_MS`]. The first
    /// call only records a baseline.
    fn log_drop_deltas(snapshot: &ServiceSnapshot, journal: &mut LogMemory, now_ms: u64) {
        let Some(due) = journal.next_drop_report_ms else {
            journal.node_drops = snapshot.drops.reasons.clone();
            journal.peer_drops = snapshot
                .peers
                .iter()
                .map(|peer| (peer.relationship_id.clone(), peer.drops.reasons.clone()))
                .collect();
            journal.next_drop_report_ms = Some(now_ms.saturating_add(DROP_REPORT_INTERVAL_MS));
            return;
        };
        if now_ms < due {
            return;
        }
        journal.next_drop_report_ms = Some(now_ms.saturating_add(DROP_REPORT_INTERVAL_MS));
        let mut parts = Vec::new();
        let node = drop_deltas(&snapshot.drops.reasons, &journal.node_drops);
        if !node.is_empty() {
            parts.push(format!("node[{}]", node.join(" ")));
        }
        for peer in &snapshot.peers {
            let previous = journal
                .peer_drops
                .get(&peer.relationship_id)
                .cloned()
                .unwrap_or_default();
            let deltas = drop_deltas(&peer.drops.reasons, &previous);
            if !deltas.is_empty() {
                parts.push(format!(
                    "{}[{}]",
                    peer_label(&peer.peer_vip, &peer.peer_key),
                    deltas.join(" ")
                ));
            }
            journal
                .peer_drops
                .insert(peer.relationship_id.clone(), peer.drops.reasons.clone());
        }
        journal.node_drops = snapshot.drops.reasons.clone();
        if !parts.is_empty() {
            log::info!(
                "drops in the last {} min: {}",
                DROP_REPORT_INTERVAL_MS / 60_000,
                parts.join(" ")
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recurring_messages_are_folded_and_resurface() {
        let mut memory = LogMemory::default();
        assert_eq!(memory.repeated("k", "boom", 0), Some(0));
        assert_eq!(memory.repeated("k", "boom", 1_000), None);
        assert_eq!(memory.repeated("k", "boom", 2_000), None);
        // A different text is logged at once, carrying the folded count.
        assert_eq!(memory.repeated("k", "bang", 3_000), Some(2));
        // The same text resurfaces after the interval.
        assert_eq!(memory.repeated("k", "bang", 4_000), None);
        assert_eq!(
            memory.repeated("k", "bang", 3_000 + REPEAT_INTERVAL_MS),
            Some(1)
        );
        // Clearing makes the next occurrence immediate.
        assert!(memory.clear("k"));
        assert!(!memory.clear("k"));
        assert_eq!(
            memory.repeated("k", "bang", 3_001 + REPEAT_INTERVAL_MS),
            Some(0)
        );
    }

    #[test]
    fn recurring_message_keys_are_bounded() {
        let mut memory = LogMemory::default();
        for index in 0..(MAX_REPEAT_KEYS * 3) {
            memory.repeated(&format!("k{index}"), "x", 0);
            assert!(memory.repeats.len() <= MAX_REPEAT_KEYS);
        }
    }

    #[test]
    fn stun_mappings_are_logged_once_per_change() {
        let mut memory = LogMemory::default();
        let first = Endpoint::new(Ipv4Addr::new(203, 0, 113, 1), 40_000);
        let second = Endpoint::new(Ipv4Addr::new(203, 0, 113, 1), 40_001);
        assert!(memory.stun_changed(3, first));
        assert!(!memory.stun_changed(3, first));
        assert!(memory.stun_changed(3, second));
        assert!(memory.stun_changed(4, second));
        memory.forget_transport(3);
        assert!(memory.stun_changed(3, second));
    }

    #[test]
    fn drop_deltas_report_only_growth() {
        let previous = BTreeMap::from([("a".to_owned(), 3), ("b".to_owned(), 5)]);
        let current = BTreeMap::from([
            ("a".to_owned(), 3),
            ("b".to_owned(), 9),
            ("c".to_owned(), 1),
        ]);
        assert_eq!(drop_deltas(&current, &previous), vec!["b+4", "c+1"]);
        assert!(drop_deltas(&previous, &previous).is_empty());
    }

    #[test]
    fn peer_labels_use_the_short_id() {
        assert_eq!(
            peer_label("10.203.0.2", "gzs398afkhck3ayy3gpicopr7yn9tsg1"),
            "10.203.0.2(gzs398af)"
        );
        assert_eq!(peer_label("10.203.0.2", "abc"), "10.203.0.2(abc)");
    }
}
