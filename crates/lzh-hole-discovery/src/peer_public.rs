//! Per-relationship public coordination state, independent of sockets and store.
//!
//! Node-level STUN transactions, own public mappings and NAT mapping behaviour
//! live in [`crate::public`] and are shared by the whole node. Everything in
//! this file is scoped to exactly one relationship: the candidate hints derived
//! from that peer's verified contact records, its anti-rollback high-water mark,
//! and its own request pacing and de-duplication.
//!
//! Two `PeerPublic` values never share state, so one peer's record can never
//! move another peer's high-water mark, one peer's expiry can never remove
//! another peer's candidates, and one peer's request can never consume another
//! peer's coordination budget.
//!
//! Timers use monotonic milliseconds; signed contact timestamps remain explicit
//! UNIX milliseconds. Existing ntfy pacing and `ExchangeTracker` still gate all
//! public HTTP/signaling effects.

use crate::public::PublicTransportId;
use crate::record::{FLAG_MAPPING_EDM, FLAG_MAPPING_UNKNOWN, FLAG_PUNCH_OFFER};
use crate::{
    VerifiedPayload,
    message::RequestId,
    observation::{
        CandidateHint, CandidateScope, DiscoveryOrigin, DiscoveryUpdate, HintSource, ObservationId,
    },
    record::MAX_CANDIDATES,
};
use lzh_hole_types::{Endpoint, PeerRecordState};
use std::collections::BTreeMap;
use std::fmt;

const REQUEST_RETRY_MS: u64 = 30_000;
/// Refresh interval after the first matched exchange that left the path down.
const REQUEST_REFRESH_MS: u64 = 45 * 60_000;
/// Longest refresh interval for a relationship that stays down across
/// exchanges. A real change on either side still refreshes sooner.
const MAX_REQUEST_REFRESH_MS: u64 = 4 * 60 * 60_000;
const MAX_REQUEST_RETRY_MS: u64 = 30 * 60_000;
/// Shortest spacing between request starts caused by a non-urgent refresh.
pub const REFRESH_MIN_INTERVAL_MS: u64 = 10 * 60_000;
/// How long a changed, known NAT mapping verdict must hold before it is
/// re-advertised. Shorter flips are measurement noise of STUN rotation.
pub const MAPPING_VERDICT_STABLE_MS: u64 = 3 * 60_000;
/// Shortest spacing between two replies on one relationship, unless this
/// relationship's own punch window is open.
pub const REPLY_MIN_INTERVAL_MS: u64 = 5 * 60_000;
const MAPPING_BITS: u8 = FLAG_MAPPING_EDM | FLAG_MAPPING_UNKNOWN;

/// Why a relationship wants to re-advertise its contact record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshReason {
    /// Public endpoints this relationship has not advertised yet appeared.
    NewEndpoints(Vec<Endpoint>),
    /// The node's mapping verdict was classified for the first time or
    /// changed and held for [`MAPPING_VERDICT_STABLE_MS`].
    MappingVerdict { from: u8, to: u8 },
    /// This relationship's punch window opened.
    PunchOffer,
}

fn verdict_name(bits: u8) -> &'static str {
    if bits & FLAG_MAPPING_EDM != 0 {
        "edm"
    } else if bits & FLAG_MAPPING_UNKNOWN != 0 {
        "unknown"
    } else {
        "eim"
    }
}

impl fmt::Display for RefreshReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RefreshReason::NewEndpoints(endpoints) => {
                let list = endpoints
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(f, "new public endpoint(s) {list}")
            }
            RefreshReason::MappingVerdict { from, to } => write!(
                f,
                "NAT mapping verdict {} -> {}",
                verdict_name(*from),
                verdict_name(*to)
            ),
            RefreshReason::PunchOffer => f.write_str("punch window opened"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingPublicRequest {
    pub id: RequestId,
    pub expires_at_ms: u64,
}

/// Cancel expired correlation before handling subsequent verified replies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicExpiry {
    pub updates: Vec<DiscoveryUpdate>,
    pub expired_request: Option<RequestId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicAcceptError<E> {
    Commit(E),
    Expired,
    Stale,
    Capacity,
}

/// One relationship's slice of public discovery.
#[derive(Debug)]
pub struct PeerPublic {
    candidates: BTreeMap<Endpoint, CandidateHint>,
    highest_record_seq: Option<u64>,
    record_deadline_ms: u64,
    next_id: u64,
    pending_request: Option<PendingPublicRequest>,
    request_published: bool,
    next_request_ms: u64,
    request_failures: u32,
    /// Every public endpoint this relationship has advertised and not yet
    /// replaced. A mapping that merely times out stays here, so its return
    /// is not news.
    advertised_endpoints: Vec<Endpoint>,
    /// Mapping verdict bits last advertised; `None` before the first look.
    advertised_mapping: Option<u8>,
    advertised_offer: bool,
    last_urgent_offer_ms: Option<u64>,
    // Independent of expiring hints: a lease renewal isn't a new path.
    peer_endpoints: Vec<Endpoint>,
    pending_reply: Option<RequestId>,
    last_offer_reply_ms: Option<u64>,
    /// A changed, known verdict and when it was first seen.
    mapping_candidate: Option<(u8, u64)>,
    last_request_started_ms: Option<u64>,
    /// A non-urgent change arrived while a request was in flight; refresh
    /// soon after it completes instead of cancelling it.
    refresh_wanted: bool,
    /// Matched exchanges since this relationship was last healthy.
    unhealthy_exchanges: u32,
    last_reply_ms: Option<u64>,
    refresh_reason: Option<RefreshReason>,
}

impl Default for PeerPublic {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerPublic {
    pub fn new() -> Self {
        Self {
            candidates: BTreeMap::new(),
            highest_record_seq: None,
            record_deadline_ms: 0,
            next_id: 1,
            pending_request: None,
            request_published: false,
            next_request_ms: 0,
            request_failures: 0,
            advertised_endpoints: Vec::new(),
            advertised_mapping: None,
            advertised_offer: false,
            last_urgent_offer_ms: None,
            peer_endpoints: Vec::new(),
            pending_reply: None,
            last_offer_reply_ms: None,
            mapping_candidate: None,
            last_request_started_ms: None,
            refresh_wanted: false,
            unhealthy_exchanges: 0,
            last_reply_ms: None,
            refresh_reason: None,
        }
    }

    /// Durably commit high-water state before releasing any candidate hints.
    /// Call immediately after verification on the same single writer.
    pub fn accept_verified<E>(
        &mut self,
        verified: &VerifiedPayload,
        now_unix_ms: u64,
        now_ms: u64,
        commit: impl FnOnce(&PeerRecordState) -> Result<(), E>,
    ) -> Result<Vec<DiscoveryUpdate>, PublicAcceptError<E>> {
        let record = &verified.validated.record;
        if record.expires_at_unix_ms <= now_unix_ms {
            return Err(PublicAcceptError::Expired);
        }
        if self
            .highest_record_seq
            .is_some_and(|seq| record.record_seq < seq)
        {
            return Err(PublicAcceptError::Stale);
        }
        let targets = &verified.validated.targets;
        let duplicate = self.highest_record_seq == Some(record.record_seq);
        let deadline = now_ms.saturating_add(record.expires_at_unix_ms - now_unix_ms);
        let deadline = if duplicate {
            deadline.min(self.record_deadline_ms)
        } else {
            deadline
        };
        if deadline <= now_ms {
            return Err(PublicAcceptError::Expired);
        }
        if targets.len() > MAX_CANDIDATES
            || self.next_id.checked_add(targets.len() as u64).is_none()
        {
            return Err(PublicAcceptError::Capacity);
        }
        if let Some(state) = verified.state_to_persist() {
            commit(state).map_err(PublicAcceptError::Commit)?;
        }
        let mut updates = Vec::new();
        self.candidates.retain(|endpoint, hint| {
            if targets.contains(endpoint) {
                true
            } else {
                updates.push(DiscoveryUpdate::Remove(hint.observation_id));
                false
            }
        });
        for endpoint in targets {
            let existing = self.candidates.get(endpoint);
            let id = existing.map(|h| h.observation_id).unwrap_or_else(|| {
                let id = ObservationId {
                    origin: DiscoveryOrigin::Public,
                    serial: self.next_id,
                };
                self.next_id += 1;
                id
            });
            let expires_at_ms = existing
                .filter(|_| duplicate)
                .map(|hint| deadline.min(hint.expires_at_ms))
                .unwrap_or(deadline);
            let hint = CandidateHint {
                remote: *endpoint,
                scope: CandidateScope::Public,
                observation_id: id,
                expires_at_ms,
                source: HintSource::VerifiedContactRecord,
            };
            self.candidates.insert(*endpoint, hint);
            updates.push(DiscoveryUpdate::Upsert(hint));
        }
        self.highest_record_seq = Some(record.record_seq);
        self.record_deadline_ms = deadline;
        Ok(updates)
    }

    /// Expire this relationship's candidates and request correlation only.
    pub fn expire(&mut self, now_ms: u64) -> PublicExpiry {
        let expired_request = self
            .pending_request
            .filter(|p| p.expires_at_ms <= now_ms)
            .map(|p| p.id);
        if expired_request.is_some() {
            self.fail_request(now_ms);
        }
        let mut updates = Vec::new();
        self.candidates.retain(|_, hint| {
            if hint.expires_at_ms <= now_ms {
                updates.push(DiscoveryUpdate::Remove(hint.observation_id));
                false
            } else {
                true
            }
        });
        PublicExpiry {
            updates,
            expired_request,
        }
    }

    /// Call after this node's public mappings or this relationship's
    /// coordination flags change, and on every housekeeping tick. Returns a
    /// correlation the caller must cancel; the reason is kept for
    /// [`PeerPublic::take_refresh_reason`].
    ///
    /// `mappings` is this node's current own public mapping set, which every
    /// relationship shares. What is per relationship is only the memory of
    /// what this relationship last advertised.
    ///
    /// Only changes a peer can act on count, and only once each:
    ///
    /// - an endpoint this relationship never advertised (a rebinding). A
    ///   mapping that times out and returns, or a transport ID that changes
    ///   behind the same endpoint, is not news;
    /// - the first classification of the NAT mapping verdict, or a change
    ///   between known verdicts that held for [`MAPPING_VERDICT_STABLE_MS`].
    ///   Falling back to unknown never counts: it only means a STUN server
    ///   stopped answering for a minute;
    /// - this relationship's punch window opening. Its closing does not count,
    ///   because an offer record already expires with the window.
    ///
    /// A window opening or a first classification makes a request due at
    /// once, as before. Anything else waits [`REFRESH_MIN_INTERVAL_MS`] after
    /// the previous request and never shortens a failure backoff; within that
    /// interval an in-flight request keeps its correlation, while once
    /// [`REFRESH_MIN_INTERVAL_MS`] has elapsed an unanswered request yields so
    /// a stale correlation cannot block a fresh endpoint for an hour.
    pub fn request_refresh_needed(
        &mut self,
        now_ms: u64,
        mappings: &[(PublicTransportId, Endpoint)],
        flags: u8,
    ) -> Option<RequestId> {
        let mut endpoints: Vec<Endpoint> = mappings.iter().map(|(_, endpoint)| *endpoint).collect();
        endpoints.sort();
        endpoints.dedup();
        let fresh: Vec<Endpoint> = endpoints
            .iter()
            .filter(|endpoint| !self.advertised_endpoints.contains(endpoint))
            .copied()
            .collect();
        let mut reason = None;
        let mut urgent = false;
        if !fresh.is_empty() {
            self.advertised_endpoints = endpoints;
            reason = Some(RefreshReason::NewEndpoints(fresh));
        }

        let mapping = flags & MAPPING_BITS;
        match self.advertised_mapping {
            None => {
                self.advertised_mapping = Some(mapping);
                self.mapping_candidate = None;
            }
            Some(current) if mapping == current || mapping == FLAG_MAPPING_UNKNOWN => {
                self.mapping_candidate = None;
            }
            Some(current) if current == FLAG_MAPPING_UNKNOWN => {
                // First classification. Known never returns to unknown, so
                // this happens at most once per relationship and process.
                self.advertised_mapping = Some(mapping);
                self.mapping_candidate = None;
                urgent = true;
                reason = Some(RefreshReason::MappingVerdict {
                    from: current,
                    to: mapping,
                });
            }
            Some(current) => match self.mapping_candidate {
                Some((bits, since)) if bits == mapping => {
                    if now_ms.saturating_sub(since) >= MAPPING_VERDICT_STABLE_MS {
                        self.advertised_mapping = Some(mapping);
                        self.mapping_candidate = None;
                        reason.get_or_insert(RefreshReason::MappingVerdict {
                            from: current,
                            to: mapping,
                        });
                    }
                }
                _ => self.mapping_candidate = Some((mapping, now_ms)),
            },
        }

        let offer = flags & FLAG_PUNCH_OFFER != 0;
        if offer
            && !self.advertised_offer
            && self
                .last_urgent_offer_ms
                .is_none_or(|last| now_ms.saturating_sub(last) >= REQUEST_REFRESH_MS)
        {
            self.last_urgent_offer_ms = Some(now_ms);
            urgent = true;
            reason = Some(RefreshReason::PunchOffer);
        }
        self.advertised_offer = offer;

        let paced_at = self.paced_refresh_at(now_ms);
        let Some(reason) = reason else {
            if self.refresh_wanted
                && self.request_failures == 0
                && self.pending_request.is_some()
                && now_ms >= paced_at
            {
                self.refresh_wanted = false;
                self.next_request_ms = self.next_request_ms.min(now_ms);
                return self.take_pending();
            }
            return None;
        };
        self.refresh_reason = Some(reason);
        if urgent {
            self.refresh_wanted = false;
            self.next_request_ms = self.next_request_ms.min(now_ms);
            return self.take_pending();
        }
        if self.request_failures > 0 {
            // The failure backoff stands; the retry builds a fresh record.
            return None;
        }
        if self.pending_request.is_some() {
            if now_ms >= paced_at {
                self.refresh_wanted = false;
                self.next_request_ms = self.next_request_ms.min(now_ms);
                return self.take_pending();
            }
            self.refresh_wanted = true;
            return None;
        }
        self.next_request_ms = self.next_request_ms.min(paced_at);
        None
    }

    fn take_pending(&mut self) -> Option<RequestId> {
        self.request_published = false;
        self.pending_request.take().map(|pending| pending.id)
    }

    fn paced_refresh_at(&self, now_ms: u64) -> u64 {
        self.last_request_started_ms
            .map_or(now_ms, |started| {
                started.saturating_add(REFRESH_MIN_INTERVAL_MS)
            })
            .max(now_ms)
    }

    /// The reason recorded by the latest refresh that counted, once.
    pub fn take_refresh_reason(&mut self) -> Option<RefreshReason> {
        self.refresh_reason.take()
    }

    /// Milliseconds until a request may start, or `None` while one is in flight.
    pub fn request_delay_ms(&self, now_ms: u64) -> Option<u64> {
        self.pending_request
            .is_none()
            .then(|| self.next_request_ms.saturating_sub(now_ms))
    }

    /// Mark the pending request as actually POSTed to ntfy, so a subsequent
    /// [`PeerPublic::note_healthy`] knows retiring its correlation will not
    /// cancel an un-sent command in the local ntfy queue.
    pub fn note_request_published(&mut self, id: RequestId) {
        if self.pending_request.is_some_and(|pending| pending.id == id) {
            self.request_published = true;
        }
    }

    /// This relationship is healthy now: reset unhealthy-exchange escalation
    /// and retire an already-POSTed pending request whose live reply never
    /// arrived (for example because a stream reconnect delivered the reply as
    /// `Cached`). Returns the retired correlation for `ExchangeTracker`.
    pub fn note_healthy(&mut self, now_ms: u64) -> Option<RequestId> {
        self.unhealthy_exchanges = 0;
        self.request_failures = 0;
        if self.request_published
            && let Some(id) = self.take_pending()
        {
            if std::mem::take(&mut self.refresh_wanted) {
                self.next_request_ms = self.paced_refresh_at(now_ms);
            } else {
                self.next_request_ms = now_ms.saturating_add(REQUEST_REFRESH_MS);
            }
            return Some(id);
        }
        None
    }

    /// One pending reply per relationship. A usable offer can bypass the
    /// ordinary interval at most once per refresh period.
    pub fn reply_allowed(&self, now_ms: u64, usable_offer: bool) -> bool {
        self.pending_reply.is_none()
            && (self
                .last_reply_ms
                .is_none_or(|last| now_ms.saturating_sub(last) >= REPLY_MIN_INTERVAL_MS)
                || (usable_offer
                    && self
                        .last_offer_reply_ms
                        .is_none_or(|last| now_ms.saturating_sub(last) >= REQUEST_REFRESH_MS)))
    }

    pub fn reply_queued(&mut self, id: RequestId, now_ms: u64, usable_offer: bool) {
        self.pending_reply = Some(id);
        if usable_offer {
            self.last_offer_reply_ms = Some(now_ms);
        }
    }

    pub fn reply_finished(&mut self, id: RequestId, sent_at_ms: Option<u64>) {
        if self.pending_reply == Some(id) {
            self.pending_reply = None;
            if let Some(now) = sent_at_ms {
                self.last_reply_ms = Some(now);
            }
        }
    }

    pub fn request_due(&self, now_ms: u64) -> bool {
        self.pending_request.is_none() && now_ms >= self.next_request_ms
    }

    pub fn request_started(
        &mut self,
        id: RequestId,
        expires_at_unix_ms: u64,
        now_unix_ms: u64,
        now_ms: u64,
    ) -> bool {
        if !self.request_due(now_ms) || expires_at_unix_ms <= now_unix_ms {
            return false;
        }
        self.pending_request = Some(PendingPublicRequest {
            id,
            expires_at_ms: now_ms.saturating_add(expires_at_unix_ms - now_unix_ms),
        });
        self.request_published = false;
        // The record behind this request carries everything current.
        self.last_request_started_ms = Some(now_ms);
        self.refresh_wanted = false;
        true
    }

    pub fn pending_request(&self) -> Option<PendingPublicRequest> {
        self.pending_request
    }

    pub fn request_failed(&mut self, id: RequestId, now_ms: u64) {
        if self.pending_request.is_some_and(|p| p.id == id) {
            self.fail_request(now_ms);
        }
    }

    pub fn request_queue_failed(&mut self, now_ms: u64) {
        if self.pending_request.is_none() {
            self.fail_request(now_ms);
        }
    }

    /// Clear stale advertised endpoints and failure/unhealthy backoffs after a
    /// real network switch or long wake so switching A -> B -> A or recovering
    /// from an old-network outage can publish fresh candidates immediately
    /// (still governed by the node-level ntfy HostGate and OperationBudget).
    /// Returns any in-flight request ID from before the transition to cancel.
    pub fn reset_for_network_change(&mut self, now_ms: u64) -> Option<RequestId> {
        self.advertised_endpoints.clear();
        self.last_urgent_offer_ms = None;
        self.advertised_offer = false;
        self.advertised_mapping = None;
        self.mapping_candidate = None;
        self.refresh_wanted = false;
        self.refresh_reason = None;
        self.request_failures = 0;
        self.unhealthy_exchanges = 0;
        self.last_request_started_ms = None;
        self.next_request_ms = self.next_request_ms.min(now_ms);
        self.take_pending()
    }

    /// When a verified peer record brings updated candidates while this
    /// relationship is still down, pull a long 45m..4h refresh timer down to the
    /// standard 10m refresh floor so both sides converge without stalling.
    pub fn observe_peer_targets(&mut self, targets: &[Endpoint], now_ms: u64, healthy: bool) {
        if targets.iter().all(|ip| self.peer_endpoints.contains(ip)) {
            return;
        }
        // Remember bounded verified targets before processing a matching reply.
        self.peer_endpoints = targets.to_vec();
        if healthy {
            return;
        }
        if self.pending_request.is_none() && self.request_failures == 0 {
            let floor = self.paced_refresh_at(now_ms);
            self.next_request_ms = self.next_request_ms.min(floor);
        }
    }

    fn fail_request(&mut self, now_ms: u64) {
        self.pending_request = None;
        self.request_published = false;
        self.refresh_wanted = false;
        self.request_failures = self.request_failures.saturating_add(1).min(16);
        let delay = REQUEST_RETRY_MS
            .saturating_mul(1_u64 << (self.request_failures - 1).min(6))
            .min(MAX_REQUEST_RETRY_MS);
        self.next_request_ms = now_ms.saturating_add(delay);
    }

    pub fn request_matched(&mut self, id: RequestId, now_ms: u64) {
        if self.pending_request.is_some_and(|p| p.id == id) {
            self.pending_request = None;
            self.request_published = false;
            self.request_failures = 0;
            if std::mem::take(&mut self.refresh_wanted) {
                self.next_request_ms = self.paced_refresh_at(now_ms);
            } else {
                // Each exchange that leaves the path down doubles the wait,
                // up to four hours; note_healthy starts over.
                let interval = REQUEST_REFRESH_MS
                    .saturating_mul(1 << self.unhealthy_exchanges.min(8))
                    .min(MAX_REQUEST_REFRESH_MS);
                self.unhealthy_exchanges = self.unhealthy_exchanges.saturating_add(1);
                self.next_request_ms = now_ms.saturating_add(interval);
            }
        }
    }
}

#[cfg(test)]
mod tests;
