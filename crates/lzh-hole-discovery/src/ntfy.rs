//! One bounded, serialized ntfy actor per host. The actor owns every topic of
//! every relationship it serves, one shared host gate, one rolling operation
//! budget and one durable pacing snapshot.
//! HTTP framing, signed messages, correlation and pacing are implemented in
//! their respective sibling modules.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{StreamExt, TryStreamExt};
use lzh_hole_types::RelationshipId;
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;
use tokio_util::codec::LinesCodecError;
use tokio_util::sync::CancellationToken;

use crate::message::{MessageKind, RequestId, SignedPayload};
use crate::pacing::{
    BudgetRefusal, BudgetUsage, HostGate, MIN_HOST_INTERVAL, MISSING_RETRY_AFTER_BACKOFF,
    OPERATION_WINDOW, OperationBudget, PacingClock, PacingDeadline, PacingSnapshot, Reservation,
    reconnect_delay,
};
use crate::transport::{
    MAX_NTFY_TOPICS, NtfyError, NtfyEvent, NtfyOperation, TryPublishError, build_client,
    check_publish_fresh, ndjson_lines, parse_ntfy_line, publish, subscribe,
};

pub use crate::transport::NtfyConfig;

/// Loaded non-secret pacing bytes. Missing history is not evidence about HTTP
/// operations performed by an older binary.
#[derive(Debug)]
pub enum NtfyPacingLoad {
    /// No pacing snapshot exists; apply one ordinary initial host cooldown.
    Missing,
    /// Opaque snapshot bytes owned by the discovery pacing schema.
    Snapshot(Vec<u8>),
}

/// Service-owned durable storage for non-secret ntfy pacing state.
/// Implementations must fail closed and atomically replace the snapshot.
pub trait NtfyPacingStore: std::fmt::Debug + Send + Sync {
    /// Load the previous snapshot without modifying it.
    fn load(&mut self) -> Result<NtfyPacingLoad, String>;
    /// Durably replace the complete snapshot before the next HTTP operation.
    fn save(&mut self, snapshot: &[u8]) -> Result<(), String>;
}

pub(crate) const HEALTHY_CONNECTION_RESET: Duration = Duration::from_secs(60 * 60);
const SUBSCRIPTION_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_TRACKED_FAILURES: u32 = 16;

/// Lifecycle of one relationship's subscription inside the single host actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubscriptionState {
    /// No stream and no request in flight; waiting for `next_attempt`.
    Idle,
    /// One subscribe HTTP request is in flight for this relationship.
    Connecting,
    /// An established NDJSON stream is read by a reader task.
    Streaming,
}

#[derive(Debug, Clone)]
struct Subscription {
    state: SubscriptionState,
    failures: u32,
    next_attempt: PacingDeadline,
    announced: bool,
    last_activity: Instant,
    connected_at: Instant,
}

/// Per-relationship subscription bookkeeping.
///
/// It deliberately owns no gate, budget or pacing state: every relationship of
/// one host shares the actor's single `HostGate` and `OperationBudget`, so
/// adding relationships can never add host operations per unit of time.
#[derive(Debug)]
pub(crate) struct Scheduler {
    subscriptions: BTreeMap<RelationshipId, Subscription>,
}

impl Scheduler {
    pub(crate) fn new(
        relationships: impl IntoIterator<Item = RelationshipId>,
        now: PacingClock,
    ) -> Self {
        let subscriptions = relationships
            .into_iter()
            .map(|relationship| {
                (
                    relationship,
                    Subscription {
                        state: SubscriptionState::Idle,
                        failures: 0,
                        next_attempt: PacingDeadline::ready(now),
                        announced: false,
                        last_activity: now.mono,
                        connected_at: now.mono,
                    },
                )
            })
            .collect();
        Self { subscriptions }
    }

    fn get(&self, relationship: &RelationshipId) -> Option<&Subscription> {
        self.subscriptions.get(relationship)
    }

    pub(crate) fn state(&self, relationship: &RelationshipId) -> Option<SubscriptionState> {
        self.get(relationship)
            .map(|subscription| subscription.state)
    }

    pub(crate) fn failures(&self, relationship: &RelationshipId) -> Option<u32> {
        self.get(relationship)
            .map(|subscription| subscription.failures)
    }

    pub(crate) fn next_attempt(
        &self,
        relationship: &RelationshipId,
        now: PacingClock,
    ) -> Result<Option<Instant>, NtfyError> {
        self.get(relationship)
            .map(|subscription| subscription.next_attempt.ready_at(now))
            .transpose()
    }

    pub(crate) fn is_announced(&self, relationship: &RelationshipId) -> bool {
        self.get(relationship)
            .is_some_and(|subscription| subscription.announced)
    }

    /// A payload may be POSTed only on an established, announced stream of its
    /// own relationship. Response headers alone are not subscription health.
    pub(crate) fn publish_ready(&self, relationship: &RelationshipId) -> bool {
        self.get(relationship).is_some_and(|subscription| {
            subscription.state == SubscriptionState::Streaming && subscription.announced
        })
    }

    pub(crate) fn connected_for(&self, relationship: &RelationshipId, now: Instant) -> Duration {
        self.get(relationship)
            .map(|subscription| now.saturating_duration_since(subscription.connected_at))
            .unwrap_or_default()
    }

    pub(crate) fn note_subscribe_started(&mut self, relationship: RelationshipId, now: Instant) {
        if let Some(subscription) = self.subscriptions.get_mut(&relationship) {
            subscription.state = SubscriptionState::Connecting;
            subscription.announced = false;
            subscription.last_activity = now;
        }
    }

    pub(crate) fn note_subscribed(&mut self, relationship: RelationshipId, now: Instant) {
        if let Some(subscription) = self.subscriptions.get_mut(&relationship) {
            subscription.state = SubscriptionState::Streaming;
            subscription.announced = false;
            subscription.connected_at = now;
            subscription.last_activity = now;
        }
    }

    pub(crate) fn note_activity(&mut self, relationship: RelationshipId, now: Instant) {
        if let Some(subscription) = self.subscriptions.get_mut(&relationship) {
            subscription.last_activity = now;
        }
    }

    pub(crate) fn note_announced(&mut self, relationship: RelationshipId, now: Instant) {
        if let Some(subscription) = self.subscriptions.get_mut(&relationship) {
            subscription.announced = true;
            subscription.last_activity = now;
        }
    }

    /// Count one more consecutive failure for this relationship only.
    pub(crate) fn bump_failures(&mut self, relationship: &RelationshipId) -> u32 {
        let Some(subscription) = self.subscriptions.get_mut(relationship) else {
            return 0;
        };
        subscription.failures = subscription
            .failures
            .saturating_add(1)
            .min(MAX_TRACKED_FAILURES);
        subscription.failures
    }

    pub(crate) fn set_failures(&mut self, relationship: &RelationshipId, failures: u32) {
        if let Some(subscription) = self.subscriptions.get_mut(relationship) {
            subscription.failures = failures.min(MAX_TRACKED_FAILURES);
        }
    }

    /// Reset every `Idle` relationship's failure backoff to ready after a
    /// verified network transition. The shared `HostGate` and rolling budget
    /// still govern the actual HTTP start time.
    pub(crate) fn reset_idle_backoff(&mut self, now: PacingClock) {
        for subscription in self.subscriptions.values_mut() {
            if subscription.state == SubscriptionState::Idle {
                subscription.failures = 0;
                subscription.next_attempt = PacingDeadline::ready(now);
            }
        }
    }

    /// Return this relationship to `Idle` with its own bounded backoff. Other
    /// relationships keep their own failure counts and attempt times.
    pub(crate) fn schedule_reconnect(
        &mut self,
        relationship: RelationshipId,
        now: PacingClock,
        delay: Duration,
    ) -> Result<(), NtfyError> {
        let at = PacingDeadline::after(now, delay)?;
        let Some(subscription) = self.subscriptions.get_mut(&relationship) else {
            return Ok(());
        };
        subscription.state = SubscriptionState::Idle;
        subscription.announced = false;
        subscription.next_attempt = at;
        Ok(())
    }

    /// Relationship whose own backoff will have expired within `gate_wait` of
    /// `now`, oldest first.
    pub(crate) fn due_subscribe(
        &self,
        now: PacingClock,
        gate_wait: Duration,
    ) -> Option<RelationshipId> {
        self.subscriptions
            .iter()
            .filter(|(_, subscription)| {
                subscription.state == SubscriptionState::Idle
                    && subscription.next_attempt.remaining(now) <= gate_wait
            })
            .min_by_key(|(relationship, subscription)| {
                (subscription.next_attempt.order_key(now), **relationship)
            })
            .map(|(relationship, _)| *relationship)
    }

    /// Earliest per-relationship backoff deadline still outstanding.
    pub(crate) fn earliest_attempt(&self, now: PacingClock) -> Result<Option<Instant>, NtfyError> {
        let mut earliest: Option<Instant> = None;
        for subscription in self.subscriptions.values() {
            if subscription.state == SubscriptionState::Idle {
                let at = subscription.next_attempt.ready_at(now)?;
                earliest = Some(earliest.map_or(at, |prev| prev.min(at)));
            }
        }
        Ok(earliest)
    }

    /// Earliest idle deadline among established streams.
    pub(crate) fn idle_deadline(&self, timeout: Duration) -> Option<Instant> {
        self.subscriptions
            .values()
            .filter(|subscription| subscription.state == SubscriptionState::Streaming)
            .filter_map(|subscription| subscription.last_activity.checked_add(timeout))
            .min()
    }

    /// A streaming relationship whose idle deadline has already passed.
    pub(crate) fn expired_idle(&self, now: Instant, timeout: Duration) -> Option<RelationshipId> {
        self.subscriptions
            .iter()
            .filter(|(_, subscription)| subscription.state == SubscriptionState::Streaming)
            .filter_map(|(relationship, subscription)| {
                subscription
                    .last_activity
                    .checked_add(timeout)
                    .filter(|deadline| *deadline <= now)
                    .map(|deadline| (deadline, *relationship))
            })
            .min()
            .map(|(_, relationship)| relationship)
    }
}

/// What the single host actor may do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NextOperation {
    /// Nothing is due yet; sleep until this instant and decide again.
    Wait(Instant),
    /// No timed work remains; wait for an external event.
    Idle,
    /// Start one subscribe HTTP request for this relationship.
    Subscribe(RelationshipId),
    /// POST the queued payload of this relationship.
    Publish(RelationshipId),
}

/// Pure scheduling decision for the single host actor.
///
/// Every candidate host operation - an initial subscribe, a reconnect and a
/// publish alike - is offered to the one shared `HostGate`, so the number of
/// relationships can never raise the number of operations per unit of time.
/// `ready_publishes` lists relationships with a queued payload whose own stream
/// is already announced, in daemon queue order.
pub(crate) fn next_host_operation(
    scheduler: &Scheduler,
    gate: &HostGate,
    ready_publishes: &[RelationshipId],
    last: Option<NtfyOperation>,
    now: PacingClock,
) -> Result<NextOperation, NtfyError> {
    let gate_wait = gate.remaining(now)?;
    let gate_ready = gate.ready_at(now)?;
    let subscribe = scheduler.due_subscribe(now, gate_wait);
    let publish = ready_publishes.first().copied();
    let chosen = match (subscribe, publish) {
        (None, None) => None,
        (Some(relationship), None) => Some(NextOperation::Subscribe(relationship)),
        (None, Some(relationship)) => Some(NextOperation::Publish(relationship)),
        // Alternate so neither reconnects nor publishes can starve the other.
        (Some(subscribe), Some(publish)) => Some(match last {
            Some(NtfyOperation::Publish) => NextOperation::Subscribe(subscribe),
            _ => NextOperation::Publish(publish),
        }),
    };
    if let Some(operation) = chosen {
        if gate_wait.is_zero() {
            return Ok(operation);
        }
        return Ok(NextOperation::Wait(gate_ready));
    }
    // Nothing can start even when the gate opens; wake at the earliest backoff.
    Ok(match scheduler.earliest_attempt(now)? {
        Some(at) => NextOperation::Wait(at.max(gate_ready)),
        None => NextOperation::Idle,
    })
}

/// One queued publication for one relationship's topic.
#[derive(Debug)]
pub(crate) struct PublishCommand {
    pub(crate) relationship: RelationshipId,
    pub(crate) payload: SignedPayload,
    // Only requests are coalesced. Replies retain their original correlation.
    superseded: CancellationToken,
    fallback: Option<SignedPayload>,
    offer_revoked: CancellationToken,
}

impl PublishCommand {
    fn payload_for_publish(&self, now: SystemTime) -> Result<&SignedPayload, NtfyError> {
        let admission = if self.offer_revoked.is_cancelled() {
            Err(NtfyError::PublishOfferUnavailable {
                kind: self.payload.kind(),
                request_id: self.payload.request_id(),
                expires_at_unix_ms: self
                    .payload
                    .expires_at_unix_ms()
                    .map_err(|error| NtfyError::Protocol(error.to_string()))?,
            })
        } else {
            check_publish_fresh(&self.payload, now)
        };
        match (admission, &self.fallback) {
            (Ok(()), _) => Ok(&self.payload),
            (Err(_), Some(fallback)) => {
                check_publish_fresh(fallback, now)?;
                Ok(fallback)
            }
            (Err(error), None) => Err(error),
        }
    }
}

// Only PublishOfferUnavailable proves that publish refused before request.send().
// Reusing the existing reservation here is a local choice, not an HTTP retry.
async fn publish_with_fallback<'a, F>(
    command: &'a PublishCommand,
    payload: &'a SignedPayload,
    cancel: &CancellationToken,
    mut post: impl FnMut(&'a SignedPayload) -> F,
) -> Result<(), NtfyError>
where
    F: std::future::Future<Output = Result<(), NtfyError>>,
{
    let result = post(payload).await;
    if matches!(&result, Err(NtfyError::PublishOfferUnavailable { .. }))
        && let Some(fallback) = &command.fallback
    {
        if cancel.is_cancelled() {
            return Err(NtfyError::Cancelled);
        }
        if !command.superseded.is_cancelled() {
            // The transport checks fallback freshness again, then starts at most
            // one HTTP request. Every HTTP/timeout/status failure is terminal.
            return post(fallback).await;
        }
    }
    result
}

#[derive(Debug)]
struct RequestPublication {
    id: RequestId,
    superseded: CancellationToken,
}

/// Messages a reader task sends back to the actor. A reader task never performs
/// HTTP, never sleeps to decide a reconnect and never touches the pacing store.
#[derive(Debug)]
pub(crate) enum StreamMessage {
    /// One bounded NDJSON line, or its framing failure.
    Line {
        relationship: RelationshipId,
        reader: CancellationToken,
        line: Result<String, LinesCodecError>,
    },
    /// The stream ended or failed; only the actor decides when to reconnect.
    Closed {
        relationship: RelationshipId,
        reader: CancellationToken,
        detail: String,
    },
}

async fn read_stream(
    relationship: RelationshipId,
    response: reqwest::Response,
    lines_tx: mpsc::Sender<StreamMessage>,
    token: CancellationToken,
) {
    let byte_stream = response.bytes_stream().map_err(io::Error::other);
    let lines = ndjson_lines(byte_stream);
    tokio::pin!(lines);
    loop {
        let next = tokio::select! {
            _ = token.cancelled() => return,
            next = lines.next() => next,
        };
        let (message, closed) = match next {
            None => (
                StreamMessage::Closed {
                    reader: token.clone(),
                    relationship,
                    detail: "server closed NDJSON stream".to_owned(),
                },
                true,
            ),
            Some(Err(error)) => (
                StreamMessage::Closed {
                    reader: token.clone(),
                    relationship,
                    detail: error.to_string(),
                },
                true,
            ),
            Some(Ok(line)) => (
                StreamMessage::Line {
                    reader: token.clone(),
                    relationship,
                    line: Ok(line),
                },
                false,
            ),
        };
        let sent = tokio::select! {
            _ = token.cancelled() => return,
            result = lines_tx.send(message) => result.is_ok(),
        };
        if closed || !sent {
            return;
        }
    }
}

/// Maximum single sleep slice while waiting on a deadline, so waking from
/// macOS system sleep (during which `Instant` paused) re-samples
/// [`PacingClock::now`] promptly instead of waiting out the frozen timer.
const WAKE_RECHECK_INTERVAL: Duration = MIN_HOST_INTERVAL;

fn capped_sleep_deadline(at: Instant, now: Instant) -> Instant {
    now.checked_add(WAKE_RECHECK_INTERVAL)
        .map_or(at, |cap| at.min(cap))
}

async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(capped_sleep_deadline(at, Instant::now())).await,
        None => std::future::pending::<()>().await,
    }
}

/// Bounded internal reader channel: one slot per topic per event-channel slot,
/// hard-capped so a stalled daemon can never grow memory without bound.
fn stream_capacity(capacity: usize) -> usize {
    capacity.saturating_mul(MAX_NTFY_TOPICS).clamp(1, 1024)
}

/// Cloneable daemon-side control handle for the transport actor.
#[derive(Debug, Clone)]
pub struct NtfyHandle {
    outgoing: mpsc::Sender<PublishCommand>,
    served: Arc<BTreeMap<RelationshipId, String>>,
    requests: Arc<Mutex<BTreeMap<RelationshipId, RequestPublication>>>,
    offers: Arc<Mutex<BTreeMap<RelationshipId, CancellationToken>>>,
    usage: Arc<Mutex<BudgetUsage>>,
    network_generation: Arc<AtomicU64>,
    reconnect_requested: Arc<AtomicBool>,
    changed: Arc<Notify>,
    cancel: CancellationToken,
}

impl NtfyHandle {
    /// The rolling operation window as of the actor's latest reservation,
    /// refund or restore. Diagnostic only; the actor alone enforces it.
    pub fn budget_usage(&self) -> BudgetUsage {
        self.usage.lock().expect("usage lock poisoned").clone()
    }

    /// Queue one already-signed payload for one relationship's topic.
    ///
    /// Refuses a relationship this actor does not serve. Never waits for HTTP
    /// or channel capacity.
    pub fn try_publish(
        &self,
        relationship: RelationshipId,
        payload: SignedPayload,
    ) -> Result<(), TryPublishError> {
        self.queue_publication(relationship, payload, None)
    }

    /// Queue exactly one POST, choosing the signed no-offer alternative if the
    /// offer expires in the queue or its local socket window closes. Both
    /// sequences MUST already be durably reserved. Correlation is unchanged.
    pub fn try_publish_with_fallback(
        &self,
        relationship: RelationshipId,
        offer: SignedPayload,
        fallback: SignedPayload,
    ) -> Result<(), TryPublishError> {
        let invalid = |error: crate::message::PayloadError| {
            TryPublishError::InvalidPayload(error.to_string())
        };
        let mut expected = offer.contact_record().map_err(invalid)?;
        let normal = fallback.contact_record().map_err(invalid)?;
        if expected.flags & crate::record::FLAG_PUNCH_OFFER == 0
            || normal.flags & crate::record::FLAG_PUNCH_OFFER != 0
            || normal.record_seq <= expected.record_seq
            || normal.expires_at_unix_ms < expected.expires_at_unix_ms
            || offer.kind() != fallback.kind()
            || offer.request_id() != fallback.request_id()
        {
            return Err(TryPublishError::InvalidPayload(
                "invalid no-offer alternative".to_owned(),
            ));
        }
        expected.flags &= !crate::record::FLAG_PUNCH_OFFER;
        expected.record_seq = normal.record_seq;
        expected.expires_at_unix_ms = normal.expires_at_unix_ms;
        if expected != normal {
            return Err(TryPublishError::InvalidPayload(
                "no-offer alternative changed the snapshot".to_owned(),
            ));
        }
        fallback.to_json().map_err(invalid)?;
        self.queue_publication(relationship, offer, Some(fallback))
    }

    fn queue_publication(
        &self,
        relationship: RelationshipId,
        payload: SignedPayload,
        fallback: Option<SignedPayload>,
    ) -> Result<(), TryPublishError> {
        if !self.served.contains_key(&relationship) {
            return Err(TryPublishError::UnknownRelationship(relationship));
        }
        payload
            .to_json()
            .map_err(|e| TryPublishError::InvalidPayload(e.to_string()))?;
        let mut requests = self.requests.lock().expect("publication lock poisoned");
        let mut offers = self.offers.lock().expect("publication lock poisoned");
        let is_offer = payload
            .contact_record()
            .map_err(|error| TryPublishError::InvalidPayload(error.to_string()))?
            .flags
            & crate::record::FLAG_PUNCH_OFFER
            != 0;
        let offer_revoked = if is_offer {
            offers.get(&relationship).cloned().unwrap_or_default()
        } else {
            CancellationToken::new()
        };
        let superseded = CancellationToken::new();
        let request = (payload.kind() == MessageKind::Request).then(|| RequestPublication {
            id: payload.request_id(),
            superseded: superseded.clone(),
        });
        self.outgoing
            .try_send(PublishCommand {
                relationship,
                payload,
                superseded,
                fallback,
                offer_revoked: offer_revoked.clone(),
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => TryPublishError::Full,
                mpsc::error::TrySendError::Closed(_) => TryPublishError::Closed,
            })?;
        if is_offer {
            offers.insert(relationship, offer_revoked);
        }
        // Do not invalidate a usable command if the replacement was refused.
        if let Some(request) = request
            && let Some(old) = requests.insert(relationship, request)
        {
            old.superseded.cancel();
        }
        self.changed.notify_one();
        Ok(())
    }

    /// Revoke an obsolete queued request, including one still in the channel.
    /// Does not revoke replies or claim to undo an HTTP request already started.
    pub fn cancel_request(&self, relationship: RelationshipId, id: RequestId) {
        let mut requests = self.requests.lock().expect("publication lock poisoned");
        if requests
            .get(&relationship)
            .is_some_and(|request| request.id == id)
        {
            if let Some(request) = requests.remove(&relationship) {
                request.superseded.cancel();
            }
            self.changed.notify_one();
        }
    }

    /// Close this relationship's advertised socket window. Queued replies keep
    /// their request IDs and use their signed no-offer alternative, if supplied.
    /// An already-started POST is not cancelled or represented as unsent.
    pub fn cancel_offers(&self, relationship: RelationshipId) {
        if let Some(token) = self
            .offers
            .lock()
            .expect("publication lock poisoned")
            .remove(&relationship)
        {
            token.cancel();
            self.changed.notify_one();
        }
    }

    /// Signal that the host's physical network or sleep state changed.
    ///
    /// Always rebuilds the actor's HTTP client (dropping pooled half-open TCP/TLS
    /// sockets) and clears `Idle` exponential backoffs. When
    /// `reconnect_streams` is true (e.g. physical IP/gateway changed or waking
    /// with an unhealthy peer), active streams are also closed and re-queued;
    /// actual HTTP starts remain strictly governed by `HostGate` and the rolling
    /// 24-hour budget.
    pub fn notify_network_changed(&self, reconnect_streams: bool) {
        if reconnect_streams {
            self.reconnect_requested.store(true, Ordering::Release);
        }
        self.network_generation.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_one();
    }

    /// Cancel connection attempts, backoff sleeps, publishing and stream reads.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

/// Mutable state of one host actor, shared by every relationship it serves.
#[derive(Debug)]
struct ActorState {
    gate: HostGate,
    budget: OperationBudget,
    scheduler: Scheduler,
    pending: VecDeque<PublishCommand>,
    readers: BTreeMap<RelationshipId, CancellationToken>,
    subscribe_walls: BTreeMap<RelationshipId, SystemTime>,
    last: Option<NtfyOperation>,
    capacity: usize,
    commands_closed: bool,
    dns_retry: Option<PacingDeadline>,
}

impl ActorState {
    fn new(config: &NtfyConfig, capacity: usize, now: PacingClock) -> Self {
        Self {
            gate: HostGate::default(),
            budget: OperationBudget::new(config.operation_budget)
                .with_relationships(config.relationships()),
            scheduler: Scheduler::new(config.relationships(), now),
            pending: VecDeque::new(),
            readers: BTreeMap::new(),
            subscribe_walls: BTreeMap::new(),
            last: None,
            capacity,
            commands_closed: false,
            dns_retry: None,
        }
    }

    /// Relationships with a queued payload whose own stream is announced.
    fn ready_publishes(&self) -> Vec<RelationshipId> {
        let mut ready: Vec<RelationshipId> = Vec::new();
        for command in &self.pending {
            if !ready.contains(&command.relationship)
                && self.scheduler.publish_ready(&command.relationship)
            {
                ready.push(command.relationship);
            }
        }
        ready
    }

    fn stop_reader(&mut self, relationship: &RelationshipId) {
        if let Some(token) = self.readers.remove(relationship) {
            token.cancel();
        }
        self.subscribe_walls.remove(relationship);
    }
}

/// One serialized ntfy actor per host. Spawn `run` independently of the UDP loop.
/// Run exactly one actor per ntfy host; do not create an actor per publication
/// and do not create an actor per relationship. All topics of one host share
/// this actor's single host gate, rolling budget and durable pacing snapshot.
#[derive(Debug)]
pub struct NtfyTransport {
    config: NtfyConfig,
    client: reqwest::Client,
    outgoing: mpsc::Receiver<PublishCommand>,
    network_generation: Arc<AtomicU64>,
    reconnect_requested: Arc<AtomicBool>,
    changed: Arc<Notify>,
    events: mpsc::Sender<NtfyEvent>,
    cancel: CancellationToken,
    pacing_store: Option<Box<dyn NtfyPacingStore>>,
    pacing_reason: Option<String>,
    usage: Arc<Mutex<BudgetUsage>>,
    capacity: usize,
}

impl NtfyTransport {
    /// Create bounded command/event channels and the corresponding daemon handle.
    pub fn channel(
        config: NtfyConfig,
        capacity: usize,
    ) -> Result<(Self, NtfyHandle, mpsc::Receiver<NtfyEvent>), NtfyError> {
        Self::channel_inner(config, capacity, None)
    }

    /// Create an actor whose rolling operation starts and explicit retry delays
    /// survive process restarts. Persistence happens before every HTTP attempt.
    pub fn channel_with_pacing_store(
        config: NtfyConfig,
        capacity: usize,
        store: Box<dyn NtfyPacingStore>,
    ) -> Result<(Self, NtfyHandle, mpsc::Receiver<NtfyEvent>), NtfyError> {
        Self::channel_inner(config, capacity, Some(store))
    }

    fn channel_inner(
        config: NtfyConfig,
        capacity: usize,
        pacing_store: Option<Box<dyn NtfyPacingStore>>,
    ) -> Result<(Self, NtfyHandle, mpsc::Receiver<NtfyEvent>), NtfyError> {
        if capacity == 0 {
            return Err(NtfyError::InvalidChannelCapacity);
        }
        if config.relationships().next().is_none() {
            return Err(NtfyError::Config(
                "ntfy actor needs at least one relationship-bound topic; use NtfyConfig::multi or NtfyConfig::with_relationship".to_owned(),
            ));
        }
        let client = build_client(&config)?;
        let (outgoing_tx, outgoing) = mpsc::channel(capacity);
        let (events, event_rx) = mpsc::channel(capacity);
        let cancel = CancellationToken::new();
        let changed = Arc::new(Notify::new());
        let network_generation = Arc::new(AtomicU64::new(0));
        let reconnect_requested = Arc::new(AtomicBool::new(false));
        let usage = Arc::new(Mutex::new(BudgetUsage {
            maximum: config.operation_budget,
            ..BudgetUsage::default()
        }));
        let handle = NtfyHandle {
            outgoing: outgoing_tx,
            served: Arc::new(config.topics.clone()),
            requests: Arc::new(Mutex::new(BTreeMap::new())),
            offers: Arc::new(Mutex::new(BTreeMap::new())),
            usage: usage.clone(),
            network_generation: network_generation.clone(),
            reconnect_requested: reconnect_requested.clone(),
            changed: changed.clone(),
            cancel: cancel.clone(),
        };
        Ok((
            Self {
                config,
                client,
                outgoing,
                network_generation,
                reconnect_requested,
                changed,
                events,
                cancel,
                pacing_store,
                pacing_reason: None,
                usage,
                capacity,
            },
            handle,
            event_rx,
        ))
    }

    /// Run until cancellation, a closed event channel, or scheduler overflow.
    /// Budget exhaustion waits for the same rolling window; it never resets the budget.
    /// Subscription failures reconnect; individual publishes are never auto-retried.
    pub async fn run(self) -> Result<(), NtfyError> {
        match self.run_inner().await {
            Err(NtfyError::Cancelled) => Ok(()),
            result => result,
        }
    }

    async fn run_inner(mut self) -> Result<(), NtfyError> {
        let mut state = ActorState::new(&self.config, self.capacity, PacingClock::now());
        // The actor keeps one sender alive for its whole run, so a closed reader
        // channel cannot be observed while this actor is running.
        let (lines_tx, mut lines_rx) =
            mpsc::channel::<StreamMessage>(stream_capacity(self.capacity));
        self.restore_pacing(&mut state.gate, &mut state.budget)
            .await?;
        let mut observed_generation = 0u64;
        loop {
            self.apply_network_change(&mut state, &mut observed_generation)
                .await?;
            self.drain_streams(&mut state, &mut lines_rx).await?;
            self.expire_idle(&mut state).await?;
            self.drain_commands(&mut state).await?;
            let now = PacingClock::now();
            if let Some(at) = state.dns_retry
                && !at.remaining(now).is_zero()
            {
                self.wait_for_change(&mut state, &mut lines_rx, Some(at.ready_at(now)?))
                    .await?;
                continue;
            }
            let ready = state.ready_publishes();
            let decision = next_host_operation(
                &state.scheduler,
                &state.gate,
                &ready,
                state.last,
                PacingClock::now(),
            )?;
            match decision {
                NextOperation::Subscribe(relationship) => {
                    self.start_subscribe(&mut state, relationship, &lines_tx)
                        .await?;
                }
                NextOperation::Publish(relationship) => {
                    self.run_publish(&mut state, relationship).await?;
                }
                NextOperation::Wait(at) => {
                    self.wait_for_change(&mut state, &mut lines_rx, Some(at))
                        .await?;
                }
                NextOperation::Idle => {
                    self.wait_for_change(&mut state, &mut lines_rx, None)
                        .await?;
                }
            }
        }
    }

    async fn discard_superseded(&self, command: &PublishCommand) -> Result<bool, NtfyError> {
        if !command.superseded.is_cancelled() {
            return Ok(false);
        }
        self.emit(NtfyEvent::PublishFailed {
            sent_nothing: true,
            relationship: command.relationship,
            kind: command.payload.kind(),
            request_id: command.payload.request_id(),
            detail: "obsolete queued request superseded before POST".to_owned(),
        })
        .await?;
        Ok(true)
    }

    async fn drain_commands(&mut self, state: &mut ActorState) -> Result<(), NtfyError> {
        // Prune before admitting more commands, including when the queue was full.
        let mut index = 0;
        while index < state.pending.len() {
            if state.pending[index].superseded.is_cancelled() {
                let command = state.pending.remove(index).expect("valid index");
                self.discard_superseded(&command).await?;
            } else if state.pending[index]
                .payload_for_publish(SystemTime::now())
                .is_err()
            {
                let command = state.pending.remove(index).expect("valid index");
                self.admitted_payload(&command).await?;
            } else {
                index += 1;
            }
        }
        // A stream of superseded requests must not keep this pass unbounded.
        for _ in 0..state.capacity {
            if state.commands_closed || state.pending.len() >= state.capacity {
                break;
            }
            match self.outgoing.try_recv() {
                Ok(command) => {
                    if !self.discard_superseded(&command).await? {
                        state.pending.push_back(command);
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    state.commands_closed = true;
                    break;
                }
            }
        }
        Ok(())
    }

    async fn drain_streams(
        &mut self,
        state: &mut ActorState,
        lines_rx: &mut mpsc::Receiver<StreamMessage>,
    ) -> Result<(), NtfyError> {
        for _ in 0..stream_capacity(self.capacity) {
            let Ok(message) = lines_rx.try_recv() else {
                break;
            };
            self.handle_stream_message(state, message).await?;
        }
        Ok(())
    }

    async fn handle_stream_message(
        &mut self,
        state: &mut ActorState,
        message: StreamMessage,
    ) -> Result<(), NtfyError> {
        // Queued events carry the old reader's token across a reconnect.
        match &message {
            StreamMessage::Closed { reader, .. } | StreamMessage::Line { reader, .. }
                if reader.is_cancelled() =>
            {
                return Ok(());
            }
            _ => {}
        }
        match message {
            StreamMessage::Closed {
                reader: _,
                relationship,
                detail,
            } => {
                self.fail_stream(state, relationship, PacingClock::now(), detail)
                    .await
            }
            StreamMessage::Line {
                relationship, line, ..
            } => {
                let clock = PacingClock::now();
                let now = clock.mono;
                let line = match line {
                    Ok(line) => line,
                    Err(error) => {
                        return self
                            .fail_stream(state, relationship, clock, error.to_string())
                            .await;
                    }
                };
                if state.scheduler.state(&relationship) != Some(SubscriptionState::Streaming) {
                    return Ok(());
                }
                let Some(topic) = self.config.topic_for(&relationship) else {
                    return Ok(());
                };
                let subscribe_wall = state
                    .subscribe_walls
                    .get(&relationship)
                    .copied()
                    .unwrap_or(UNIX_EPOCH);
                let parsed = parse_ntfy_line(
                    &line,
                    relationship,
                    topic,
                    subscribe_wall,
                    self.config.replay_cached,
                );
                let valid = !line.is_empty() && !matches!(&parsed, Some(Err(_)));
                if valid {
                    state.scheduler.note_activity(relationship, now);
                }
                if !state.scheduler.is_announced(&relationship) && valid {
                    state.scheduler.note_announced(relationship, now);
                    self.emit(NtfyEvent::Subscribed {
                        relationship,
                        cached_replay: self.config.replay_cached,
                    })
                    .await?;
                }
                match parsed {
                    Some(Ok(event)) => self.emit(event).await,
                    Some(Err(error)) => self.report(Some(relationship), &error).await,
                    None => Ok(()),
                }
            }
        }
    }

    async fn apply_network_change(
        &mut self,
        state: &mut ActorState,
        observed_generation: &mut u64,
    ) -> Result<(), NtfyError> {
        let current = self.network_generation.load(Ordering::Acquire);
        if current == *observed_generation {
            return Ok(());
        }
        *observed_generation = current;
        let reconnect_streams = self.reconnect_requested.swap(false, Ordering::AcqRel);
        match build_client(&self.config) {
            Ok(client) => self.client = client,
            Err(error) => {
                self.report(None, &error).await?;
            }
        }
        let now = PacingClock::now();
        state.scheduler.reset_idle_backoff(now);
        state.dns_retry = None;
        if reconnect_streams {
            let active: Vec<RelationshipId> = self
                .config
                .relationships()
                .filter(|relationship| {
                    matches!(
                        state.scheduler.state(relationship),
                        Some(SubscriptionState::Streaming | SubscriptionState::Connecting)
                    )
                })
                .collect();
            for relationship in active {
                state.stop_reader(&relationship);
                self.emit(NtfyEvent::StreamDown { relationship }).await?;
                state.scheduler.set_failures(&relationship, 0);
                state
                    .scheduler
                    .schedule_reconnect(relationship, now, Duration::ZERO)?;
            }
        }
        Ok(())
    }

    async fn expire_idle(&mut self, state: &mut ActorState) -> Result<(), NtfyError> {
        loop {
            let now = PacingClock::now();
            let Some(relationship) = state
                .scheduler
                .expired_idle(now.mono, SUBSCRIPTION_IDLE_TIMEOUT)
            else {
                return Ok(());
            };
            let detail = format!(
                "no NDJSON data or keepalive for {} seconds",
                SUBSCRIPTION_IDLE_TIMEOUT.as_secs()
            );
            self.fail_stream(state, relationship, now, detail).await?;
        }
    }

    /// End one relationship's stream and give it its own bounded backoff. The
    /// shared host gate and rolling budget are left alone, so other
    /// relationships keep their own reconnect rhythm.
    async fn fail_stream(
        &mut self,
        state: &mut ActorState,
        relationship: RelationshipId,
        now: PacingClock,
        detail: String,
    ) -> Result<(), NtfyError> {
        match state.scheduler.state(&relationship) {
            Some(SubscriptionState::Streaming) | Some(SubscriptionState::Connecting) => {}
            _ => return Ok(()),
        }
        let connected_for = state.scheduler.connected_for(&relationship, now.mono);
        let previous = state.scheduler.failures(&relationship).unwrap_or(0);
        let failures = failures_after_connection(previous, connected_for);
        state.scheduler.set_failures(&relationship, failures);
        state.stop_reader(&relationship);
        state
            .scheduler
            .schedule_reconnect(relationship, now, reconnect_delay(failures))?;
        let error = NtfyError::Stream(detail);
        self.emit(NtfyEvent::StreamDown { relationship }).await?;
        self.report_with_retry(Some(relationship), &error, state)
            .await
    }

    async fn start_subscribe(
        &mut self,
        state: &mut ActorState,
        relationship: RelationshipId,
        lines_tx: &mpsc::Sender<StreamMessage>,
    ) -> Result<(), NtfyError> {
        state
            .scheduler
            .note_subscribe_started(relationship, Instant::now());
        // A hostname that cannot be resolved makes the request impossible, so
        // it must neither spend a rolling budget operation nor escalate this
        // relationship's backoff: the next attempt gets the ordinary host
        // interval instead.
        let client = match self.preflight_resolve(NtfyOperation::Subscribe).await {
            Ok(client) => client,
            Err(error @ NtfyError::Cancelled) => return Err(error),
            Err(error) => {
                state.stop_reader(&relationship);
                state.scheduler.schedule_reconnect(
                    relationship,
                    PacingClock::now(),
                    MIN_HOST_INTERVAL,
                )?;
                return self
                    .report_with_retry(Some(relationship), &error, state)
                    .await;
            }
        };
        let reservation = match self
            .reserve_operation(
                &mut state.gate,
                &mut state.budget,
                NtfyOperation::Subscribe,
                Some(relationship),
            )
            .await
        {
            Ok(reservation) => reservation,
            Err(NtfyError::DailyBudgetExhausted(_)) => {
                // The gate now carries the rolling-window recovery delay; put the
                // relationship back to Idle so the scheduler retries it later.
                state.scheduler.schedule_reconnect(
                    relationship,
                    PacingClock::now(),
                    MIN_HOST_INTERVAL,
                )?;
                return Ok(());
            }
            Err(NtfyError::BudgetShareExhausted { retry_after }) => {
                // Only this relationship waits; the shared gate is untouched.
                state.scheduler.schedule_reconnect(
                    relationship,
                    PacingClock::now(),
                    retry_after.max(MIN_HOST_INTERVAL),
                )?;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        state.last = Some(NtfyOperation::Subscribe);
        let subscribe_wall = SystemTime::now();
        let result = subscribe(&client, &self.config, relationship, &self.cancel).await;
        self.settle_operation(state, reservation, result.as_ref().err())
            .await?;
        let response = match result {
            Ok(response) => response,
            Err(error @ NtfyError::Cancelled) => return Err(error),
            Err(error) => {
                let failures = state.scheduler.bump_failures(&relationship);
                state.stop_reader(&relationship);
                state.scheduler.schedule_reconnect(
                    relationship,
                    PacingClock::now(),
                    reconnect_delay(failures),
                )?;
                // Retry-After is host-level: it applies to every relationship.
                return self
                    .report_with_retry(Some(relationship), &error, state)
                    .await;
            }
        };
        let token = CancellationToken::new();
        state.readers.insert(relationship, token.clone());
        state.subscribe_walls.insert(relationship, subscribe_wall);
        state
            .scheduler
            .note_subscribed(relationship, Instant::now());
        tokio::spawn(read_stream(relationship, response, lines_tx.clone(), token));
        Ok(())
    }

    async fn admitted_payload<'a>(
        &self,
        command: &'a PublishCommand,
    ) -> Result<Option<&'a SignedPayload>, NtfyError> {
        match command.payload_for_publish(SystemTime::now()) {
            Ok(payload) => Ok(Some(payload)),
            Err(error) => {
                self.report(Some(command.relationship), &error).await?;
                self.emit(NtfyEvent::PublishFailed {
                    sent_nothing: true,
                    relationship: command.relationship,
                    kind: command.payload.kind(),
                    request_id: command.payload.request_id(),
                    detail: error.to_string(),
                })
                .await?;
                Ok(None)
            }
        }
    }

    async fn run_publish(
        &mut self,
        state: &mut ActorState,
        relationship: RelationshipId,
    ) -> Result<(), NtfyError> {
        let Some(index) = state
            .pending
            .iter()
            .position(|command| command.relationship == relationship)
        else {
            return Ok(());
        };
        let command = state.pending.remove(index).expect("index from position");
        if self.discard_superseded(&command).await? {
            return Ok(());
        }
        if self.admitted_payload(&command).await?.is_none() {
            return Ok(());
        }
        let client = match self.preflight_resolve(NtfyOperation::Publish).await {
            Ok(client) => client,
            Err(error @ NtfyError::Cancelled) => return Err(error),
            Err(error) => {
                // Retry the same signed command; do not re-sign or escalate.
                state.pending.push_front(command);
                state.dns_retry = Some(PacingDeadline::after(
                    PacingClock::now(),
                    MIN_HOST_INTERVAL,
                )?);
                return self.report(Some(relationship), &error).await;
            }
        };
        // DNS may have yielded to a newer request or consumed the offer margin.
        if self.discard_superseded(&command).await? {
            return Ok(());
        }
        let Some(payload) = self.admitted_payload(&command).await? else {
            return Ok(());
        };
        let reservation = match self
            .reserve_operation(
                &mut state.gate,
                &mut state.budget,
                NtfyOperation::Publish,
                Some(relationship),
            )
            .await
        {
            Ok(reservation) => reservation,
            Err(
                error @ (NtfyError::DailyBudgetExhausted(_)
                | NtfyError::BudgetShareExhausted { .. }),
            ) => {
                return self
                    .emit(NtfyEvent::PublishFailed {
                        sent_nothing: true,
                        relationship,
                        kind: payload.kind(),
                        request_id: payload.request_id(),
                        detail: error.to_string(),
                    })
                    .await;
            }
            Err(error) => return Err(error),
        };
        state.last = Some(NtfyOperation::Publish);
        let admitted = if self.discard_superseded(&command).await? {
            None
        } else {
            self.admitted_payload(&command).await?
        };
        let Some(payload) = admitted else {
            state.budget.refund(reservation);
            self.persist_pacing(&state.gate, &state.budget)?;
            return Ok(());
        };
        let result = publish_with_fallback(&command, payload, &self.cancel, |payload| {
            publish(&client, &self.config, relationship, &self.cancel, payload)
        })
        .await;
        self.settle_operation(state, reservation, result.as_ref().err())
            .await?;
        match result {
            Ok(()) => {
                self.emit(NtfyEvent::Published {
                    relationship,
                    kind: payload.kind(),
                    request_id: payload.request_id(),
                })
                .await
            }
            Err(error @ NtfyError::Cancelled) => Err(error),
            Err(error) => {
                self.report(Some(relationship), &error).await?;
                self.emit(NtfyEvent::PublishFailed {
                    sent_nothing: error.sent_nothing(),
                    relationship,
                    kind: payload.kind(),
                    request_id: payload.request_id(),
                    detail: error.to_string(),
                })
                .await
            }
        }
    }

    async fn wait_for_change(
        &mut self,
        state: &mut ActorState,
        lines_rx: &mut mpsc::Receiver<StreamMessage>,
        deadline: Option<Instant>,
    ) -> Result<(), NtfyError> {
        let idle = state.scheduler.idle_deadline(SUBSCRIPTION_IDLE_TIMEOUT);
        let wake = match (deadline, idle) {
            (Some(deadline), Some(idle)) => Some(deadline.min(idle)),
            (deadline, idle) => deadline.or(idle),
        };
        let wake = if state.pending.is_empty() {
            wake
        } else {
            Some(
                wake.unwrap_or(Instant::now() + MIN_HOST_INTERVAL)
                    .min(Instant::now() + MIN_HOST_INTERVAL),
            )
        };
        let can_queue = state.pending.len() < state.capacity && !state.commands_closed;
        tokio::select! {
            _ = self.cancel.cancelled() => Err(NtfyError::Cancelled),
            () = self.changed.notified() => Ok(()),
            message = lines_rx.recv() => {
                match message {
                    Some(message) => self.handle_stream_message(state, message).await,
                    // The actor owns one sender for its whole run.
                    None => Ok(()),
                }
            }
            command = self.outgoing.recv(), if can_queue => {
                match command {
                    Some(command) => {
                        state.pending.push_back(command);
                        Ok(())
                    }
                    // The daemon dropped its handle; keep serving subscriptions.
                    None => {
                        state.commands_closed = true;
                        Ok(())
                    }
                }
            }
            () = sleep_until(wake) => Ok(()),
        }
    }

    /// Resolve the base URL hostname once, before any host operation is reserved.
    ///
    /// This is deliberately not a host operation: it takes no turn on the shared
    /// gate, writes no pacing snapshot and spends nothing of the rolling budget,
    /// so a network whose gateway runs no resolver cannot burn that budget on
    /// requests that can never succeed. An IP literal host has no name to
    /// resolve, and a configuration without an injected resolver keeps the
    /// request path as its only resolution. The resolver bounds its own time;
    /// cancellation still wins over waiting for an answer.
    async fn preflight_resolve(
        &self,
        operation: NtfyOperation,
    ) -> Result<reqwest::Client, NtfyError> {
        let Some(resolver) = self.config.resolver() else {
            return Ok(self.client.clone());
        };
        let Some(host) = self.config.base_host() else {
            return Ok(self.client.clone());
        };
        if host.parse::<std::net::IpAddr>().is_ok() {
            return Ok(self.client.clone());
        }
        let resolved = tokio::select! {
            _ = self.cancel.cancelled() => return Err(NtfyError::Cancelled),
            result = resolver.resolve_once(host) => result,
        };
        let addresses = resolved.map_err(|detail| NtfyError::Http {
            operation,
            detail: format!("preflight resolve of {host}: {detail}"),
        })?;
        crate::transport::build_resolved_client(&self.config, &addresses)
    }

    async fn announce_host_block(&self, gate: &HostGate) -> Result<(), NtfyError> {
        if let Some(detail) = &self.pacing_reason
            && let Some(not_before_unix_ms) = gate.not_before_unix_ms(PacingClock::now())?
        {
            self.emit(NtfyEvent::Blocked {
                relationship: None,
                detail: detail.clone(),
                not_before_unix_ms,
            })
            .await?;
        }
        Ok(())
    }

    // A reservation may still be refunded. Announce exhaustion once the
    // operation is known to count, before announcing any resulting success.
    async fn settle_operation(
        &mut self,
        state: &mut ActorState,
        reservation: Reservation,
        error: Option<&NtfyError>,
    ) -> Result<(), NtfyError> {
        if error.is_some_and(NtfyError::sent_nothing) {
            state.budget.refund(reservation);
            return self.persist_pacing(&state.gate, &state.budget);
        }
        if let Some(delay) = state.budget.recovery_delay(PacingClock::now()) {
            let reason = NtfyError::DailyBudgetExhausted(state.budget.maximum()).to_string();
            self.defer_pacing(&mut state.gate, &mut state.budget, delay, reason)?;
        }
        if let Some(error) = error
            && let Some(delay) = required_retry_after(error)
        {
            self.defer_pacing(&mut state.gate, &mut state.budget, delay, error.to_string())?;
        }
        self.announce_host_block(&state.gate).await
    }

    async fn reserve_operation(
        &mut self,
        gate: &mut HostGate,
        budget: &mut OperationBudget,
        operation: NtfyOperation,
        relationship: Option<RelationshipId>,
    ) -> Result<Reservation, NtfyError> {
        let now = PacingClock::now();
        match budget.reserve(now, relationship, operation) {
            Ok(reservation) => {
                gate.note_start(now)?;
                self.pacing_reason = None;
                self.persist_pacing(gate, budget)?;
                // Slow durable writes must not eat into the next HTTP interval.
                gate.note_start(PacingClock::now())?;
                Ok(reservation)
            }
            Err(BudgetRefusal::Exhausted) => {
                let error = NtfyError::DailyBudgetExhausted(budget.maximum());
                let retry_after = budget.recovery_delay(now).unwrap_or(OPERATION_WINDOW);
                self.defer_pacing(gate, budget, retry_after, error.to_string())?;
                self.announce_host_block(gate).await?;
                Err(error)
            }
            Err(BudgetRefusal::Share { retry_after }) => {
                // Relationship-scoped: neither the host gate nor the durable
                // snapshot changes, so other relationships keep their rhythm.
                let error = NtfyError::BudgetShareExhausted { retry_after };
                if operation == NtfyOperation::Publish {
                    let mut share = HostGate::default();
                    share.defer(now, retry_after.max(MIN_HOST_INTERVAL))?;
                    if let Some(not_before_unix_ms) = share.not_before_unix_ms(now)? {
                        self.emit(NtfyEvent::Blocked {
                            relationship,
                            detail: error.to_string(),
                            not_before_unix_ms,
                        })
                        .await?;
                    }
                }
                Err(error)
            }
        }
    }

    fn defer_pacing(
        &mut self,
        gate: &mut HostGate,
        budget: &mut OperationBudget,
        delay: Duration,
        reason: String,
    ) -> Result<(), NtfyError> {
        let now = PacingClock::now();
        let previous = gate.remaining(now)?;
        gate.defer(now, delay)?;
        if delay >= previous || self.pacing_reason.is_none() {
            let mut reason = reason;
            if reason.len() > 4096 {
                let mut boundary = 4096;
                while !reason.is_char_boundary(boundary) {
                    boundary -= 1;
                }
                reason.truncate(boundary);
            }
            self.pacing_reason = Some(reason);
        }
        self.persist_pacing(gate, budget)
    }

    fn persist_pacing(
        &mut self,
        gate: &HostGate,
        budget: &OperationBudget,
    ) -> Result<(), NtfyError> {
        let now = PacingClock::now();
        *self.usage.lock().expect("usage lock poisoned") = budget.usage(now);
        let Some(store) = &mut self.pacing_store else {
            return Ok(());
        };
        let snapshot = PacingSnapshot {
            operation_starts_unix_ms: budget.starts_unix_ms(now),
            attribution: budget.attribution(now),
            not_before_unix_ms: gate.not_before_unix_ms(now)?,
            reason: self.pacing_reason.clone(),
            ..PacingSnapshot::empty()
        };
        let bytes = serde_json::to_vec(&snapshot)
            .map_err(|error| NtfyError::PacingState(error.to_string()))?;
        store.save(&bytes).map_err(NtfyError::PacingState)
    }

    async fn restore_pacing(
        &mut self,
        gate: &mut HostGate,
        budget: &mut OperationBudget,
    ) -> Result<(), NtfyError> {
        let Some(store) = &mut self.pacing_store else {
            return Ok(());
        };
        let loaded = store.load().map_err(NtfyError::PacingState)?;
        match loaded {
            NtfyPacingLoad::Missing => {
                // A one-time migration must not invent legacy HTTP timestamps.
                // Apply only the normal host cooldown, then persist that gate so
                // a restart cannot restart the cooldown itself.
                gate.defer(PacingClock::now(), MIN_HOST_INTERVAL)?;
                self.pacing_reason = None;
                self.persist_pacing(gate, budget)?;
            }
            NtfyPacingLoad::Snapshot(bytes) => {
                let snapshot: PacingSnapshot = serde_json::from_slice(&bytes)
                    .map_err(|error| NtfyError::PacingState(error.to_string()))?;
                snapshot
                    .validate(self.config.operation_budget)
                    .map_err(NtfyError::PacingState)?;
                let now = PacingClock::now();
                budget.restore_attributed(
                    &snapshot.operation_starts_unix_ms,
                    &snapshot.attribution,
                    now,
                );
                *self.usage.lock().expect("usage lock poisoned") = budget.usage(now);
                gate.restore(snapshot.not_before_unix_ms, now)?;
                self.pacing_reason = snapshot.reason;
                if let Some(delay) = budget.recovery_delay(now)
                    && delay > gate.remaining(now)?
                {
                    gate.defer(now, delay)?;
                    self.pacing_reason.get_or_insert_with(|| {
                        NtfyError::DailyBudgetExhausted(budget.maximum()).to_string()
                    });
                }
                if gate.remaining(now)?.is_zero() {
                    self.pacing_reason = None;
                }
                self.announce_host_block(gate).await?;
            }
        }
        Ok(())
    }

    async fn report_with_retry(
        &self,
        relationship: Option<RelationshipId>,
        error: &NtfyError,
        state: &ActorState,
    ) -> Result<(), NtfyError> {
        let now = PacingClock::now();
        let mut retry_after = state.gate.remaining(now)?;
        if let Some(relationship) = relationship
            && let Some(at) = state.scheduler.next_attempt(&relationship, now)?
        {
            retry_after = retry_after.max(at.saturating_duration_since(now.mono));
        }
        self.emit(NtfyEvent::Error {
            relationship,
            operation: error.operation(),
            detail: error.to_string(),
            retry_after: Some(retry_after),
        })
        .await
    }

    async fn report(
        &self,
        relationship: Option<RelationshipId>,
        error: &NtfyError,
    ) -> Result<(), NtfyError> {
        self.emit(NtfyEvent::Error {
            relationship,
            operation: error.operation(),
            detail: error.to_string(),
            retry_after: error.retry_after(),
        })
        .await
    }

    async fn emit(&self, event: NtfyEvent) -> Result<(), NtfyError> {
        tokio::select! {
            _ = self.cancel.cancelled() => Err(NtfyError::Cancelled),
            result = self.events.send(event) => result.map_err(|_| NtfyError::EventChannelClosed),
        }
    }
}

fn failures_after_connection(failures: u32, connected_for: Duration) -> u32 {
    if connected_for >= HEALTHY_CONNECTION_RESET {
        1
    } else {
        failures.saturating_add(1).min(MAX_TRACKED_FAILURES)
    }
}

fn required_retry_after(error: &NtfyError) -> Option<Duration> {
    match error {
        NtfyError::HttpStatus {
            status: 429,
            retry_after: None,
            ..
        } => Some(MISSING_RETRY_AFTER_BACKOFF),
        _ => error.retry_after(),
    }
}

#[cfg(test)]
mod tests;
