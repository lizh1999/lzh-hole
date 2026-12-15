//! Production host pacing, Retry-After and rolling operation budgets.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lzh_hole_types::RelationshipId;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::transport::{NtfyError, NtfyOperation};

/// Minimum interval between every subscribe, reconnect and publish operation.
pub const MIN_HOST_INTERVAL: Duration = Duration::from_secs(30);
/// Longest automatic reconnect delay. Every delay is also bounded by the daily budget.
pub const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(15 * 60);
/// Fallback used for a 429 without a usable Retry-After value.
pub const MISSING_RETRY_AFTER_BACKOFF: Duration = Duration::from_secs(5 * 60);
/// Default maximum number of HTTP operations in any rolling 24 hour window.
pub const DEFAULT_OPERATION_BUDGET: u32 = 128;
pub(crate) const OPERATION_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
const PACING_SNAPSHOT_VERSION: u32 = 2;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Attribution {
    relationship: Option<RelationshipId>,
    operation: NtfyOperation,
}

/// Non-secret wall-clock representation used to preserve pacing across process
/// restarts. Monotonic clocks still drive all waits inside a running process.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PacingSnapshot {
    pub(crate) version: u32,
    pub(crate) operation_starts_unix_ms: Vec<u64>,
    #[serde(default)]
    pub(crate) attribution: Vec<Option<Attribution>>,
    pub(crate) not_before_unix_ms: Option<u64>,
    pub(crate) reason: Option<String>,
}

impl PacingSnapshot {
    pub(crate) fn empty() -> Self {
        Self {
            version: PACING_SNAPSHOT_VERSION,
            operation_starts_unix_ms: Vec::new(),
            attribution: Vec::new(),
            not_before_unix_ms: None,
            reason: None,
        }
    }

    pub(crate) fn validate(&self, maximum: u32) -> Result<(), String> {
        if self.version == 1 && !self.attribution.is_empty()
            || self.version == PACING_SNAPSHOT_VERSION
                && self.attribution.len() != self.operation_starts_unix_ms.len()
        {
            return Err("pacing attribution does not match operation starts".to_owned());
        }
        if self.version != 1 && self.version != PACING_SNAPSHOT_VERSION {
            return Err(format!(
                "unsupported pacing snapshot version {}",
                self.version
            ));
        }
        if self.operation_starts_unix_ms.len() > maximum as usize {
            return Err("pacing snapshot contains more starts than the budget".to_owned());
        }
        if self
            .reason
            .as_ref()
            .is_some_and(|reason| reason.len() > 4096)
        {
            return Err("pacing snapshot reason exceeds 4096 bytes".to_owned());
        }
        Ok(())
    }
}

fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis()
        .min(u64::MAX as u128) as u64
}

/// Parse Retry-After delta-seconds or HTTP-date without producing a negative wait.
pub(crate) fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse::<u64>().ok().map(Duration::from_secs);
    }
    let at = httpdate::parse_http_date(value).ok()?;
    Some(at.duration_since(now).unwrap_or(Duration::ZERO))
}

pub(crate) fn reconnect_delay(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(5);
    MIN_HOST_INTERVAL
        .checked_mul(1u32 << shift)
        .unwrap_or(MAX_RECONNECT_DELAY)
        .min(MAX_RECONNECT_DELAY)
}

/// Dual-clock sample pairing the process monotonic clock with the system wall
/// clock.
///
/// On macOS `Instant` (`CLOCK_UPTIME_RAW`) stops advancing while the machine is
/// asleep, whereas ntfy's rolling 24 hour window, `Retry-After` deadlines and
/// the 30 second host interval all elapse in real time. Taking the larger of
/// monotonic and wall-clock elapsed time lets system sleep advance rolling-window
/// expiry and cooldowns without letting a backward wall-clock jump rewind them
/// or shift persisted timestamps into the future.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PacingClock {
    pub(crate) mono: Instant,
    pub(crate) wall: SystemTime,
}

impl PacingClock {
    pub(crate) fn now() -> Self {
        Self {
            mono: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    #[cfg(test)]
    pub(crate) fn at(mono: Instant, wall: SystemTime) -> Self {
        Self { mono, wall }
    }

    #[cfg(test)]
    pub(crate) fn advance(self, delta: Duration) -> Self {
        Self {
            mono: self.mono + delta,
            wall: self.wall + delta,
        }
    }
}

/// Deadline that elapses once either the monotonic clock or the wall clock has
/// advanced by the requested delay.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PacingDeadline {
    mono: Instant,
    wall: SystemTime,
}

impl PacingDeadline {
    pub(crate) fn ready(now: PacingClock) -> Self {
        Self {
            mono: now.mono,
            wall: now.wall,
        }
    }

    pub(crate) fn after(now: PacingClock, delay: Duration) -> Result<Self, NtfyError> {
        Ok(Self {
            mono: now
                .mono
                .checked_add(delay)
                .ok_or(NtfyError::ScheduleOverflow)?,
            wall: now
                .wall
                .checked_add(delay)
                .ok_or(NtfyError::ScheduleOverflow)?,
        })
    }

    pub(crate) fn remaining(self, now: PacingClock) -> Duration {
        let mono_rem = self.mono.saturating_duration_since(now.mono);
        let wall_rem = self.wall.duration_since(now.wall).unwrap_or(Duration::ZERO);
        mono_rem.min(wall_rem)
    }

    pub(crate) fn ready_at(self, now: PacingClock) -> Result<Instant, NtfyError> {
        now.mono
            .checked_add(self.remaining(now))
            .ok_or(NtfyError::ScheduleOverflow)
    }

    pub(crate) fn order_key(self, now: PacingClock) -> (Duration, Instant) {
        (self.remaining(now), self.mono)
    }

    fn max_at(self, other: Self, now: PacingClock) -> Self {
        if other.remaining(now) >= self.remaining(now) {
            other
        } else {
            self
        }
    }
}

/// Per-host operation gate shared by the initial subscribe, reconnects and posts.
#[derive(Debug, Default)]
pub(crate) struct HostGate {
    interval: Option<PacingDeadline>,
    not_before: Option<PacingDeadline>,
}

impl HostGate {
    pub(crate) fn remaining(&self, now: PacingClock) -> Result<Duration, NtfyError> {
        let interval = self.interval.map_or(Duration::ZERO, |d| d.remaining(now));
        let deferred = self.not_before.map_or(Duration::ZERO, |d| d.remaining(now));
        let delay = interval.max(deferred);
        let _ = now
            .mono
            .checked_add(delay)
            .ok_or(NtfyError::ScheduleOverflow)?;
        Ok(delay)
    }

    pub(crate) fn ready_at(&self, now: PacingClock) -> Result<Instant, NtfyError> {
        now.mono
            .checked_add(self.remaining(now)?)
            .ok_or(NtfyError::ScheduleOverflow)
    }

    pub(crate) fn note_start(&mut self, now: PacingClock) -> Result<(), NtfyError> {
        self.interval = Some(PacingDeadline::after(now, MIN_HOST_INTERVAL)?);
        Ok(())
    }

    pub(crate) fn defer(&mut self, now: PacingClock, delay: Duration) -> Result<(), NtfyError> {
        let next = PacingDeadline::after(now, delay)?;
        self.not_before = Some(match self.not_before {
            Some(old) => old.max_at(next, now),
            None => next,
        });
        Ok(())
    }

    pub(crate) fn restore(
        &mut self,
        not_before_unix_ms: Option<u64>,
        now: PacingClock,
    ) -> Result<(), NtfyError> {
        if let Some(value) = not_before_unix_ms {
            let at = UNIX_EPOCH + Duration::from_millis(value);
            let delay = at.duration_since(now.wall).unwrap_or(Duration::ZERO);
            self.defer(now, delay)?;
        }
        Ok(())
    }

    pub(crate) fn not_before_unix_ms(&self, now: PacingClock) -> Result<Option<u64>, NtfyError> {
        let delay = self.remaining(now)?;
        if delay.is_zero() {
            return Ok(None);
        }
        let at = now
            .wall
            .checked_add(delay)
            .ok_or(NtfyError::ScheduleOverflow)?;
        Ok(Some(unix_ms(at)))
    }
}

/// Why an operation was refused by [`OperationBudget::reserve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BudgetRefusal {
    /// Every operation of the rolling window is spent. Host-wide: nothing may
    /// start until the oldest operation leaves the window.
    Exhausted,
    /// The host still has operations left, but they are held back for the
    /// subscription reserve or for other relationships' own reserves. Only
    /// this relationship and operation kind wait; `retry_after` is when the
    /// same request would first be admitted if nothing else were spent.
    Share { retry_after: Duration },
}

/// Token identifying one live reservation for [`OperationBudget::refund`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reservation(u64);

#[derive(Debug, Clone, Copy)]
struct OperationStart {
    id: Option<Reservation>,
    anchor: Instant,
    /// Elapsed age already accumulated before `anchor` when loaded from disk,
    /// so short post-reboot uptimes never clamp `Instant::checked_sub` to zero.
    prior_age: Duration,
    wall: SystemTime,
    /// A v1 start has no attribution and counts against the host total alone.
    relationship: Option<RelationshipId>,
    operation: Option<NtfyOperation>,
}

impl OperationStart {
    fn age(&self, now: PacingClock) -> Duration {
        let mono_age = self
            .prior_age
            .saturating_add(now.mono.saturating_duration_since(self.anchor));
        let wall_age = now.wall.duration_since(self.wall).unwrap_or(Duration::ZERO);
        mono_age.max(wall_age)
    }
}

/// Read-only view of the rolling window, for diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BudgetUsage {
    /// Operations started inside the rolling window, attributed or not.
    pub used: u32,
    /// The rolling window's maximum.
    pub maximum: u32,
    /// Operations attributed to each relationship in this process lifetime.
    pub per_relationship: BTreeMap<RelationshipId, u32>,
}

/// A rolling, rather than fixed-window, daily bound on actual HTTP attempts.
///
/// The host total is shared by every relationship. Inside it, publishes can
/// never consume the last `maximum / 8` operations, which stay available for
/// subscriptions and reconnects, and no relationship can consume another
/// relationship's untouched `maximum / 16` reserve. A relationship that
/// publishes without ever reaching a healthy path therefore cannot starve
/// another relationship's ability to listen and to complete one exchange.
#[derive(Debug)]
pub(crate) struct OperationBudget {
    starts: VecDeque<OperationStart>,
    maximum: u32,
    relationships: Vec<RelationshipId>,
    next_reservation: u64,
}

impl OperationBudget {
    pub(crate) fn new(maximum: u32) -> Self {
        Self {
            starts: VecDeque::new(),
            maximum,
            relationships: Vec::new(),
            next_reservation: 0,
        }
    }

    /// Relationships whose reserves the budget protects from each other.
    pub(crate) fn with_relationships(
        mut self,
        relationships: impl IntoIterator<Item = RelationshipId>,
    ) -> Self {
        self.relationships = relationships.into_iter().collect();
        self
    }

    pub(crate) fn maximum(&self) -> u32 {
        self.maximum
    }

    fn subscribe_reserve(&self) -> usize {
        self.maximum as usize / 8
    }

    fn relationship_reserve(&self) -> usize {
        self.maximum as usize / 16
    }

    fn prune(&mut self, now: PacingClock) {
        self.starts
            .retain(|start| start.age(now) < OPERATION_WINDOW);
        self.starts
            .make_contiguous()
            .sort_by_key(|start| std::cmp::Reverse(start.age(now)));
    }

    /// Whether one more operation fits when only `starts` remain.
    ///
    /// A subscription inside the relationship's own reserve needs only room in
    /// the host total: it can never be blocked by reserves held for others,
    /// which is what keeps two relationships from waiting on each other when
    /// the window is nearly full of unattributed history after a restart.
    /// For any publish or beyond its own reserve, a relationship must leave every other
    /// relationship's unspent reserve and, for a publish, the unspent
    /// subscription reserve untouched.
    fn admits<'a>(
        &self,
        starts: impl Iterator<Item = &'a OperationStart> + Clone,
        relationship: Option<RelationshipId>,
        operation: NtfyOperation,
    ) -> bool {
        let used = starts.clone().count();
        if used >= self.maximum as usize {
            return false;
        }
        let spent_by = |id: RelationshipId| {
            starts
                .clone()
                .filter(|start| start.relationship == Some(id))
                .count()
        };
        // Only a subscription can claim its own floor unconditionally.
        if operation == NtfyOperation::Subscribe
            && relationship
                .filter(|id| self.relationships.contains(id))
                .is_some_and(|id| spent_by(id) < self.relationship_reserve())
        {
            return true;
        }
        let others: usize = self
            .relationships
            .iter()
            .filter(|other| Some(**other) != relationship)
            .map(|other| self.relationship_reserve().saturating_sub(spent_by(*other)))
            .sum();
        let subscriptions = if operation == NtfyOperation::Publish {
            let spent = starts
                .clone()
                .filter(|start| start.operation == Some(NtfyOperation::Subscribe))
                .count();
            self.subscribe_reserve().saturating_sub(spent)
        } else {
            0
        };
        used + 1 + others + subscriptions <= self.maximum as usize
    }

    pub(crate) fn reserve(
        &mut self,
        now: PacingClock,
        relationship: Option<RelationshipId>,
        operation: NtfyOperation,
    ) -> Result<Reservation, BudgetRefusal> {
        self.prune(now);
        if self.starts.len() >= self.maximum as usize {
            return Err(BudgetRefusal::Exhausted);
        }
        if !self.admits(self.starts.iter(), relationship, operation) {
            // The window is ordered oldest-first by age, so dropping a prefix
            // models time passing. Find the first prefix whose expiry admits
            // this request.
            let retry_after = (1..=self.starts.len())
                .find(|skip| self.admits(self.starts.iter().skip(*skip), relationship, operation))
                .map(|skip| {
                    let last_expired_age = self.starts[skip - 1].age(now);
                    OPERATION_WINDOW.saturating_sub(last_expired_age)
                })
                .unwrap_or(OPERATION_WINDOW);
            return Err(BudgetRefusal::Share { retry_after });
        }
        let id = Reservation(self.next_reservation);
        self.next_reservation = self.next_reservation.wrapping_add(1);
        self.starts.push_back(OperationStart {
            id: Some(id),
            anchor: now.mono,
            prior_age: Duration::ZERO,
            wall: now.wall,
            relationship,
            operation: Some(operation),
        });
        Ok(id)
    }

    /// Return one reservation whose HTTP request provably never left this
    /// host. Never call this for a request that may have reached the server.
    pub(crate) fn refund(&mut self, reservation: Reservation) {
        if let Some(index) = self
            .starts
            .iter()
            .rposition(|start| start.id == Some(reservation))
        {
            self.starts.remove(index);
        }
    }

    /// Earliest delay until the oldest operation leaves this same rolling window.
    pub(crate) fn recovery_delay(&self, now: PacingClock) -> Option<Duration> {
        let mut live = 0usize;
        let mut oldest_age = Duration::ZERO;
        for start in &self.starts {
            let age = start.age(now);
            if age < OPERATION_WINDOW {
                live += 1;
                oldest_age = oldest_age.max(age);
            }
        }
        if live < self.maximum as usize {
            return None;
        }
        Some(OPERATION_WINDOW.saturating_sub(oldest_age))
    }

    pub(crate) fn usage(&self, now: PacingClock) -> BudgetUsage {
        let live = self
            .starts
            .iter()
            .filter(|start| start.age(now) < OPERATION_WINDOW);
        let mut per_relationship = BTreeMap::new();
        let mut used = 0u32;
        for start in live {
            used = used.saturating_add(1);
            if let Some(relationship) = start.relationship {
                *per_relationship.entry(relationship).or_insert(0u32) += 1;
            }
        }
        BudgetUsage {
            used,
            maximum: self.maximum,
            per_relationship,
        }
    }

    #[cfg(test)]
    pub(crate) fn restore(&mut self, starts_unix_ms: &[u64], now: PacingClock) {
        self.restore_attributed(starts_unix_ms, &[], now);
    }

    pub(crate) fn restore_attributed(
        &mut self,
        starts_unix_ms: &[u64],
        attribution: &[Option<Attribution>],
        now: PacingClock,
    ) {
        for (i, value) in starts_unix_ms.iter().enumerate() {
            let owner = attribution.get(i).and_then(Option::as_ref);
            let started = (UNIX_EPOCH + Duration::from_millis(*value)).min(now.wall);
            let age = now.wall.duration_since(started).unwrap_or(Duration::ZERO);
            if age >= OPERATION_WINDOW {
                continue;
            }
            self.starts.push_back(OperationStart {
                id: None,
                anchor: now.mono,
                prior_age: age,
                wall: started,
                relationship: owner.and_then(|a| a.relationship),
                operation: owner.map(|a| a.operation),
            });
        }
        self.starts
            .make_contiguous()
            .sort_by_key(|start| std::cmp::Reverse(start.age(now)));
    }

    pub(crate) fn attribution(&self, now: PacingClock) -> Vec<Option<Attribution>> {
        self.starts
            .iter()
            .filter(|s| s.age(now) < OPERATION_WINDOW)
            .map(|s| {
                s.operation.map(|operation| Attribution {
                    relationship: s.relationship,
                    operation,
                })
            })
            .collect()
    }

    pub(crate) fn starts_unix_ms(&self, now: PacingClock) -> Vec<u64> {
        self.starts
            .iter()
            .filter(|started| started.age(now) < OPERATION_WINDOW)
            .map(|started| {
                let age = started.age(now);
                unix_ms(now.wall.checked_sub(age).unwrap_or(UNIX_EPOCH))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;

    fn test_clock() -> PacingClock {
        PacingClock::at(
            Instant::now(),
            UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        )
    }

    #[test]
    fn host_gate_paces_every_operation_and_obeys_retry_after() {
        let start = test_clock();
        let mut gate = HostGate::default();
        assert_eq!(gate.ready_at(start).unwrap(), start.mono);
        gate.note_start(start).unwrap();
        assert_eq!(
            gate.ready_at(start.advance(Duration::from_secs(1)))
                .unwrap(),
            start.mono + MIN_HOST_INTERVAL
        );
        gate.defer(start, Duration::from_secs(120)).unwrap();
        assert_eq!(
            gate.ready_at(start.advance(MIN_HOST_INTERVAL)).unwrap(),
            start.mono + Duration::from_secs(120)
        );
        assert_eq!(reconnect_delay(1), Duration::from_secs(30));
        assert_eq!(reconnect_delay(2), Duration::from_secs(60));
        assert_eq!(reconnect_delay(16), MAX_RECONNECT_DELAY);
    }

    #[test]
    fn rolling_daily_budget_is_bounded_and_expires() {
        let start = test_clock();
        let mut budget = OperationBudget::new(2);
        budget.reserve(start, None, NtfyOperation::Publish).unwrap();
        budget
            .reserve(
                start.advance(Duration::from_secs(30)),
                None,
                NtfyOperation::Publish,
            )
            .unwrap();
        assert_eq!(
            budget.reserve(
                start.advance(Duration::from_secs(60)),
                None,
                NtfyOperation::Publish
            ),
            Err(BudgetRefusal::Exhausted)
        );
        assert_eq!(
            budget.recovery_delay(start.advance(Duration::from_secs(60))),
            Some(OPERATION_WINDOW - Duration::from_secs(60))
        );
        budget
            .reserve(
                start.advance(OPERATION_WINDOW),
                None,
                NtfyOperation::Publish,
            )
            .unwrap();
    }

    fn rel(byte: u8) -> RelationshipId {
        RelationshipId::from_bytes([byte; 16])
    }

    #[test]
    fn one_publishing_relationship_cannot_spend_another_relationships_reserve() {
        let start = test_clock();
        let (noisy, quiet) = (rel(1), rel(2));
        let mut budget = OperationBudget::new(128).with_relationships([noisy, quiet]);
        let mut spent = 0;
        while budget
            .reserve(
                start.advance(Duration::from_secs(spent)),
                Some(noisy),
                NtfyOperation::Publish,
            )
            .is_ok()
        {
            spent += 1;
        }
        // 128 minus the 16 subscription reserve minus the quiet peer's 8.
        assert_eq!(spent, 104);
        let at = start.advance(Duration::from_secs(spent));
        let Err(BudgetRefusal::Share { retry_after }) =
            budget.reserve(at, Some(noisy), NtfyOperation::Publish)
        else {
            panic!("expected a relationship-scoped refusal");
        };
        // The first of its own starts has to leave the window first.
        assert_eq!(retry_after, OPERATION_WINDOW - Duration::from_secs(spent));
        // The quiet relationship can still listen and complete an exchange.
        budget
            .reserve(at, Some(quiet), NtfyOperation::Subscribe)
            .unwrap();
        budget
            .reserve(at, Some(quiet), NtfyOperation::Publish)
            .unwrap();
        budget
            .reserve(at, Some(quiet), NtfyOperation::Publish)
            .unwrap();
        // Reconnects stay possible for the noisy relationship too, out of the
        // subscription reserve that publishes can never reach.
        budget
            .reserve(at, Some(noisy), NtfyOperation::Subscribe)
            .unwrap();
        assert_eq!(budget.usage(at).per_relationship[&quiet], 3);
        assert_eq!(budget.usage(at).used, 108);
    }

    #[test]
    fn snapshot_migration_preserves_legacy_history_and_requires_complete_attribution() {
        let mut snapshot: PacingSnapshot = serde_json::from_str(r#"{"version":1,"operation_starts_unix_ms":[1800000000000],"not_before_unix_ms":null,"reason":null}"#).unwrap();
        snapshot.validate(128).unwrap();
        let mut budget = OperationBudget::new(128);
        let now = test_clock();
        budget.restore_attributed(
            &snapshot.operation_starts_unix_ms,
            &snapshot.attribution,
            now,
        );
        assert_eq!(budget.usage(now).used, 1);
        snapshot.version = PACING_SNAPSHOT_VERSION;
        assert!(snapshot.validate(128).is_err());
        snapshot.attribution = budget.attribution(now);
        snapshot.validate(128).unwrap();
        assert!(snapshot.attribution[0].is_none());
    }

    #[test]
    fn restored_history_never_makes_relationships_wait_on_each_others_reserve() {
        let start = test_clock();
        let (a, b) = (rel(1), rel(2));
        let mut budget = OperationBudget::new(128).with_relationships([a, b]);
        let history = (0..127u64)
            .map(|i| 1_800_000_000_000 - 3_600_000 + i)
            .collect::<Vec<_>>();
        budget.restore(&history, start);
        assert!(matches!(
            budget.reserve(start, Some(b), NtfyOperation::Publish),
            Err(BudgetRefusal::Share { .. })
        ));
        // One free operation: either relationship may take it from its own
        // reserve, instead of both waiting for nine more to expire.
        budget
            .reserve(start, Some(b), NtfyOperation::Subscribe)
            .unwrap();
        assert_eq!(
            budget.reserve(start, Some(a), NtfyOperation::Subscribe),
            Err(BudgetRefusal::Exhausted)
        );
        assert_eq!(budget.starts_unix_ms(start).len(), 128);
    }

    #[test]
    fn beyond_its_own_reserve_a_relationship_leaves_the_others_reserve_alone() {
        let start = test_clock();
        let (a, b) = (rel(1), rel(2));
        let mut budget = OperationBudget::new(128).with_relationships([a, b]);
        let history = (0..96u64)
            .map(|i| 1_800_000_000_000 - 3_600_000 + i)
            .collect::<Vec<_>>();
        budget.restore(&history, start);
        let mut spent = 0;
        while budget
            .reserve(start, Some(a), NtfyOperation::Publish)
            .is_ok()
        {
            spent += 1;
        }
        // Its own 8 only: a ninth would need 104 + 1 + 8 (b) + 16 (subscriptions)
        // to fit in 128.
        assert_eq!(spent, 8);
        for _ in 0..8 {
            budget
                .reserve(start, Some(b), NtfyOperation::Publish)
                .unwrap();
        }
    }

    #[test]
    fn a_refund_returns_exactly_the_one_reservation() {
        let start = test_clock();
        let mut budget = OperationBudget::new(1);
        let reservation = budget.reserve(start, None, NtfyOperation::Publish).unwrap();
        assert_eq!(
            budget.reserve(start, None, NtfyOperation::Publish),
            Err(BudgetRefusal::Exhausted)
        );
        budget.refund(reservation);
        budget.reserve(start, None, NtfyOperation::Publish).unwrap();
    }

    #[test]
    fn system_sleep_advances_budget_and_gate_without_shifting_persisted_timestamps() {
        let start = test_clock();
        // Nineteen-hour-old history restored onto a freshly booted host whose
        // monotonic Instant has not accumulated 19 hours yet.
        let history_ms = 1_800_000_000_000 - 19 * 3_600_000;
        let history = (0..119u64)
            .map(|i| history_ms + i * 1_000)
            .collect::<Vec<_>>();
        let mut budget = OperationBudget::new(128);
        budget.restore(&history, start);
        for i in 0..9u64 {
            let at = start.advance(Duration::from_secs(30 * (i + 1)));
            budget.reserve(at, None, NtfyOperation::Subscribe).unwrap();
        }
        let before_sleep = start.advance(Duration::from_secs(300));
        let mut gate = HostGate::default();
        gate.defer(before_sleep, Duration::from_secs(3_600))
            .unwrap();
        let expected_not_before = gate.not_before_unix_ms(before_sleep).unwrap();

        // Two hours of clamshell sleep: wall clock advances 2 hours while the
        // monotonic clock moves only 1 second.
        let mid_sleep = PacingClock::at(
            before_sleep.mono + Duration::from_secs(1),
            before_sleep.wall + Duration::from_secs(2 * 3_600),
        );
        assert_eq!(gate.remaining(mid_sleep).unwrap(), Duration::ZERO);
        assert_eq!(gate.not_before_unix_ms(mid_sleep).unwrap(), None);
        let persisted = budget.starts_unix_ms(mid_sleep);
        assert_eq!(
            &persisted[..119],
            &history[..],
            "sleeping must never rewrite historical start timestamps into the future"
        );

        // Halfway through a longer defer, the persisted boundary stays pinned.
        gate.defer(before_sleep, Duration::from_secs(4 * 3_600))
            .unwrap();
        assert_eq!(
            gate.not_before_unix_ms(mid_sleep).unwrap(),
            Some(expected_not_before.unwrap() + 3 * 3_600_000)
        );

        // Six hours of sleep puts the 19-hour-old history past 24 hours even
        // though Instant moved by only 2 seconds.
        let after_sleep = PacingClock::at(
            before_sleep.mono + Duration::from_secs(2),
            before_sleep.wall + Duration::from_secs(6 * 3_600),
        );
        assert_eq!(budget.usage(after_sleep).used, 9);
        assert_eq!(budget.starts_unix_ms(after_sleep).len(), 9);
        budget
            .reserve(after_sleep, None, NtfyOperation::Publish)
            .unwrap();
    }

    #[test]
    fn backward_wall_clock_jump_never_rewinds_budget_or_extends_gate() {
        let start = test_clock();
        let mut gate = HostGate::default();
        let mut budget = OperationBudget::new(1);
        budget.reserve(start, None, NtfyOperation::Publish).unwrap();
        gate.defer(start, Duration::from_secs(120)).unwrap();

        // NTP steps the system clock back by an hour after 90 awake seconds.
        let stepped_back = PacingClock::at(
            start.mono + Duration::from_secs(90),
            start.wall - Duration::from_secs(3_600),
        );
        assert_eq!(
            gate.remaining(stepped_back).unwrap(),
            Duration::from_secs(30),
            "monotonic progress still bounds the gate when wall time jumps back"
        );
        let expired_mono = PacingClock::at(
            start.mono + OPERATION_WINDOW,
            start.wall - Duration::from_secs(3_600),
        );
        assert_eq!(budget.usage(expired_mono).used, 0);
        budget
            .reserve(expired_mono, None, NtfyOperation::Publish)
            .unwrap();
    }
    #[test]
    fn retry_after_accepts_delta_and_http_date() {
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert_eq!(parse_retry_after("45", now), Some(Duration::from_secs(45)));
        let later = httpdate::fmt_http_date(now + Duration::from_secs(60));
        assert_eq!(
            parse_retry_after(&later, now),
            Some(Duration::from_secs(60))
        );
        assert_eq!(parse_retry_after("not-a-date", now), None);
    }
}
