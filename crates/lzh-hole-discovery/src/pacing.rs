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
const PACING_SNAPSHOT_VERSION: u32 = 1;

/// Non-secret wall-clock representation used to preserve pacing across process
/// restarts. Monotonic clocks still drive all waits inside a running process.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PacingSnapshot {
    pub(crate) version: u32,
    pub(crate) operation_starts_unix_ms: Vec<u64>,
    pub(crate) not_before_unix_ms: Option<u64>,
    pub(crate) reason: Option<String>,
}

impl PacingSnapshot {
    pub(crate) fn empty() -> Self {
        Self {
            version: PACING_SNAPSHOT_VERSION,
            operation_starts_unix_ms: Vec::new(),
            not_before_unix_ms: None,
            reason: None,
        }
    }

    pub(crate) fn validate(&self, maximum: u32) -> Result<(), String> {
        if self.version != PACING_SNAPSHOT_VERSION {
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

/// Per-host operation gate shared by the initial subscribe, reconnects and posts.
#[derive(Debug, Default)]
pub(crate) struct HostGate {
    last_start: Option<Instant>,
    not_before: Option<Instant>,
}

impl HostGate {
    pub(crate) fn ready_at(&self, now: Instant) -> Result<Instant, NtfyError> {
        let interval_at = match self.last_start {
            Some(last) => Some(
                last.checked_add(MIN_HOST_INTERVAL)
                    .ok_or(NtfyError::ScheduleOverflow)?,
            ),
            None => None,
        };
        Ok(interval_at
            .into_iter()
            .chain(self.not_before)
            .fold(now, Instant::max))
    }

    pub(crate) fn note_start(&mut self, now: Instant) {
        self.last_start = Some(now);
    }

    pub(crate) fn defer(&mut self, now: Instant, delay: Duration) -> Result<(), NtfyError> {
        let at = now.checked_add(delay).ok_or(NtfyError::ScheduleOverflow)?;
        self.not_before = Some(self.not_before.map_or(at, |old| old.max(at)));
        Ok(())
    }

    pub(crate) fn remaining(&self, now: Instant) -> Result<Duration, NtfyError> {
        Ok(self.ready_at(now)?.saturating_duration_since(now))
    }

    pub(crate) fn restore(
        &mut self,
        not_before_unix_ms: Option<u64>,
        now: Instant,
        wall_now: SystemTime,
    ) -> Result<(), NtfyError> {
        if let Some(value) = not_before_unix_ms {
            let at = UNIX_EPOCH + Duration::from_millis(value);
            let delay = at.duration_since(wall_now).unwrap_or(Duration::ZERO);
            self.defer(now, delay)?;
        }
        Ok(())
    }

    pub(crate) fn not_before_unix_ms(
        &self,
        now: Instant,
        wall_now: SystemTime,
    ) -> Result<Option<u64>, NtfyError> {
        let delay = self.remaining(now)?;
        if delay.is_zero() {
            return Ok(None);
        }
        let at = wall_now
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

#[derive(Debug, Clone, Copy)]
struct OperationStart {
    at: Instant,
    /// Attribution exists only in memory. Starts restored from the durable
    /// snapshot are unattributed and count against the host total alone.
    relationship: Option<RelationshipId>,
    operation: Option<NtfyOperation>,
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
}

impl OperationBudget {
    pub(crate) fn new(maximum: u32) -> Self {
        Self {
            starts: VecDeque::new(),
            maximum,
            relationships: Vec::new(),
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

    fn prune(&mut self, now: Instant) {
        while self
            .starts
            .front()
            .is_some_and(|start| now.duration_since(start.at) >= OPERATION_WINDOW)
        {
            self.starts.pop_front();
        }
    }

    /// Whether one more operation fits when only `starts` remain.
    ///
    /// An operation inside the relationship's own reserve needs only room in
    /// the host total: it can never be blocked by reserves held for others,
    /// which is what keeps two relationships from waiting on each other when
    /// the window is nearly full of unattributed history after a restart.
    /// Beyond its own reserve, a relationship must leave every other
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
        if relationship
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
        now: Instant,
        relationship: Option<RelationshipId>,
        operation: NtfyOperation,
    ) -> Result<Instant, BudgetRefusal> {
        self.prune(now);
        if self.starts.len() >= self.maximum as usize {
            return Err(BudgetRefusal::Exhausted);
        }
        if !self.admits(self.starts.iter(), relationship, operation) {
            // The window is ordered by start, so dropping a prefix models time
            // passing. Find the first prefix whose expiry admits this request.
            let retry_after = (1..=self.starts.len())
                .find(|skip| self.admits(self.starts.iter().skip(*skip), relationship, operation))
                .map(|skip| {
                    let last_expired = self.starts[skip - 1].at;
                    OPERATION_WINDOW.saturating_sub(now.duration_since(last_expired))
                })
                .unwrap_or(OPERATION_WINDOW);
            return Err(BudgetRefusal::Share { retry_after });
        }
        self.starts.push_back(OperationStart {
            at: now,
            relationship,
            operation: Some(operation),
        });
        Ok(now)
    }

    /// Return one reservation whose HTTP request provably never left this
    /// host. Never call this for a request that may have reached the server.
    pub(crate) fn refund(&mut self, reserved_at: Instant) {
        if let Some(index) = self
            .starts
            .iter()
            .rposition(|start| start.at == reserved_at)
        {
            self.starts.remove(index);
        }
    }

    /// Earliest delay until the oldest operation leaves this same rolling window.
    pub(crate) fn recovery_delay(&self, now: Instant) -> Option<Duration> {
        if self.starts.len() < self.maximum as usize {
            return None;
        }
        self.starts
            .front()
            .map(|oldest| OPERATION_WINDOW.saturating_sub(now.duration_since(oldest.at)))
    }

    pub(crate) fn usage(&self, now: Instant) -> BudgetUsage {
        let live = self
            .starts
            .iter()
            .filter(|start| now.saturating_duration_since(start.at) < OPERATION_WINDOW);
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

    pub(crate) fn restore(&mut self, starts_unix_ms: &[u64], now: Instant, wall_now: SystemTime) {
        for value in starts_unix_ms {
            let started = UNIX_EPOCH + Duration::from_millis(*value);
            let age = wall_now.duration_since(started).unwrap_or(Duration::ZERO);
            if age >= OPERATION_WINDOW {
                continue;
            }
            let monotonic = now.checked_sub(age).unwrap_or(now);
            self.starts.push_back(OperationStart {
                at: monotonic,
                relationship: None,
                operation: None,
            });
        }
        self.starts.make_contiguous().sort_by_key(|start| start.at);
    }

    pub(crate) fn starts_unix_ms(&self, now: Instant, wall_now: SystemTime) -> Vec<u64> {
        self.starts
            .iter()
            .map(|started| {
                let age = now.saturating_duration_since(started.at);
                unix_ms(wall_now.checked_sub(age).unwrap_or(UNIX_EPOCH))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;

    #[test]
    fn host_gate_paces_every_operation_and_obeys_retry_after() {
        let start = Instant::now();
        let mut gate = HostGate::default();
        assert_eq!(gate.ready_at(start).unwrap(), start);
        gate.note_start(start);
        assert_eq!(
            gate.ready_at(start + Duration::from_secs(1)).unwrap(),
            start + MIN_HOST_INTERVAL
        );
        gate.defer(start, Duration::from_secs(120)).unwrap();
        assert_eq!(
            gate.ready_at(start + MIN_HOST_INTERVAL).unwrap(),
            start + Duration::from_secs(120)
        );
        assert_eq!(reconnect_delay(1), Duration::from_secs(30));
        assert_eq!(reconnect_delay(2), Duration::from_secs(60));
        assert_eq!(reconnect_delay(16), MAX_RECONNECT_DELAY);
    }

    #[test]
    fn rolling_daily_budget_is_bounded_and_expires() {
        let start = Instant::now();
        let mut budget = OperationBudget::new(2);
        budget.reserve(start, None, NtfyOperation::Publish).unwrap();
        budget
            .reserve(
                start + Duration::from_secs(30),
                None,
                NtfyOperation::Publish,
            )
            .unwrap();
        assert_eq!(
            budget.reserve(
                start + Duration::from_secs(60),
                None,
                NtfyOperation::Publish
            ),
            Err(BudgetRefusal::Exhausted)
        );
        assert_eq!(
            budget.recovery_delay(start + Duration::from_secs(60)),
            Some(OPERATION_WINDOW - Duration::from_secs(60))
        );
        budget
            .reserve(start + OPERATION_WINDOW, None, NtfyOperation::Publish)
            .unwrap();
    }

    fn rel(byte: u8) -> RelationshipId {
        RelationshipId::from_bytes([byte; 16])
    }

    #[test]
    fn one_publishing_relationship_cannot_spend_another_relationships_reserve() {
        let start = Instant::now();
        let (noisy, quiet) = (rel(1), rel(2));
        let mut budget = OperationBudget::new(128).with_relationships([noisy, quiet]);
        let mut spent = 0;
        while budget
            .reserve(
                start + Duration::from_secs(spent),
                Some(noisy),
                NtfyOperation::Publish,
            )
            .is_ok()
        {
            spent += 1;
        }
        // 128 minus the 16 subscription reserve minus the quiet peer's 8.
        assert_eq!(spent, 104);
        let at = start + Duration::from_secs(spent);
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
    fn restored_history_never_makes_relationships_wait_on_each_others_reserve() {
        let start = Instant::now();
        let wall = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let (a, b) = (rel(1), rel(2));
        let mut budget = OperationBudget::new(128).with_relationships([a, b]);
        let history = (0..127u64)
            .map(|i| 1_800_000_000_000 - 3_600_000 + i)
            .collect::<Vec<_>>();
        budget.restore(&history, start, wall);
        // One free operation: either relationship may take it from its own
        // reserve, instead of both waiting for nine more to expire.
        budget
            .reserve(start, Some(b), NtfyOperation::Subscribe)
            .unwrap();
        assert_eq!(
            budget.reserve(start, Some(a), NtfyOperation::Subscribe),
            Err(BudgetRefusal::Exhausted)
        );
        assert_eq!(budget.starts_unix_ms(start, wall).len(), 128);
    }

    #[test]
    fn beyond_its_own_reserve_a_relationship_leaves_the_others_reserve_alone() {
        let start = Instant::now();
        let wall = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let (a, b) = (rel(1), rel(2));
        let mut budget = OperationBudget::new(128).with_relationships([a, b]);
        let history = (0..100u64)
            .map(|i| 1_800_000_000_000 - 3_600_000 + i)
            .collect::<Vec<_>>();
        budget.restore(&history, start, wall);
        let mut spent = 0;
        while budget
            .reserve(start, Some(a), NtfyOperation::Publish)
            .is_ok()
        {
            spent += 1;
        }
        // Its own 8 only: a ninth would need 108 + 1 + 8 (b) + 16 (subscriptions)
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
        let start = Instant::now();
        let mut budget = OperationBudget::new(1);
        let at = budget.reserve(start, None, NtfyOperation::Publish).unwrap();
        assert_eq!(
            budget.reserve(start, None, NtfyOperation::Publish),
            Err(BudgetRefusal::Exhausted)
        );
        budget.refund(at);
        budget.reserve(start, None, NtfyOperation::Publish).unwrap();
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
