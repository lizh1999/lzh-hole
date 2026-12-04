//! Node-level public discovery state, independent of sockets, store and recovery.
//!
//! Everything here is shared by the whole node and independent of how many
//! peers exist: per-socket STUN transactions, our own public mappings and NAT
//! mapping behaviour. Per-relationship candidate hints, anti-rollback high-water
//! marks and request pacing live in [`crate::peer_public::PeerPublic`], one
//! instance per relationship.
//!
//! Service executes `StunSend` on the indicated retained data socket, supplies
//! fresh random transactions, and reports send failure. A bad reply never
//! consumes a pending transaction. Timers use monotonic milliseconds; signed
//! contact timestamps remain explicit UNIX milliseconds. Existing ntfy pacing
//! and `ExchangeTracker` still gate all public HTTP/signaling effects.

use crate::{
    nat_behavior::{MappingBehavior, MappingSample, NatProfile, classify_mapping},
    stun::{StunError, TRANSACTION_ID_LEN, build_binding_request, parse_binding_response_from},
};
use lzh_hole_types::Endpoint;
use std::{collections::BTreeMap, net::SocketAddrV4};

pub const MAX_PUBLIC_TRANSPORTS: usize = 16;
pub const MAX_STUN_SERVERS: usize = 8;
pub const MAX_SOCKET_MAPPINGS: usize = 8;
pub const STUN_TIMEOUT_MS: u64 = 3_000;
pub const STUN_INTERVAL_MS: u64 = 5_000;
/// Slower keepalive once NAT mapping is classified and a path is steady,
/// keeping 30-60s carrier NAT bindings alive without noisy traffic.
pub const STUN_STEADY_INTERVAL_MS: u64 = 25_000;
pub const STUN_MAPPING_TTL_MS: u64 = 120_000;
/// Maximum parallel Binding requests on one socket while classifying NAT or
/// recovering from a network change.
pub const MAX_CONCURRENT_STUN: usize = 3;
/// Consecutive timeouts before a STUN server enters temporary cooldown.
pub const STUN_SERVER_FAILURE_THRESHOLD: u32 = 3;
pub const STUN_SERVER_COOLDOWN_MIN_MS: u64 = 60_000;
pub const STUN_SERVER_COOLDOWN_MAX_MS: u64 = 300_000;

/// Opaque socket identity; the integrator maps its `TransportId.0` here.
pub type PublicTransportId = u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunSend {
    pub transport: PublicTransportId,
    pub server: SocketAddrV4,
    pub transaction: [u8; TRANSACTION_ID_LEN],
    pub packet: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicMapping {
    pub transport: PublicTransportId,
    pub endpoint: Endpoint,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingStun {
    transaction: [u8; TRANSACTION_ID_LEN],
    server: SocketAddrV4,
    expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ServerHealth {
    consecutive_failures: u32,
    cooldown_until_ms: u64,
}

impl ServerHealth {
    fn note_failure(&mut self, now_ms: u64) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= STUN_SERVER_FAILURE_THRESHOLD {
            let shift = (self.consecutive_failures - STUN_SERVER_FAILURE_THRESHOLD).min(3);
            let cooldown = STUN_SERVER_COOLDOWN_MIN_MS
                .saturating_mul(1u64 << shift)
                .min(STUN_SERVER_COOLDOWN_MAX_MS);
            self.cooldown_until_ms = now_ms.saturating_add(cooldown);
        }
    }

    fn in_cooldown(&self, now_ms: u64) -> bool {
        now_ms < self.cooldown_until_ms
    }
}

#[derive(Debug)]
struct SocketDiscovery {
    servers: Vec<SocketAddrV4>,
    next_server: usize,
    /// Bounded by `servers.len()` (`<= MAX_STUN_SERVERS`).
    pending: BTreeMap<SocketAddrV4, PendingStun>,
    next_probe_ms: u64,
    mappings: BTreeMap<Endpoint, u64>,
    /// Newest mapping observed per STUN server, which is what makes
    /// endpoint-independent and endpoint-dependent mapping distinguishable.
    /// Bounded by the server list, which `add_transport` already caps.
    samples: BTreeMap<SocketAddrV4, MappingSample>,
    server_health: BTreeMap<SocketAddrV4, ServerHealth>,
    consecutive_timeouts: u32,
}

impl SocketDiscovery {
    fn expire(&mut self, now_ms: u64) {
        self.mappings.retain(|_, expiry| *expiry > now_ms);
        let expired_servers: Vec<SocketAddrV4> = self
            .pending
            .iter()
            .filter_map(|(server, pending)| (pending.expires_at_ms <= now_ms).then_some(*server))
            .collect();
        if !expired_servers.is_empty() {
            for server in expired_servers {
                self.pending.remove(&server);
                self.server_health
                    .entry(server)
                    .or_default()
                    .note_failure(now_ms);
                self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
            }
            if self.pending.is_empty() {
                self.next_probe_ms = now_ms.saturating_add(STUN_INTERVAL_MS);
            }
        }
    }

    fn pick_next_server(&mut self, now_ms: u64) -> Option<SocketAddrV4> {
        if self.servers.is_empty() {
            return None;
        }
        let len = self.servers.len();
        for offset in 0..len {
            let idx = (self.next_server + offset) % len;
            let server = self.servers[idx];
            if self.pending.contains_key(&server) {
                continue;
            }
            let cooled = self
                .server_health
                .get(&server)
                .is_some_and(|health| health.in_cooldown(now_ms));
            if !cooled {
                self.next_server = (idx + 1) % len;
                return Some(server);
            }
        }
        // Fallback: if every server is in cooldown, pick the non-pending one
        // whose cooldown expires soonest so a transient outage still recovers.
        let best = (0..len)
            .map(|offset| (self.next_server + offset) % len)
            .filter(|idx| !self.pending.contains_key(&self.servers[*idx]))
            .min_by_key(|idx| {
                self.server_health
                    .get(&self.servers[*idx])
                    .map_or(0, |health| health.cooldown_until_ms)
            });
        best.map(|idx| {
            self.next_server = (idx + 1) % len;
            self.servers[idx]
        })
    }
}

#[derive(Debug)]
pub struct PublicDiscovery {
    sockets: BTreeMap<PublicTransportId, SocketDiscovery>,
}

impl Default for PublicDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

impl PublicDiscovery {
    pub fn new() -> Self {
        Self {
            sockets: BTreeMap::new(),
        }
    }

    /// Register once per retained socket generation.
    pub fn add_transport(
        &mut self,
        transport: PublicTransportId,
        servers: Vec<SocketAddrV4>,
        now_ms: u64,
    ) -> bool {
        if self.sockets.contains_key(&transport)
            || self.sockets.len() >= MAX_PUBLIC_TRANSPORTS
            || servers.len() > MAX_STUN_SERVERS
            || servers.iter().any(|s| s.port() == 0)
        {
            return false;
        }
        self.sockets.insert(
            transport,
            SocketDiscovery {
                servers,
                next_server: 0,
                pending: BTreeMap::new(),
                next_probe_ms: now_ms,
                mappings: BTreeMap::new(),
                samples: BTreeMap::new(),
                server_health: BTreeMap::new(),
                consecutive_timeouts: 0,
            },
        );
        true
    }

    pub fn remove_transport(&mut self, transport: PublicTransportId) {
        self.sockets.remove(&transport);
    }

    /// Single-request probe used by deterministic tests and steady rotation.
    pub fn start_stun(
        &mut self,
        transport: PublicTransportId,
        transaction: [u8; TRANSACTION_ID_LEN],
        now_ms: u64,
    ) -> Result<Option<StunSend>, StunError> {
        let Some(socket) = self.sockets.get_mut(&transport) else {
            return Ok(None);
        };
        socket.expire(now_ms);
        if !socket.pending.is_empty() || now_ms < socket.next_probe_ms || socket.servers.is_empty()
        {
            return Ok(None);
        }
        let Some(server) = socket.pick_next_server(now_ms) else {
            return Ok(None);
        };
        let packet = build_binding_request(&transaction)?;
        socket.pending.insert(
            server,
            PendingStun {
                transaction,
                server,
                expires_at_ms: now_ms.saturating_add(STUN_TIMEOUT_MS),
            },
        );
        Ok(Some(StunSend {
            transport,
            server,
            transaction,
            packet,
        }))
    }

    /// Start bounded STUN probing on one retained socket.
    ///
    /// While NAT mapping behaviour is `Unknown` or no public mapping is held
    /// yet, up to `MAX_CONCURRENT_STUN` distinct non-cooled-down STUN seeds are
    /// queried concurrently on the same socket so classification finishes in one
    /// round trip instead of multiple 5-second intervals. Once classified,
    /// probing falls back to one rotation probe per interval (`STUN_STEADY_INTERVAL_MS`
    /// when `steady` is true).
    pub fn start_stun_batch(
        &mut self,
        transport: PublicTransportId,
        now_ms: u64,
        steady: bool,
        mut next_tx: impl FnMut() -> Option<[u8; TRANSACTION_ID_LEN]>,
    ) -> Result<Vec<StunSend>, StunError> {
        let is_unknown = self.mapping_behavior(transport).mapping == MappingBehavior::Unknown;
        let Some(socket) = self.sockets.get_mut(&transport) else {
            return Ok(Vec::new());
        };
        socket.expire(now_ms);
        if socket.servers.is_empty() || now_ms < socket.next_probe_ms {
            return Ok(Vec::new());
        }
        let burst = is_unknown || socket.mappings.is_empty();
        if !burst && !socket.pending.is_empty() {
            return Ok(Vec::new());
        }
        let target_count = if burst {
            let max = MAX_CONCURRENT_STUN.min(socket.servers.len());
            max.saturating_sub(socket.pending.len())
        } else {
            1
        };
        if target_count == 0 {
            return Ok(Vec::new());
        }
        let mut sends = Vec::with_capacity(target_count);
        for _ in 0..target_count {
            // In burst mode, prefer only servers not in cooldown once at least
            // one request is already queued so a known-dead seed isn't retried
            // prematurely alongside healthy ones.
            if burst && !socket.pending.is_empty() {
                let any_healthy = socket.servers.iter().any(|server| {
                    !socket.pending.contains_key(server)
                        && !socket
                            .server_health
                            .get(server)
                            .is_some_and(|health| health.in_cooldown(now_ms))
                });
                if !any_healthy {
                    break;
                }
            }
            let Some(server) = socket.pick_next_server(now_ms) else {
                break;
            };
            let Some(transaction) = next_tx() else {
                break;
            };
            let packet = build_binding_request(&transaction)?;
            socket.pending.insert(
                server,
                PendingStun {
                    transaction,
                    server,
                    expires_at_ms: now_ms.saturating_add(STUN_TIMEOUT_MS),
                },
            );
            sends.push(StunSend {
                transport,
                server,
                transaction,
                packet,
            });
        }
        if !sends.is_empty() {
            let interval = if burst || !steady {
                STUN_INTERVAL_MS
            } else {
                STUN_STEADY_INTERVAL_MS
            };
            socket.next_probe_ms = now_ms.saturating_add(interval);
        }
        Ok(sends)
    }

    /// Only the matching send failure can cancel a pending effect.
    pub fn stun_send_failed(
        &mut self,
        transport: PublicTransportId,
        transaction: [u8; TRANSACTION_ID_LEN],
        now_ms: u64,
    ) {
        if let Some(socket) = self.sockets.get_mut(&transport)
            && let Some(server) = socket.pending.iter().find_map(|(server, pending)| {
                (pending.transaction == transaction).then_some(*server)
            })
        {
            socket.pending.remove(&server);
            socket
                .server_health
                .entry(server)
                .or_default()
                .note_failure(now_ms);
            if socket.pending.is_empty() {
                socket.next_probe_ms = now_ms.saturating_add(STUN_INTERVAL_MS);
            }
        }
    }

    pub fn receive_stun(
        &mut self,
        transport: PublicTransportId,
        source: SocketAddrV4,
        packet: &[u8],
        now_ms: u64,
    ) -> Result<Option<PublicMapping>, StunError> {
        let Some(socket) = self.sockets.get_mut(&transport) else {
            return Ok(None);
        };
        socket.expire(now_ms);
        let request = match socket.pending.get(&source).copied() {
            Some(request) => request,
            None => {
                let Some(request) = socket.pending.values().next().copied() else {
                    return Ok(None);
                };
                request
            }
        };
        let response =
            parse_binding_response_from(packet, &request.transaction, request.server, source)?;
        let servers = socket
            .servers
            .iter()
            .map(|s| Endpoint::new(*s.ip(), s.port()))
            .collect::<Vec<_>>();
        crate::candidate::validate_publishable(&response.mapped, &servers)
            .map_err(StunError::InvalidMapping)?;
        socket.pending.remove(&request.server);
        socket.server_health.remove(&request.server);
        socket.consecutive_timeouts = 0;
        if socket.pending.is_empty() {
            socket.next_probe_ms = socket
                .next_probe_ms
                .max(now_ms.saturating_add(STUN_INTERVAL_MS));
        }
        let expires_at_ms = now_ms.saturating_add(STUN_MAPPING_TTL_MS);
        if !socket.mappings.contains_key(&response.mapped)
            && socket.mappings.len() >= MAX_SOCKET_MAPPINGS
            && let Some(oldest) = socket
                .mappings
                .iter()
                .min_by_key(|(_, expiry)| **expiry)
                .map(|(endpoint, _)| *endpoint)
        {
            socket.mappings.remove(&oldest);
        }
        socket.mappings.insert(response.mapped, expires_at_ms);
        // Record which destination produced which external endpoint. This is
        // the only place endpoint-dependent mapping can be told apart from
        // endpoint-independent mapping, and it costs no extra packet: the
        // server rotation already queries several destinations in turn.
        socket.samples.insert(
            request.server,
            MappingSample {
                destination: *request.server.ip(),
                mapped_ip: response.mapped.ip,
                port: response.mapped.port,
                observed_at_ms: now_ms,
            },
        );
        Ok(Some(PublicMapping {
            transport,
            endpoint: response.mapped,
            expires_at_ms,
        }))
    }

    pub fn own_mappings(&self, now_ms: u64) -> Vec<PublicMapping> {
        self.sockets
            .iter()
            .flat_map(|(transport, socket)| {
                socket
                    .mappings
                    .iter()
                    .filter_map(move |(endpoint, expiry)| {
                        (*expiry > now_ms).then_some(PublicMapping {
                            transport: *transport,
                            endpoint: *endpoint,
                            expires_at_ms: *expiry,
                        })
                    })
            })
            .collect()
    }

    pub fn consecutive_timeouts(&self, transport: PublicTransportId) -> Option<u32> {
        self.sockets.get(&transport).map(|s| s.consecutive_timeouts)
    }

    /// Classify this socket's NAT mapping behaviour from the STUN servers it
    /// has already been queried against.
    ///
    /// Returns `Unknown` until at least two distinct server addresses have
    /// answered inside the coherence window, which is the honest answer when
    /// only one seed is configured. No extra socket and no extra packet is
    /// used: the existing server rotation supplies the samples.
    pub fn mapping_behavior(&self, transport: PublicTransportId) -> NatProfile {
        let Some(socket) = self.sockets.get(&transport) else {
            return NatProfile::unknown();
        };
        let samples: Vec<MappingSample> = socket.samples.values().copied().collect();
        classify_mapping(&samples)
    }

    /// Every socket's verdict, for diagnostics.
    pub fn mapping_behaviors(&self) -> Vec<(PublicTransportId, NatProfile)> {
        self.sockets
            .keys()
            .map(|transport| (*transport, self.mapping_behavior(*transport)))
            .collect()
    }

    /// Expire stale STUN transactions and mappings. Node-level only.
    pub fn expire_sockets(&mut self, now_ms: u64) {
        for socket in self.sockets.values_mut() {
            socket.expire(now_ms);
        }
    }

    /// Clear volatile STUN mappings, NAT samples and server cooldowns after a
    /// network transition or system wake so pre-transition ports/samples are
    /// never mixed into post-transition NAT verdicts, and trigger immediate probing.
    pub fn invalidate_for_transition(&mut self, now_ms: u64) {
        for socket in self.sockets.values_mut() {
            socket.mappings.clear();
            socket.samples.clear();
            socket.pending.clear();
            socket.server_health.clear();
            socket.consecutive_timeouts = 0;
            socket.next_probe_ms = now_ms;
        }
    }

    /// Schedule an immediate STUN probe on a single transport (for example when
    /// a route changed on that interface) without touching other transports.
    pub fn invalidate_transport(&mut self, transport: PublicTransportId, now_ms: u64) {
        if let Some(socket) = self.sockets.get_mut(&transport) {
            socket.mappings.clear();
            socket.samples.clear();
            socket.pending.clear();
            socket.server_health.clear();
            socket.consecutive_timeouts = 0;
            socket.next_probe_ms = now_ms;
        }
    }
}

#[cfg(test)]
mod tests;
