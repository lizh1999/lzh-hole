//! End-to-end simulation tests for sleep/wake, network switching, STUN
//! failures, ntfy half-open recovery, and NAT hole punching on real `Daemon`
//! instances without OS sleep, interface toggling, or public network traffic.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lzh_hole_discovery::stun::{
    ATTR_XOR_MAPPED_ADDRESS, MAGIC_COOKIE, MSG_BINDING_SUCCESS, TRANSACTION_ID_LEN,
};
use lzh_hole_discovery::{Delivery, MappingBehavior, NtfyEvent};
use lzh_hole_net::interface::{InterfaceInfo, InterfacePrefixes, Ipv4Prefix};
use lzh_hole_net::socket::RecvMeta;
use lzh_hole_protocol::engine::{CandidatePolicy, EngineConfig};
use lzh_hole_protocol::handshake::HandshakeConfig;
use lzh_hole_protocol::mesh::PeerSet;
use lzh_hole_store::{PAIRING_VERSION, Relationship, Role, StateDir};
use lzh_hole_types::{DiscoveryPublicKey, RelationshipId, Secret32};
use tokio::sync::{mpsc, watch};

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NatMappingMode {
    Eim,
    Edm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NatFilterMode {
    Ad,
    Apd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum NatKey {
    Socket(u16),
    SocketDest(u16, SocketAddrV4),
}

#[derive(Debug)]
struct SimNat {
    public_ip: Ipv4Addr,
    mapping: NatMappingMode,
    filtering: NatFilterMode,
    next_port: u16,
    forward: HashMap<NatKey, u16>,
    reverse: HashMap<u16, (TransportId, Option<u16>)>,
    sent_ips: HashSet<Ipv4Addr>,
    sent_exact: HashSet<SocketAddrV4>,
}

impl SimNat {
    fn new(
        public_ip: Ipv4Addr,
        mapping: NatMappingMode,
        filtering: NatFilterMode,
        first_port: u16,
    ) -> Self {
        Self {
            public_ip,
            mapping,
            filtering,
            next_port: first_port,
            forward: HashMap::new(),
            reverse: HashMap::new(),
            sent_ips: HashSet::new(),
            sent_exact: HashSet::new(),
        }
    }

    fn switch_uplink(
        &mut self,
        public_ip: Ipv4Addr,
        mapping: NatMappingMode,
        filtering: NatFilterMode,
        first_port: u16,
    ) {
        self.public_ip = public_ip;
        self.mapping = mapping;
        self.filtering = filtering;
        self.next_port = first_port;
        self.forward.clear();
        self.reverse.clear();
        self.sent_ips.clear();
        self.sent_exact.clear();
    }

    fn map_outbound(
        &mut self,
        transport: TransportId,
        slot: Option<u16>,
        destination: SocketAddrV4,
    ) -> SocketAddrV4 {
        let internal_key = (transport.0 & 0xffff) as u16;
        let key = match self.mapping {
            NatMappingMode::Eim => NatKey::Socket(internal_key),
            NatMappingMode::Edm => NatKey::SocketDest(internal_key, destination),
        };
        let ext_port = *self.forward.entry(key).or_insert_with(|| {
            let port = self.next_port;
            self.next_port = self.next_port.wrapping_add(1).max(1024);
            self.reverse.insert(port, (transport, slot));
            port
        });
        self.sent_ips.insert(*destination.ip());
        self.sent_exact.insert(destination);
        SocketAddrV4::new(self.public_ip, ext_port)
    }

    fn route_inbound(
        &self,
        dest_ip: Ipv4Addr,
        dest_port: u16,
        source: SocketAddrV4,
    ) -> Option<(TransportId, Option<u16>)> {
        if dest_ip != self.public_ip {
            return None;
        }
        let allowed = match self.filtering {
            NatFilterMode::Ad => self.sent_ips.contains(source.ip()),
            NatFilterMode::Apd => self.sent_exact.contains(&source),
        };
        if !allowed {
            return None;
        }
        self.reverse.get(&dest_port).copied()
    }
}

fn build_stun_xor_response(tx: &[u8; TRANSACTION_ID_LEN], mapped: SocketAddrV4) -> Vec<u8> {
    let xor_ip = u32::from(*mapped.ip()) ^ MAGIC_COOKIE;
    let xor_port = mapped.port() ^ (MAGIC_COOKIE >> 16) as u16;
    let mut attr = Vec::with_capacity(12);
    attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    attr.extend_from_slice(&8u16.to_be_bytes());
    attr.extend_from_slice(&[0u8, 1u8]);
    attr.extend_from_slice(&xor_port.to_be_bytes());
    attr.extend_from_slice(&xor_ip.to_be_bytes());

    let mut out = Vec::with_capacity(20 + attr.len());
    out.extend_from_slice(&MSG_BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(tx);
    out.extend_from_slice(&attr);
    out
}

fn make_interface_snapshot(name: &str, index: u32, ip: Ipv4Addr) -> InterfacePrefixes {
    InterfacePrefixes {
        interface: InterfaceInfo {
            name: name.to_owned(),
            index,
            ipv4: vec![ip],
            is_up: true,
            is_loopback: false,
            is_tunnel: false,
        },
        ipv4_prefixes: vec![Ipv4Prefix {
            address: ip,
            prefix_len: 24,
        }],
    }
}

struct SimNode {
    _temp: tempfile::TempDir,
    daemon: Daemon,
    nat: SimNat,
    topology: Arc<Mutex<MockTopology>>,
    ntfy_port: Arc<Mutex<SimNtfyPort>>,
    subscribed: bool,
}

impl SimNode {
    #[allow(clippy::too_many_arguments, reason = "test fixture helper")]
    fn new(
        seed: &[u8; 32],
        peer_key: DiscoveryPublicKey,
        relationship_id: RelationshipId,
        psk: &Secret32,
        self_vip: &str,
        peer_vip: &str,
        local_ip: Ipv4Addr,
        gateway: Ipv4Addr,
        nat: SimNat,
        stun_seeds: Vec<SocketAddrV4>,
    ) -> Self {
        let temp = tempfile::Builder::new()
            .prefix("lzh-hole-sim-")
            .tempdir()
            .unwrap();
        let state = StateDir::open(&temp.path().join("state")).unwrap();
        state.store_seed(seed).unwrap();
        let local_key =
            DiscoveryPublicKey::from_bytes(SigningKey::from_bytes(seed).verifying_key().to_bytes());
        let relationship = Relationship {
            pairing_version: PAIRING_VERSION,
            pairing_id: relationship_id,
            relationship_id,
            self_public_key: local_key,
            peer_public_key: peer_key,
            role: if self_vip < peer_vip {
                Role::Initiator
            } else {
                Role::Responder
            },
            self_vip: self_vip.to_owned(),
            peer_vip: peer_vip.to_owned(),
            finalised_unix_ms: 1,
        };
        state.finalise(&relationship, psk).unwrap();

        let mut config = tests::resolved_for_test(None).config;
        config.state_dir = state.path().to_owned();
        config.control_socket = temp.path().join("control/control.sock");
        config.lan.enabled = false;
        config.stun_seeds = stun_seeds.clone();
        let resolved = config.resolve(vec![relationship]).unwrap();
        let (snapshots, _) = watch::channel(ServiceSnapshot::starting(1, now_unix_ms()));
        let mut daemon = Daemon::new(
            resolved,
            false,
            RuntimeComponents::offline_for_test(),
            snapshots,
        )
        .unwrap();

        let mut engines = PeerSet::new(daemon.resolved.self_vip, local_key);
        let stun_endpoints = stun_seeds.iter().map(|s| endpoint(*s)).collect::<Vec<_>>();
        engines
            .insert(
                EngineConfig {
                    handshake: HandshakeConfig {
                        relationship_id,
                        me: local_key,
                        peer: peer_key,
                        boot_id: daemon.boot_id,
                        generation: daemon.generation,
                    },
                    self_vip: daemon.resolved.self_vip,
                    peer_vip: peer_vip.parse().unwrap(),
                    candidate_policy: CandidatePolicy {
                        own_endpoints: Vec::new(),
                        forbidden_addresses: daemon.forbidden_addresses(),
                        stun_servers: stun_endpoints,
                        require_public_unicast: true,
                    },
                },
                psk,
            )
            .unwrap();
        daemon.engines = Some(engines);

        let topo = MockTopology {
            snapshots: vec![make_interface_snapshot("en0", 14, local_ip)],
            routed: BTreeSet::from([14]),
            gateways: BTreeMap::from([("en0".to_owned(), gateway)]),
            dhcp_dns: BTreeMap::from([("en0".to_owned(), vec![gateway])]),
            ..Default::default()
        };
        let topology = Arc::new(Mutex::new(topo));

        let ntfy_port = Arc::new(Mutex::new(SimNtfyPort::default()));
        let (_ntfy_tx, ntfy_rx) = mpsc::channel(32);
        daemon.mock_topology = Some(topology.clone());
        daemon.sim_tx = Some(Vec::new());
        daemon.ntfy_handle = Some(DaemonNtfyHandle::Sim(ntfy_port.clone()));
        daemon.ntfy_events = Some(ntfy_rx);
        daemon.network_enabled = true;
        daemon.refresh_network();

        Self {
            _temp: temp,
            daemon,
            nat,
            topology,
            ntfy_port,
            subscribed: false,
        }
    }

    fn rel(&self) -> RelationshipId {
        self.daemon.peer_order[0]
    }

    fn is_healthy(&self) -> bool {
        let now = self.daemon.wall_unix_ms();
        self.daemon
            .peers
            .get(&self.rel())
            .and_then(|peer| peer.engine_snapshot(self.daemon.engines.as_ref(), now))
            .is_some_and(|snapshot| snapshot.currently_healthy)
    }

    fn advance_clock(&mut self, wall: Duration, mono: Duration) {
        self.daemon.clock.advance(wall, mono);
    }
}

struct SimWorld {
    a: SimNode,
    b: SimNode,
    live_stun: BTreeSet<SocketAddrV4>,
    dead_stun: BTreeSet<SocketAddrV4>,
    msg_seq: u64,
}

impl SimWorld {
    async fn step(&mut self, wall_step: Duration, mono_step: Duration) {
        self.a.advance_clock(wall_step, mono_step);
        self.b.advance_clock(wall_step, mono_step);

        for node in [&mut self.a, &mut self.b] {
            let rel = node.rel();
            let dead = node.ntfy_port.lock().unwrap().stream_dead;
            if !dead && !node.subscribed {
                node.subscribed = true;
                node.daemon
                    .handle_ntfy(NtfyEvent::Subscribed {
                        relationship: rel,
                        cached_replay: true,
                    })
                    .await;
            }
            while let Ok(event) = node.daemon.ntfy_events.as_mut().unwrap().try_recv() {
                node.daemon.handle_ntfy(event).await;
            }
            node.daemon.housekeeping().await;
            node.daemon.drain_engine().await;
            let wall = node.daemon.wall_unix_ms();
            node.daemon.drain_punch(wall).await;
        }

        self.pump_ntfy().await;
        self.pump_udp().await;
    }

    async fn pump_ntfy(&mut self) {
        let mut from_a = Vec::new();
        {
            let mut port = self.a.ntfy_port.lock().unwrap();
            if !port.stream_dead {
                from_a.append(&mut port.queued);
            }
        }
        let mut from_b = Vec::new();
        {
            let mut port = self.b.ntfy_port.lock().unwrap();
            if !port.stream_dead {
                from_b.append(&mut port.queued);
            }
        }
        for (sender_is_a, item) in from_a
            .into_iter()
            .map(|item| (true, item))
            .chain(from_b.into_iter().map(|item| (false, item)))
        {
            let chosen = if item.offer_cancelled {
                item.fallback.unwrap_or(item.payload)
            } else {
                item.payload
            };
            self.msg_seq += 1;
            let id = format!("msg-{}", self.msg_seq);
            let (sender, receiver) = if sender_is_a {
                (&mut self.a, &mut self.b)
            } else {
                (&mut self.b, &mut self.a)
            };
            sender
                .daemon
                .handle_ntfy(NtfyEvent::Published {
                    relationship: item.relationship,
                    kind: chosen.kind(),
                    request_id: chosen.request_id(),
                })
                .await;
            let receiver_dead = receiver.ntfy_port.lock().unwrap().stream_dead;
            if !receiver_dead {
                receiver
                    .daemon
                    .handle_ntfy(NtfyEvent::Received {
                        relationship: item.relationship,
                        payload: chosen,
                        delivery: Delivery::Live,
                        ntfy_id: id,
                    })
                    .await;
            }
        }
    }

    async fn pump_udp(&mut self) {
        for _ in 0..8 {
            let out_a: Vec<SimSentDatagram> = self
                .a
                .daemon
                .sim_tx
                .as_mut()
                .map(std::mem::take)
                .unwrap_or_default();
            let out_b: Vec<SimSentDatagram> = self
                .b
                .daemon
                .sim_tx
                .as_mut()
                .map(std::mem::take)
                .unwrap_or_default();
            if out_a.is_empty() && out_b.is_empty() {
                break;
            }
            for (from_a, pkt) in out_a
                .into_iter()
                .map(|p| (true, p))
                .chain(out_b.into_iter().map(|p| (false, p)))
            {
                let (src_nat, dst_nat) = if from_a {
                    (&mut self.a.nat, &self.b.nat)
                } else {
                    (&mut self.b.nat, &self.a.nat)
                };
                let ext_src = src_nat.map_outbound(pkt.transport, pkt.slot, pkt.target);
                if self.dead_stun.contains(&pkt.target) {
                    continue;
                }
                if self.live_stun.contains(&pkt.target) {
                    if let Some((_tx_id, reply)) = handle_mock_stun(&pkt.bytes, ext_src) {
                        let sender = if from_a { &mut self.a } else { &mut self.b };
                        deliver_inbound(sender, pkt.transport, pkt.slot, pkt.target, reply).await;
                    }
                    continue;
                }
                if let Some((dst_transport, dst_slot)) =
                    dst_nat.route_inbound(*pkt.target.ip(), pkt.target.port(), ext_src)
                {
                    let receiver = if from_a { &mut self.b } else { &mut self.a };
                    deliver_inbound(receiver, dst_transport, dst_slot, ext_src, pkt.bytes).await;
                }
            }
            for node in [&mut self.a, &mut self.b] {
                node.daemon.drain_engine().await;
                let wall = node.daemon.wall_unix_ms();
                node.daemon.drain_punch(wall).await;
            }
        }
    }

    async fn run_steps(&mut self, count: usize, dt: Duration) -> bool {
        for _ in 0..count {
            self.step(dt, dt).await;
            if self.a.is_healthy() && self.b.is_healthy() {
                return true;
            }
        }
        false
    }
}

fn handle_mock_stun(bytes: &[u8], ext_src: SocketAddrV4) -> Option<([u8; 12], Vec<u8>)> {
    if bytes.len() < 20 || !lzh_hole_discovery::stun::looks_like_stun(bytes) {
        return None;
    }
    let tx: [u8; 12] = bytes[8..20].try_into().ok()?;
    Some((tx, build_stun_xor_response(&tx, ext_src)))
}

async fn deliver_inbound(
    node: &mut SimNode,
    transport: TransportId,
    slot: Option<u16>,
    source: SocketAddrV4,
    bytes: Vec<u8>,
) {
    let wall = node.daemon.wall_unix_ms();
    let effective_slot = if node.daemon.transports.get(transport).is_some() {
        None
    } else {
        slot
    };
    match effective_slot {
        None => {
            let Some(bound) = node.daemon.transports.get(transport) else {
                return;
            };
            let meta = RecvMeta {
                source,
                ifindex: Some(bound.interface_index),
                dest: Some(*bound.local.ip()),
            };
            node.daemon
                .handle_udp(super::transport::TransportDatagram {
                    transport,
                    result: Ok((bytes.len(), meta)),
                    buffer: bytes,
                })
                .await;
        }
        Some(slot_idx) => {
            let Some(punch_id) = node.daemon.punch_sockets.slot_id(slot_idx) else {
                return;
            };
            let Some(sock) = node.daemon.punch_sockets.get(punch_id) else {
                return;
            };
            let meta = RecvMeta {
                source,
                ifindex: Some(sock.socket.get_ref().bound_ifindex()),
                dest: Some(node.daemon.punch_sockets.address()),
            };
            node.daemon.handle_punch_udp(
                super::punch::PunchDatagram {
                    id: punch_id,
                    slot: slot_idx,
                    relationship: sock.relationship,
                    result: Ok((bytes.len(), meta)),
                    buffer: bytes,
                },
                wall,
            );
        }
    }
}

fn make_world(
    nat_a: SimNat,
    nat_b: SimNat,
    live_stun: Vec<SocketAddrV4>,
    dead_stun: Vec<SocketAddrV4>,
) -> SimWorld {
    let seed_a = [0x11u8; 32];
    let seed_b = [0x22u8; 32];
    let key_a =
        DiscoveryPublicKey::from_bytes(SigningKey::from_bytes(&seed_a).verifying_key().to_bytes());
    let key_b =
        DiscoveryPublicKey::from_bytes(SigningKey::from_bytes(&seed_b).verifying_key().to_bytes());
    let rel_id = RelationshipId::from_bytes([0x44u8; 16]);
    let psk = Secret32::from_bytes([0x5au8; 32]);
    let mut seeds = dead_stun.clone();
    seeds.extend(live_stun.clone());

    let a = SimNode::new(
        &seed_a,
        key_b,
        rel_id,
        &psk,
        "10.203.0.1",
        "10.203.0.2",
        Ipv4Addr::new(192, 168, 1, 100),
        Ipv4Addr::new(192, 168, 1, 1),
        nat_a,
        seeds.clone(),
    );
    let b = SimNode::new(
        &seed_b,
        key_a,
        rel_id,
        &psk,
        "10.203.0.2",
        "10.203.0.1",
        Ipv4Addr::new(192, 168, 2, 100),
        Ipv4Addr::new(192, 168, 2, 1),
        nat_b,
        seeds,
    );
    SimWorld {
        a,
        b,
        live_stun: live_stun.into_iter().collect(),
        dead_stun: dead_stun.into_iter().collect(),
        msg_seq: 0,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn sim_cold_start_with_dead_stun_and_hard_easy_nat_punch_establishes_health() {
    let dead1: SocketAddrV4 = "8.8.8.8:3478".parse().unwrap();
    let dead2: SocketAddrV4 = "1.1.1.1:3478".parse().unwrap();
    let live1: SocketAddrV4 = "116.162.157.195:3478".parse().unwrap();
    let live2: SocketAddrV4 = "111.206.174.3:3478".parse().unwrap();
    let mut world = make_world(
        SimNat::new(
            Ipv4Addr::new(39, 144, 107, 79),
            NatMappingMode::Edm,
            NatFilterMode::Apd,
            25_000,
        ),
        SimNat::new(
            Ipv4Addr::new(116, 230, 58, 111),
            NatMappingMode::Eim,
            NatFilterMode::Apd,
            51_000,
        ),
        vec![live1, live2],
        vec![dead1, dead2],
    );

    let healthy = world.run_steps(160, Duration::from_millis(250)).await;
    assert!(
        healthy,
        "hard/easy NAT punch with dead STUN seeds must establish health"
    );
    assert_eq!(
        world.a.daemon.local_mapping(),
        MappingBehavior::EndpointDependent
    );
    assert_eq!(
        world.b.daemon.local_mapping(),
        MappingBehavior::EndpointIndependent
    );
}

#[tokio::test(flavor = "current_thread")]
async fn sim_network_switch_same_private_ip_new_gateway_and_a_b_a_return_recovers() {
    let live1: SocketAddrV4 = "116.162.157.195:3478".parse().unwrap();
    let live2: SocketAddrV4 = "111.206.174.3:3478".parse().unwrap();
    let mut world = make_world(
        SimNat::new(
            Ipv4Addr::new(116, 230, 58, 111),
            NatMappingMode::Eim,
            NatFilterMode::Apd,
            51_000,
        ),
        SimNat::new(
            Ipv4Addr::new(39, 144, 107, 79),
            NatMappingMode::Eim,
            NatFilterMode::Ad,
            41_000,
        ),
        vec![live1, live2],
        Vec::new(),
    );
    assert!(world.run_steps(40, Duration::from_millis(250)).await);

    // Phase 1: Switch A to Network B (same private IP 192.168.1.100, changed gateway
    // .1.1 -> .1.254, new public IP 116.230.58.222) and make A's old ntfy stream dead.
    world.a.nat.switch_uplink(
        Ipv4Addr::new(116, 230, 58, 222),
        NatMappingMode::Eim,
        NatFilterMode::Apd,
        55_000,
    );
    {
        let mut topo = world.a.topology.lock().unwrap();
        topo.gateways
            .insert("en0".to_owned(), Ipv4Addr::new(192, 168, 1, 254));
        topo.dhcp_dns
            .insert("en0".to_owned(), vec![Ipv4Addr::new(192, 168, 1, 254)]);
    }
    world.a.ntfy_port.lock().unwrap().stream_dead = true;
    world.a.subscribed = false;

    world
        .step(Duration::from_secs(35), Duration::from_secs(35))
        .await;
    assert!(
        !world.a.ntfy_port.lock().unwrap().stream_dead,
        "gateway change must notify ntfy reconnect"
    );
    assert!(
        world.run_steps(60, Duration::from_millis(250)).await,
        "must re-converge after gateway change with identical private IP"
    );

    // Phase 2: Switch back to Network A (A -> B -> A return to 116.230.58.111).
    world.a.nat.switch_uplink(
        Ipv4Addr::new(116, 230, 58, 111),
        NatMappingMode::Eim,
        NatFilterMode::Apd,
        51_000,
    );
    {
        let mut topo = world.a.topology.lock().unwrap();
        topo.gateways
            .insert("en0".to_owned(), Ipv4Addr::new(192, 168, 1, 1));
        topo.dhcp_dns
            .insert("en0".to_owned(), vec![Ipv4Addr::new(192, 168, 1, 1)]);
    }
    world.a.ntfy_port.lock().unwrap().stream_dead = true;
    world.a.subscribed = false;

    world
        .step(Duration::from_secs(35), Duration::from_secs(35))
        .await;
    assert!(
        world.run_steps(60, Duration::from_millis(250)).await,
        "A -> B -> A return must not be blocked by advertised_endpoints history"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn sim_long_sleep_wake_purges_pre_sleep_stun_and_recovers_without_false_edm() {
    let live1: SocketAddrV4 = "116.162.157.195:3478".parse().unwrap();
    let live2: SocketAddrV4 = "111.206.174.3:3478".parse().unwrap();
    let mut world = make_world(
        SimNat::new(
            Ipv4Addr::new(116, 230, 58, 111),
            NatMappingMode::Eim,
            NatFilterMode::Apd,
            51_000,
        ),
        SimNat::new(
            Ipv4Addr::new(39, 144, 107, 79),
            NatMappingMode::Eim,
            NatFilterMode::Ad,
            41_000,
        ),
        vec![live1, live2],
        Vec::new(),
    );
    assert!(world.run_steps(40, Duration::from_millis(250)).await);

    // Simulate 30 minute macOS sleep on A (wall +1800s, mono +1s) plus NAT port change
    // and half-open ntfy stream death.
    world.a.nat.switch_uplink(
        Ipv4Addr::new(116, 230, 58, 111),
        NatMappingMode::Eim,
        NatFilterMode::Apd,
        59_000,
    );
    world.a.ntfy_port.lock().unwrap().stream_dead = true;
    world.a.subscribed = false;

    world
        .a
        .advance_clock(Duration::from_secs(1800), Duration::from_secs(1));
    world
        .b
        .advance_clock(Duration::from_secs(1800), Duration::from_secs(1800));
    world.a.daemon.housekeeping().await;
    assert!(
        world
            .a
            .daemon
            .public
            .own_mappings(world.a.daemon.monotonic_ms())
            .is_empty(),
        "stale pre-sleep STUN mappings must be purged on wake"
    );
    assert!(
        world
            .a
            .ntfy_port
            .lock()
            .unwrap()
            .network_changes
            .contains(&true),
        "long wake with offline session must ask ntfy to drop half-open streams"
    );

    assert!(
        world.run_steps(60, Duration::from_millis(250)).await,
        "must recover cleanly after 30-minute sleep"
    );
    assert_eq!(
        world.a.daemon.local_mapping(),
        MappingBehavior::EndpointIndependent,
        "post-wake re-classification must remain EIM rather than mixing pre/post sleep ports"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn sim_brief_darkwake_while_healthy_preserves_stream_and_utun_ipv6_is_separated() {
    let live1: SocketAddrV4 = "116.162.157.195:3478".parse().unwrap();
    let live2: SocketAddrV4 = "111.206.174.3:3478".parse().unwrap();
    let mut world = make_world(
        SimNat::new(
            Ipv4Addr::new(116, 230, 58, 111),
            NatMappingMode::Eim,
            NatFilterMode::Apd,
            51_000,
        ),
        SimNat::new(
            Ipv4Addr::new(39, 144, 107, 79),
            NatMappingMode::Eim,
            NatFilterMode::Ad,
            41_000,
        ),
        vec![live1, live2],
        Vec::new(),
    );
    assert!(world.run_steps(40, Duration::from_millis(250)).await);
    let changes_before = world.a.ntfy_port.lock().unwrap().network_changes.len();

    // Brief 20s wake while still healthy (< LONG_SLEEP_THRESHOLD): must rebuild client
    // without tearing down the live ntfy stream (reconnect_streams = false).
    world
        .a
        .advance_clock(Duration::from_secs(20), Duration::from_secs(1));
    world
        .b
        .advance_clock(Duration::from_secs(20), Duration::from_secs(20));
    world.a.daemon.housekeeping().await;
    let changes = world.a.ntfy_port.lock().unwrap().network_changes.clone();
    assert_eq!(changes.len(), changes_before + 1);
    assert_eq!(changes.last().copied(), Some(false));

    // Feeding an IPv6 packet from macOS utun must increment utun_ipv6, not invalid_local_ipv4.
    let mut ipv6 = vec![0u8; 40];
    ipv6[0] = 0x60;
    world
        .a
        .daemon
        .handle_tun(super::TunEvent {
            result: Ok(ipv6.len()),
            buffer: ipv6,
        })
        .await;
    assert_eq!(
        world.a.daemon.io_drops.reasons.get("utun_ipv6").copied(),
        Some(1)
    );
    assert_eq!(
        world
            .a
            .daemon
            .io_drops
            .reasons
            .get("invalid_local_ipv4")
            .copied(),
        None
    );
}

#[tokio::test(flavor = "current_thread")]
async fn sim_interface_switch_resets_punch_backoff_and_dual_nic_retire_preserves_healthy_path() {
    let live1: SocketAddrV4 = "116.162.157.195:3478".parse().unwrap();
    let live2: SocketAddrV4 = "111.206.174.3:3478".parse().unwrap();
    let mut world = make_world(
        SimNat::new(
            Ipv4Addr::new(116, 230, 58, 111),
            NatMappingMode::Eim,
            NatFilterMode::Apd,
            51_000,
        ),
        SimNat::new(
            Ipv4Addr::new(39, 144, 107, 79),
            NatMappingMode::Eim,
            NatFilterMode::Ad,
            41_000,
        ),
        vec![live1, live2],
        Vec::new(),
    );
    let rel = world.a.rel();

    // Artificially set a 15-minute punch backoff from a previous failing network.
    let now_wall = world.a.daemon.wall_unix_ms();
    {
        let st = world.a.daemon.punch_states.get_mut(&rel).unwrap();
        st.backoff_ms = 15 * 60_000;
        st.next_attempt_ms = now_wall + 15 * 60_000;
        st.failure = Some("deadline".to_owned());
    }

    // Plug in en7 while keeping en0, then switch to en7 only (retiring en0).
    {
        let mut topo = world.a.topology.lock().unwrap();
        topo.snapshots = vec![make_interface_snapshot(
            "en7",
            26,
            Ipv4Addr::new(192, 168, 8, 164),
        )];
        topo.routed = BTreeSet::from([26]);
        topo.gateways.clear();
        topo.gateways
            .insert("en7".to_owned(), Ipv4Addr::new(192, 168, 8, 1));
        topo.dhcp_dns.clear();
        topo.dhcp_dns
            .insert("en7".to_owned(), vec![Ipv4Addr::new(192, 168, 8, 1)]);
    }
    world.a.daemon.refresh_network();
    let st_after = &world.a.daemon.punch_states[&rel];
    assert_eq!(st_after.backoff_ms, super::punch::PUNCH_RETRY_MIN_MS);
    assert!(st_after.failure.is_none());
    assert!(st_after.next_attempt_ms <= world.a.daemon.wall_unix_ms() + 1_000);

    // Establish health over en7, then add an auxiliary en0, then retire en0:
    // the healthy session on en7 must remain undisturbed.
    assert!(world.run_steps(40, Duration::from_millis(250)).await);
    {
        let mut topo = world.a.topology.lock().unwrap();
        topo.snapshots = vec![
            make_interface_snapshot("en0", 14, Ipv4Addr::new(192, 168, 1, 100)),
            make_interface_snapshot("en7", 26, Ipv4Addr::new(192, 168, 8, 164)),
        ];
        topo.routed = BTreeSet::from([14, 26]);
        topo.gateways
            .insert("en0".to_owned(), Ipv4Addr::new(192, 168, 1, 1));
        topo.dhcp_dns
            .insert("en0".to_owned(), vec![Ipv4Addr::new(192, 168, 1, 1)]);
    }
    world.a.daemon.refresh_network();
    assert!(world.a.is_healthy());
    {
        let mut topo = world.a.topology.lock().unwrap();
        topo.snapshots = vec![make_interface_snapshot(
            "en7",
            26,
            Ipv4Addr::new(192, 168, 8, 164),
        )];
        topo.routed = BTreeSet::from([26]);
        topo.gateways.remove("en0");
        topo.dhcp_dns.remove("en0");
    }
    world.a.daemon.refresh_network();
    assert!(
        world.a.is_healthy(),
        "retiring an unrelated interface en0 must not tear down healthy path on en7"
    );
}
