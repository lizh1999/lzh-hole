//! Physical socket ownership, per-relationship path projection and shutdown.
//!
//! Physical sockets, STUN measurements and Bonjour scopes are node-level: they
//! describe this host's own network, not any peer. What is per relationship is
//! the projected path set, because a path is only ever usable by the engine
//! that owns the relationship whose authenticated record or pinned-key
//! advertisement produced it.
//!
//! Every reprojection writes a path set for **every** relationship, including an
//! empty one. Skipping a relationship with no surviving candidates would leave
//! its engine holding paths that discovery has already withdrawn.

use super::*;

impl Daemon {
    fn read_interface_prefixes(&self) -> std::io::Result<Vec<InterfacePrefixes>> {
        #[cfg(test)]
        if let Some(mock) = &self.mock_topology {
            return Ok(mock.lock().expect("mock topology lock").snapshots.clone());
        }
        enumerate_interface_prefixes()
    }

    fn read_routed_interfaces(&self, destinations: &[Ipv4Addr]) -> std::collections::BTreeSet<u32> {
        #[cfg(test)]
        if let Some(mock) = &self.mock_topology {
            return mock.lock().expect("mock topology lock").routed.clone();
        }
        interfaces_with_ipv4_route(destinations).unwrap_or_default()
    }

    fn read_interface_fingerprint(
        &self,
        interfaces: &[InterfaceInfo],
    ) -> BTreeMap<String, (Option<Ipv4Addr>, Vec<Ipv4Addr>)> {
        let mut out = BTreeMap::new();
        for interface in interfaces {
            if !interface.is_physical_candidate() || interface.is_loopback {
                continue;
            }
            #[cfg(test)]
            if let Some(mock) = &self.mock_topology {
                let guard = mock.lock().expect("mock topology lock");
                let gw = guard.gateways.get(&interface.name).copied();
                let dns = guard
                    .dhcp_dns
                    .get(&interface.name)
                    .cloned()
                    .unwrap_or_default();
                out.insert(interface.name.clone(), (gw, dns));
                continue;
            }
            let gw = lzh_hole_net::interface::default_gateway_ipv4(&interface.name).ok();
            let dns = lzh_hole_net::dhcp::dhcp_dns_servers(&interface.name).unwrap_or_default();
            out.insert(interface.name.clone(), (gw, dns));
        }
        out
    }

    fn read_scoped_direct_route(
        &self,
        snapshot: &InterfacePrefixes,
        local: Ipv4Addr,
        remote: Ipv4Addr,
    ) -> bool {
        #[cfg(test)]
        if self.mock_topology.is_some() {
            return snapshot
                .ipv4_prefixes
                .iter()
                .any(|prefix| prefix.address == local && prefix.contains_private_neighbor(remote));
        }
        has_scoped_direct_route_from(snapshot, local, remote).unwrap_or(false)
    }

    fn read_route_sources(
        &self,
        destination: Ipv4Addr,
    ) -> std::collections::BTreeSet<(u32, Ipv4Addr)> {
        #[cfg(test)]
        if let Some(mock) = &self.mock_topology {
            let guard = mock.lock().expect("mock topology lock");
            if let Some(sources) = guard.route_sources.get(&destination) {
                return sources.clone();
            }
            let mut fallback = std::collections::BTreeSet::new();
            for snapshot in &self.topology {
                if guard.routed.contains(&snapshot.interface.index) {
                    for ip in &snapshot.interface.ipv4 {
                        fallback.insert((snapshot.interface.index, *ip));
                    }
                }
            }
            return fallback;
        }
        ipv4_route_sources(&self.topology, destination).unwrap_or_default()
    }

    fn open_physical_transport(
        &mut self,
        name: &str,
        interface_index: u32,
        address: Ipv4Addr,
    ) -> std::io::Result<TransportId> {
        #[cfg(test)]
        if self.mock_topology.is_some() {
            return self.transports.open_logical(
                &mut self.transport_ids,
                name,
                interface_index,
                address,
                self.resolved.config.udp_port,
            );
        }
        let _ = interface_index;
        self.transports.open(
            &mut self.transport_ids,
            name,
            address,
            self.resolved.config.udp_port,
        )
    }

    pub(super) fn on_system_wake(&mut self, sleep_gap: Duration) {
        log::info!(
            "lifecycle: detected system sleep/wake (+{}s); rechecking topology and discovery",
            sleep_gap.as_secs()
        );
        self.next_interface_check = self.clock.mono_now() + INTERFACE_CHECK_INTERVAL;
        self.refresh_network();
        if sleep_gap < LONG_SLEEP_THRESHOLD {
            if let Some(handle) = &self.ntfy_handle {
                handle.notify_network_changed(false);
            }
            return;
        }
        let monotonic = self.monotonic_ms();
        let wall_ms = self.wall_unix_ms();
        self.public.invalidate_for_transition(monotonic);
        for state in self.punch_states.values_mut() {
            state.backoff_ms = punch::PUNCH_RETRY_MIN_MS;
            state.next_attempt_ms = wall_ms;
            state.failure = None;
        }
        let mut any_unhealthy = self.peers.is_empty();
        for id in self.peer_order.clone() {
            let Some(peer) = self.peers.get_mut(&id) else {
                continue;
            };
            let healthy = peer
                .engine_snapshot(self.engines.as_ref(), wall_ms)
                .is_some_and(|snapshot| snapshot.currently_healthy);
            if !healthy {
                any_unhealthy = true;
                if let Some(stale) = peer.public.reset_for_network_change(monotonic) {
                    peer.exchange.cancel_request(stale);
                    if let Some(handle) = &self.ntfy_handle {
                        handle.cancel_request(id, stale);
                    }
                }
            }
        }
        if let Some(handle) = &self.ntfy_handle {
            handle.notify_network_changed(any_unhealthy);
        }
        self.refresh_public_requests();
        self.reproject_candidates();
    }

    fn on_network_transition(&mut self, affected_transports: Option<&[TransportId]>) {
        let monotonic = self.monotonic_ms();
        let wall_ms = self.wall_unix_ms();
        match affected_transports {
            Some(ids) => {
                for id in ids {
                    self.public.invalidate_transport(id.0, monotonic);
                }
            }
            None => self.public.invalidate_for_transition(monotonic),
        }
        for state in self.punch_states.values_mut() {
            state.backoff_ms = punch::PUNCH_RETRY_MIN_MS;
            state.next_attempt_ms = wall_ms;
            state.failure = None;
        }
        for id in self.peer_order.clone() {
            let Some(peer) = self.peers.get_mut(&id) else {
                continue;
            };
            if let Some(stale) = peer.public.reset_for_network_change(monotonic) {
                peer.exchange.cancel_request(stale);
                if let Some(handle) = &self.ntfy_handle {
                    handle.cancel_request(id, stale);
                }
            }
        }
        if let Some(handle) = &self.ntfy_handle {
            handle.notify_network_changed(true);
        }
    }

    pub(super) fn refresh_network(&mut self) {
        if !self.network_enabled {
            return;
        }
        let snapshots = match self.read_interface_prefixes() {
            Ok(snapshots) => {
                if self.journal.clear("interfaces") {
                    log::info!("interfaces: snapshot available again");
                }
                snapshots
            }
            Err(error) => {
                let text =
                    format!("interface snapshot unavailable: {error}; retained sockets unchanged");
                if let Some(folded) =
                    self.journal
                        .repeated("interfaces", &text, self.monotonic_ms())
                {
                    log::warning!("interfaces: {text}{}", journal::folded_suffix(folded));
                }
                self.snapshot.session.detail = Some(text);
                return;
            }
        };
        let interfaces = snapshots
            .iter()
            .map(|snapshot| snapshot.interface.clone())
            .collect::<Vec<_>>();
        self.interface_failures
            .retain(|name, _| interfaces.iter().any(|interface| &interface.name == name));
        let destinations = self
            .resolved
            .config
            .stun_seeds
            .iter()
            .map(|server| *server.ip())
            .collect::<Vec<_>>();
        let routed = self.read_routed_interfaces(&destinations);
        let new_fingerprint = self.read_interface_fingerprint(&interfaces);
        let desired = ordered_physical_interfaces_from(
            &interfaces,
            &routed,
            &self.resolved,
            &self.interface_failures,
        )
        .unwrap_or_default();
        let old = self
            .transports
            .iter()
            .map(|socket| socket.id)
            .collect::<Vec<_>>();
        let retired = self
            .transports
            .iter()
            .filter(|socket| {
                !desired.iter().any(|(name, address)| {
                    name == &socket.interface && address == socket.local.ip()
                }) || !interfaces.iter().any(|interface| {
                    interface.index == socket.interface_index && interface.name == socket.interface
                })
            })
            .map(|socket| socket.id)
            .collect::<Vec<_>>();
        let retired_any = !retired.is_empty();
        for id in retired {
            self.retire_transport(id);
        }
        // An interface disappearing invalidates every punch socket bound to it,
        // so the attempt is abandoned rather than left holding dead descriptors.
        if retired_any {
            self.stop_punch(self.wall_unix_ms());
        }
        for (name, address) in desired {
            let key = format!("socket:{name}/{address}");
            let index = interfaces
                .iter()
                .find(|interface| interface.name == name)
                .map(|interface| interface.index)
                .unwrap_or(0);
            match self.open_physical_transport(&name, index, address) {
                // STUN registration is not decided here: it follows the
                // public route of the whole socket set below, so a retained
                // socket that gains or loses a route still converges.
                Ok(id) => {
                    self.journal.clear(&key);
                    if !old.contains(&id)
                        && let Some(socket) = self.transports.get(id)
                    {
                        log::info!(
                            "transport {} opened on {} {} (if_index {})",
                            id.0,
                            socket.interface,
                            socket.local,
                            socket.interface_index
                        );
                    }
                }
                Err(error) => {
                    record_interface_failure(&mut self.interface_failures, &name);
                    let text = format!(
                        "physical socket {name}/{address}: {error}; other sockets retained"
                    );
                    if let Some(folded) = self.journal.repeated(&key, &text, self.monotonic_ms()) {
                        log::warning!("{text}{}", journal::folded_suffix(folded));
                    }
                    self.snapshot.session.detail = Some(text);
                }
            }
        }
        let changed_transports: Vec<TransportId> = self
            .transports
            .iter()
            .filter(|socket| {
                let fp_changed = !self.network_fingerprint.is_empty()
                    && self.network_fingerprint.get(&socket.interface)
                        != new_fingerprint.get(&socket.interface);
                let route_changed = !self.topology.is_empty()
                    && (self.routed_interfaces.contains(&socket.interface_index)
                        != routed.contains(&socket.interface_index));
                fp_changed || route_changed
            })
            .map(|socket| socket.id)
            .collect();
        self.sync_stun_registrations(&routed);
        self.routed_interfaces = routed;
        self.network_fingerprint = new_fingerprint;
        if retired_any
            || (!old.is_empty() && old != self.transports.iter().map(|s| s.id).collect::<Vec<_>>())
        {
            self.on_network_transition(None);
        } else if !changed_transports.is_empty() {
            log::info!(
                "lifecycle: gateway/route fingerprint changed on {} transport(s); invalidating stale mappings and ntfy pool",
                changed_transports.len()
            );
            self.on_network_transition(Some(&changed_transports));
        }
        let current = self
            .transports
            .iter()
            .map(|socket| socket.id)
            .collect::<Vec<_>>();
        if snapshots != self.topology || old != current {
            self.reset_mdns_scopes();
        }
        self.topology = snapshots;
        for socket in self.transports.iter() {
            if !self.lan_scopes.contains_key(&socket.interface_index) {
                let generation = self.next_scope_generation;
                if let Some(next) = generation.checked_add(1) {
                    self.next_scope_generation = next;
                    self.lan_scopes.insert(
                        socket.interface_index,
                        LanScope {
                            interface: socket.interface_index,
                            generation,
                        },
                    );
                }
            }
        }
        self.sync_engine_transports();
        self.refresh_public_requests();
        self.reproject_candidates();
        self.ensure_mdns();
    }

    /// Publish the current socket set to every peer engine.
    ///
    /// Physical sockets are a node-level resource, so one socket change is
    /// applied to every relationship at once. That can rebuild every session
    /// together, which is a deliberate availability trade: the alternative is
    /// per-engine policy divergence inside one node.
    pub(super) fn sync_engine_transports(&mut self) {
        let policies = self
            .transports
            .iter()
            .map(|socket| {
                let lan_subnets = if self.resolved.config.lan.enabled {
                    self.topology
                        .iter()
                        .find(|snapshot| snapshot.interface.index == socket.interface_index)
                        .map(|snapshot| {
                            snapshot
                                .ipv4_prefixes
                                .iter()
                                .filter(|prefix| &prefix.address == socket.local.ip())
                                .map(|prefix| LanSubnet {
                                    address: prefix.address,
                                    prefix_len: prefix.prefix_len,
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                TransportPolicy {
                    transport: socket.id,
                    local_endpoint: endpoint(socket.local),
                    lan_subnets,
                }
            })
            .collect::<Vec<_>>();
        if let Some(engines) = &mut self.engines {
            engines.set_transports(&policies);
        }
    }

    /// Align STUN registration with the interfaces that can reach the seeds.
    ///
    /// Registration follows the route rather than socket lifetime: a socket on
    /// an interface with no route to the STUN seeds can only fail its sends,
    /// and that failure describes an exit this host cannot use, not any peer's
    /// health. Both directions are applied on every refresh, because an
    /// interface can gain or lose its route while its socket is retained.
    pub(super) fn sync_stun_registrations(&mut self, routed: &std::collections::BTreeSet<u32>) {
        let sockets = self
            .transports
            .iter()
            .map(|socket| (socket.id, socket.interface_index))
            .collect::<Vec<_>>();
        let (register, unregister) = stun_registration_actions(&sockets, routed);
        let servers = self.resolved.config.stun_seeds.clone();
        let now = self.monotonic_ms();
        // Removals first, so a full registration set of unrouted sockets cannot
        // deny a routed one its slot. Retired sockets are already gone from the
        // set, so this never double-cancels what `retire_transport` did.
        for id in unregister {
            self.public.remove_transport(id.0);
        }
        for id in register {
            // `add_transport` refuses an identifier it already holds, so a
            // retained socket keeps its pending transaction and its mappings.
            self.public.add_transport(id.0, servers.clone(), now);
        }
    }

    pub(super) fn retire_transport(&mut self, id: TransportId) {
        let index = self.transports.get(id).map(|socket| socket.interface_index);
        if let Some(socket) = self.transports.get(id) {
            log::warning!(
                "transport {} retired ({} {}); its paths and STUN mappings are withdrawn",
                id.0,
                socket.interface,
                socket.local
            );
        }
        self.journal.forget_transport(id.0);
        if self.transports.remove(id) {
            self.promoted_transports.remove(&id);
            if self
                .promoted_slot
                .as_ref()
                .is_some_and(|(_, _, slot)| *slot == id)
            {
                self.promoted_slot = None;
            }
            self.public.remove_transport(id.0);
            if let Some(engines) = &mut self.engines {
                for (_, engine) in engines.iter_mut() {
                    engine.remove_transport(id);
                }
            }
            let scope_retired = index.is_some_and(|index| {
                !self
                    .transports
                    .iter()
                    .any(|socket| socket.interface_index == index)
            });
            let operations = self
                .mdns_operations
                .iter()
                .filter_map(|(operation, owner)| match owner {
                    MdnsOperation::Register(registered) if *registered == id => Some(*operation),
                    MdnsOperation::Browse(scope)
                        if scope_retired && Some(scope.interface) == index =>
                    {
                        Some(*operation)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            for operation in operations {
                if let Some(client) = &mut self.mdns {
                    client.cancel(operation);
                }
                self.mdns_operations.remove(&operation);
            }
            if scope_retired
                && let Some(scope) = index.and_then(|index| self.lan_scopes.remove(&index))
            {
                let transports = self.candidate_transports();
                let updates = self
                    .lan
                    .revoke_interface(scope)
                    .into_iter()
                    .map(|update| (update.relationship_id, update.update))
                    .collect::<Vec<_>>();
                self.apply_tagged_updates_with(updates, &transports);
            }
            for paths in self.paths.values_mut() {
                paths.retain(|candidate| candidate.path.transport != id);
            }
            if self.mdns_operations.is_empty() {
                self.mdns = None;
            }
            self.refresh_public_requests();
            self.next_interface_check = self.clock.mono_now() + RECOVERY_RETRY;
        }
    }

    pub(super) fn candidate_transports(&self) -> Vec<CandidateTransport> {
        self.transports
            .iter()
            .map(|socket| CandidateTransport {
                id: socket.id,
                scope: self
                    .lan_scopes
                    .get(&socket.interface_index)
                    .copied()
                    .unwrap_or(LanScope {
                        interface: socket.interface_index,
                        generation: 0,
                    }),
                local: endpoint(socket.local),
            })
            .collect()
    }

    /// Reproject every relationship's paths from the current observation set.
    ///
    /// A relationship with no surviving candidate gets an explicitly empty path
    /// set. That is what actually withdraws a path from its engine; leaving the
    /// previous set in place would keep a withdrawn candidate usable.
    pub(super) fn reproject_candidates(&mut self) {
        let transports = self.candidate_transports();
        let self_vip = self.resolved.self_vip;
        let peer_vips = self
            .peers
            .values()
            .map(|peer| peer.peer_vip)
            .collect::<Vec<_>>();
        let bound: Vec<Ipv4Addr> = self
            .transports
            .iter()
            .map(|socket| *socket.local.ip())
            .collect();
        let mut public_routes = BTreeMap::new();
        let projected =
            self.registry
                .project(&transports, self.monotonic_ms(), |transport, hint| {
                    // No overlay address of this mesh is ever a physical target,
                    // whichever relationship the hint belongs to.
                    if hint.remote.ip == self_vip
                        || peer_vips.contains(&hint.remote.ip)
                        || bound.contains(&hint.remote.ip)
                    {
                        return false;
                    }
                    match hint.scope {
                        CandidateScope::Lan(_) => self
                            .topology
                            .iter()
                            .find(|snapshot| snapshot.interface.index == transport.scope.interface)
                            .is_some_and(|snapshot| {
                                self.read_scoped_direct_route(
                                    snapshot,
                                    transport.local.ip,
                                    hint.remote.ip,
                                )
                            }),
                        CandidateScope::Public => public_routes
                            .entry(hint.remote.ip)
                            .or_insert_with(|| self.read_route_sources(hint.remote.ip))
                            .contains(&(transport.scope.interface, transport.local.ip)),
                    }
                });

        self.paths = self
            .peer_order
            .iter()
            .map(|relationship| {
                (
                    *relationship,
                    projected.get(relationship).cloned().unwrap_or_default(),
                )
            })
            .collect();

        if let Some(engines) = &mut self.engines {
            for (relationship, paths) in &self.paths {
                if let Some(engine) = engines.get_mut(*relationship) {
                    engine.set_paths(paths);
                }
            }
        }
    }

    pub(super) fn apply_tagged_updates(&mut self, updates: Vec<(RelationshipId, DiscoveryUpdate)>) {
        let transports = self.candidate_transports();
        self.apply_tagged_updates_with(updates, &transports);
    }

    pub(super) fn apply_tagged_updates_with(
        &mut self,
        updates: Vec<(RelationshipId, DiscoveryUpdate)>,
        transports: &[CandidateTransport],
    ) {
        if updates.is_empty() {
            return;
        }
        for (relationship, update) in updates {
            // A hint is only ever recorded against the relationship that
            // authenticated it. An unknown relationship is refused rather than
            // attributed to an arbitrary peer.
            if !self.peers.contains_key(&relationship) {
                self.record_drop("unknown_relationship_update", 1);
                continue;
            }
            self.registry.apply(relationship, update, transports);
        }
        self.reproject_candidates();
    }

    pub(super) async fn shutdown(&mut self) {
        self.snapshot.daemon.state = DaemonState::Stopping;
        self.publish_snapshot();
        if let Some(handle) = &self.ntfy_handle {
            handle.cancel();
        }
        if let Some(engines) = &mut self.engines {
            engines.close();
        }
        self.stop_punch(now_unix_ms());
        self.mdns = None;
        self.mdns_operations.clear();
        self.transports.clear();
        self.promoted_transports.clear();
        self.promoted_slot = None;
        // Routes are removed before utun, by OverlayRoutes' own field order and
        // by its explicit close path.
        if let Some(overlay) = self.overlay.take() {
            let owned = overlay.peers().collect::<Vec<_>>();
            match overlay.close() {
                Ok(()) => {
                    log::info!(
                        "routes: removed {} owned peer route(s) and closed utun",
                        owned.len()
                    );
                    self.tun_status.state = ComponentState::Stopped;
                    self.route_status.state = ComponentState::Stopped;
                    self.route_status.detail = Some(format!(
                        "removed every owned peer /32 route ({}) before closing utun",
                        owned
                            .iter()
                            .map(|peer| format!("{peer}/32"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                Err(error) => {
                    log::error!("routes: utun/route cleanup failed: {error}");
                    self.tun_status = component(
                        ComponentState::Failed,
                        format!("utun/route cleanup failed: {error}"),
                        self.tun_status.last_success_unix_ms,
                    );
                    self.route_status = self.tun_status.clone();
                }
            }
        }
        self.snapshot.daemon.state = DaemonState::Stopped;
        self.publish_snapshot();
    }
}

/// The STUN registrations a socket set implies, as (register, unregister).
///
/// Split out of `sync_stun_registrations` so the route-to-registration
/// decision is testable without reading the real kernel routing table.
pub(super) fn stun_registration_actions(
    sockets: &[(TransportId, u32)],
    routed: &std::collections::BTreeSet<u32>,
) -> (Vec<TransportId>, Vec<TransportId>) {
    let mut register = Vec::new();
    let mut unregister = Vec::new();
    for (id, interface_index) in sockets {
        if routed.contains(interface_index) {
            register.push(*id);
        } else {
            unregister.push(*id);
        }
    }
    (register, unregister)
}

fn record_interface_failure(failures: &mut BTreeMap<String, u64>, interface_name: &str) {
    let count = failures.entry(interface_name.to_owned()).or_default();
    *count = count.saturating_add(1);
}

pub(super) fn ordered_physical_interfaces_from(
    interfaces: &[InterfaceInfo],
    routed: &std::collections::BTreeSet<u32>,
    resolved: &ResolvedConfig,
    failures: &BTreeMap<String, u64>,
) -> Result<Vec<(String, Ipv4Addr)>, DaemonError> {
    let config = &resolved.config;
    // No overlay address of this mesh may be used as a physical bind address.
    let overlay: Vec<Ipv4Addr> = std::iter::once(resolved.self_vip)
        .chain(resolved.peers.iter().map(|peer| peer.peer_vip))
        .collect();
    let mut candidates = match &config.interface {
        Some(name) => vec![
            interfaces
                .iter()
                .find(|interface| &interface.name == name)
                .ok_or_else(|| DaemonError::Network(format!("no interface named {name}")))?,
        ],
        None => interfaces
            .iter()
            .filter(|interface| {
                interface.is_physical_candidate()
                    && !interface.is_loopback
                    && (config.lan.enabled || routed.contains(&interface.index))
                    && config.bind_ip.is_none_or(|ip| interface.ipv4.contains(&ip))
            })
            .collect(),
    };
    candidates.sort_by_key(|interface| {
        (
            !routed.contains(&interface.index),
            failures.get(&interface.name).copied().unwrap_or(0),
            interface.index,
        )
    });
    let mut endpoints = Vec::new();
    for chosen in candidates {
        if !chosen.is_physical_candidate() || chosen.is_loopback {
            return Err(DaemonError::Network(format!(
                "{} is not an up physical IPv4 interface",
                chosen.name
            )));
        }
        if let Some(ip) = config.bind_ip
            && !chosen.ipv4.contains(&ip)
        {
            return Err(DaemonError::Network(format!(
                "bind_ip {ip} is not configured on {}",
                chosen.name
            )));
        }
        for ip in &chosen.ipv4 {
            if config.bind_ip.is_some_and(|bound| bound != *ip)
                || overlay.contains(ip)
                || !matches!(
                    lzh_hole_discovery::candidate::classify(*ip),
                    None | Some(
                        lzh_hole_discovery::candidate::EndpointReject::Private
                            | lzh_hole_discovery::candidate::EndpointReject::Cgnat
                    )
                )
            {
                continue;
            }
            let candidate = (chosen.name.clone(), *ip);
            if !endpoints.contains(&candidate) {
                endpoints.push(candidate);
            }
        }
    }
    if endpoints.is_empty() {
        return Err(DaemonError::Network(
            "no permitted physical IPv4 bind address".to_owned(),
        ));
    }
    Ok(endpoints)
}
