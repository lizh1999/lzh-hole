use super::*;
use crate::{
    ContactRecord, MessageKind, PayloadError, PeerRecordPolicy, PeerRecordReject, RecordCandidate,
    SignedPayload,
    candidate::CandidateSource,
    public::PublicDiscovery,
    stun::{ATTR_MAPPED_ADDRESS, MAGIC_COOKIE, MSG_BINDING_SUCCESS},
};
use ed25519_dalek::SigningKey;
use lzh_hole_types::{BootId, DiscoveryPublicKey, RelationshipId};
use std::net::{Ipv4Addr, SocketAddrV4};

const NOW: u64 = 1_800_000_000_000;

fn server() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 3478)
}
fn endpoint(port: u16) -> Endpoint {
    Endpoint::new(Ipv4Addr::new(210, 22, 105, 194), port)
}
fn response(transaction: [u8; 12], mapped: Endpoint) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&MSG_BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&12_u16.to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&transaction);
    out.extend_from_slice(&ATTR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&8_u16.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&mapped.port.to_be_bytes());
    out.extend_from_slice(&mapped.ip.octets());
    out
}

/// Build a signed contact record for one specific relationship and peer pair.
fn payload_for(
    relationship: RelationshipId,
    sender_seed: u8,
    receiver_seed: u8,
    seq: u64,
    ports: &[u16],
) -> (SignedPayload, PeerRecordPolicy) {
    let sender = SigningKey::from_bytes(&[sender_seed; 32]);
    let receiver = SigningKey::from_bytes(&[receiver_seed; 32]);
    let sender_key = DiscoveryPublicKey::from_bytes(sender.verifying_key().to_bytes());
    let receiver_key = DiscoveryPublicKey::from_bytes(receiver.verifying_key().to_bytes());
    let record = ContactRecord {
        relationship_id: relationship,
        sender: sender_key,
        receiver: receiver_key,
        record_seq: seq,
        issued_at_unix_ms: NOW,
        expires_at_unix_ms: NOW + 600_000,
        boot_id: BootId::from_bytes([1; 16]),
        generation: 1,
        candidates: ports
            .iter()
            .map(|port| RecordCandidate {
                endpoint: endpoint(*port),
                source: CandidateSource::Stun,
            })
            .collect(),
        flags: 0,
    };
    let signed = SignedPayload::sign(
        MessageKind::Request,
        RequestId::from_bytes([1; 16]),
        &record,
        &sender,
    )
    .unwrap();
    (
        signed,
        PeerRecordPolicy::new(relationship, receiver_key, sender_key, NOW),
    )
}

fn payload(seq: u64, ports: &[u16]) -> (SignedPayload, PeerRecordPolicy) {
    payload_for(RelationshipId::from_bytes([9; 16]), 7, 8, seq, ports)
}

fn hint(updates: &[DiscoveryUpdate]) -> CandidateHint {
    match updates.last().unwrap() {
        DiscoveryUpdate::Upsert(hint) => *hint,
        _ => panic!("expected upsert"),
    }
}

#[test]
fn public_candidates_require_successful_highwater_commit_and_replace_then_expire() {
    let mut peer = PeerPublic::new();
    let (signed, policy) = payload(100, &[50_000]);
    let verified = signed.verify(&policy, None).unwrap();
    assert_eq!(
        peer.accept_verified(&verified, NOW, 10, |_| Err("disk full")),
        Err(PublicAcceptError::Commit("disk full"))
    );
    assert!(peer.expire(10).updates.is_empty());
    let mut durable = None;
    let updates = peer
        .accept_verified(&verified, NOW, 10, |state| {
            durable = Some(state.clone());
            Ok::<_, ()>(())
        })
        .unwrap();
    let first = hint(&updates);
    assert_eq!(first.expires_at_ms, 600_010);
    assert_eq!(first.source, HintSource::VerifiedContactRecord);
    let (new_signed, policy) = payload(101, &[50_001]);
    let newer = new_signed.verify(&policy, durable.as_ref()).unwrap();
    assert_eq!(
        peer.accept_verified(&newer, NOW + 100, 110, |_| Err("disk full")),
        Err(PublicAcceptError::Commit("disk full"))
    );
    assert_eq!(peer.candidates.get(&first.remote), Some(&first));
    let updates = peer
        .accept_verified(&newer, NOW + 100, 110, |_| Ok::<_, ()>(()))
        .unwrap();
    assert_eq!(updates[0], DiscoveryUpdate::Remove(first.observation_id));
    let second = hint(&updates);
    assert_ne!(first.observation_id, second.observation_id);
    assert_eq!(
        peer.accept_verified(&verified, NOW + 100, 110, |_| Ok::<_, ()>(())),
        Err(PublicAcceptError::Stale)
    );
    assert_eq!(
        peer.expire(600_010).updates,
        vec![DiscoveryUpdate::Remove(second.observation_id)]
    );
}

#[test]
fn duplicate_record_does_not_extend_expiry_even_after_wallclock_regression_or_removal() {
    let mut peer = PeerPublic::new();
    let (signed, policy) = payload(100, &[50_000]);
    let verified = signed.verify(&policy, None).unwrap();
    let durable = verified.state_to_persist().unwrap().clone();
    let first = hint(
        &peer
            .accept_verified(&verified, NOW, 10, |_| Ok::<_, ()>(()))
            .unwrap(),
    );
    let duplicate = signed.verify(&policy, Some(&durable)).unwrap();
    let second = hint(
        &peer
            .accept_verified(&duplicate, NOW - 10_000, 100, |_| {
                panic!("idempotent read must not require another write");
                #[allow(unreachable_code)]
                Ok::<_, ()>(())
            })
            .unwrap(),
    );
    assert_eq!(first, second);
    peer.expire(600_010);
    assert_eq!(
        peer.accept_verified(&duplicate, NOW - 10_000, 600_011, |_| Ok::<_, ()>(())),
        Err(PublicAcceptError::Expired)
    );
}

#[test]
fn request_pacing_is_per_relationship_and_survives_node_level_socket_churn() {
    let mut peer = PeerPublic::new();
    let mut node = PublicDiscovery::new();
    let id = RequestId::from_bytes([1; 16]);
    assert!(peer.request_due(0));
    assert!(peer.request_started(id, NOW + 100, NOW, 0));
    assert!(!peer.request_started(id, NOW + 100, NOW, 1));
    node.add_transport(1, vec![server()], 0);
    node.start_stun(1, [1; 12], 0).unwrap().unwrap();
    node.expire_sockets(100);
    assert_eq!(
        peer.pending_request().unwrap().id,
        id,
        "node-level expiry must not cancel a relationship's correlation"
    );
    assert_eq!(peer.expire(100).expired_request, Some(id));
    assert!(peer.pending_request().is_none());
    assert!(!peer.request_due(30_099));
    assert!(peer.request_due(30_100));
    assert!(peer.request_started(id, NOW + 600_000, NOW, 30_100));
    peer.expire(33_100);
    assert_eq!(peer.pending_request().unwrap().id, id);
    node.remove_transport(1);
    assert_eq!(peer.pending_request().unwrap().id, id);
    peer.request_matched(id, 33_101);
    assert!(!peer.request_due(33_101));
    assert!(peer.request_due(33_101 + REQUEST_REFRESH_MS));
}

#[test]
fn retries_retain_thirty_minute_cap_without_identical_refresh_acceleration() {
    let mut peer = PeerPublic::new();
    for failure in 1..=20u32 {
        let now = u64::from(failure) * 10_000_000;
        peer.request_queue_failed(now);
        let delay = 30_000u64
            .saturating_mul(1 << (failure - 1).min(6))
            .min(30 * 60_000);
        assert!(!peer.request_due(now + delay - 1));
        assert!(peer.request_due(now + delay));
        assert_eq!(peer.request_refresh_needed(now + 1, &[], 0), None);
        assert!(!peer.request_due(now + delay - 1));
    }
}

#[test]
fn coordination_flag_changes_refresh_even_when_node_mappings_do_not_change() {
    let mut node = PublicDiscovery::new();
    let mut peer = PeerPublic::new();
    let second: SocketAddrV4 = "8.8.4.4:3478".parse().unwrap();
    node.add_transport(1, vec![server(), second], 0);
    node.start_stun(1, [1; 12], 0).unwrap();
    node.receive_stun(1, server(), &response([1; 12], endpoint(40_001)), 1)
        .unwrap();
    let flags = node.mapping_behavior(1).mapping.record_flags();
    assert_eq!(flags, crate::record::FLAG_MAPPING_UNKNOWN);
    peer.request_refresh_needed(1, &[], flags);
    let id = RequestId::from_bytes([1; 16]);
    assert!(peer.request_started(id, NOW + 600_000, NOW, 1));
    peer.request_matched(id, 2);
    node.start_stun(1, [2; 12], 5_001).unwrap();
    node.receive_stun(1, second, &response([2; 12], endpoint(40_001)), 5_002)
        .unwrap();
    let flags = node.mapping_behavior(1).mapping.record_flags();
    assert_eq!(flags, 0);
    peer.request_refresh_needed(5_002, &[], flags);
    assert!(
        peer.request_due(5_002),
        "UNKNOWN to EIM refreshes a stable mapping"
    );
    assert!(peer.request_started(id, NOW + 600_000, NOW, 5_002));
    assert_eq!(
        peer.request_refresh_needed(5_003, &[], crate::record::FLAG_PUNCH_OFFER),
        Some(id)
    );
    assert_eq!(
        peer.request_refresh_needed(5_004, &[], crate::record::FLAG_PUNCH_OFFER),
        None
    );
}

/// One relationship's rejections, re-reads and pacing must never be observable
/// in another relationship's high-water mark, candidates or pending request.
#[test]
fn per_relationship_state_is_isolated_between_peer_public_instances() {
    let rel_a = RelationshipId::from_bytes([0xA; 16]);
    let rel_b = RelationshipId::from_bytes([0xB; 16]);
    let mut a = PeerPublic::new();
    let mut b = PeerPublic::new();

    let (signed_a, policy_a) = payload_for(rel_a, 7, 8, 10, &[50_000]);
    let verified_a = signed_a.verify(&policy_a, None).unwrap();
    let hint_a = hint(
        &a.accept_verified(&verified_a, NOW, 10, |_| Ok::<_, ()>(()))
            .unwrap(),
    );

    // B accepts the very same sequence number from its own peer: sequence
    // spaces are per relationship, so A's high-water mark cannot shadow B.
    let (signed_b, policy_b) = payload_for(rel_b, 11, 12, 10, &[50_001]);
    let verified_b = signed_b.verify(&policy_b, None).unwrap();
    let hint_b = hint(
        &b.accept_verified(&verified_b, NOW, 10, |_| Ok::<_, ()>(()))
            .unwrap(),
    );

    let id_a = RequestId::from_bytes([1; 16]);
    let id_b = RequestId::from_bytes([2; 16]);
    assert!(a.request_started(id_a, NOW + 600_000, NOW, 10));
    assert!(b.request_started(id_b, NOW + 600_000, NOW, 10));
    let b_deadline = b.record_deadline_ms;
    let b_candidates = b.candidates.clone();
    let b_next_id = b.next_id;
    let b_next_request_ms = b.next_request_ms;

    // Rollback against A's own high-water mark.
    let (older_a, older_policy_a) = payload_for(rel_a, 7, 8, 9, &[50_002]);
    let older_a = older_a.verify(&older_policy_a, None).unwrap();
    assert_eq!(
        a.accept_verified(&older_a, NOW, 20, |_| Ok::<_, ()>(())),
        Err(PublicAcceptError::Stale)
    );

    // A record that is already expired on the wire clock.
    assert_eq!(
        a.accept_verified(&verified_a, NOW + 600_001, 20, |_| Ok::<_, ()>(())),
        Err(PublicAcceptError::Expired)
    );

    // An idempotent re-read of A's record writes nothing and extends nothing.
    let durable_a = verified_a.state_to_persist().unwrap().clone();
    let duplicate_a = signed_a.verify(&policy_a, Some(&durable_a)).unwrap();
    let repeat_a = hint(
        &a.accept_verified(&duplicate_a, NOW + 1_000, 1_010, |_| {
            panic!("idempotent read must not require another write");
            #[allow(unreachable_code)]
            Ok::<_, ()>(())
        })
        .unwrap(),
    );
    assert_eq!(repeat_a, hint_a);

    // None of A's rejections or re-reads is observable in B.
    assert_eq!(b.highest_record_seq, Some(10));
    assert_eq!(b.record_deadline_ms, b_deadline);
    assert_eq!(b.candidates, b_candidates);
    assert_eq!(b.candidates.get(&hint_b.remote), Some(&hint_b));
    assert_eq!(b.next_id, b_next_id);
    assert_eq!(b.next_request_ms, b_next_request_ms);
    assert_eq!(b.pending_request().unwrap().id, id_b);
    assert!(b.expire(20).updates.is_empty());
    assert_eq!(b.pending_request().unwrap().id, id_b);

    // A itself is exactly where its one accepted record left it.
    assert_eq!(a.highest_record_seq, Some(10));
    assert_eq!(a.candidates.len(), 1);
    assert_eq!(a.candidates.get(&hint_a.remote), Some(&hint_a));
    assert_eq!(a.pending_request().unwrap().id, id_a);

    // B still advances on its own, and doing so leaves A alone.
    let (newer_b, newer_policy_b) = payload_for(rel_b, 11, 12, 11, &[50_003]);
    let newer_b = newer_b.verify(&newer_policy_b, None).unwrap();
    let updates_b = b
        .accept_verified(&newer_b, NOW + 10, 20, |_| Ok::<_, ()>(()))
        .unwrap();
    assert_eq!(updates_b[0], DiscoveryUpdate::Remove(hint_b.observation_id));
    assert_eq!(b.highest_record_seq, Some(11));
    assert_eq!(a.highest_record_seq, Some(10));
    assert_eq!(a.candidates.get(&hint_a.remote), Some(&hint_a));
}

/// The moved anti-rollback, idempotency and equivocation rules behave exactly as
/// they did before the node-level/per-relationship split.
#[test]
fn anti_rollback_idempotency_and_equivocation_are_unchanged_after_the_split() {
    let mut peer = PeerPublic::new();
    let (signed, policy) = payload(10, &[50_000]);
    let verified = signed.verify(&policy, None).unwrap();
    let first = hint(
        &peer
            .accept_verified(&verified, NOW, 10, |_| Ok::<_, ()>(()))
            .unwrap(),
    );
    let durable = verified.state_to_persist().unwrap().clone();
    assert_eq!(peer.highest_record_seq, Some(10));

    // seq 9 after seq 10 is a rollback and changes nothing.
    let (older, older_policy) = payload(9, &[50_009]);
    let older = older.verify(&older_policy, None).unwrap();
    assert_eq!(
        peer.accept_verified(&older, NOW, 20, |_| Ok::<_, ()>(())),
        Err(PublicAcceptError::Stale)
    );
    assert_eq!(peer.highest_record_seq, Some(10));
    assert_eq!(peer.candidates.len(), 1);
    assert_eq!(peer.candidates.get(&first.remote), Some(&first));

    // seq 10 with identical bytes is idempotent: no write, no lifetime extension.
    let duplicate = signed.verify(&policy, Some(&durable)).unwrap();
    assert!(duplicate.state_to_persist().is_none());
    let second = hint(
        &peer
            .accept_verified(&duplicate, NOW + 500, 510, |_| {
                panic!("idempotent read must not require another write");
                #[allow(unreachable_code)]
                Ok::<_, ()>(())
            })
            .unwrap(),
    );
    assert_eq!(first, second);
    assert_eq!(second.expires_at_ms, first.expires_at_ms);
    assert_eq!(peer.next_id, 2, "an idempotent read allocates no new id");

    // seq 10 with different bytes is equivocation and never reaches the state.
    let (equivocating, equivocating_policy) = payload(10, &[50_010]);
    assert!(matches!(
        equivocating.verify(&equivocating_policy, Some(&durable)),
        Err(PayloadError::PeerRecord(PeerRecordReject::Equivocation {
            seq: 10
        }))
    ));
    assert_eq!(peer.highest_record_seq, Some(10));
    assert_eq!(peer.candidates.len(), 1);
    assert_eq!(peer.candidates.get(&first.remote), Some(&first));
}

/// A failed durable commit must release no hint at all: no update escapes, the
/// candidate set is untouched and no high-water state advances.
#[test]
fn commit_failure_leaks_no_update_and_leaves_candidates_untouched() {
    let mut peer = PeerPublic::new();
    let (signed, policy) = payload(10, &[50_000]);
    let verified = signed.verify(&policy, None).unwrap();
    assert_eq!(
        peer.accept_verified(&verified, NOW, 10, |_| Err("disk full")),
        Err(PublicAcceptError::Commit("disk full"))
    );
    assert!(peer.candidates.is_empty());
    assert_eq!(peer.highest_record_seq, None);
    assert_eq!(peer.record_deadline_ms, 0);
    assert_eq!(peer.next_id, 1);
    let expiry = peer.expire(10);
    assert!(expiry.updates.is_empty());
    assert_eq!(expiry.expired_request, None);

    // A rejected replacement must not remove the already released candidate.
    let updates = peer
        .accept_verified(&verified, NOW, 10, |_| Ok::<_, ()>(()))
        .unwrap();
    let first = hint(&updates);
    let (newer_signed, newer_policy) = payload(11, &[50_001]);
    let newer = newer_signed.verify(&newer_policy, None).unwrap();
    assert_eq!(
        peer.accept_verified(&newer, NOW + 10, 20, |_| Err("disk full")),
        Err(PublicAcceptError::Commit("disk full"))
    );
    assert_eq!(peer.candidates.len(), 1);
    assert_eq!(peer.candidates.get(&first.remote), Some(&first));
    assert_eq!(peer.highest_record_seq, Some(10));
    assert!(peer.expire(20).updates.is_empty());
}

/// A NAT rebinding must refresh a relationship exactly once, and an unchanged
/// node must never re-publish on a timer tick. A rebinding is paced: it never
/// cancels a request in flight and never starts sooner than
/// REFRESH_MIN_INTERVAL_MS after the previous request.
#[test]
fn a_node_mapping_change_refreshes_once_paced_and_an_unchanged_node_never_does() {
    let mut peer = PeerPublic::new();
    let first = vec![(1u64, endpoint(40_001))];
    let rebound = vec![(1u64, endpoint(40_002))];

    // Seeing a mapping for the first time makes a request due.
    assert_eq!(peer.request_refresh_needed(10, &first, 0), None);
    assert!(peer.request_due(10));
    assert!(matches!(
        peer.take_refresh_reason(),
        Some(RefreshReason::NewEndpoints(_))
    ));

    let id = RequestId::from_bytes([3; 16]);
    assert!(peer.request_started(id, NOW + 600_000, NOW, 10));

    // The same mappings and the same flags never accelerate or cancel anything.
    assert_eq!(peer.request_refresh_needed(11, &first, 0), None);
    assert_eq!(peer.pending_request().unwrap().id, id);
    assert!(peer.take_refresh_reason().is_none());

    // A rebinding while the request is in flight keeps that correlation and
    // asks for a paced refresh once it completes.
    assert_eq!(peer.request_refresh_needed(12, &rebound, 0), None);
    assert_eq!(peer.pending_request().unwrap().id, id);
    assert!(peer.take_refresh_reason().is_some());
    peer.request_matched(id, 20);
    assert!(!peer.request_due(10 + REFRESH_MIN_INTERVAL_MS - 1));
    assert!(peer.request_due(10 + REFRESH_MIN_INTERVAL_MS));

    // An idle rebinding is paced from the previous request start as well.
    assert!(peer.request_started(id, NOW + 600_000, NOW, 1_000_000));
    peer.request_matched(id, 1_000_001);
    let two = vec![(1u64, endpoint(40_002)), (2u64, endpoint(40_003))];
    assert_eq!(peer.request_refresh_needed(1_000_002, &two, 0), None);
    assert!(!peer.request_due(1_000_000 + REFRESH_MIN_INTERVAL_MS - 1));
    assert!(peer.request_due(1_000_000 + REFRESH_MIN_INTERVAL_MS));

    // Re-presenting the identical set changes nothing, whatever the clock says.
    assert_eq!(peer.request_refresh_needed(90_000_000, &two, 0), None);
    assert!(
        peer.take_refresh_reason().is_some(),
        "only the earlier change"
    );
    assert!(peer.take_refresh_reason().is_none());
}

/// A mapping change in one relationship must not be able to cancel another
/// relationship's in-flight request through shared node state.
#[test]
fn one_relationships_mapping_refresh_does_not_cancel_another() {
    let mut a = PeerPublic::new();
    let mut b = PeerPublic::new();
    let mappings = vec![(1u64, endpoint(40_001))];
    let rebound = vec![(1u64, endpoint(40_002))];

    a.request_refresh_needed(10, &mappings, 0);
    b.request_refresh_needed(10, &mappings, 0);
    let id_a = RequestId::from_bytes([1; 16]);
    let id_b = RequestId::from_bytes([2; 16]);
    assert!(a.request_started(id_a, NOW + 600_000, NOW, 10));
    assert!(b.request_started(id_b, NOW + 600_000, NOW, 10));

    // Only A is told about the rebinding and a punch window; B keeps its own
    // correlation and its own advertised set.
    a.request_refresh_needed(11, &rebound, 0);
    assert_eq!(
        a.request_refresh_needed(12, &rebound, crate::record::FLAG_PUNCH_OFFER),
        Some(id_a)
    );
    assert_eq!(b.pending_request().unwrap().id, id_b);
    assert_eq!(b.request_refresh_needed(12, &mappings, 0), None);
    assert_eq!(b.pending_request().unwrap().id, id_b);
}

#[test]
fn a_mapping_that_times_out_and_returns_or_changes_transport_is_not_news() {
    let mut peer = PeerPublic::new();
    let mapped = vec![(1u64, endpoint(40_001))];
    peer.request_refresh_needed(10, &mapped, 0);
    peer.take_refresh_reason();
    let id = RequestId::from_bytes([4; 16]);
    assert!(peer.request_started(id, NOW + 600_000, NOW, 10));
    peer.request_matched(id, 11);
    let next = peer.request_delay_ms(11).unwrap();
    // STUN timed out long enough for the mapping TTL, then answered again.
    assert_eq!(peer.request_refresh_needed(200_000, &[], 0), None);
    assert_eq!(peer.request_refresh_needed(205_000, &mapped, 0), None);
    // The same endpoint behind a replacement socket.
    assert_eq!(
        peer.request_refresh_needed(210_000, &[(7u64, endpoint(40_001))], 0),
        None
    );
    assert!(peer.take_refresh_reason().is_none());
    assert_eq!(peer.request_delay_ms(11), Some(next));
}

#[test]
fn verdict_noise_is_ignored_and_only_a_held_known_change_refreshes() {
    use crate::record::{FLAG_MAPPING_EDM, FLAG_MAPPING_UNKNOWN};
    let mut peer = PeerPublic::new();
    let mapped = vec![(1u64, endpoint(40_001))];
    peer.request_refresh_needed(0, &mapped, FLAG_MAPPING_UNKNOWN);
    peer.take_refresh_reason();
    let id = RequestId::from_bytes([5; 16]);
    assert!(peer.request_started(id, NOW + 600_000, NOW, 0));
    // First classification is urgent and cancels the unknown request.
    assert_eq!(
        peer.request_refresh_needed(5_000, &mapped, FLAG_MAPPING_EDM),
        Some(id)
    );
    assert!(peer.request_due(5_000));
    assert!(peer.request_started(id, NOW + 600_000, NOW, 5_000));
    peer.request_matched(id, 6_000);
    peer.take_refresh_reason();

    // One STUN server going quiet flips the raw verdict back and forth.
    for second in 0..600u64 {
        let flags = if second % 2 == 0 {
            FLAG_MAPPING_UNKNOWN
        } else {
            FLAG_MAPPING_EDM
        };
        assert_eq!(
            peer.request_refresh_needed(10_000 + second * 1_000, &mapped, flags),
            None
        );
    }
    // A short edm -> eim -> edm excursion is noise too.
    peer.request_refresh_needed(700_000, &mapped, 0);
    peer.request_refresh_needed(700_000 + MAPPING_VERDICT_STABLE_MS - 1, &mapped, 0);
    peer.request_refresh_needed(
        700_000 + MAPPING_VERDICT_STABLE_MS,
        &mapped,
        FLAG_MAPPING_EDM,
    );
    peer.request_refresh_needed(800_000 + MAPPING_VERDICT_STABLE_MS, &mapped, 0);
    assert!(peer.take_refresh_reason().is_none());
    assert!(!peer.request_due(1_000_000));

    // An eim verdict that holds is a real change, paced like any other.
    let held = 800_000 + 2 * MAPPING_VERDICT_STABLE_MS;
    peer.request_refresh_needed(held, &mapped, 0);
    assert_eq!(
        peer.take_refresh_reason(),
        Some(RefreshReason::MappingVerdict {
            from: FLAG_MAPPING_EDM,
            to: 0
        })
    );
    assert!(peer.request_due(held.max(5_000 + REFRESH_MIN_INTERVAL_MS)));
}

#[test]
fn a_closing_punch_window_and_a_failure_backoff_never_trigger_a_request() {
    use crate::record::FLAG_PUNCH_OFFER;
    let mut peer = PeerPublic::new();
    let mapped = vec![(1u64, endpoint(40_001))];
    peer.request_refresh_needed(0, &mapped, 0);
    let id = RequestId::from_bytes([6; 16]);
    assert!(peer.request_started(id, NOW + 600_000, NOW, 0));
    peer.request_matched(id, 1);
    assert_eq!(
        peer.request_refresh_needed(10, &mapped, FLAG_PUNCH_OFFER),
        None
    );
    assert!(peer.request_due(10), "an opening window is urgent");
    assert!(peer.request_started(id, NOW + 600_000, NOW, 10));
    peer.request_matched(id, 11);
    peer.take_refresh_reason();
    assert_eq!(peer.request_refresh_needed(40_000, &mapped, 0), None);
    assert!(peer.take_refresh_reason().is_none(), "closing is not news");
    assert!(!peer.request_due(40_000));

    // A failed publish backs off; a rebinding must not shorten that.
    peer.request_queue_failed(50_000);
    peer.request_queue_failed(50_000);
    let backoff = peer.request_delay_ms(50_000).unwrap();
    assert_eq!(backoff, 60_000);
    peer.request_refresh_needed(50_001, &[(1u64, endpoint(40_009))], 0);
    assert!(peer.take_refresh_reason().is_some());
    assert_eq!(peer.request_delay_ms(50_000), Some(backoff));
}

#[test]
fn exchanges_that_leave_the_path_down_back_off_to_four_hours_until_healthy() {
    let mut peer = PeerPublic::new();
    let id = RequestId::from_bytes([7; 16]);
    let mut now = 0;
    for expected_minutes in [45u64, 90, 180, 240, 240] {
        assert!(peer.request_due(now));
        assert!(peer.request_started(id, NOW + 600_000, NOW, now));
        peer.request_matched(id, now);
        assert_eq!(peer.request_delay_ms(now), Some(expected_minutes * 60_000));
        now += expected_minutes * 60_000;
    }
    assert_eq!(peer.note_healthy(now), None);
    assert!(peer.request_started(id, NOW + 600_000, NOW, now));
    peer.request_matched(id, now);
    assert_eq!(peer.request_delay_ms(now), Some(45 * 60_000));
}

#[test]
fn replies_are_paced_per_relationship_except_inside_a_punch_window() {
    let mut peer = PeerPublic::new();
    assert!(peer.reply_allowed(0, false));
    let id = RequestId::from_bytes([1; 16]);
    peer.reply_queued(id, 0, false);
    assert!(!peer.reply_allowed(REPLY_MIN_INTERVAL_MS, true));
    peer.reply_finished(id, None);
    assert!(peer.reply_allowed(0, false));
    peer.reply_queued(id, 0, false);
    peer.reply_finished(id, Some(0));
    assert!(!peer.reply_allowed(REPLY_MIN_INTERVAL_MS - 1, false));
    assert!(peer.reply_allowed(REPLY_MIN_INTERVAL_MS - 1, true));
    assert!(peer.reply_allowed(REPLY_MIN_INTERVAL_MS, false));
    let other = PeerPublic::new();
    assert!(other.reply_allowed(1, false), "pacing is per relationship");
}

#[test]
fn healthy_path_retires_published_request_so_later_rebinding_is_due_immediately() {
    let mut peer = PeerPublic::new();
    let wifi = vec![(1u64, endpoint(51_000))];
    let ethernet = vec![(2u64, endpoint(61_483))];
    peer.request_refresh_needed(0, &wifi, 0);
    peer.take_refresh_reason();
    let id = RequestId::from_bytes([8; 16]);
    // 60 minute record lifetime, and the peer's reply arrived as Cached across
    // a stream reconnect before bilateral PONG health succeeded at t = 90s.
    assert!(peer.request_started(id, NOW + 3_600_000, NOW, 0));
    assert_eq!(
        peer.note_healthy(1_000),
        None,
        "an un-POSTed queued request is left alone so it does not trigger PublishFailed"
    );
    peer.note_request_published(id);
    assert_eq!(peer.note_healthy(90_000), Some(id));
    assert!(peer.pending_request().is_none());

    // Thirty-three minutes later, plugging Ethernet back in produces a new
    // port and makes a fresh request due at once instead of waiting out 60m.
    let switch_ms = 33 * 60_000;
    assert_eq!(peer.request_refresh_needed(switch_ms, &ethernet, 0), None);
    assert_eq!(peer.request_delay_ms(switch_ms), Some(0));
    assert!(peer.request_due(switch_ms));
}

#[test]
fn unanswered_request_yields_to_refresh_once_min_interval_elapses() {
    let mut peer = PeerPublic::new();
    let first = vec![(1u64, endpoint(51_000))];
    let second = vec![(2u64, endpoint(61_483))];
    let third = vec![(3u64, endpoint(61_999))];
    peer.request_refresh_needed(0, &first, 0);
    let id1 = RequestId::from_bytes([9; 16]);
    assert!(peer.request_started(id1, NOW + 3_600_000, NOW, 0));
    peer.note_request_published(id1);

    // Rebinding inside the 10 minute floor keeps id1 in flight until the floor,
    // then retires id1 on the housekeeping tick without waiting 60 minutes.
    assert_eq!(peer.request_refresh_needed(120_000, &second, 0), None);
    assert_eq!(peer.pending_request().unwrap().id, id1);
    assert_eq!(
        peer.request_refresh_needed(REFRESH_MIN_INTERVAL_MS - 1, &second, 0),
        None
    );
    assert_eq!(
        peer.request_refresh_needed(REFRESH_MIN_INTERVAL_MS, &second, 0),
        Some(id1)
    );
    assert!(peer.request_due(REFRESH_MIN_INTERVAL_MS));

    // Rebinding after the 10 minute floor supersedes an unanswered request at once.
    let id2 = RequestId::from_bytes([10; 16]);
    assert!(peer.request_started(id2, NOW + 3_600_000, NOW, REFRESH_MIN_INTERVAL_MS));
    let later = REFRESH_MIN_INTERVAL_MS + 26 * 60_000;
    assert_eq!(peer.request_refresh_needed(later, &third, 0), Some(id2));
    assert!(peer.request_due(later));
}

#[test]
fn network_switch_reset_clears_a_b_a_blind_spot_and_failure_backoff() {
    let mut peer = PeerPublic::new();
    let net_a = vec![(1u64, endpoint(51_000))];
    let net_a_b = vec![(1u64, endpoint(51_000)), (2u64, endpoint(52_000))];
    peer.request_refresh_needed(0, &net_a, 0);
    let id1 = RequestId::from_bytes([11; 16]);
    assert!(peer.request_started(id1, NOW + 600_000, NOW, 0));
    peer.request_matched(id1, 100);

    // Switch A -> B while A still overlapped briefly, then fail on B.
    peer.request_refresh_needed(200, &net_a_b, 0);
    peer.request_queue_failed(300);
    peer.request_queue_failed(300);
    assert!(!peer.request_due(300));

    // Real switch back to A: reset_for_network_change clears old advertised set
    // and failure/unhealthy backoff so net_a is treated as fresh and due immediately.
    assert_eq!(peer.reset_for_network_change(1_000), None);
    assert!(peer.request_due(1_000));
    assert_eq!(peer.request_refresh_needed(1_001, &net_a, 0), None);
    assert!(matches!(
        peer.take_refresh_reason(),
        Some(RefreshReason::NewEndpoints(_))
    ));
    assert!(peer.request_due(1_001));
}

#[test]
fn stable_two_way_exchange_preserves_backoff_for_a_day() {
    let mut peers = [PeerPublic::new(), PeerPublic::new()];
    let mut posts = [0; 2];
    let targets = [endpoint(40001), endpoint(40002)];
    for minute in 0..1440 {
        for i in 0..2 {
            let now = minute * 60_000 + i as u64 * 30_000;
            if !peers[i].request_due(now) {
                continue;
            }
            let id = RequestId::from_bytes([posts[i]; 16]);
            assert!(peers[i].request_started(id, NOW + 600_000, NOW, now));
            posts[i] += 1;
            let other = &mut peers[1 - i];
            other.observe_peer_targets(&targets, now, false);
            assert!(other.reply_allowed(now, false));
            other.reply_queued(id, now, false);
            other.reply_finished(id, Some(now));
            posts[1 - i] += 1;
            peers[i].observe_peer_targets(&[targets[1], targets[0]], now, false);
            peers[i].request_matched(id, now);
        }
    }
    assert_eq!(posts, [16, 16]);
}

#[test]
fn repeated_punch_windows_cannot_reset_every_retry() {
    let mut peer = PeerPublic::new();
    let mut urgent = 0;
    for minute in 0..1440 {
        let t = minute * 60_000;
        peer.request_refresh_needed(t, &[], FLAG_PUNCH_OFFER);
        if peer.take_refresh_reason().is_some() {
            urgent += 1;
        }
        peer.request_refresh_needed(t + 1, &[], 0);
    }
    assert_eq!(urgent, 32);
}

#[test]
fn cached_peer_update_accelerates_long_unhealthy_refresh_wait() {
    let mut peer = PeerPublic::new();
    let id = RequestId::from_bytes([12; 16]);
    // Simulate 3 failed-to-connect exchanges pushing wait to 3 hours.
    let mut t = 0;
    for i in 0..3 {
        assert!(peer.request_started(id, NOW + 600_000, NOW, t));
        peer.request_matched(id, t + 10);
        if i < 2 {
            t += 45 * 60_000 * 4;
        }
    }
    let check_at = t + 10;
    let delay = peer.request_delay_ms(check_at).unwrap();
    assert!(delay >= 180 * 60_000, "got {delay}");
    peer.observe_peer_targets(&[endpoint(40001)], check_at, false);
    assert!(peer.request_delay_ms(check_at).unwrap() <= REFRESH_MIN_INTERVAL_MS);
}
