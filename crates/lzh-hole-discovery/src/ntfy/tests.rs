use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};

use ed25519_dalek::SigningKey;
use lzh_hole_protocol::path::{CandidateSource, Endpoint};
use lzh_hole_types::{BootId, DiscoveryPublicKey, RelationshipId};

use super::*;
use crate::message::{MessageKind, RequestId};
use crate::pacing::DEFAULT_OPERATION_BUDGET;
use crate::record::{ContactRecord, RecordCandidate};
use crate::transport::NtfyResolver;

fn signed() -> SignedPayload {
    signed_as(MessageKind::Request, RequestId::from_bytes([0x12; 16]), 800)
}

fn signed_as(kind: MessageKind, id: RequestId, sequence: u64) -> SignedPayload {
    let sender = SigningKey::from_bytes(&[7; 32]);
    let receiver = SigningKey::from_bytes(&[8; 32]);
    let public = |key: &SigningKey| DiscoveryPublicKey::from_bytes(key.verifying_key().to_bytes());
    let record = ContactRecord {
        relationship_id: RelationshipId::from_bytes([0x44; 16]),
        sender: public(&sender),
        receiver: public(&receiver),
        record_seq: sequence,
        issued_at_unix_ms: 1_800_000_000_000,
        expires_at_unix_ms: 1_800_000_600_000,
        boot_id: BootId::from_bytes([0x91; 16]),
        generation: 1,
        candidates: vec![RecordCandidate {
            endpoint: Endpoint::new(Ipv4Addr::new(8, 8, 8, 8), 50_000),
            source: CandidateSource::Stun,
        }],
        flags: 0,
    };
    SignedPayload::sign(kind, id, &record, &sender).unwrap()
}

#[tokio::test]
async fn latest_request_wins_without_merging_replies_or_other_relationships() {
    let (mut transport, handle, mut events) = NtfyTransport::channel(multi_config(2), 8).unwrap();
    let id = |byte| RequestId::from_bytes([byte; 16]);
    let mut state = ActorState::new(&transport.config, 8, PacingClock::now());
    handle
        .try_publish(relationship(1), signed_as(MessageKind::Request, id(1), 801))
        .unwrap();
    transport.drain_commands(&mut state).await.unwrap();
    handle
        .try_publish(relationship(2), signed_as(MessageKind::Request, id(2), 802))
        .unwrap();
    handle
        .try_publish(relationship(1), signed_as(MessageKind::Reply, id(3), 803))
        .unwrap();
    handle
        .try_publish(relationship(1), signed_as(MessageKind::Request, id(4), 804))
        .unwrap();
    handle
        .try_publish(relationship(1), signed_as(MessageKind::Request, id(5), 805))
        .unwrap();
    transport.drain_commands(&mut state).await.unwrap();
    assert_eq!(
        state
            .pending
            .iter()
            .map(|command| command.payload.request_id())
            .collect::<Vec<_>>(),
        vec![id(2), id(3), id(5)]
    );
    for relationship in [relationship(1), relationship(2)] {
        state
            .scheduler
            .note_subscribe_started(relationship, Instant::now());
        state
            .scheduler
            .note_subscribed(relationship, Instant::now());
        state.scheduler.note_announced(relationship, Instant::now());
    }
    assert_eq!(
        state.ready_publishes(),
        vec![relationship(2), relationship(1)]
    );
    let mut discarded = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let NtfyEvent::PublishFailed {
            relationship: source,
            kind,
            request_id,
            ..
        } = event
        {
            assert_eq!(source, relationship(1));
            assert_eq!(kind, MessageKind::Request);
            discarded.push(request_id);
        }
    }
    assert_eq!(discarded, vec![id(1), id(4)]);
    assert_eq!(reserved_operations(&state), 0);
    state.gate.note_start(PacingClock::now()).unwrap();
    assert!(matches!(
        next_host_operation(
            &state.scheduler,
            &state.gate,
            &state.ready_publishes(),
            None,
            PacingClock::now()
        )
        .unwrap(),
        NextOperation::Wait(_)
    ));
}

#[tokio::test]
async fn explicit_request_revocation_reaches_full_pending_and_channel_without_touching_reply() {
    let (mut transport, handle, mut events) = NtfyTransport::channel(test_config(), 2).unwrap();
    let id = signed().request_id();
    let mut state = ActorState::new(&transport.config, 2, PacingClock::now());
    handle.try_publish(relationship(1), signed()).unwrap();
    handle
        .try_publish(relationship(1), signed_as(MessageKind::Reply, id, 801))
        .unwrap();
    transport.drain_commands(&mut state).await.unwrap();
    assert_eq!(state.pending.len(), 2);
    handle.cancel_request(relationship(2), id);
    handle.cancel_request(relationship(1), RequestId::from_bytes([99; 16]));
    assert!(!state.pending[0].superseded.is_cancelled());
    handle.cancel_request(relationship(1), id);
    transport.drain_commands(&mut state).await.unwrap();
    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.pending[0].payload.kind(), MessageKind::Reply);
    assert!(
        matches!(events.try_recv().unwrap(), NtfyEvent::PublishFailed { request_id, .. } if request_id == id)
    );
    handle.try_publish(relationship(1), signed()).unwrap();
    handle.cancel_request(relationship(1), id);
    transport.drain_commands(&mut state).await.unwrap();
    assert_eq!(state.pending.len(), 1);
    assert!(
        matches!(events.try_recv().unwrap(), NtfyEvent::PublishFailed { request_id, .. } if request_id == id)
    );
    assert_eq!(reserved_operations(&state), 0);
}

#[tokio::test]
async fn failed_replacement_does_not_revoke_the_admitted_request() {
    let (mut transport, handle, _events) = NtfyTransport::channel(test_config(), 1).unwrap();
    handle.try_publish(relationship(1), signed()).unwrap();
    assert!(matches!(
        handle.try_publish(
            relationship(1),
            signed_as(MessageKind::Request, RequestId::from_bytes([99; 16]), 801)
        ),
        Err(TryPublishError::Full)
    ));
    let mut state = ActorState::new(&transport.config, 1, PacingClock::now());
    transport.drain_commands(&mut state).await.unwrap();
    assert_eq!(state.pending.len(), 1);
    assert!(!state.pending[0].superseded.is_cancelled());
}

fn offer_pair(kind: MessageKind, id: RequestId) -> (SignedPayload, SignedPayload) {
    let mut record = signed_as(kind, id, 801).contact_record().unwrap();
    record.flags = crate::record::FLAG_MAPPING_EDM | crate::record::FLAG_PUNCH_OFFER;
    record.expires_at_unix_ms = record.issued_at_unix_ms + 120_000;
    let key = SigningKey::from_bytes(&[7; 32]);
    let offer = SignedPayload::sign(kind, id, &record, &key).unwrap();
    record.record_seq += 1;
    record.flags &= !crate::record::FLAG_PUNCH_OFFER;
    record.expires_at_unix_ms = record.issued_at_unix_ms + crate::record::MAX_LIFETIME_MS;
    let normal = SignedPayload::sign(kind, id, &record, &key).unwrap();
    (offer, normal)
}

#[tokio::test]
async fn queued_offer_uses_only_its_pre_signed_normal_alternative_after_margin_expires() {
    for kind in [MessageKind::Request, MessageKind::Reply] {
        let (mut transport, handle, _events) = NtfyTransport::channel(test_config(), 4).unwrap();
        let id = RequestId::from_bytes([1; 16]);
        let (offer, normal) = offer_pair(kind, id);
        let issue = offer.contact_record().unwrap().issued_at_unix_ms;
        handle
            .try_publish_with_fallback(relationship(1), offer.clone(), normal.clone())
            .unwrap();
        let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
        transport.drain_commands(&mut state).await.unwrap();
        let command = &state.pending[0];
        let wall = |elapsed| UNIX_EPOCH + Duration::from_millis(issue + elapsed);
        assert_eq!(command.payload_for_publish(wall(0)).unwrap(), &offer);
        assert_eq!(command.payload_for_publish(wall(59_999)).unwrap(), &offer);
        assert_eq!(command.payload_for_publish(wall(60_000)).unwrap(), &normal);
        assert_eq!(command.payload_for_publish(wall(120_000)).unwrap(), &normal);
        assert!(
            command
                .payload_for_publish(wall(crate::record::MAX_LIFETIME_MS))
                .is_err()
        );
        assert_eq!(command.payload, offer);
        assert_eq!(normal.request_id(), id);
        assert_eq!(normal.kind(), kind);
        assert_eq!(
            state.pending.len(),
            1,
            "alternatives are one operation, not two queued POSTs"
        );
        assert_eq!(reserved_operations(&state), 0);
    }
}

#[tokio::test]
async fn closing_an_offer_preserves_reply_id_and_does_not_close_other_or_future_windows() {
    let (mut transport, handle, _events) = NtfyTransport::channel(multi_config(2), 4).unwrap();
    let id = RequestId::from_bytes([1; 16]);
    let (offer, normal) = offer_pair(MessageKind::Reply, id);
    let wall =
        UNIX_EPOCH + Duration::from_millis(offer.contact_record().unwrap().issued_at_unix_ms);
    handle
        .try_publish_with_fallback(relationship(1), offer.clone(), normal.clone())
        .unwrap();
    handle
        .try_publish_with_fallback(relationship(2), offer.clone(), normal.clone())
        .unwrap();
    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    transport.drain_commands(&mut state).await.unwrap();
    handle.cancel_offers(relationship(1));
    assert_eq!(state.pending[0].payload_for_publish(wall).unwrap(), &normal);
    assert_eq!(state.pending[1].payload_for_publish(wall).unwrap(), &offer);
    assert_eq!(
        state.pending[0]
            .payload_for_publish(wall)
            .unwrap()
            .request_id(),
        id
    );
    handle
        .try_publish_with_fallback(relationship(1), offer.clone(), normal)
        .unwrap();
    transport.drain_commands(&mut state).await.unwrap();
    assert_eq!(state.pending[2].payload_for_publish(wall).unwrap(), &offer);
    assert_eq!(state.pending.len(), 3, "replies are never coalesced");
}

#[tokio::test]
async fn actor_refuses_short_offer_without_an_alternative_before_reserving_any_operation() {
    let (mut transport, handle, mut events) = NtfyTransport::channel(test_config(), 4).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let (mut record, key) = (
        signed().contact_record().unwrap(),
        SigningKey::from_bytes(&[7; 32]),
    );
    record.issued_at_unix_ms = now;
    record.expires_at_unix_ms = now + 28_366;
    record.flags = crate::record::FLAG_PUNCH_OFFER;
    let payload = SignedPayload::sign(
        MessageKind::Reply,
        RequestId::from_bytes([1; 16]),
        &record,
        &key,
    )
    .unwrap();
    handle
        .try_publish(relationship(1), payload.clone())
        .unwrap();
    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    transport.drain_commands(&mut state).await.unwrap();
    transport
        .run_publish(&mut state, relationship(1))
        .await
        .unwrap();
    assert!(state.pending.is_empty());
    assert_eq!(reserved_operations(&state), 0);
    let mut failed = false;
    while let Ok(event) = events.try_recv() {
        if let NtfyEvent::PublishFailed {
            kind, request_id, ..
        } = event
        {
            assert_eq!(kind, MessageKind::Reply);
            assert_eq!(request_id, payload.request_id());
            failed = true;
        }
    }
    assert!(failed);
}

#[tokio::test]
async fn no_offer_alternative_must_preserve_snapshot_correlation_and_advance_sequence() {
    let (_transport, handle, _events) = NtfyTransport::channel(test_config(), 4).unwrap();
    let id = RequestId::from_bytes([1; 16]);
    let (offer, normal) = offer_pair(MessageKind::Request, id);
    for (kind, new_id, sequence) in [
        (MessageKind::Reply, id, 802),
        (MessageKind::Request, RequestId::from_bytes([2; 16]), 802),
        (MessageKind::Request, id, 801),
    ] {
        let mut record = normal.contact_record().unwrap();
        record.record_seq = sequence;
        let changed =
            SignedPayload::sign(kind, new_id, &record, &SigningKey::from_bytes(&[7; 32])).unwrap();
        assert!(
            handle
                .try_publish_with_fallback(relationship(1), offer.clone(), changed)
                .is_err()
        );
    }
}

#[tokio::test]
async fn revocation_wakes_a_full_actor_queue_without_waiting_for_the_host_gate() {
    let (mut transport, handle, mut events) = NtfyTransport::channel(test_config(), 1).unwrap();
    handle.try_publish(relationship(1), signed()).unwrap();
    let mut state = ActorState::new(&transport.config, 1, PacingClock::now());
    transport.drain_commands(&mut state).await.unwrap();
    // Consume the enqueue notification; cancellation must supply its own wake.
    handle.changed.notified().await;
    state.gate.note_start(PacingClock::now()).unwrap();
    handle.cancel_request(relationship(1), signed().request_id());
    let (_lines_tx, mut lines_rx) = mpsc::channel(1);
    tokio::time::timeout(
        Duration::from_millis(100),
        transport.wait_for_change(&mut state, &mut lines_rx, None),
    )
    .await
    .unwrap()
    .unwrap();
    transport.drain_commands(&mut state).await.unwrap();
    assert!(state.pending.is_empty());
    assert!(matches!(
        events.try_recv().unwrap(),
        NtfyEvent::PublishFailed { .. }
    ));
    assert_eq!(reserved_operations(&state), 0);
}

#[derive(Debug)]
struct RevokingPacingStore {
    handle: Arc<Mutex<Option<NtfyHandle>>>,
    relationship: RelationshipId,
    request_id: RequestId,
}

impl NtfyPacingStore for RevokingPacingStore {
    fn load(&mut self) -> Result<NtfyPacingLoad, String> {
        Ok(NtfyPacingLoad::Missing)
    }
    fn save(&mut self, _snapshot: &[u8]) -> Result<(), String> {
        self.handle
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .cancel_request(self.relationship, self.request_id);
        Ok(())
    }
}

#[tokio::test]
async fn revocation_during_durable_pacing_prevents_post_and_refunds_host_budget() {
    let shared = Arc::new(Mutex::new(None));
    let payload = signed();
    let store = RevokingPacingStore {
        handle: shared.clone(),
        relationship: relationship(1),
        request_id: payload.request_id(),
    };
    let (mut transport, handle, mut events) =
        NtfyTransport::channel_with_pacing_store(test_config(), 4, Box::new(store)).unwrap();
    *shared.lock().unwrap() = Some(handle.clone());
    handle.try_publish(relationship(1), payload).unwrap();
    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    transport.drain_commands(&mut state).await.unwrap();
    // The store callback revokes after reservation but before any HTTP begins.
    transport
        .run_publish(&mut state, relationship(1))
        .await
        .unwrap();
    assert!(state.pending.is_empty());
    assert_eq!(reserved_operations(&state), 0);
    assert!(state.gate.remaining(PacingClock::now()).unwrap() > Duration::from_secs(29));
    assert!(matches!(
        events.try_recv().unwrap(),
        NtfyEvent::PublishFailed { .. }
    ));
}

async fn loopback_post_server(
    status: u16,
) -> (
    u16,
    tokio::task::JoinHandle<SignedPayload>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let posts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = posts.clone();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let (body_start, body_len) = loop {
            let mut chunk = [0; 1024];
            let read = socket.read(&mut chunk).await.unwrap();
            assert!(read > 0);
            bytes.extend_from_slice(&chunk[..read]);
            assert!(bytes.len() <= 8192, "bounded test request");
            if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                assert!(headers.starts_with("POST /topic-1 HTTP/1.1\r\n"));
                let length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap();
                if bytes.len() >= end + 4 + length {
                    break (end + 4, length);
                }
            }
        };
        observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let payload = SignedPayload::from_json(
            std::str::from_utf8(&bytes[body_start..body_start + body_len]).unwrap(),
        )
        .unwrap();
        let response =
            format!("HTTP/1.1 {status} test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        socket.write_all(response.as_bytes()).await.unwrap();
        payload
    });
    (port, task, posts)
}

#[tokio::test]
async fn final_offer_threshold_crossing_posts_one_fallback_with_one_reservation() {
    use crate::transport::publish_with_clock;
    for kind in [MessageKind::Request, MessageKind::Reply] {
        let (port, server, posts) = loopback_post_server(200).await;
        let store = SharedPacingStore::default();
        let (mut transport, handle, _events) = NtfyTransport::channel_with_pacing_store(
            test_config().with_loopback_publish_url(port),
            4,
            Box::new(store.clone()),
        )
        .unwrap();
        let (offer, normal) = offer_pair(kind, RequestId::from_bytes([1; 16]));
        let issue = offer.contact_record().unwrap().issued_at_unix_ms;
        handle
            .try_publish_with_fallback(relationship(1), offer.clone(), normal.clone())
            .unwrap();
        let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
        transport.drain_commands(&mut state).await.unwrap();
        transport
            .reserve_operation(
                &mut state.gate,
                &mut state.budget,
                NtfyOperation::Publish,
                Some(relationship(1)),
            )
            .await
            .unwrap();
        let command = state.pending.pop_front().unwrap();
        let wall = |elapsed| UNIX_EPOCH + Duration::from_millis(issue + elapsed);
        // Reproduce the actor's last admission with 60,001 ms remaining.
        let selected = command.payload_for_publish(wall(59_999)).unwrap();
        assert_eq!(selected, &offer);
        let times = std::cell::RefCell::new(VecDeque::from([
            wall(59_999),
            wall(60_000),
            wall(60_000),
            wall(60_000),
        ]));
        let calls = std::cell::Cell::new(0);
        tokio::time::timeout(
            Duration::from_secs(3),
            publish_with_fallback(&command, selected, &transport.cancel, |payload| {
                calls.set(calls.get() + 1);
                publish_with_clock(
                    &transport.client,
                    &transport.config,
                    relationship(1),
                    &transport.cancel,
                    payload,
                    || {
                        times
                            .borrow_mut()
                            .pop_front()
                            .expect("only two admission checks per candidate")
                    },
                )
            }),
        )
        .await
        .unwrap()
        .unwrap();
        let posted = tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            posted, normal,
            "signature, sequence, kind and request ID are unchanged"
        );
        assert_eq!(
            calls.get(),
            2,
            "first candidate refused before HTTP, one fallback candidate"
        );
        assert!(times.borrow().is_empty());
        assert_eq!(posts.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(reserved_operations(&state), 1);
        assert_eq!(store.saves().len(), 1, "no second reservation or refund");
    }
}

#[tokio::test]
async fn a_started_http_failure_never_posts_the_fallback() {
    let (port, server, posts) = loopback_post_server(500).await;
    let store = SharedPacingStore::default();
    let (mut transport, handle, mut events) = NtfyTransport::channel_with_pacing_store(
        test_config().with_loopback_publish_url(port),
        4,
        Box::new(store.clone()),
    )
    .unwrap();
    let (offer, normal) = offer_pair(MessageKind::Reply, RequestId::from_bytes([1; 16]));
    handle
        .try_publish_with_fallback(relationship(1), offer.clone(), normal)
        .unwrap();
    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    transport.drain_commands(&mut state).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(3),
        transport.run_publish(&mut state, relationship(1)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap(),
        offer
    );
    assert_eq!(posts.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(reserved_operations(&state), 1);
    assert_eq!(store.saves().len(), 1);
    assert!(state.pending.is_empty());
    let mut failed = false;
    while let Ok(event) = events.try_recv() {
        if let NtfyEvent::PublishFailed {
            kind,
            request_id,
            detail,
            ..
        } = event
        {
            assert_eq!(kind, offer.kind());
            assert_eq!(request_id, offer.request_id());
            assert!(detail.contains("HTTP 500"));
            failed = true;
        }
    }
    assert!(failed);
}

#[tokio::test]
async fn cancellation_between_pre_http_rejection_and_fallback_prevents_post() {
    for global in [false, true] {
        let (mut transport, handle, _events) = NtfyTransport::channel(test_config(), 4).unwrap();
        let (offer, normal) = offer_pair(MessageKind::Request, RequestId::from_bytes([1; 16]));
        handle
            .try_publish_with_fallback(relationship(1), offer.clone(), normal)
            .unwrap();
        let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
        transport.drain_commands(&mut state).await.unwrap();
        let command = state.pending.pop_front().unwrap();
        let mut calls = 0;
        let result = publish_with_fallback(&command, &offer, &transport.cancel, |_| {
            calls += 1;
            if global {
                transport.cancel.cancel();
            } else {
                command.superseded.cancel();
            }
            std::future::ready(Err(NtfyError::PublishOfferUnavailable {
                kind: offer.kind(),
                request_id: offer.request_id(),
                expires_at_unix_ms: offer.expires_at_unix_ms().unwrap(),
            }))
        })
        .await;
        assert_eq!(calls, 1, "no fallback POST after cancellation");
        if global {
            assert!(matches!(result, Err(NtfyError::Cancelled)));
        } else {
            assert!(matches!(
                result,
                Err(NtfyError::PublishOfferUnavailable { .. })
            ));
        }
    }
}

fn relationship(byte: u8) -> RelationshipId {
    RelationshipId::from_bytes([byte; 16])
}

fn single_config(relationship: RelationshipId) -> NtfyConfig {
    NtfyConfig::new("https://example.com", "topic-1")
        .unwrap()
        .with_relationship(relationship)
        .unwrap()
}

fn multi_config(count: u8) -> NtfyConfig {
    let topics: BTreeMap<RelationshipId, String> = (1..=count)
        .map(|id| (relationship(id), format!("topic-{id}")))
        .collect();
    NtfyConfig::multi("https://example.com", &topics).unwrap()
}

#[derive(Debug, Clone, Default)]
struct SharedPacingStore {
    latest: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    history: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl SharedPacingStore {
    fn saves(&self) -> Vec<Vec<u8>> {
        self.history.lock().unwrap().clone()
    }
}

impl NtfyPacingStore for SharedPacingStore {
    fn load(&mut self) -> Result<NtfyPacingLoad, String> {
        Ok(match self.latest.lock().unwrap().clone() {
            Some(bytes) => NtfyPacingLoad::Snapshot(bytes),
            None => NtfyPacingLoad::Missing,
        })
    }

    fn save(&mut self, snapshot: &[u8]) -> Result<(), String> {
        self.latest.lock().unwrap().replace(snapshot.to_vec());
        self.history.lock().unwrap().push(snapshot.to_vec());
        Ok(())
    }
}

fn test_config() -> NtfyConfig {
    single_config(relationship(1))
}

#[tokio::test]
async fn stale_reader_cannot_announce_or_close_a_new_stream() {
    let rel = relationship(1);
    let (mut actor, _handle, mut events) = NtfyTransport::channel(single_config(rel), 4).unwrap();
    let mut state = ActorState::new(&actor.config, 4, PacingClock::now());
    let reader = CancellationToken::new();
    state.readers.insert(rel, reader.clone());
    state.stop_reader(&rel);
    state.scheduler.note_subscribed(rel, Instant::now());
    actor
        .handle_stream_message(
            &mut state,
            StreamMessage::Line {
                reader: reader.clone(),
                relationship: rel,
                line: Ok(r#"{"event":"open"}"#.into()),
            },
        )
        .await
        .unwrap();
    actor
        .handle_stream_message(
            &mut state,
            StreamMessage::Closed {
                reader,
                relationship: rel,
                detail: "old".into(),
            },
        )
        .await
        .unwrap();
    assert!(events.try_recv().is_err());
    assert_eq!(
        state.scheduler.state(&rel),
        Some(SubscriptionState::Streaming)
    );
    assert!(!state.scheduler.is_announced(&rel));
}

#[tokio::test]
async fn disconnect_preserves_pending_payload_for_explicit_failure_handling() {
    let relationship = relationship(1);
    let (mut transport, handle, _events) =
        NtfyTransport::channel(single_config(relationship), 2).unwrap();
    let payload = signed();
    let request_id = payload.request_id();
    handle.try_publish(relationship, payload).unwrap();

    let mut state = ActorState::new(&transport.config, 2, PacingClock::now());
    transport.drain_commands(&mut state).await.unwrap();
    assert_eq!(state.pending.len(), 1);
    // The payload is waiting for its host turn, so a disconnect cannot POST it.
    state.gate.note_start(PacingClock::now()).unwrap();
    state
        .scheduler
        .note_subscribe_started(relationship, Instant::now());
    state
        .scheduler
        .note_subscribed(relationship, Instant::now());

    let (lines_tx, mut lines_rx) = mpsc::channel::<StreamMessage>(4);
    lines_tx
        .send(StreamMessage::Closed {
            reader: CancellationToken::new(),
            relationship,
            detail: "server closed NDJSON stream".to_owned(),
        })
        .await
        .unwrap();
    transport
        .drain_streams(&mut state, &mut lines_rx)
        .await
        .unwrap();

    assert_eq!(
        state
            .pending
            .front()
            .map(|command| command.payload.request_id()),
        Some(request_id)
    );
    assert_eq!(
        state.scheduler.state(&relationship),
        Some(SubscriptionState::Idle)
    );
    assert_eq!(state.scheduler.failures(&relationship), Some(1));
    let now = PacingClock::now();
    assert!(
        state
            .scheduler
            .next_attempt(&relationship, now)
            .unwrap()
            .unwrap()
            > now.mono
    );
}

#[tokio::test]
async fn response_headers_alone_do_not_enable_publishing() {
    let relationship = relationship(1);
    let (mut transport, handle, mut events) =
        NtfyTransport::channel(single_config(relationship), 4).unwrap();
    handle.try_publish(relationship, signed()).unwrap();

    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    transport.drain_commands(&mut state).await.unwrap();
    state
        .scheduler
        .note_subscribe_started(relationship, Instant::now());
    state
        .scheduler
        .note_subscribed(relationship, Instant::now());

    // Headers arrived, but no NDJSON line has been read yet.
    let (_lines_tx, mut lines_rx) = mpsc::channel::<StreamMessage>(4);
    transport
        .drain_streams(&mut state, &mut lines_rx)
        .await
        .unwrap();

    assert!(!state.scheduler.publish_ready(&relationship));
    assert!(state.ready_publishes().is_empty());
    assert_eq!(
        state.pending.len(),
        1,
        "payload must not be dequeued before NDJSON"
    );
    let decision = next_host_operation(
        &state.scheduler,
        &state.gate,
        &state.ready_publishes(),
        None,
        PacingClock::now(),
    )
    .unwrap();
    assert!(
        !matches!(decision, NextOperation::Publish(_)),
        "headers are not subscription health"
    );
    assert!(
        events.try_recv().is_err(),
        "headers are not subscription health"
    );
}

#[tokio::test]
async fn last_slot_only_blocks_the_host_when_the_operation_counts() {
    let (mut actor, _, mut events) = NtfyTransport::channel(multi_config(2), 4).unwrap();
    let mut state = ActorState::new(&actor.config, 4, PacingClock::now());
    state.budget = OperationBudget::new(1);
    for refund in [true, false] {
        let reservation = actor
            .reserve_operation(
                &mut state.gate,
                &mut state.budget,
                NtfyOperation::Subscribe,
                Some(relationship(1)),
            )
            .await
            .unwrap();
        let error = NtfyError::Connect {
            operation: NtfyOperation::Subscribe,
            detail: "offline".to_owned(),
        };
        actor
            .settle_operation(&mut state, reservation, refund.then_some(&error))
            .await
            .unwrap();
        if refund {
            assert!(events.try_recv().is_err());
            assert_eq!(reserved_operations(&state), 0);
            state.gate = HostGate::default();
        } else {
            assert!(matches!(
                events.try_recv().unwrap(),
                NtfyEvent::Blocked {
                    relationship: None,
                    ..
                }
            ));
        }
    }
}

#[tokio::test]
async fn budget_failure_keeps_a_long_gate_after_the_stream_goes_idle() {
    let relationship = relationship(1);
    let (mut transport, handle, mut events) =
        NtfyTransport::channel(single_config(relationship), 8).unwrap();
    handle.try_publish(relationship, signed()).unwrap();

    let mut state = ActorState::new(&transport.config, 8, PacingClock::now());
    state.budget = OperationBudget::new(1);
    state
        .budget
        .reserve(PacingClock::now(), None, NtfyOperation::Subscribe)
        .unwrap();
    transport.drain_commands(&mut state).await.unwrap();
    state
        .scheduler
        .note_subscribe_started(relationship, Instant::now());
    state
        .scheduler
        .note_subscribed(relationship, Instant::now());

    let (lines_tx, mut lines_rx) = mpsc::channel::<StreamMessage>(4);
    lines_tx
        .send(StreamMessage::Line {
            reader: CancellationToken::new(),
            relationship,
            line: Ok("{\"event\":\"open\"}".to_owned()),
        })
        .await
        .unwrap();
    transport
        .drain_streams(&mut state, &mut lines_rx)
        .await
        .unwrap();
    assert!(state.scheduler.publish_ready(&relationship));

    let ready = state.ready_publishes();
    assert_eq!(ready, vec![relationship]);
    assert_eq!(
        next_host_operation(
            &state.scheduler,
            &state.gate,
            &ready,
            None,
            PacingClock::now()
        )
        .unwrap(),
        NextOperation::Publish(relationship)
    );
    transport
        .run_publish(&mut state, relationship)
        .await
        .unwrap();

    assert!(state.pending.is_empty());
    assert!(state.gate.remaining(PacingClock::now()).unwrap() > Duration::from_secs(23 * 60 * 60));

    let mut saw_ready = false;
    let mut saw_budget = false;
    let mut saw_failure = false;
    while let Ok(event) = events.try_recv() {
        match event {
            NtfyEvent::Subscribed {
                relationship: source,
                ..
            } => saw_ready = source == relationship,
            NtfyEvent::Blocked {
                relationship: source,
                detail,
                not_before_unix_ms,
            } => {
                saw_budget = source.is_none()
                    && detail.contains("budget")
                    && not_before_unix_ms
                        > (SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap()
                            .as_millis() as u64
                            + 23 * 3_600_000);
            }
            NtfyEvent::PublishFailed {
                relationship: source,
                ..
            } => saw_failure = source == relationship,
            _ => {}
        }
    }
    assert!(saw_ready && saw_budget && saw_failure);

    // An idle stream ends on its own per-relationship deadline and must not
    // shorten or lengthen the shared host gate.
    assert_eq!(
        state.scheduler.expired_idle(Instant::now(), Duration::ZERO),
        Some(relationship)
    );
    transport
        .fail_stream(
            &mut state,
            relationship,
            PacingClock::now(),
            "no NDJSON data or keepalive".to_owned(),
        )
        .await
        .unwrap();
    assert_eq!(
        state.scheduler.state(&relationship),
        Some(SubscriptionState::Idle)
    );
    assert!(state.gate.remaining(PacingClock::now()).unwrap() > Duration::from_secs(23 * 60 * 60));
}

#[tokio::test]
async fn pacing_and_original_reason_survive_actor_recreation_and_smaller_idle_delay() {
    let store = SharedPacingStore::default();
    let (mut first, _handle, _events) =
        NtfyTransport::channel_with_pacing_store(test_config(), 8, Box::new(store.clone()))
            .unwrap();
    let mut gate = HostGate::default();
    let mut budget = OperationBudget::new(1);
    first
        .reserve_operation(&mut gate, &mut budget, NtfyOperation::Subscribe, None)
        .await
        .unwrap();
    first
        .defer_pacing(
            &mut gate,
            &mut budget,
            Duration::from_secs(3600),
            "server Retry-After".to_owned(),
        )
        .unwrap();

    let (mut second, _handle, mut events) =
        NtfyTransport::channel_with_pacing_store(test_config(), 8, Box::new(store.clone()))
            .unwrap();
    let mut restored_gate = HostGate::default();
    let mut restored_budget = OperationBudget::new(1);
    second
        .restore_pacing(&mut restored_gate, &mut restored_budget)
        .await
        .unwrap();
    assert!(
        restored_budget
            .reserve(PacingClock::now(), None, NtfyOperation::Subscribe)
            .is_err()
    );
    assert!(restored_gate.remaining(PacingClock::now()).unwrap() > Duration::from_secs(3500));
    let event = events.recv().await.unwrap();
    assert!(matches!(
        event,
        NtfyEvent::Blocked { detail, .. } if detail.contains("server Retry-After")
    ));
    second
        .defer_pacing(
            &mut restored_gate,
            &mut restored_budget,
            Duration::from_secs(60),
            "later idle timeout".to_owned(),
        )
        .unwrap();

    let (mut third, _handle, mut events) =
        NtfyTransport::channel_with_pacing_store(test_config(), 8, Box::new(store)).unwrap();
    let mut third_gate = HostGate::default();
    let mut third_budget = OperationBudget::new(1);
    third
        .restore_pacing(&mut third_gate, &mut third_budget)
        .await
        .unwrap();
    let event = events.recv().await.unwrap();
    assert!(matches!(
        event,
        NtfyEvent::Blocked { detail, .. } if detail.contains("server Retry-After")
    ));
}

#[test]
fn repeated_idle_disconnects_escalate_instead_of_resetting_reconnect_backoff() {
    let failures = failures_after_connection(1, Duration::from_secs(90));
    assert_eq!(failures, 2);
    assert_eq!(reconnect_delay(failures), Duration::from_secs(60));
    assert_eq!(
        failures_after_connection(8, HEALTHY_CONNECTION_RESET),
        1,
        "only a sustained healthy connection resets backoff"
    );
}

#[tokio::test]
async fn missing_snapshot_applies_only_a_persistent_host_cooldown_without_fake_history() {
    let store = SharedPacingStore::default();
    let (mut first, _handle, mut events) =
        NtfyTransport::channel_with_pacing_store(test_config(), 4, Box::new(store.clone()))
            .unwrap();
    let mut gate = HostGate::default();
    let mut budget = OperationBudget::new(128);
    first.restore_pacing(&mut gate, &mut budget).await.unwrap();
    let remaining = gate.remaining(PacingClock::now()).unwrap();
    assert!(remaining > Duration::from_secs(29));
    assert!(remaining <= MIN_HOST_INTERVAL);
    assert!(
        budget
            .reserve(PacingClock::now(), None, NtfyOperation::Subscribe)
            .is_ok()
    );
    assert!(events.try_recv().is_err());

    let (mut second, _handle, mut events) =
        NtfyTransport::channel_with_pacing_store(test_config(), 4, Box::new(store)).unwrap();
    let mut restored_gate = HostGate::default();
    let mut restored_budget = OperationBudget::new(128);
    second
        .restore_pacing(&mut restored_gate, &mut restored_budget)
        .await
        .unwrap();
    let restored = restored_gate.remaining(PacingClock::now()).unwrap();
    assert!(restored <= remaining);
    assert!(restored > Duration::from_secs(28));
    assert!(
        restored_budget
            .reserve(PacingClock::now(), None, NtfyOperation::Subscribe)
            .is_ok()
    );
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn try_publish_routes_to_the_relationship_topic_and_refuses_unknown_ones() {
    let (transport, handle, _events) = NtfyTransport::channel(multi_config(3), 4).unwrap();
    let mut outgoing = transport.outgoing;

    assert!(matches!(
        handle.try_publish(relationship(9), signed()),
        Err(TryPublishError::UnknownRelationship(id)) if id == relationship(9)
    ));
    assert!(
        outgoing.try_recv().is_err(),
        "a refused publish queues nothing"
    );

    handle.try_publish(relationship(2), signed()).unwrap();
    let command = outgoing.try_recv().unwrap();
    assert_eq!(command.relationship, relationship(2));
    assert_eq!(
        transport
            .config
            .publish_url_for(&command.relationship)
            .unwrap()
            .as_str(),
        "https://example.com/topic-2"
    );
    for id in 1..=3u8 {
        assert_eq!(
            transport
                .config
                .publish_url_for(&relationship(id))
                .unwrap()
                .as_str(),
            format!("https://example.com/topic-{id}")
        );
    }
}

#[tokio::test]
async fn an_unbound_single_topic_configuration_cannot_create_an_actor() {
    let config = NtfyConfig::new("https://example.com", "topic-1").unwrap();
    assert_eq!(config.topic_count(), 1);
    assert!(matches!(
        NtfyTransport::channel(config, 4),
        Err(NtfyError::Config(_))
    ));
}

/// Model a host where every relationship always wants a host operation right
/// now: each subscribe fails and the relationship is due again immediately, so
/// only the shared gate can bound the operation count.
fn saturated_operations(relationships: u8, window: Duration) -> usize {
    let start = PacingClock::now();
    let ids: Vec<RelationshipId> = (1..=relationships).map(relationship).collect();
    let mut scheduler = Scheduler::new(ids.iter().copied(), start);
    let mut gate = HostGate::default();
    let mut now = start;
    let mut operations = 0usize;
    while now.mono < start.mono + window {
        match next_host_operation(&scheduler, &gate, &[], None, now).unwrap() {
            NextOperation::Subscribe(relationship) => {
                gate.note_start(now).unwrap();
                scheduler.note_subscribe_started(relationship, now.mono);
                scheduler
                    .schedule_reconnect(relationship, now, Duration::ZERO)
                    .unwrap();
                operations += 1;
                now = now.advance(Duration::from_millis(1));
            }
            NextOperation::Wait(at) => {
                let step = at
                    .saturating_duration_since(now.mono)
                    .max(Duration::from_millis(1));
                now = now.advance(step);
            }
            NextOperation::Publish(_) | NextOperation::Idle => break,
        }
    }
    operations
}

/// Model a host whose every subscribe fails and whose per-relationship backoff
/// therefore escalates on its own.
fn simulated_operations(relationships: u8, window: Duration) -> usize {
    let start = PacingClock::now();
    let ids: Vec<RelationshipId> = (1..=relationships).map(relationship).collect();
    let mut scheduler = Scheduler::new(ids.iter().copied(), start);
    let mut gate = HostGate::default();
    let mut now = start;
    let mut operations = 0usize;
    while now.mono < start.mono + window {
        match next_host_operation(&scheduler, &gate, &[], None, now).unwrap() {
            NextOperation::Subscribe(relationship) => {
                gate.note_start(now).unwrap();
                scheduler.note_subscribe_started(relationship, now.mono);
                let failures = scheduler.bump_failures(&relationship);
                scheduler
                    .schedule_reconnect(relationship, now, reconnect_delay(failures))
                    .unwrap();
                operations += 1;
                now = now.advance(Duration::from_millis(1));
            }
            NextOperation::Wait(at) => {
                let step = at
                    .saturating_duration_since(now.mono)
                    .max(Duration::from_millis(1));
                now = now.advance(step);
            }
            NextOperation::Publish(_) | NextOperation::Idle => break,
        }
    }
    operations
}

#[test]
fn one_shared_gate_caps_operations_regardless_of_relationship_count() {
    let window = Duration::from_secs(600);
    let maximum = (window.as_secs() / MIN_HOST_INTERVAL.as_secs()) as usize;

    // Saturated demand: eight relationships wanting an operation at once must
    // not produce eight times the operations of a single relationship.
    let single = saturated_operations(1, window);
    let eight = saturated_operations(8, window);
    assert_eq!(
        single, maximum,
        "one relationship is already limited by the shared gate alone"
    );
    assert_eq!(
        eight, single,
        "adding relationships must never raise the host operation rate"
    );

    // Escalating per-relationship backoff can only lower the rate further.
    let escalating = simulated_operations(8, window);
    assert!(escalating > 0);
    assert!(
        escalating <= maximum,
        "{escalating} operations in {window:?} exceeds the {maximum} the shared gate allows"
    );
}

#[test]
fn one_rolling_budget_caps_every_topic_together() {
    let start = PacingClock::now();
    let ids: Vec<RelationshipId> = (1..=8u8).map(relationship).collect();
    let mut scheduler = Scheduler::new(ids.iter().copied(), start);
    let mut gate = HostGate::default();
    let mut budget = OperationBudget::new(DEFAULT_OPERATION_BUDGET);
    let mut now = start;
    let mut reserved = 0usize;
    let mut touched = BTreeSet::new();
    while now.mono < start.mono + Duration::from_secs(48 * 60 * 60) {
        match next_host_operation(&scheduler, &gate, &[], None, now).unwrap() {
            NextOperation::Subscribe(relationship) => {
                if budget
                    .reserve(now, Some(relationship), NtfyOperation::Subscribe)
                    .is_err()
                {
                    break;
                }
                reserved += 1;
                touched.insert(relationship);
                gate.note_start(now).unwrap();
                scheduler.note_subscribe_started(relationship, now.mono);
                let failures = scheduler.bump_failures(&relationship);
                scheduler
                    .schedule_reconnect(relationship, now, reconnect_delay(failures))
                    .unwrap();
                now = now.advance(Duration::from_millis(1));
            }
            NextOperation::Wait(at) => {
                let step = at
                    .saturating_duration_since(now.mono)
                    .max(Duration::from_millis(1));
                now = now.advance(step);
            }
            NextOperation::Publish(_) | NextOperation::Idle => break,
        }
    }
    assert_eq!(
        reserved, DEFAULT_OPERATION_BUDGET as usize,
        "eight topics must not each receive their own rolling budget"
    );
    assert!(
        touched.len() > 1,
        "the shared gate must still serve several relationships"
    );
    assert!(now.mono - start.mono >= MIN_HOST_INTERVAL * (DEFAULT_OPERATION_BUDGET - 1));
}

#[test]
fn one_failing_stream_does_not_raise_another_relationships_backoff() {
    let start = PacingClock::now();
    let (a, b, c) = (relationship(1), relationship(2), relationship(3));
    let mut scheduler = Scheduler::new([a, b, c], start);
    let mut gate = HostGate::default();

    let mut now = start;
    for expected in 1..=5u32 {
        scheduler.note_subscribe_started(a, now.mono);
        let failures = scheduler.bump_failures(&a);
        assert_eq!(failures, expected);
        scheduler
            .schedule_reconnect(a, now, reconnect_delay(failures))
            .unwrap();
        gate.note_start(now).unwrap();
        now = now.advance(MIN_HOST_INTERVAL);
    }

    assert_eq!(scheduler.failures(&a), Some(5));
    assert_eq!(scheduler.failures(&b), Some(0));
    assert_eq!(scheduler.failures(&c), Some(0));
    assert_eq!(scheduler.next_attempt(&b, now).unwrap(), Some(now.mono));
    assert_eq!(scheduler.next_attempt(&c, now).unwrap(), Some(now.mono));
    assert_eq!(
        scheduler.next_attempt(&a, now).unwrap(),
        Some(start.mono + MIN_HOST_INTERVAL * 4 + reconnect_delay(5))
    );

    // Only a carries the escalated backoff; b and c are still due at once.
    assert_eq!(scheduler.due_subscribe(now, Duration::ZERO), Some(b));

    // They nevertheless queue behind the one shared host gate.
    let blocked = PacingClock::at(
        now.mono - Duration::from_secs(1),
        now.wall - Duration::from_secs(1),
    );
    gate.note_start(blocked).unwrap();
    match next_host_operation(&scheduler, &gate, &[], None, blocked).unwrap() {
        NextOperation::Wait(at) => assert_eq!(at, blocked.mono + MIN_HOST_INTERVAL),
        other => panic!("the shared gate must serialize every relationship, got {other:?}"),
    }
    let opened = blocked.advance(MIN_HOST_INTERVAL);
    assert_eq!(
        next_host_operation(&scheduler, &gate, &[], None, opened).unwrap(),
        NextOperation::Subscribe(b),
        "exactly one relationship starts per host turn"
    );
}

#[tokio::test]
async fn multi_topic_pacing_persists_one_aggregate_snapshot() {
    let store = SharedPacingStore::default();
    let (mut transport, _handle, _events) =
        NtfyTransport::channel_with_pacing_store(multi_config(3), 4, Box::new(store.clone()))
            .unwrap();
    let mut gate = HostGate::default();
    let mut budget = OperationBudget::new(DEFAULT_OPERATION_BUDGET);
    for id in 1..=3u8 {
        transport
            .reserve_operation(
                &mut gate,
                &mut budget,
                NtfyOperation::Subscribe,
                Some(relationship(id)),
            )
            .await
            .unwrap();
    }

    let saves = store.saves();
    assert_eq!(
        saves.len(),
        3,
        "one snapshot per HTTP attempt, never one snapshot per topic"
    );
    let mut previous = 0usize;
    for bytes in &saves {
        let snapshot: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(snapshot["version"], 2);
        assert!(
            snapshot.get("topics").is_none(),
            "the snapshot stays per host, never per topic"
        );
        assert_eq!(
            snapshot["attribution"].as_array().unwrap().len(),
            previous + 1
        );
        let starts = snapshot["operation_starts_unix_ms"].as_array().unwrap();
        assert!(
            starts.len() > previous,
            "every topic operation is aggregated into the one snapshot"
        );
        previous = starts.len();
        let not_before = &snapshot["not_before_unix_ms"];
        assert!(not_before.is_u64() || not_before.is_null());
    }
    assert_eq!(previous, 3);
    let mut restored = OperationBudget::new(DEFAULT_OPERATION_BUDGET);
    transport
        .restore_pacing(&mut HostGate::default(), &mut restored)
        .await
        .unwrap();
    let usage = restored.usage(PacingClock::now());
    assert_eq!(usage.used, 3);
    for id in 1..=3 {
        assert_eq!(usage.per_relationship[&relationship(id)], 1);
    }
}

/// A resolver that answers from a fixed result, so no test touches a network.
#[derive(Debug)]
struct StubResolver {
    result: Result<Vec<SocketAddr>, String>,
}

impl reqwest::dns::Resolve for StubResolver {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let result = self.result.clone();
        Box::pin(async move {
            match result {
                Ok(addresses) => Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs),
                Err(detail) => Err(Box::new(std::io::Error::other(detail))
                    as Box<dyn std::error::Error + Send + Sync>),
            }
        })
    }
}

/// A resolver that never answers, so cancellation is the only way out of it.
#[derive(Debug)]
struct PendingResolver;

impl reqwest::dns::Resolve for PendingResolver {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(std::future::pending::<
            Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>>,
        >())
    }
}

const GATEWAY_SILENT: &str = "gateway 192.168.31.1 did not answer";

fn config_with_resolver(
    relationship: RelationshipId,
    result: Result<Vec<SocketAddr>, String>,
) -> NtfyConfig {
    single_config(relationship).with_resolver(NtfyResolver::new(StubResolver { result }))
}

/// Operations the rolling budget has already handed out.
fn reserved_operations(state: &ActorState) -> usize {
    state.budget.starts_unix_ms(PacingClock::now()).len()
}

#[tokio::test]
async fn a_failed_preflight_resolve_reserves_nothing_and_keeps_the_backoff_flat() {
    let relationship = relationship(1);
    let store = SharedPacingStore::default();
    let (mut transport, _handle, mut events) = NtfyTransport::channel_with_pacing_store(
        config_with_resolver(relationship, Err(GATEWAY_SILENT.to_owned())),
        4,
        Box::new(store.clone()),
    )
    .unwrap();
    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    let (lines_tx, _lines_rx) = mpsc::channel::<StreamMessage>(4);

    // Four attempts that the old order would have escalated to a 4 minute
    // backoff and four spent budget operations.
    for _ in 0..4 {
        transport
            .start_subscribe(&mut state, relationship, &lines_tx)
            .await
            .unwrap();
    }

    assert_eq!(
        reserved_operations(&state),
        0,
        "an unresolvable name must not spend the rolling budget"
    );
    assert_eq!(
        state.gate.remaining(PacingClock::now()).unwrap(),
        Duration::ZERO,
        "a preflight is not a host turn on the shared gate"
    );
    assert!(
        store.saves().is_empty(),
        "a preflight failure must not write durable pacing state"
    );
    assert_eq!(state.scheduler.failures(&relationship), Some(0));
    assert_eq!(
        state.scheduler.state(&relationship),
        Some(SubscriptionState::Idle)
    );
    let now = PacingClock::now();
    let wait = state
        .scheduler
        .next_attempt(&relationship, now)
        .unwrap()
        .unwrap()
        .saturating_duration_since(now.mono);
    assert!(
        wait <= MIN_HOST_INTERVAL,
        "the relationship must be retried on the ordinary host interval, not {wait:?}"
    );

    let mut errors = 0;
    while let Ok(event) = events.try_recv() {
        let NtfyEvent::Error {
            relationship: source,
            detail,
            retry_after,
            ..
        } = event
        else {
            continue;
        };
        assert_eq!(source, Some(relationship));
        assert!(detail.contains(GATEWAY_SILENT), "{detail}");
        assert!(retry_after.is_some_and(|wait| wait <= MIN_HOST_INTERVAL));
        errors += 1;
    }
    assert_eq!(errors, 4, "every preflight failure is still reported");
}

#[tokio::test]
async fn a_refused_address_never_reaches_reservation() {
    let relationship = relationship(1);
    let store = SharedPacingStore::default();
    // The injected resolver answers, and the transport's own address guard then
    // refuses the loopback answer, so no packet ever leaves this host.
    let (mut transport, _handle, mut events) = NtfyTransport::channel_with_pacing_store(
        config_with_resolver(
            relationship,
            Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))]),
        ),
        4,
        Box::new(store.clone()),
    )
    .unwrap();
    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    let (lines_tx, _lines_rx) = mpsc::channel::<StreamMessage>(4);

    transport
        .start_subscribe(&mut state, relationship, &lines_tx)
        .await
        .unwrap();

    // The connection never opened, so the request provably never left this
    // host: the reservation is returned, but its gate turn and the escalated
    // backoff stay, so a dead network still cannot spin.
    assert_eq!(reserved_operations(&state), 0);
    assert_eq!(
        state.gate.remaining(PacingClock::now()).unwrap(),
        Duration::ZERO
    );
    assert!(store.saves().is_empty());
    assert_eq!(state.scheduler.failures(&relationship), Some(0));
    let mut refused = false;
    while let Ok(event) = events.try_recv() {
        if let NtfyEvent::Error { detail, .. } = event {
            refused = refused || detail.contains("refused address");
        }
    }
    assert!(
        refused,
        "the attempt must fail on the address guard rather than on a socket"
    );
}

#[tokio::test]
async fn a_failed_preflight_resolve_retains_the_publish_without_reserving_an_operation() {
    let relationship = relationship(1);
    let store = SharedPacingStore::default();
    let (mut transport, handle, mut events) = NtfyTransport::channel_with_pacing_store(
        config_with_resolver(relationship, Err(GATEWAY_SILENT.to_owned())),
        4,
        Box::new(store.clone()),
    )
    .unwrap();
    let payload = signed();
    let (kind, request_id) = (payload.kind(), payload.request_id());
    handle.try_publish(relationship, payload).unwrap();
    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    transport.drain_commands(&mut state).await.unwrap();

    transport
        .run_publish(&mut state, relationship)
        .await
        .unwrap();

    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.pending[0].payload.kind(), kind);
    assert_eq!(state.pending[0].payload.request_id(), request_id);
    let delay = state.dns_retry.unwrap().remaining(PacingClock::now());
    assert!(delay > Duration::from_secs(29) && delay <= MIN_HOST_INTERVAL);
    assert_eq!(reserved_operations(&state), 0);
    assert_eq!(
        state.gate.remaining(PacingClock::now()).unwrap(),
        Duration::ZERO
    );
    assert!(
        store.saves().is_empty(),
        "a preflight failure must not write durable pacing state"
    );

    assert!(
        matches!(events.try_recv().unwrap(), NtfyEvent::Error { detail, .. } if detail.contains(GATEWAY_SILENT))
    );
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn preflight_is_skipped_without_a_resolver_and_for_an_ip_literal_host() {
    let config = single_config(relationship(1))
        .with_resolver(NtfyResolver::new(StubResolver {
            result: Err("fixed IP must not query DNS".to_owned()),
        }))
        .with_resolve_ip(Ipv4Addr::new(1, 1, 1, 1))
        .unwrap();
    let (transport, _handle, _events) = NtfyTransport::channel(config, 4).unwrap();
    transport
        .preflight_resolve(NtfyOperation::Publish)
        .await
        .unwrap();
    let (transport, _handle, _events) =
        NtfyTransport::channel(single_config(relationship(1)), 4).unwrap();
    transport
        .preflight_resolve(NtfyOperation::Subscribe)
        .await
        .expect("a configuration without an injected resolver has nothing to preflight");

    let config = NtfyConfig::new("https://192.0.2.10", "topic-1")
        .unwrap()
        .with_relationship(relationship(1))
        .unwrap()
        .with_resolver(NtfyResolver::new(StubResolver {
            result: Err("an IP literal host has no name to resolve".to_owned()),
        }));
    let (transport, _handle, _events) = NtfyTransport::channel(config, 4).unwrap();
    transport
        .preflight_resolve(NtfyOperation::Publish)
        .await
        .expect("an IP literal host must not be resolved");
}

#[tokio::test]
async fn a_cancelled_actor_does_not_wait_for_a_preflight_resolve() {
    let relationship = relationship(1);
    let config = single_config(relationship).with_resolver(NtfyResolver::new(PendingResolver));
    let (transport, handle, _events) = NtfyTransport::channel(config, 4).unwrap();
    handle.cancel();
    assert!(matches!(
        transport.preflight_resolve(NtfyOperation::Subscribe).await,
        Err(NtfyError::Cancelled)
    ));
}

#[tokio::test]
async fn a_relationship_share_refusal_never_blocks_the_host_or_another_relationship() {
    let store = SharedPacingStore::default();
    let (mut transport, handle, mut events) =
        NtfyTransport::channel_with_pacing_store(multi_config(2), 256, Box::new(store.clone()))
            .unwrap();
    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    let (noisy, quiet) = (relationship(1), relationship(2));
    let mut spent = 0;
    let refusal = loop {
        state.gate = HostGate::default();
        match transport
            .reserve_operation(
                &mut state.gate,
                &mut state.budget,
                NtfyOperation::Publish,
                Some(noisy),
            )
            .await
        {
            Ok(_) => spent += 1,
            Err(error) => break error,
        }
    };
    assert_eq!(spent, 104);
    assert!(matches!(refusal, NtfyError::BudgetShareExhausted { .. }));
    assert!(
        state.gate.remaining(PacingClock::now()).unwrap() <= MIN_HOST_INTERVAL,
        "a share refusal must not defer the host gate"
    );
    let last: serde_json::Value = serde_json::from_slice(&store.saves().pop().unwrap()).unwrap();
    assert!(last["reason"].is_null(), "nothing host-level is persisted");
    let mut scoped = false;
    while let Ok(event) = events.try_recv() {
        if let NtfyEvent::Blocked {
            relationship,
            not_before_unix_ms,
            ..
        } = event
        {
            scoped = relationship == Some(noisy) && not_before_unix_ms > 0;
        }
    }
    assert!(
        scoped,
        "the refusal is reported against the noisy relationship"
    );
    state.gate = HostGate::default();
    transport
        .reserve_operation(
            &mut state.gate,
            &mut state.budget,
            NtfyOperation::Publish,
            Some(quiet),
        )
        .await
        .unwrap();
    let usage = handle.budget_usage();
    assert_eq!(usage.used, 105);
    assert_eq!(usage.per_relationship[&noisy], 104);
    assert_eq!(usage.per_relationship[&quiet], 1);
}

#[tokio::test]
async fn a_post_whose_connection_is_refused_returns_its_reservation() {
    let port = {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let store = SharedPacingStore::default();
    let (mut transport, handle, mut events) = NtfyTransport::channel_with_pacing_store(
        test_config().with_loopback_publish_url(port),
        4,
        Box::new(store.clone()),
    )
    .unwrap();
    handle.try_publish(relationship(1), signed()).unwrap();
    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    transport.drain_commands(&mut state).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(10),
        transport.run_publish(&mut state, relationship(1)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(reserved_operations(&state), 0);
    assert_eq!(store.saves().len(), 2, "reserved durably, then refunded");
    let mut failed = false;
    while let Ok(event) = events.try_recv() {
        if let NtfyEvent::PublishFailed { detail, .. } = event {
            assert!(detail.contains("before the request was sent"), "{detail}");
            failed = true;
        }
    }
    assert!(failed, "the payload is still consumed and reported");
}

#[test]
fn system_sleep_expires_reconnect_backoff_and_caps_wait_without_killing_active_streams() {
    let start = PacingClock::at(
        Instant::now(),
        UNIX_EPOCH + Duration::from_secs(1_800_000_000),
    );
    let (idle_rel, streaming_rel) = (relationship(1), relationship(2));
    let mut scheduler = Scheduler::new([idle_rel, streaming_rel], start);
    let mut gate = HostGate::default();

    scheduler
        .schedule_reconnect(idle_rel, start, reconnect_delay(16))
        .unwrap();
    scheduler.note_subscribed(streaming_rel, start.mono);
    scheduler.note_announced(streaming_rel, start.mono);
    gate.defer(start, Duration::from_secs(3_600)).unwrap();

    // Long waits wake in bounded slices so post-sleep wall time is re-checked.
    assert_eq!(
        capped_sleep_deadline(start.mono + Duration::from_secs(3_600), start.mono),
        start.mono + WAKE_RECHECK_INTERVAL
    );

    // Two hours of clamshell sleep with a brief 2 second DarkWake: both the
    // 1 hour gate defer and the 15 minute reconnect backoff have elapsed in
    // wall time, while the healthy streaming subscription is not falsely
    // expired by DarkWake.
    let after_sleep = PacingClock::at(
        start.mono + Duration::from_secs(2),
        start.wall + Duration::from_secs(2 * 3_600),
    );
    assert_eq!(
        scheduler.expired_idle(after_sleep.mono, SUBSCRIPTION_IDLE_TIMEOUT),
        None,
        "brief DarkWake must not tear down an active stream"
    );
    assert_eq!(
        next_host_operation(&scheduler, &gate, &[], None, after_sleep).unwrap(),
        NextOperation::Subscribe(idle_rel)
    );
}

#[tokio::test]
async fn network_change_drops_half_open_stream_rebuilds_client_and_respects_host_gate() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let conn_count = connections.clone();
    let (opened_tx, mut opened_rx) = mpsc::channel::<usize>(4);
    let server_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut socket, _)) = listener.accept().await {
            let n = conn_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let body = "{\"event\":\"open\"}\n";
            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: application/x-ndjson\r\n",
                "Transfer-Encoding: chunked\r\n\r\n",
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
            let chunk = format!("{:x}\r\n{body}\r\n", body.len());
            socket.write_all(chunk.as_bytes()).await.unwrap();
            let _ = opened_tx.send(n).await;
            // Keep the first connection silently open like a half-open NAT drop.
            held.push(socket);
        }
    });

    let rel = relationship(1);
    let (mut transport, handle, _events) =
        NtfyTransport::channel(single_config(rel).with_loopback_publish_url(port), 4).unwrap();
    let mut state = ActorState::new(&transport.config, 4, PacingClock::now());
    let (lines_tx, mut lines_rx) = mpsc::channel::<StreamMessage>(8);

    // Connect stream #1 and verify it becomes announced.
    transport
        .start_subscribe(&mut state, rel, &lines_tx)
        .await
        .unwrap();
    assert_eq!(opened_rx.recv().await, Some(1));
    let first_line = tokio::time::timeout(Duration::from_secs(2), lines_rx.recv())
        .await
        .unwrap()
        .unwrap();
    transport
        .handle_stream_message(&mut state, first_line)
        .await
        .unwrap();
    assert!(state.scheduler.publish_ready(&rel));

    // notify_network_changed(false) rebuilds the client without killing the healthy stream.
    let mut observed_gen = 0u64;
    handle.notify_network_changed(false);
    transport
        .apply_network_change(&mut state, &mut observed_gen)
        .await
        .unwrap();
    assert_eq!(observed_gen, 1);
    assert!(state.scheduler.publish_ready(&rel));

    // notify_network_changed(true) drops the half-open stream immediately, resets
    // failures to 0, and leaves HostGate (30s) strictly enforced.
    state.scheduler.set_failures(&rel, 8);
    handle.notify_network_changed(true);
    transport
        .apply_network_change(&mut state, &mut observed_gen)
        .await
        .unwrap();
    assert_eq!(observed_gen, 2);
    assert_eq!(state.scheduler.state(&rel), Some(SubscriptionState::Idle));
    assert_eq!(state.scheduler.failures(&rel), Some(0));
    assert!(matches!(
        next_host_operation(
            &state.scheduler,
            &state.gate,
            &[],
            state.last,
            PacingClock::now()
        )
        .unwrap(),
        NextOperation::Wait(_)
    ));
    // Once the 30s HostGate clears (simulated via PacingClock), it reconnects cleanly.
    let after_gate = PacingClock::now().advance(MIN_HOST_INTERVAL);
    assert_eq!(
        next_host_operation(&state.scheduler, &state.gate, &[], state.last, after_gate).unwrap(),
        NextOperation::Subscribe(rel)
    );

    handle.cancel();
    server_task.abort();
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 1);
}
