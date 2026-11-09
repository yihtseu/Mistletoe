use std::sync::{Arc, Barrier};

use identity::{
    Identity, Keypair,
    mcp_envelope::{
        self as mcp, Error, Expected, MAX_HEADER_BYTES, MAX_LIFETIME_MS, REPLAY_CAPACITY,
        REPLAY_RETENTION_MS, ReplayCache,
    },
};
use multibase::Base;
use protocol::{McpAudience, McpClaims, McpEnvelope};
use serde_json::{Value, json};

const NOW: u64 = 1_700_000_000_000;
// Independently generated offline with Python cryptography Ed25519, seed 00..1f.
const SIGNER: &str = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB";
const PUBLIC_KEY: &str = "CAESIAOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4";
const DIGEST: &str = "38be229e778349a0af5d7bc0e1f08f259d2f394d0c79281a8635cc4fb2945d7e";
const SIGNATURE: &str =
    "77b6PHI3CYQzxYe2hyc9aFVqxgUW29TT1shhy5FlBN1Ros8f+pyQxMhMuXcQjxV2drC35o9MqO5P3igRAk9GCA==";
const CANONICAL_REQUEST: &str =
    r#"{"method":"status","params":{"arguments":{"a":"吉林大学","z":[3,{"a":-2,"b":true}]}}}"#;
const CANONICAL_CLAIMS: &str = r#"{"signer":"12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB","public_key":"CAESIAOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4","aud":{"gateway":"gateway-1","peer":"peer-1","service":"ops","tool":"status"},"iat_ms":1700000000000,"exp_ms":1700000060000,"nonce":"offline-vector-0001","digest":"38be229e778349a0af5d7bc0e1f08f259d2f394d0c79281a8635cc4fb2945d7e"}"#;

fn identity(seed: [u8; 32]) -> Identity {
    let key = Keypair::ed25519_from_bytes(seed).unwrap();
    Identity::import_secret(&key.to_protobuf_encoding().unwrap()).unwrap()
}

fn fixture() -> (Identity, Value, McpClaims) {
    let identity = identity(std::array::from_fn(|i| i as u8));
    let request = mcp::canonical_request(
        "status",
        Some(&json!({"z": [3, {"b": true, "a": -2}], "a": "吉林大学"})),
    );
    let claims = McpClaims {
        signer: SIGNER.into(),
        public_key: PUBLIC_KEY.into(),
        aud: McpAudience {
            gateway: "gateway-1".into(),
            peer: "peer-1".into(),
            service: "ops".into(),
            tool: "status".into(),
        },
        iat_ms: NOW,
        exp_ms: NOW + MAX_LIFETIME_MS,
        nonce: "offline-vector-0001".into(),
        digest: DIGEST.into(),
    };
    (identity, request, claims)
}

fn expected<'a>(request: &'a Value, cache: &'a ReplayCache) -> Expected<'a> {
    Expected {
        gateway: "gateway-1",
        peer: "peer-1",
        service: "ops",
        tool: "status",
        allowed_drift_ms: REPLAY_RETENTION_MS,
        request,
        replay_cache: cache,
    }
}

#[test]
fn mcp_envelope_offline_vector() {
    let (identity, request, claims) = fixture();
    assert_eq!(identity.peer_id().to_string(), SIGNER);
    assert_eq!(
        Base::Base64Pad.encode(identity.public_key().encode_protobuf()),
        PUBLIC_KEY
    );
    assert_eq!(serde_json::to_string(&request).unwrap(), CANONICAL_REQUEST);
    assert_eq!(mcp::request_digest(&request).unwrap(), DIGEST);
    assert_eq!(
        serde_json::to_vec(&claims).unwrap(),
        CANONICAL_CLAIMS.as_bytes()
    );
    assert_eq!(
        mcp::signing_bytes_with_namespace(
            &claims,
            &protocol::Namespace::new("jlucraft", 1).unwrap()
        )
        .unwrap(),
        [
            protocol::Namespace::new("jlucraft", 1)
                .unwrap()
                .mcp_envelope_domain()
                .as_slice(),
            CANONICAL_CLAIMS.as_bytes()
        ]
        .concat()
    );
    let envelope = mcp::sign_with_namespace(
        claims.clone(),
        &identity,
        &protocol::Namespace::new("jlucraft", 1).unwrap(),
    )
    .unwrap();
    assert_eq!(envelope.signature, SIGNATURE);
    let header = mcp::encode_header(&envelope).unwrap();
    assert!(!header.contains(['=', '+', '/']));
    assert_eq!(mcp::decode_header(&header).unwrap(), envelope);
    let cache = ReplayCache::default();
    assert_eq!(
        mcp::verify_with_namespace(
            &envelope,
            NOW,
            &expected(&request, &cache),
            &protocol::Namespace::new("jlucraft", 1).unwrap()
        )
        .unwrap()
        .claims(),
        &claims
    );
}

#[test]
fn mcp_envelope_tampering_every_claim_and_signature() {
    let (identity, request, claims) = fixture();
    let envelope =
        mcp::sign_with_namespace(claims, &identity, &protocol::Namespace::jlucraft()).unwrap();
    let other = identity::Keypair::ed25519_from_bytes([42; 32]).unwrap();
    let mut changes = Vec::new();
    let mut changed = envelope.clone();
    changed.claims.signer = other.public().to_peer_id().to_string();
    changes.push((changed, Error::SignerMismatch));
    let mut changed = envelope.clone();
    changed.claims.public_key = Base::Base64Pad.encode(other.public().encode_protobuf());
    changes.push((changed, Error::SignerMismatch));
    let mut changed = envelope.clone();
    changed.claims.public_key = Base::Base64Pad.encode(other.public().encode_protobuf());
    changed.claims.signer = other.public().to_peer_id().to_string();
    changes.push((changed, Error::Signature));
    for field in [
        "gateway", "peer", "service", "tool", "iat_ms", "exp_ms", "nonce", "digest",
    ] {
        let mut changed = serde_json::to_value(&envelope).unwrap();
        match field {
            "gateway" | "peer" | "service" | "tool" => {
                changed["claims"]["aud"][field] = json!("changed")
            }
            "iat_ms" | "exp_ms" => changed["claims"][field] = json!(NOW + 1),
            "digest" => changed["claims"][field] = json!("0".repeat(64)),
            _ => changed["claims"][field] = json!("changed"),
        }
        changes.push((serde_json::from_value(changed).unwrap(), Error::Signature));
    }
    let mut changed = envelope.clone();
    changed.signature = Base::Base64Pad.encode([0; 64]);
    changes.push((changed, Error::Signature));
    let cache = ReplayCache::default();
    for (changed, error) in changes {
        assert_eq!(
            mcp::verify_with_namespace(
                &changed,
                NOW,
                &expected(&request, &cache),
                &protocol::Namespace::jlucraft()
            ),
            Err(error)
        );
    }
    // None of the rejected envelopes claimed the valid nonce.
    mcp::verify_with_namespace(
        &envelope,
        NOW,
        &expected(&request, &cache),
        &protocol::Namespace::jlucraft(),
    )
    .unwrap();
}

#[test]
fn mcp_envelope_time_limits_and_inclusive_boundaries() {
    let (identity, request, claims) = fixture();
    for (iat_ms, exp_ms, now_ms, valid) in [
        (NOW, NOW + MAX_LIFETIME_MS, NOW - REPLAY_RETENTION_MS, true),
        (
            NOW,
            NOW + MAX_LIFETIME_MS,
            NOW - REPLAY_RETENTION_MS - 1,
            false,
        ),
        (
            NOW,
            NOW + MAX_LIFETIME_MS,
            NOW + MAX_LIFETIME_MS + REPLAY_RETENTION_MS,
            true,
        ),
        (
            NOW,
            NOW + MAX_LIFETIME_MS,
            NOW + MAX_LIFETIME_MS + REPLAY_RETENTION_MS + 1,
            false,
        ),
        (NOW, NOW + MAX_LIFETIME_MS + 1, NOW, false),
        (NOW, NOW - 1, NOW, false),
        (NOW, NOW, NOW, true),
        (u64::MAX - MAX_LIFETIME_MS, u64::MAX, u64::MAX, true),
        (0, 0, 0, true),
    ] {
        let mut claims = claims.clone();
        claims.iat_ms = iat_ms;
        claims.exp_ms = exp_ms;
        let envelope =
            mcp::sign_with_namespace(claims, &identity, &protocol::Namespace::jlucraft()).unwrap();
        let cache = ReplayCache::default();
        let result = mcp::verify_with_namespace(
            &envelope,
            now_ms,
            &expected(&request, &cache),
            &protocol::Namespace::jlucraft(),
        );
        if valid {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(Error::Time(_))), "{result:?}");
        }
    }
    let envelope =
        mcp::sign_with_namespace(claims, &identity, &protocol::Namespace::jlucraft()).unwrap();
    let cache = ReplayCache::default();
    let mut context = expected(&request, &cache);
    context.allowed_drift_ms = REPLAY_RETENTION_MS + 1;
    assert!(matches!(
        mcp::verify_with_namespace(&envelope, NOW, &context, &protocol::Namespace::jlucraft()),
        Err(Error::Time(_))
    ));
}

#[test]
fn mcp_envelope_all_four_audience_mismatches() {
    let (identity, request, claims) = fixture();
    let cache = ReplayCache::default();
    for field in ["gateway", "peer", "service", "tool"] {
        let mut changed = serde_json::to_value(&claims).unwrap();
        changed["aud"][field] = json!("wrong");
        let envelope = mcp::sign_with_namespace(
            serde_json::from_value(changed).unwrap(),
            &identity,
            &protocol::Namespace::jlucraft(),
        )
        .unwrap();
        assert_eq!(
            mcp::verify_with_namespace(
                &envelope,
                NOW,
                &expected(&request, &cache),
                &protocol::Namespace::jlucraft()
            ),
            Err(Error::Audience(field))
        );
    }
    mcp::verify_with_namespace(
        &mcp::sign_with_namespace(claims, &identity, &protocol::Namespace::jlucraft()).unwrap(),
        NOW,
        &expected(&request, &cache),
        &protocol::Namespace::jlucraft(),
    )
    .unwrap();
}

#[test]
fn mcp_envelope_digest_mismatch_does_not_reserve_nonce() {
    let (identity, mut request, claims) = fixture();
    let envelope =
        mcp::sign_with_namespace(claims, &identity, &protocol::Namespace::jlucraft()).unwrap();
    let cache = ReplayCache::default();
    request["params"]["arguments"]["a"] = json!("changed");
    assert_eq!(
        mcp::verify_with_namespace(
            &envelope,
            NOW,
            &expected(&request, &cache),
            &protocol::Namespace::jlucraft()
        ),
        Err(Error::Digest)
    );
    request["params"]["arguments"]["a"] = json!("吉林大学");
    mcp::verify_with_namespace(
        &envelope,
        NOW,
        &expected(&request, &cache),
        &protocol::Namespace::jlucraft(),
    )
    .unwrap();
}

#[test]
fn mcp_envelope_recursive_sort_preserves_nested_metadata() {
    let (_, mut request, _) = fixture();
    request["id"] = json!(999);
    assert_eq!(mcp::request_digest(&request).unwrap(), DIGEST);
    request["params"]["arguments"]["_meta"] = json!("included");
    assert_ne!(mcp::request_digest(&request).unwrap(), DIGEST);
    let arguments: Value =
        serde_json::from_str(r#"{"z":[{"z":0,"a":1}],"a":{"z":2,"a":3}}"#).unwrap();
    assert_eq!(
        serde_json::to_string(&mcp::canonical_request("m", Some(&arguments))).unwrap(),
        r#"{"method":"m","params":{"arguments":{"a":{"a":3,"z":2},"z":[{"a":1,"z":0}]}}}"#
    );
    assert_eq!(
        mcp::canonical_request("ping", None),
        json!({"method":"ping","params":{}})
    );
}

#[test]
fn mcp_envelope_rejects_floats_and_json_rpc_batches() {
    for params in [
        json!({"x": 1.5}),
        json!({"x": [1, {"y": 1.0}]}),
        json!([1e30]),
    ] {
        assert!(matches!(
            mcp::request_digest(&mcp::canonical_request("m", Some(&params))),
            Err(Error::Format(_))
        ));
    }
    for request in [
        json!([]),
        json!([{"method": "m"}]),
        json!(null),
        json!({"method": 1}),
        json!({"method":"m","params":true}),
    ] {
        assert!(matches!(
            mcp::request_digest(&request),
            Err(Error::Format(_))
        ));
    }
    assert!(mcp::request_digest(&json!({"method":"m","params":[i64::MIN,u64::MAX]})).is_ok());
}

#[test]
fn mcp_envelope_omitted_and_empty_arguments_have_distinct_commitments() {
    let (identity, _, mut claims) = fixture();
    let omitted = mcp::canonical_request("status", None);
    let empty = mcp::canonical_request("status", Some(&json!({})));
    assert_eq!(omitted, json!({"method": "status", "params": {}}));
    assert_eq!(
        empty,
        json!({"method": "status", "params": {"arguments": {}}})
    );
    assert_ne!(
        mcp::request_digest(&omitted).unwrap(),
        mcp::request_digest(&empty).unwrap()
    );
    for (request, other) in [(&omitted, &empty), (&empty, &omitted)] {
        claims.digest = mcp::request_digest(request).unwrap();
        let envelope =
            mcp::sign_with_namespace(claims.clone(), &identity, &protocol::Namespace::jlucraft())
                .unwrap();
        let cache = ReplayCache::default();
        assert_eq!(
            mcp::verify_with_namespace(
                &envelope,
                NOW,
                &expected(other, &cache),
                &protocol::Namespace::jlucraft()
            ),
            Err(Error::Digest)
        );
        mcp::verify_with_namespace(
            &envelope,
            NOW,
            &expected(request, &cache),
            &protocol::Namespace::jlucraft(),
        )
        .unwrap();
    }
}

#[test]
fn mcp_envelope_header_bounds_and_strict_decoding() {
    let (identity, _, claims) = fixture();
    let envelope =
        mcp::sign_with_namespace(claims, &identity, &protocol::Namespace::jlucraft()).unwrap();
    for header in [
        String::new(),
        "!".into(),
        "AA==".into(),
        "A+".into(),
        "AB".into(),
        "a".repeat(MAX_HEADER_BYTES + 1),
        Base::Base64Url.encode(b"[]"),
    ] {
        assert!(matches!(mcp::decode_header(&header), Err(Error::Format(_))));
    }
    for path in [vec![], vec!["claims"], vec!["claims", "aud"]] {
        let mut value = serde_json::to_value(&envelope).unwrap();
        let mut object = &mut value;
        for field in path {
            object = &mut object[field];
        }
        object["unknown"] = json!(true);
        let header = Base::Base64Url.encode(serde_json::to_vec(&value).unwrap());
        assert!(matches!(mcp::decode_header(&header), Err(Error::Format(_))));
    }
    let mut boundary = envelope;
    let bytes = serde_json::to_vec(&boundary).unwrap().len();
    boundary
        .claims
        .nonce
        .push_str(&"x".repeat(MAX_HEADER_BYTES / 4 * 3 - bytes));
    let header = mcp::encode_header(&boundary).unwrap();
    assert_eq!(header.len(), MAX_HEADER_BYTES);
    assert_eq!(mcp::decode_header(&header).unwrap(), boundary);
    boundary.claims.nonce.push('x');
    assert!(matches!(
        mcp::encode_header(&boundary),
        Err(Error::Format(_))
    ));
}

#[test]
fn mcp_envelope_format_and_signing_identity_errors() {
    let (identity, request, claims) = fixture();
    let envelope =
        mcp::sign_with_namespace(claims.clone(), &identity, &protocol::Namespace::jlucraft())
            .unwrap();
    let cache = ReplayCache::default();
    for (field, value) in [
        ("public_key", "!"),
        ("signature", "AA=="),
        ("signer", "invalid"),
        ("nonce", ""),
        ("digest", "ABC"),
    ] {
        let mut value_json = serde_json::to_value(&envelope).unwrap();
        if field == "signature" {
            value_json[field] = json!(value);
        } else {
            value_json["claims"][field] = json!(value);
        }
        let malformed = serde_json::from_value(value_json).unwrap();
        assert!(matches!(
            mcp::verify_with_namespace(
                &malformed,
                NOW,
                &expected(&request, &cache),
                &protocol::Namespace::jlucraft()
            ),
            Err(Error::Format(_))
        ));
    }
    assert_eq!(
        mcp::sign_with_namespace(
            claims,
            &self::identity([99; 32]),
            &protocol::Namespace::jlucraft()
        ),
        Err(Error::SignerMismatch)
    );
    mcp::verify_with_namespace(
        &envelope,
        NOW,
        &expected(&request, &cache),
        &protocol::Namespace::jlucraft(),
    )
    .unwrap();
}

#[test]
fn mcp_envelope_validation_order() {
    let (identity, request, mut claims) = fixture();
    claims.iat_ms = NOW + MAX_LIFETIME_MS;
    claims.exp_ms = claims.iat_ms + MAX_LIFETIME_MS;
    claims.aud.gateway = "wrong".into();
    claims.digest = "0".repeat(64);
    let mut envelope =
        mcp::sign_with_namespace(claims, &identity, &protocol::Namespace::jlucraft()).unwrap();
    let cache = ReplayCache::new(0);
    let context = expected(&request, &cache);
    envelope.signature = Base::Base64Pad.encode([0; 64]);
    assert_eq!(
        mcp::verify_with_namespace(&envelope, NOW, &context, &protocol::Namespace::jlucraft()),
        Err(Error::Signature)
    );
    envelope =
        mcp::sign_with_namespace(envelope.claims, &identity, &protocol::Namespace::jlucraft())
            .unwrap();
    assert!(matches!(
        mcp::verify_with_namespace(&envelope, NOW, &context, &protocol::Namespace::jlucraft()),
        Err(Error::Time(_))
    ));
    envelope.claims.iat_ms = NOW;
    envelope.claims.exp_ms = NOW + MAX_LIFETIME_MS;
    envelope =
        mcp::sign_with_namespace(envelope.claims, &identity, &protocol::Namespace::jlucraft())
            .unwrap();
    assert_eq!(
        mcp::verify_with_namespace(&envelope, NOW, &context, &protocol::Namespace::jlucraft()),
        Err(Error::Audience("gateway"))
    );
    envelope.claims.aud.gateway = "gateway-1".into();
    envelope =
        mcp::sign_with_namespace(envelope.claims, &identity, &protocol::Namespace::jlucraft())
            .unwrap();
    assert_eq!(
        mcp::verify_with_namespace(&envelope, NOW, &context, &protocol::Namespace::jlucraft()),
        Err(Error::Digest)
    );
    envelope.claims.digest = DIGEST.into();
    envelope =
        mcp::sign_with_namespace(envelope.claims, &identity, &protocol::Namespace::jlucraft())
            .unwrap();
    assert_eq!(
        mcp::verify_with_namespace(&envelope, NOW, &context, &protocol::Namespace::jlucraft()),
        Err(Error::CacheFull)
    );
}

#[test]
fn mcp_envelope_replay_cache_capacity_retention_and_cleanup() {
    let cache = ReplayCache::new(1);
    cache.check_and_insert("s", "n", NOW, NOW).unwrap();
    assert_eq!(
        cache.check_and_insert("s", "n", NOW, NOW),
        Err(Error::Replay)
    );
    assert_eq!(
        cache.check_and_insert("other", "n", NOW, NOW),
        Err(Error::CacheFull)
    );
    assert_eq!(
        cache.check_and_insert("s", "other", NOW, NOW),
        Err(Error::CacheFull)
    );
    assert_eq!(
        cache.check_and_insert("s", "n", NOW, NOW + REPLAY_RETENTION_MS),
        Err(Error::Replay)
    );
    cache
        .check_and_insert(
            "s",
            "new",
            NOW + REPLAY_RETENTION_MS,
            NOW + REPLAY_RETENTION_MS + 1,
        )
        .unwrap();
    assert_eq!(
        cache.check_and_insert(
            "s",
            "new",
            NOW + REPLAY_RETENTION_MS,
            NOW + REPLAY_RETENTION_MS + 1
        ),
        Err(Error::Replay)
    );
    let cache = ReplayCache::new(2);
    cache.check_and_insert("s", "n", NOW, NOW).unwrap();
    cache.check_and_insert("other", "n", NOW, NOW).unwrap();
    cache
        .check_and_insert(
            "s",
            "n",
            NOW + REPLAY_RETENTION_MS,
            NOW + REPLAY_RETENTION_MS + 1,
        )
        .unwrap();
    assert!(matches!(
        cache.check_and_insert("s", "expired", NOW, NOW + REPLAY_RETENTION_MS + 1),
        Err(Error::Time(_))
    ));
}

#[test]
fn mcp_envelope_default_cache_capacity_is_65536() {
    let cache = ReplayCache::default();
    assert_eq!(REPLAY_CAPACITY, 65_536);
    for nonce in 0..REPLAY_CAPACITY {
        cache
            .check_and_insert("s", &nonce.to_string(), NOW, NOW)
            .unwrap();
    }
    assert_eq!(
        cache.check_and_insert("s", "full", NOW, NOW),
        Err(Error::CacheFull)
    );
    cache
        .check_and_insert(
            "s",
            "after-cleanup",
            NOW + REPLAY_RETENTION_MS,
            NOW + REPLAY_RETENTION_MS + 1,
        )
        .unwrap();
}

#[test]
fn mcp_envelope_64_concurrent_requests_accept_exactly_one() {
    let (identity, request, claims) = fixture();
    let envelope = Arc::new(
        mcp::sign_with_namespace(claims, &identity, &protocol::Namespace::jlucraft()).unwrap(),
    );
    let request = Arc::new(request);
    let cache = Arc::new(ReplayCache::default());
    let barrier = Arc::new(Barrier::new(64));
    let threads: Vec<_> = (0..64)
        .map(|_| {
            let (envelope, request, cache, barrier) = (
                envelope.clone(),
                request.clone(),
                cache.clone(),
                barrier.clone(),
            );
            std::thread::spawn(move || {
                barrier.wait();
                mcp::verify_with_namespace(
                    &envelope,
                    NOW,
                    &expected(&request, &cache),
                    &protocol::Namespace::jlucraft(),
                )
            })
        })
        .collect();
    let results: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| **result == Err(Error::Replay))
            .count(),
        63
    );
}

#[test]
fn mcp_envelope_verify_replay_and_cache_full() {
    let (identity, request, claims) = fixture();
    let envelope: McpEnvelope =
        mcp::sign_with_namespace(claims, &identity, &protocol::Namespace::jlucraft()).unwrap();
    let cache = ReplayCache::new(1);
    let context = expected(&request, &cache);
    mcp::verify_with_namespace(&envelope, NOW, &context, &protocol::Namespace::jlucraft()).unwrap();
    assert_eq!(
        mcp::verify_with_namespace(&envelope, NOW, &context, &protocol::Namespace::jlucraft()),
        Err(Error::Replay)
    );
    let mut other = envelope.claims;
    other.nonce = "other".into();
    assert_eq!(
        mcp::verify_with_namespace(
            &mcp::sign_with_namespace(other, &identity, &protocol::Namespace::jlucraft()).unwrap(),
            NOW,
            &context,
            &protocol::Namespace::jlucraft()
        ),
        Err(Error::CacheFull)
    );
}
