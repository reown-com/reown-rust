use {
    super::*,
    crate::{
        auth::AuthToken,
        jwt::{JwtBasicClaims, VerifyableClaims},
    },
    serde_json::{json, Value},
    std::sync::Arc,
};

const IAT: i64 = 1_765_400_000;
const GOLDEN: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6IndjLWRlbGl2ZXJ5K2p3dCIsImtpZCI6ImRpZDprZXk6ejZNa3ZEcUdUNTRjWGVzWUd2QUJwRjFVYXBWTndqQ3FSY2FmaTRQeDZUaHY1VDNaIn0.eyJ0b3BpYyI6InRlc3RfdG9waWMiLCJtZXNzYWdlU2hhMjU2IjoiM2I3NDkxZGMwMTZhYzFhMGIyZTAyMzcyNDAyYzg2MWZhZmE0NTkyOTQwODdlN2NiZTA5ZjcwNGQ1ODJkOTMxZiIsImF0dGVzdGF0aW9uU2hhMjU2IjoiMDk2NjM0MzNjMDk5Mjc4MDlkMDMwZmZkNGM3ZWU1NDA0ZGIzMjNiZTdlMDdkZWI4NWVmYzU3OTM2YTY4NjA2NyIsInB1Ymxpc2hlZEF0IjoxMjMsInRhZyI6MTAwMCwiaWF0IjoxNzY1NDAwMDAwfQ.vmjOWJABXx7brggNDJP0fw-b1kLTIWdDRpe3NMR7oJrH5A4nbMpL2apptoWT8IGc7gLFhPPvH7emcRe5knVhAQ";
const GOLDEN_KID: &str = "did:key:z6MkvDqGT54cXesYGvABpF1UapVNwjCqRcafi4Px6Thv5T3Z";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn other_key() -> SigningKey {
    SigningKey::from_bytes(&[8; 32])
}

fn delivery() -> SubscriptionData {
    SubscriptionData {
        topic: "test_topic".into(),
        message: "test_message".into(),
        attestation: Some("test_attestation".into()),
        published_at: 123,
        tag: 1000,
        signature: None,
    }
}

fn with_token(token: impl Into<Arc<str>>) -> SubscriptionData {
    SubscriptionData {
        signature: Some(token.into()),
        ..delivery()
    }
}

fn b64(json: &str) -> String {
    BASE64URL_NOPAD.encode(json.as_bytes())
}

fn decode(part: &str) -> Value {
    decode_json(part).unwrap()
}

/// Signs `header.claims`, both already encoded.
fn signed(key: &SigningKey, header: &str, claims: &str) -> String {
    let signature =
        BASE64URL_NOPAD.encode(&key.sign(format!("{header}.{claims}").as_bytes()).to_bytes());
    format!("{header}.{claims}.{signature}")
}

fn token(key: &SigningKey, header: &Value, claims: &Value) -> String {
    signed(key, &b64(&header.to_string()), &b64(&claims.to_string()))
}

fn header(kid: &SigningKey) -> Value {
    json!({"alg": "EdDSA", "typ": "wc-delivery+jwt", "kid": key_id(&kid.verifying_key())})
}

fn claims() -> Value {
    serde_json::to_value(delivery_claims(&delivery(), IAT)).unwrap()
}

fn set(json: &mut Value, key: &str, value: Value) {
    json.as_object_mut().unwrap().insert(key.to_owned(), value);
}

type Tamper = (&'static str, fn(&mut SubscriptionData));

fn delivery_claims(data: &SubscriptionData, iat: i64) -> DeliveryClaims {
    let attestation = data.attestation.as_deref();
    super::claims(
        &data.topic,
        &data.message,
        attestation,
        data.published_at,
        data.tag,
        iat,
    )
}

fn sign_at(
    data: &SubscriptionData,
    key: &SigningKey,
    iat: i64,
) -> Result<String, DeliverySignatureError> {
    super::encode(key, &delivery_claims(data, iat))
}

fn verify(token: &str) -> Result<DeliveryClaims, DeliverySignatureError> {
    with_token(token).verify_signature(&key().verifying_key())
}

/// `signature::verify` with the `delivery()` values, `attestation` aside.
fn verify_values(
    token: &str,
    attestation: Option<&str>,
) -> Result<DeliveryClaims, DeliverySignatureError> {
    let d = delivery();
    super::verify(
        token,
        &key().verifying_key(),
        &d.topic,
        &d.message,
        attestation,
        d.published_at,
        d.tag,
    )
}

macro_rules! assert_jwt_error {
    ($result:expr, $pattern:pat) => {{
        let result = $result;
        assert!(
            matches!(result, Err(DeliverySignatureError::Jwt($pattern))),
            "{result:?}"
        );
    }};
}

#[test]
fn golden_vector() {
    let token = sign_at(&delivery(), &key(), IAT).unwrap();
    assert_eq!(token, GOLDEN);
    assert_eq!(verify(GOLDEN).unwrap(), delivery_claims(&delivery(), IAT));

    let mut parts = GOLDEN.split('.');
    let header = decode(parts.next().unwrap());
    assert_eq!(
        header,
        json!({"alg": "EdDSA", "typ": "wc-delivery+jwt", "kid": GOLDEN_KID})
    );
    let claims = decode(parts.next().unwrap());
    assert_eq!(
        claims,
        json!({
            "topic": "test_topic",
            "messageSha256": "3b7491dc016ac1a0b2e02372402c861fafa459294087e7cbe09f704d582d931f",
            "attestationSha256": "09663433c09927809d030ffd4c7ee5404db323be7e07deb85efc57936a686067",
            "publishedAt": 123,
            "tag": 1000,
            "iat": IAT,
        })
    );
}

#[test]
fn round_trip_with_attestation() {
    let data = with_token(sign_at(&delivery(), &key(), IAT).unwrap());
    let claims = data.verify_signature(&key().verifying_key()).unwrap();
    assert!(claims.attestation_sha256.is_some());
}

#[test]
fn round_trip_without_attestation() {
    let mut data = delivery();
    data.attestation = None;
    let token = sign_at(&data, &key(), IAT).unwrap();
    let claims_json = decode(token.split('.').nth(1).unwrap());
    assert!(claims_json.get("attestationSha256").is_none());
    data.signature = Some(token.into());
    assert!(data.verify_signature(&key().verifying_key()).is_ok());
}

#[test]
fn round_trip_with_tag_zero() {
    let mut data = delivery();
    data.tag = 0;
    let token = sign_at(&data, &key(), IAT).unwrap();
    assert_eq!(
        decode(token.split('.').nth(1).unwrap()).get("tag"),
        Some(&json!(0))
    );
    data.signature = Some(token.into());
    assert_eq!(
        data.verify_signature(&key().verifying_key()).unwrap().tag,
        0
    );
}

#[test]
fn sign_stamps_current_iat() {
    let before = Utc::now().timestamp();
    let data = with_token(delivery().sign(&key()).unwrap());
    let claims = data.verify_signature(&key().verifying_key()).unwrap();
    assert!((before..=Utc::now().timestamp()).contains(&claims.iat));
}

#[test]
fn extra_claim_is_ignored() {
    let mut claims = claims();
    set(&mut claims, "future", json!("value"));
    assert!(verify(&token(&key(), &header(&key()), &claims)).is_ok());
}

#[test]
fn unknown_header_parameter_is_ignored() {
    let mut header = header(&key());
    set(&mut header, "x5u", json!("https://example.com"));
    assert!(verify(&token(&key(), &header, &claims())).is_ok());
}

/// RFC 7515 section 4: the last duplicate wins; the header is signed.
#[test]
fn duplicate_header_key_takes_the_last() {
    let kid = key_id(&key().verifying_key());
    let header = format!(r#"{{"alg":"none","typ":"wc-delivery+jwt","kid":"{kid}","alg":"EdDSA"}}"#);
    let token = signed(&key(), &b64(&header), &b64(&claims().to_string()));
    assert!(verify(&token).is_ok());
}

#[test]
fn sign_function_and_method_are_interchangeable() {
    let d = delivery();
    let token = super::sign(
        &key(),
        &d.topic,
        &d.message,
        Some("test_attestation"),
        d.published_at,
        d.tag,
    )
    .unwrap();
    assert!(with_token(token)
        .verify_signature(&key().verifying_key())
        .is_ok());
    let token = delivery().sign(&key()).unwrap();
    assert!(verify_values(&token, Some("test_attestation")).is_ok());
}

#[test]
fn golden_vector_verifies_through_verify() {
    assert_eq!(
        verify_values(GOLDEN, Some("test_attestation")).unwrap(),
        delivery_claims(&delivery(), IAT)
    );
}

#[test]
fn absent_signature_is_not_serialized() {
    let json = serde_json::to_string(&delivery()).unwrap();
    assert!(!json.contains("signature"));
}

#[test]
fn json_without_signature_parses() {
    let json = r#"{"topic":"test_topic","message":"test_message","attestation":"test_attestation","publishedAt":123,"tag":1000}"#;
    let parsed: SubscriptionData = serde_json::from_str(json).unwrap();
    assert_eq!(parsed, delivery());
}

#[test]
fn signature_field_round_trips() {
    let data = with_token(GOLDEN);
    let json = serde_json::to_string(&data).unwrap();
    let parsed: SubscriptionData = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, data);
}

#[test]
fn tampered_delivery_field_mismatches() {
    let signed = with_token(GOLDEN);
    let tampers: [Tamper; 6] = [
        ("topic", |d| d.topic = "other_topic".into()),
        ("message", |d| d.message = "other_message".into()),
        ("published_at", |d| d.published_at += 1),
        ("tag", |d| d.tag += 1),
        ("attestation changed", |d| {
            d.attestation = Some("other_attestation".into())
        }),
        ("attestation removed", |d| d.attestation = None),
    ];
    for (name, tamper) in tampers {
        let mut data = signed.clone();
        tamper(&mut data);
        let result = data.verify_signature(&key().verifying_key());
        assert!(
            matches!(result, Err(DeliverySignatureError::Mismatch)),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn attestation_added_mismatches() {
    let mut data = delivery();
    data.attestation = None;
    data.signature = Some(sign_at(&data, &key(), IAT).unwrap().into());
    data.attestation = Some("test_attestation".into());
    let result = data.verify_signature(&key().verifying_key());
    assert!(matches!(result, Err(DeliverySignatureError::Mismatch)));
}

#[test]
fn altered_claims_fail_signature() {
    let mut claims = claims();
    set(&mut claims, "publishedAt", json!(124));
    let mut parts = GOLDEN.split('.');
    let (header, signature) = (parts.next().unwrap(), parts.nth(1).unwrap());
    let forged = format!("{header}.{}.{signature}", b64(&claims.to_string()));
    assert_jwt_error!(verify(&forged), JwtError::Signature);
}

#[test]
fn other_key_fails_key_id() {
    let token = sign_at(&delivery(), &other_key(), IAT).unwrap();
    assert!(matches!(verify(&token), Err(DeliverySignatureError::KeyId)));
}

#[test]
fn forged_kid_fails_signature() {
    let forged = token(&other_key(), &header(&key()), &claims());
    assert_jwt_error!(verify(&forged), JwtError::Signature);
}

#[test]
fn wrong_alg_fails_header() {
    for alg in ["none", "ES256"] {
        let mut header = header(&key());
        set(&mut header, "alg", json!(alg));
        assert_jwt_error!(verify(&token(&key(), &header, &claims())), JwtError::Header);
    }
}

#[test]
fn jwt_typ_fails_header() {
    let mut header = header(&key());
    set(&mut header, "typ", json!("JWT"));
    assert_jwt_error!(verify(&token(&key(), &header, &claims())), JwtError::Header);
}

#[test]
fn crit_header_fails_header() {
    for crit in [json!(["exp"]), Value::Null] {
        let mut header = header(&key());
        set(&mut header, "crit", crit);
        assert_jwt_error!(verify(&token(&key(), &header, &claims())), JwtError::Header);
    }
}

/// A client auth JWT has no `kid`, so its header does not parse.
#[test]
fn client_auth_jwt_fails_without_kid() {
    let auth = AuthToken::new("test").as_jwt(&key()).unwrap();
    assert_jwt_error!(verify(&auth.to_string()), JwtError::Serialization(_));
}

#[test]
fn delivery_token_is_rejected_as_client_auth_jwt() {
    let result = JwtBasicClaims::try_from_str(GOLDEN);
    assert!(matches!(result, Err(JwtError::Header)), "{result:?}");
}

#[test]
fn wrong_part_count_fails_format() {
    let (message, _) = GOLDEN.rsplit_once('.').unwrap();
    for token in [message, &format!("{GOLDEN}.x"), ""] {
        assert_jwt_error!(verify(token), JwtError::Format);
    }
}

#[test]
fn bad_base64_header_fails_encoding() {
    let (_, rest) = GOLDEN.split_once('.').unwrap();
    assert_jwt_error!(verify(&format!("!!!.{rest}")), JwtError::Encoding);
}

#[test]
fn bad_base64_claims_fails_encoding() {
    let token = signed(&key(), &b64(&header(&key()).to_string()), "!!!");
    assert_jwt_error!(verify(&token), JwtError::Encoding);
}

#[test]
fn bad_base64_signature_fails_signature() {
    let (message, _) = GOLDEN.rsplit_once('.').unwrap();
    assert_jwt_error!(verify(&format!("{message}.!!!")), JwtError::Signature);
}

#[test]
fn non_json_header_fails_serialization() {
    let (_, rest) = GOLDEN.split_once('.').unwrap();
    let token = format!("{}.{rest}", b64("not json"));
    assert_jwt_error!(verify(&token), JwtError::Serialization(_));
}

#[test]
fn non_object_header_fails_serialization() {
    let token = token(&key(), &json!([]), &claims());
    assert_jwt_error!(verify(&token), JwtError::Serialization(_));
}

#[test]
fn invalid_claims_fail_serialization() {
    let token = token(&key(), &header(&key()), &json!({}));
    assert_jwt_error!(verify(&token), JwtError::Serialization(_));
}

#[test]
fn header_without_kid_fails_serialization() {
    let header = json!({"alg": "EdDSA", "typ": "wc-delivery+jwt"});
    let token = token(&key(), &header, &claims());
    assert_jwt_error!(verify(&token), JwtError::Serialization(_));
}

#[test]
fn short_signature_fails_signature() {
    let (message, _) = GOLDEN.rsplit_once('.').unwrap();
    let token = format!("{message}.{}", BASE64URL_NOPAD.encode(&[0; 10]));
    assert_jwt_error!(verify(&token), JwtError::Signature);
}

#[test]
fn flipped_signature_byte_fails_signature() {
    let (message, signature) = GOLDEN.rsplit_once('.').unwrap();
    let mut bytes = BASE64URL_NOPAD.decode(signature.as_bytes()).unwrap();
    *bytes.first_mut().unwrap() ^= 1;
    let token = format!("{message}.{}", BASE64URL_NOPAD.encode(&bytes));
    assert_jwt_error!(verify(&token), JwtError::Signature);
}

#[test]
fn verify_with_changed_value_mismatches() {
    let d = delivery();
    let result = super::verify(
        GOLDEN,
        &key().verifying_key(),
        &d.topic,
        &d.message,
        Some("test_attestation"),
        d.published_at + 1,
        d.tag,
    );
    assert!(
        matches!(result, Err(DeliverySignatureError::Mismatch)),
        "{result:?}"
    );
}

#[test]
fn message_and_attestation_are_not_interchangeable() {
    let d = delivery();
    let token = super::sign(&key(), &d.topic, "a", Some("b"), d.published_at, d.tag).unwrap();
    let result = super::verify(
        &token,
        &key().verifying_key(),
        &d.topic,
        "b",
        Some("a"),
        d.published_at,
        d.tag,
    );
    assert!(
        matches!(result, Err(DeliverySignatureError::Mismatch)),
        "{result:?}"
    );
}

#[test]
fn verify_with_attestation_presence_changed_mismatches() {
    let result = verify_values(GOLDEN, None);
    assert!(
        matches!(result, Err(DeliverySignatureError::Mismatch)),
        "{result:?}"
    );
    let mut data = delivery();
    data.attestation = None;
    let token = sign_at(&data, &key(), IAT).unwrap();
    let result = verify_values(&token, Some("test_attestation"));
    assert!(
        matches!(result, Err(DeliverySignatureError::Mismatch)),
        "{result:?}"
    );
}

#[test]
fn missing_signature_fails_missing() {
    let result = delivery().verify_signature(&key().verifying_key());
    assert!(matches!(result, Err(DeliverySignatureError::Missing)));
}
