//! Relay signature over a delivered [`SubscriptionData`]: a compact JWS
//! (RFC 7515) signed with EdDSA, `kid` the did:key of the verifying key.

use {
    super::{msg_id::get_message_id, SubscriptionData},
    crate::{
        domain::{DecodedClientId, Topic},
        jwt::{JwtError, JWT_DELIMITER, JWT_HEADER_ALG},
    },
    chrono::Utc,
    data_encoding::BASE64URL_NOPAD,
    ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey},
    serde::{de::DeserializeOwned, Deserialize, Serialize},
};

/// JWS `typ` header of a delivery signature (RFC 8725 explicit typing).
pub const DELIVERY_SIGNATURE_TYP: &str = "wc-delivery+jwt";

#[derive(Debug, thiserror::Error)]
pub enum DeliverySignatureError {
    #[error("Delivery signature missing")]
    Missing,
    #[error("Delivery signature key id does not match the verifying key")]
    KeyId,
    #[error("Delivery signature claims do not match the delivered data")]
    Mismatch,
    #[error(transparent)]
    Jwt(#[from] JwtError),
}

#[derive(Serialize, Deserialize)]
struct DeliveryHeader {
    alg: String,
    typ: String,
    kid: String,
}

/// Claims of a delivery signature: the delivered fields it covers, and the
/// signing time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryClaims {
    pub topic: Topic,
    /// Lowercase hex SHA-256 of `message`.
    pub message_sha256: String,
    /// Lowercase hex SHA-256 of `attestation`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_sha256: Option<String>,
    pub published_at: i64,
    pub tag: u32,
    /// Signing time, UTC seconds.
    pub iat: i64,
}

impl SubscriptionData {
    /// Signs this delivery into a compact JWS.
    pub fn sign(&self, key: &SigningKey) -> Result<String, DeliverySignatureError> {
        let header = DeliveryHeader {
            alg: JWT_HEADER_ALG.to_owned(),
            typ: DELIVERY_SIGNATURE_TYP.to_owned(),
            kid: key_id(&key.verifying_key()),
        };
        let header = serde_json::to_vec(&header).map_err(JwtError::from)?;
        let claims =
            serde_json::to_vec(&self.claims(Utc::now().timestamp())).map_err(JwtError::from)?;
        let message = format!(
            "{}{JWT_DELIMITER}{}",
            BASE64URL_NOPAD.encode(&header),
            BASE64URL_NOPAD.encode(&claims)
        );
        let signature = BASE64URL_NOPAD.encode(&key.sign(message.as_bytes()).to_bytes());
        Ok(format!("{message}{JWT_DELIMITER}{signature}"))
    }

    /// Verifies `signature` against `key` and the delivered fields, returning
    /// its claims. `iat` is not checked: the caller applies its own policy.
    pub fn verify_signature(
        &self,
        key: &VerifyingKey,
    ) -> Result<DeliveryClaims, DeliverySignatureError> {
        let token = self
            .signature
            .as_deref()
            .ok_or(DeliverySignatureError::Missing)?;
        let (message, signature) = token.rsplit_once(JWT_DELIMITER).ok_or(JwtError::Format)?;
        let (header, claims) = message.split_once(JWT_DELIMITER).ok_or(JwtError::Format)?;

        let header: DeliveryHeader = decode_json(header)?;
        if header.alg != JWT_HEADER_ALG || header.typ != DELIVERY_SIGNATURE_TYP {
            return Err(JwtError::Header.into());
        }
        if header.kid != key_id(key) {
            return Err(DeliverySignatureError::KeyId);
        }

        let signature = BASE64URL_NOPAD
            .decode(signature.as_bytes())
            .ok()
            .and_then(|bytes| Signature::from_slice(&bytes).ok())
            .ok_or(JwtError::Signature)?;
        key.verify_strict(message.as_bytes(), &signature)
            .map_err(|_| JwtError::Signature)?;

        let claims: DeliveryClaims = decode_json(claims)?;
        if claims != self.claims(claims.iat) {
            return Err(DeliverySignatureError::Mismatch);
        }
        Ok(claims)
    }

    fn claims(&self, iat: i64) -> DeliveryClaims {
        DeliveryClaims {
            topic: self.topic.clone(),
            message_sha256: get_message_id(&self.message),
            attestation_sha256: self.attestation.as_deref().map(get_message_id),
            published_at: self.published_at,
            tag: self.tag,
            iat,
        }
    }
}

fn key_id(key: &VerifyingKey) -> String {
    DecodedClientId::from_key(key).to_did_key()
}

fn decode_json<T: DeserializeOwned>(part: &str) -> Result<T, JwtError> {
    let bytes = BASE64URL_NOPAD
        .decode(part.as_bytes())
        .map_err(|_| JwtError::Encoding)?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::jwt::{JwtBasicClaims, VerifyableClaims},
        rand::rngs::OsRng,
    };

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

    fn with_token(token: &str) -> SubscriptionData {
        SubscriptionData {
            signature: Some(token.into()),
            ..delivery()
        }
    }

    #[test]
    fn round_trip_and_tamper() {
        let key = SigningKey::generate(&mut OsRng);
        let data = with_token(&delivery().sign(&key).unwrap());
        let claims = data.verify_signature(&key.verifying_key()).unwrap();
        assert_eq!(claims, data.claims(claims.iat));
        let header = data.signature.as_deref().unwrap().split('.').next();
        let header: serde_json::Value = decode_json(header.unwrap()).unwrap();
        let kid = key_id(&key.verifying_key());
        assert_eq!(
            header,
            serde_json::json!({"alg": "EdDSA", "typ": "wc-delivery+jwt", "kid": kid})
        );
        let tampers: [fn(&mut SubscriptionData); 6] = [
            |d| d.topic = "other_topic".into(),
            |d| d.message = "other_message".into(),
            |d| d.attestation = Some("other_attestation".into()),
            |d| d.attestation = None,
            |d| d.published_at += 1,
            |d| d.tag += 1,
        ];
        for tamper in tampers {
            let mut data = data.clone();
            tamper(&mut data);
            let result = data.verify_signature(&key.verifying_key());
            assert!(matches!(result, Err(DeliverySignatureError::Mismatch)));
        }

        let mut data = delivery();
        data.attestation = None;
        data.signature = Some(data.sign(&key).unwrap().into());
        assert!(data.verify_signature(&key.verifying_key()).is_ok());
        data.attestation = Some("test_attestation".into());
        let result = data.verify_signature(&key.verifying_key());
        assert!(matches!(result, Err(DeliverySignatureError::Mismatch)));
    }

    #[test]
    fn rejected_tokens() {
        let key = SigningKey::generate(&mut OsRng);
        let verify = |token: &str| with_token(token).verify_signature(&key.verifying_key());
        let jwt_error = |token: &str| match verify(token) {
            Err(DeliverySignatureError::Jwt(err)) => err,
            other => panic!("unexpected: {other:?}"),
        };
        let other = delivery().sign(&SigningKey::generate(&mut OsRng)).unwrap();
        assert!(matches!(verify(&other), Err(DeliverySignatureError::KeyId)));
        let token = delivery().sign(&key).unwrap();
        let (message, signature) = token.rsplit_once('.').unwrap();
        let mut bytes = BASE64URL_NOPAD.decode(signature.as_bytes()).unwrap();
        *bytes.first_mut().unwrap() ^= 1;
        let flipped = format!("{message}.{}", BASE64URL_NOPAD.encode(&bytes));
        assert!(matches!(jwt_error(&flipped), JwtError::Signature));
        let kid = key_id(&key.verifying_key());
        let header = format!(r#"{{"alg":"EdDSA","typ":"JWT","kid":"{kid}"}}"#);
        let rest = token.split_once('.').unwrap().1;
        let jwt_typ = format!("{}.{rest}", BASE64URL_NOPAD.encode(header.as_bytes()));
        assert!(matches!(jwt_error(&jwt_typ), JwtError::Header));
        assert!(matches!(jwt_error(message), JwtError::Format));
        assert!(matches!(jwt_error("!.!.!"), JwtError::Encoding));
        let result = delivery().verify_signature(&key.verifying_key());
        assert!(matches!(result, Err(DeliverySignatureError::Missing)));
        let result = JwtBasicClaims::try_from_str(&token);
        assert!(matches!(result, Err(JwtError::Header)));
    }

    #[test]
    fn serde() {
        let json = serde_json::to_string(&delivery()).unwrap();
        assert!(!json.contains("signature"));
        let parsed: SubscriptionData = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, delivery());

        let data = with_token("a.b.c");
        let json = serde_json::to_string(&data).unwrap();
        let parsed: SubscriptionData = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, data);
    }
}
