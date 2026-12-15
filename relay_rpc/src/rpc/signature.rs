//! Relay signature over a delivery: a compact JWS (RFC 7515) signed with
//! EdDSA, `kid` the did:key of the verifying key. [`sign`] and [`verify`]
//! work from the delivery values; [`SubscriptionData::sign`] and
//! [`SubscriptionData::verify_signature`] wrap them.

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
#[non_exhaustive]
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
#[non_exhaustive]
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

/// Signs a delivery, given its values, into a compact JWS.
///
/// ```
/// use relay_rpc::{
///     auth::ed25519_dalek::SigningKey,
///     rpc::signature::{sign, verify},
/// };
///
/// let key = SigningKey::from_bytes(&[7; 32]);
/// let topic = "topic".into();
/// let token = sign(&key, &topic, "message", None, 123, 1000)?;
/// let claims = verify(
///     &token,
///     &key.verifying_key(),
///     &topic,
///     "message",
///     None,
///     123,
///     1000,
/// )?;
/// assert_eq!(claims.tag, 1000);
/// # Ok::<(), relay_rpc::rpc::signature::DeliverySignatureError>(())
/// ```
pub fn sign(
    key: &SigningKey,
    topic: &Topic,
    message: &str,
    attestation: Option<&str>,
    published_at: i64,
    tag: u32,
) -> Result<String, DeliverySignatureError> {
    let iat = Utc::now().timestamp();
    encode(
        key,
        &claims(topic, message, attestation, published_at, tag, iat),
    )
}

/// Verifies `token` against `key` and the delivery values, returning its
/// claims. `iat` is not checked: the caller applies its own policy.
pub fn verify(
    token: &str,
    key: &VerifyingKey,
    topic: &Topic,
    message: &str,
    attestation: Option<&str>,
    published_at: i64,
    tag: u32,
) -> Result<DeliveryClaims, DeliverySignatureError> {
    let (signed, signature) = token.rsplit_once(JWT_DELIMITER).ok_or(JwtError::Format)?;
    let (header, payload) = signed.split_once(JWT_DELIMITER).ok_or(JwtError::Format)?;
    if payload.contains(JWT_DELIMITER) {
        return Err(JwtError::Format.into());
    }

    let header: serde_json::Map<String, serde_json::Value> = decode_json(header)?;
    // RFC 7515 4.1.11: no critical extension is understood.
    if header.contains_key("crit") {
        return Err(JwtError::Header.into());
    }
    let header: DeliveryHeader = serde_json::from_value(header.into()).map_err(JwtError::from)?;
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
    key.verify_strict(signed.as_bytes(), &signature)
        .map_err(|_| JwtError::Signature)?;

    let received: DeliveryClaims = decode_json(payload)?;
    let expected = claims(topic, message, attestation, published_at, tag, received.iat);
    if received != expected {
        return Err(DeliverySignatureError::Mismatch);
    }
    Ok(received)
}

impl SubscriptionData {
    /// Signs this delivery into a compact JWS.
    ///
    /// ```
    /// use relay_rpc::{auth::ed25519_dalek::SigningKey, rpc::SubscriptionData};
    ///
    /// let key = SigningKey::from_bytes(&[7; 32]);
    /// let mut data = SubscriptionData {
    ///     topic: "topic".into(),
    ///     message: "message".into(),
    ///     attestation: None,
    ///     published_at: 123,
    ///     tag: 1000,
    ///     signature: None,
    /// };
    /// data.signature = Some(data.sign(&key)?.into());
    /// let claims = data.verify_signature(&key.verifying_key())?;
    /// assert_eq!(claims.published_at, 123);
    /// # Ok::<(), relay_rpc::rpc::signature::DeliverySignatureError>(())
    /// ```
    pub fn sign(&self, key: &SigningKey) -> Result<String, DeliverySignatureError> {
        sign(
            key,
            &self.topic,
            &self.message,
            self.attestation.as_deref(),
            self.published_at,
            self.tag,
        )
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
        verify(
            token,
            key,
            &self.topic,
            &self.message,
            self.attestation.as_deref(),
            self.published_at,
            self.tag,
        )
    }
}

fn claims(
    topic: &Topic,
    message: &str,
    attestation: Option<&str>,
    published_at: i64,
    tag: u32,
    iat: i64,
) -> DeliveryClaims {
    DeliveryClaims {
        topic: topic.clone(),
        message_sha256: get_message_id(message),
        attestation_sha256: attestation.map(get_message_id),
        published_at,
        tag,
        iat,
    }
}

fn encode(key: &SigningKey, claims: &DeliveryClaims) -> Result<String, DeliverySignatureError> {
    let header = DeliveryHeader {
        alg: JWT_HEADER_ALG.to_owned(),
        typ: DELIVERY_SIGNATURE_TYP.to_owned(),
        kid: key_id(&key.verifying_key()),
    };
    let header = serde_json::to_vec(&header).map_err(JwtError::from)?;
    let claims = serde_json::to_vec(claims).map_err(JwtError::from)?;
    let signed = format!(
        "{}{JWT_DELIMITER}{}",
        BASE64URL_NOPAD.encode(&header),
        BASE64URL_NOPAD.encode(&claims)
    );
    let signature = BASE64URL_NOPAD.encode(&key.sign(signed.as_bytes()).to_bytes());
    Ok(format!("{signed}{JWT_DELIMITER}{signature}"))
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
mod tests;
