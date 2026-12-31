use crate::common::validate_relay_uuid;
use base64::{decode_config, encode_config, URL_SAFE_NO_PAD};
use serde_derive::{Deserialize, Serialize};
use sodiumoxide::crypto::sign;

const DOMAIN: &[u8] = b"idesk-relay-ticket-v1\0";
const MAX_BYTES: usize = 512;
const LIFETIME: u64 = 90;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayTicketMode {
    #[default]
    Optional,
    Required,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    v: u8,
    u: String,
    r: String,
    exp: u64,
}

fn message(payload: &str) -> Vec<u8> {
    [DOMAIN, payload.as_bytes()].concat()
}

pub fn issue(sk: &sign::SecretKey, uuid: &str, uid: &str, now: u64) -> Option<String> {
    validate_relay_uuid(uuid).ok()?;
    let claims = Claims {
        v: 1,
        u: uuid.to_owned(),
        r: uid.to_owned(),
        exp: now.checked_add(LIFETIME)?,
    };
    let payload = encode_config(serde_json::to_vec(&claims).ok()?, URL_SAFE_NO_PAD);
    let signature = sign::sign_detached(&message(&payload), sk);
    let signature = encode_config(signature.to_bytes(), URL_SAFE_NO_PAD);
    let ticket = format!("irt1.{payload}.{signature}");
    (ticket.len() <= MAX_BYTES).then_some(ticket)
}

pub fn public_key(encoded: &str) -> Option<sign::PublicKey> {
    let key = sign::PublicKey::from_slice(&base64::decode(encoded).ok()?)?;
    key.0.iter().any(|&b| b != 0).then_some(key)
}

fn decode(text: &str) -> Option<Vec<u8>> {
    let bytes = decode_config(text, URL_SAFE_NO_PAD).ok()?;
    (encode_config(&bytes, URL_SAFE_NO_PAD) == text).then_some(bytes)
}

fn verified_claims(key: &str, ticket: &str) -> Option<Claims> {
    if ticket.len() > MAX_BYTES {
        return None;
    }
    let (payload, signature) = ticket.strip_prefix("irt1.")?.split_once('.')?;
    let bytes: [u8; 64] = decode(signature)?.try_into().ok()?;
    let sig = sign::Signature::from_bytes(&bytes).ok()?;
    if !sign::verify_detached(&sig, &message(payload), &public_key(key)?) {
        return None;
    }
    let raw = decode(payload)?;
    let claims: Claims = serde_json::from_slice(&raw).ok()?;
    (serde_json::to_vec(&claims).ok()? == raw).then_some(claims)
}

pub fn accepts(
    mode: RelayTicketMode,
    key: &str,
    node_uid: Option<&str>,
    uuid: &str,
    ticket: &str,
    now: u64,
) -> bool {
    if validate_relay_uuid(uuid).is_err() {
        return false;
    }
    if ticket.is_empty() {
        return mode == RelayTicketMode::Optional;
    }
    let Some(claims) = verified_claims(key, ticket) else { return false };
    if let Some(uid) = node_uid {
        if (claims.r.is_empty() && mode == RelayTicketMode::Required)
            || (!claims.r.is_empty() && claims.r != uid)
        {
            return false;
        }
    }
    claims.v == 1 && claims.u == uuid
        && now <= claims.exp.saturating_add(30)
        && claims.exp <= now.saturating_add(300)
}

#[cfg(test)]
mod tests {
    use super::*;
    use RelayTicketMode::{Optional, Required};

    #[test]
    fn verifies_each_leg_against_the_issuer_pair_node_and_clock() {
        sodiumoxide::init().unwrap();
        let (pk, sk) = sign::gen_keypair();
        let key = base64::encode(pk.0);
        let (other, _) = sign::gen_keypair();
        let other_key = base64::encode(other.0);
        let ticket = issue(&sk, "legacy_pair-1", "a", 1000).unwrap();
        assert!(!ticket.contains('='));
        let payload = ticket.split('.').nth(1).unwrap();
        assert!(decode(payload).unwrap().as_slice() == br#"{"v":1,"u":"legacy_pair-1","r":"a","exp":1090}"#);
        for mode in [Optional, Required] {
            let valid = |t: &str, now| accepts(mode, &key, Some("a"), "legacy_pair-1", t, now);
            assert!(valid(&ticket, 790));
            assert!(!valid(&ticket, 789));
            assert!(valid(&ticket, 1120));
            assert!(!valid(&ticket, 1121));
            assert!(!accepts(mode, &key, Some("b"), "legacy_pair-1", &ticket, 1000));
            assert!(!accepts(mode, &key, Some("a"), "other", &ticket, 1000));
            assert!(!accepts(mode, &other_key, None, "legacy_pair-1", &ticket, 1000));
            assert!(!valid(&format!("{ticket}="), 1000));
            assert!(!valid(&"x".repeat(MAX_BYTES + 1), 1000));
            assert!(!valid(&ticket.replacen("irt1.", "irt1.x", 1), 1000));
            assert!(!valid(&ticket.replacen("irt1.", "irt2.", 1), 1000));
            let (prefix, signature) = ticket.rsplit_once('.').unwrap();
            let mut bytes = decode(signature).unwrap();
            bytes[0] ^= 1;
            assert!(!valid(&format!("{prefix}.{}", encode_config(bytes, URL_SAFE_NO_PAD)), 1000));
        }
    }

    #[test]
    fn rejects_signed_payloads_with_wrong_version_shape_or_domain() {
        sodiumoxide::init().unwrap();
        let (pk, sk) = sign::gen_keypair();
        let key = base64::encode(pk.0);
        for raw in [
            r#"{"v":2,"u":"pair","r":"","exp":1090}"#,
            r#"{"v":1,"u":"pair","exp":1090}"#,
            r#"{"v":1,"u":"pair","r":"","exp":1090,"extra":0}"#,
            r#"{"v":1, "u":"pair","r":"","exp":1090}"#,
        ] {
            let payload = encode_config(raw, URL_SAFE_NO_PAD);
            let sig = sign::sign_detached(&message(&payload), &sk);
            let ticket = format!("irt1.{payload}.{}", encode_config(sig.to_bytes(), URL_SAFE_NO_PAD));
            assert!(!accepts(Optional, &key, None, "pair", &ticket, 1000));
        }
        let payload = encode_config(r#"{"v":1,"u":"pair","r":"","exp":1090}"#, URL_SAFE_NO_PAD);
        let sig = sign::sign_detached(payload.as_bytes(), &sk);
        let ticket = format!("irt1.{payload}.{}", encode_config(sig.to_bytes(), URL_SAFE_NO_PAD));
        assert!(!accepts(Required, &key, None, "pair", &ticket, 1000));
    }

    #[test]
    fn only_optional_accepts_missing_tickets_or_unbound_managed_tickets() {
        sodiumoxide::init().unwrap();
        let (pk, sk) = sign::gen_keypair();
        let key = base64::encode(pk.0);
        let ticket = issue(&sk, "pair", "", 1000).unwrap();
        assert!(accepts(Optional, "", None, "pair", "", 1000));
        assert!(!accepts(Required, &key, None, "pair", "", 1000));
        assert!(accepts(Required, &key, None, "pair", &ticket, 1000));
        assert!(accepts(Optional, &key, Some("a"), "pair", &ticket, 1000));
        assert!(!accepts(Required, &key, Some("a"), "pair", &ticket, 1000));
        assert!(!accepts(Optional, "", None, "pair", &ticket, 1000));
        assert!(issue(&sk, "invalid/id", "a", 1000).is_none());
    }
}
