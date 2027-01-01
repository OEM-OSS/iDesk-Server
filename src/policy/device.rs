use super::{hex, now_secs, State, STATE};
use crate::{common::get_arg, peer::MAX_PEER_ID_LEN};
use hbb_common::{bail, ResultType};
use serde_derive::{Deserialize, Serialize};
use sodiumoxide::crypto::{auth::hmacsha256, hash::sha256};

const DOMAIN: &[u8] = b"idesk-device-ticket-v1\0";
const MAX_BYTES: usize = 2048;
const LIFETIME: u64 = 7 * 24 * 60 * 60;
const CLOCK_SKEW: u64 = 30;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Mode {
    #[default]
    Open,
    Approved,
    Strict,
}

fn configured(name: &str) -> ResultType<Option<Mode>> {
    match get_arg(name).trim().to_ascii_lowercase().as_str() {
        "" => Ok(None),
        "open" => Ok(Some(Mode::Open)),
        "approved" => Ok(Some(Mode::Approved)),
        "strict" => Ok(Some(Mode::Strict)),
        _ => bail!("Set {} to open, approved or strict", name),
    }
}

pub(crate) fn configure() -> ResultType<()> {
    let override_mode = configured("IDESK_REGISTER_AUTH_MODE")?;
    let boot = configured("IDESK_REGISTER_AUTH_BOOT")?;
    let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
    state.register_override = override_mode;
    state.register_boot = boot;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    v: u8,
    id: String,
    u: String,
    rev: u32,
    exp: u64,
}

// Never retain the bearer or UUID in a live registration.
#[derive(Clone, Copy, Default)]
pub(crate) struct Grant {
    revision: u32,
    expires: u64,
}

fn decode(part: &str) -> Option<Vec<u8>> {
    if part.is_empty() || part.contains('=') {
        return None;
    }
    let bytes = base64::decode_config(part, base64::URL_SAFE_NO_PAD).ok()?;
    (base64::encode_config(&bytes, base64::URL_SAFE_NO_PAD) == part).then_some(bytes)
}

fn verified_claims(secret: &str, ticket: &str, id: &str, now: u64, min_rev: u32) -> Option<Claims> {
    if secret.is_empty() || ticket.len() > MAX_BYTES || id.is_empty() || id.len() > MAX_PEER_ID_LEN {
        return None;
    }
    let (body, sig) = ticket.strip_prefix("idt1.")?.split_once('.')?;
    if sig.len() != 43 {
        return None;
    }
    let tag = hmacsha256::Tag::from_slice(&decode(sig)?)?;
    let mut signer = hmacsha256::State::init(secret.as_bytes());
    signer.update(DOMAIN);
    signer.update(body.as_bytes());
    if tag != signer.finalize() {
        return None;
    }
    let claims: Claims = serde_json::from_slice(&decode(body)?).ok()?;
    if claims.v != 1 || claims.id != id || claims.rev < min_rev.max(1)
        || claims.u.len() != 64 || !claims.u.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        || claims.exp.saturating_add(CLOCK_SKEW) < now
        || claims.exp > now.saturating_add(LIFETIME + CLOCK_SKEW)
    {
        return None;
    }
    Some(claims)
}

fn verify_device_ticket(
    secret: &str, ticket: &str, id: &str, uuid: &[u8], now: u64, min_rev: u32,
) -> Option<Grant> {
    let claims = verified_claims(secret, ticket, id, now, min_rev)?;
    if uuid.is_empty() || claims.u != hex(&sha256::hash(uuid).0) {
        return None;
    }
    Some(Grant { revision: claims.rev, expires: claims.exp })
}

impl State {
    fn registration_mode(&self) -> Mode {
        if let Some(mode) = self.register_override {
            return mode;
        }
        // The embedded console supplies the database setting before the first
        // pull. A restored volume may have no snapshot or an obsolete one.
        if self.pulled_at.is_none() {
            if let Some(mode @ (Mode::Approved | Mode::Strict)) = self.register_boot {
                return mode;
            }
        }
        self.snapshot.as_ref().map(|s| s.register_auth_mode).unwrap_or_default()
    }

    fn minimum(&self, id: &str) -> u32 {
        self.snapshot.as_ref().and_then(|s| s.device_min_rev.get(id)).copied().unwrap_or(1)
    }

    fn permits(&self, id: &str, grant: Grant, now: u64) -> bool {
        let mode = self.registration_mode();
        if grant.revision != 0
            && (grant.revision < self.minimum(id) || grant.expires.saturating_add(CLOCK_SKEW) < now)
        {
            return false;
        }
        if mode == Mode::Open {
            return true;
        }
        if !self.snapshot.as_ref().is_some_and(|s| s.approved(id)) {
            return false;
        }
        mode == Mode::Approved || (grant.revision > 0 && !self.secret.is_empty()
            && self.pulled_at.is_some_and(|at| at.elapsed() <= self.registration_ttl))
    }

    fn authorize_registration(&self, id: &str, uuid: &[u8], ticket: &str, now: u64) -> Option<Grant> {
        let grant = if ticket.is_empty() {
            Grant::default()
        } else {
            verify_device_ticket(&self.secret, ticket, id, uuid, now, self.minimum(id))?
        };
        self.permits(id, grant, now).then_some(grant)
    }
}

pub(crate) fn register(id: &str, uuid: &[u8], ticket: &str) -> Option<Grant> {
    STATE.read().ok()?.authorize_registration(id, uuid, ticket, now_secs())
}

pub(crate) fn requires_ticket() -> bool {
    STATE.read().map_or(true, |state| state.registration_mode() == Mode::Strict)
}

impl Grant {
    pub(crate) fn current(self, id: &str) -> bool {
        STATE.read().is_ok_and(|state| state.permits(id, self, now_secs()))
    }

    pub(crate) fn bound(self) -> bool {
        self.revision != 0
    }
}

// OnlineRequest has no raw UUID. Verify its signature and owner before any
// peer lookup. The signed digest must also match the registered UUID if known.
pub(crate) struct OnlineProof {
    grant: Grant,
    digest: String,
}

pub(crate) fn online(id: &str, ticket: &str) -> Option<OnlineProof> {
    let state = STATE.read().ok()?;
    let now = now_secs();
    if !state.snapshot.as_ref()?.approved(id) {
        return None;
    }
    let claims = verified_claims(&state.secret, ticket, id, now, state.minimum(id))?;
    let grant = Grant { revision: claims.rev, expires: claims.exp };
    state.permits(id, grant, now).then_some(OnlineProof { grant, digest: claims.u })
}

impl OnlineProof {
    pub(crate) fn matches(&self, id: &str, uuid: Option<&[u8]>) -> bool {
        if let Some(bytes) = uuid {
            if bytes.is_empty() || self.digest != hex(&sha256::hash(bytes).0) {
                return false;
            }
        }
        self.current(id)
    }

    pub(crate) fn current(&self, id: &str) -> bool {
        STATE.read().is_ok_and(|state| {
            state.snapshot.as_ref().is_some_and(|s| s.approved(id))
                && state.permits(id, self.grant, now_secs())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Snapshot;
    use std::time::{Duration, Instant};

    // Same vector as the console. The raw UUID includes NUL and non-UTF8 bytes.
    const SECRET: &str = "test-only-device-ticket";
    const UUID: &[u8] = &[0, 255, 128, 65, 66, 67];
    const ID: &str = "123456789";
    const NOW: u64 = 1_800_000_000;
    const TICKET: &str = concat!(
        "idt1.",
        "eyJ2IjoxLCJpZCI6IjEyMzQ1Njc4OSIsInUiOiJhNWM0ODdmNDE4MmUxZDYyMWZhMWE4OTY0NDNjMTliNjExOGNkN2VkNjBmOTJiN2U2ZDdjNzQxM2M5M2ZjNGEwIiwicmV2IjozLCJleHAiOjE4MDA2MDQ4MDB9",
        ".kU8X-Y4BJTVaIam_nHhfIm6rpgtgET-MpnLjJoIMlsc"
    );

    #[test]
    fn console_ticket_binds_raw_uuid_owner_time_and_revision() {
        let verify = |secret: &str, ticket: &str, id: &str, uuid: &[u8], now, min| {
            verify_device_ticket(secret, ticket, id, uuid, now, min).is_some()
        };
        assert!(verify(SECRET, TICKET, ID, UUID, NOW, 3));
        assert!(verify(SECRET, TICKET, ID, UUID, NOW + LIFETIME + 30, 1));
        assert!(!verify(SECRET, TICKET, ID, UUID, NOW + LIFETIME + 31, 1));
        assert!(!verify(SECRET, TICKET, ID, UUID, NOW - 31, 1));
        assert!(!verify(SECRET, TICKET, ID, b"AP+AQUJD", NOW, 1));
        assert!(!verify(SECRET, TICKET, "987654321", UUID, NOW, 1));
        assert!(!verify(SECRET, TICKET, ID, UUID, NOW, 4));
        for key in ["", "wrong"] {
            assert!(!verify(key, TICKET, ID, UUID, NOW, 1));
        }
        for bad in [TICKET.replace("idt1.", "idt2."), TICKET.replace("eyJ", "fyJ"),
                    format!("{TICKET}="), "x".repeat(MAX_BYTES + 1)] {
            assert!(!verify(SECRET, &bad, ID, UUID, NOW, 1));
        }
    }

    #[test]
    fn legacy_policy_defaults_to_open_but_never_ignores_invalid_bearers() {
        let mut state = State::default();
        let old = Snapshot::parse(br#"{"mode":"approved"}"#).unwrap();
        state.snapshot = Some(old.into());
        assert!(state.authorize_registration(ID, UUID, "", NOW).is_some());
        assert!(state.authorize_registration(ID, UUID, TICKET, NOW).is_none());
        for invalid in [r#"{"mode":"open","register_auth_mode":"unknown"}"#,
                        r#"{"mode":"open","device_min_rev":{"123456789":0}}"#] {
            assert!(Snapshot::parse(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn strict_requires_live_policy_and_current_revision_even_after_registration() {
        let snapshot = Snapshot::parse(br#"{
            "mode":"open","register_auth_mode":"approved","allow":["allowed"],
            "incoming_only":["123456789"],"device_min_rev":{"123456789":3}
        }"#).unwrap();
        let mut state = State {
            secret: SECRET.into(),
            snapshot: Some(snapshot.into()),
            registration_ttl: Duration::from_secs(45),
            ..Default::default()
        };
        let accepts = |s: &State, id, ticket| s.authorize_registration(id, UUID, ticket, NOW).is_some();
        assert!(accepts(&state, "allowed", ""));
        assert!(accepts(&state, ID, ""));
        assert!(!accepts(&state, "absent", ""));
        state.register_boot = Some(Mode::Strict);
        assert_eq!(state.registration_mode(), Mode::Strict);
        assert!(!accepts(&state, ID, TICKET));
        state.register_override = Some(Mode::Open);
        assert_eq!(state.registration_mode(), Mode::Open);
        state.register_override = None;
        state.pulled_at = Some(Instant::now());
        assert_eq!(state.registration_mode(), Mode::Approved);
        state.register_override = Some(Mode::Strict);
        assert!(!accepts(&state, ID, ""));
        let grant = state.authorize_registration(ID, UUID, TICKET, NOW).unwrap();
        assert!(!state.permits(ID, grant, NOW + LIFETIME + CLOCK_SKEW + 1));
        state.registration_ttl = Duration::ZERO;
        state.pulled_at = Some(Instant::now() - Duration::from_secs(1));
        assert!(!state.permits(ID, grant, NOW));
        state.register_override = Some(Mode::Open);
        assert!(state.permits(ID, grant, NOW));
        state.snapshot = Some(Snapshot::parse(
            br#"{"mode":"open","device_min_rev":{"123456789":4}}"#
        ).unwrap().into());
        assert!(!state.permits(ID, grant, NOW));
        assert!(!accepts(&state, ID, TICKET));
    }
}
