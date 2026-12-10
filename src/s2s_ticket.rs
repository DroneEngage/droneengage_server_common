//! Mesh unit tickets (wiki/MeshTickets.md).
//!
//! A unit ticket is a signed JSON envelope. It binds one unit identity to
//! one board Ed25519 public key (`server_pub`), one account, one group, one
//! permission set and one tree level. The signature input is a fixed binary
//! byte sequence, not canonical JSON, so every server signs and verifies the
//! same bytes regardless of JSON key order or whitespace.
//!
//! The Ed25519 operations are the shared operations of `s2s_auth`; this
//! module adds no crypto dependency.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

use crate::s2s_auth::{sign_bytes_with, verify_base64_bytes_with, verify_bytes_with};

pub const MESH_TICKET_VERSION: u64 = 1;
pub const MESH_TICKET_REVOCATIONS_VERSION: u64 = 1;
pub const MESH_TICKET_MAX_JS_TIME: u64 = 9_007_199_254_740_991;

pub const MESH_TICKET_MALFORMED: &str = "mesh_ticket_malformed";
pub const MESH_TICKET_UNTRUSTED_ISSUER: &str = "mesh_ticket_untrusted_issuer";
pub const MESH_TICKET_BAD_SIGNATURE: &str = "mesh_ticket_bad_signature";
pub const MESH_TICKET_NOT_BEFORE: &str = "mesh_ticket_not_before";
pub const MESH_TICKET_EXPIRED: &str = "mesh_ticket_expired";
pub const MESH_TICKET_REVOKED: &str = "mesh_ticket_revoked";
pub const MESH_NONCE_BAD_SIGNATURE: &str = "mesh_nonce_bad_signature";

const PREIMAGE_PREFIX: &[u8; 18] = b"DE-MESH-TICKET-v1\0";

/// One ticket failure. `reason()` is the exact wire/log close reason of the
/// mesh specification; the Display text carries the implementation detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TicketError {
    Malformed(String),
    UntrustedIssuer,
    BadSignature,
    NotBefore,
    Expired,
    Revoked(&'static str),
    NonceBadSignature,
    IssuerKeyMismatch,
}

impl TicketError {
    pub fn reason(&self) -> &'static str {
        match self {
            TicketError::Malformed(_) => MESH_TICKET_MALFORMED,
            TicketError::UntrustedIssuer => MESH_TICKET_UNTRUSTED_ISSUER,
            TicketError::BadSignature => MESH_TICKET_BAD_SIGNATURE,
            TicketError::NotBefore => MESH_TICKET_NOT_BEFORE,
            TicketError::Expired => MESH_TICKET_EXPIRED,
            TicketError::Revoked(_) => MESH_TICKET_REVOKED,
            TicketError::NonceBadSignature => MESH_NONCE_BAD_SIGNATURE,
            // This is a local signing error, not a peer close reason. It is
            // grouped with a bad issuer signature if it ever reaches a log.
            TicketError::IssuerKeyMismatch => MESH_TICKET_BAD_SIGNATURE,
        }
    }
}

impl fmt::Display for TicketError {
    fn fmt(&self, p_fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TicketError::Malformed(v_detail) => write!(p_fmt, "malformed unit ticket: {}", v_detail),
            TicketError::UntrustedIssuer => write!(p_fmt, "unit ticket issuer is not trusted"),
            TicketError::BadSignature => write!(p_fmt, "unit ticket signature is invalid"),
            TicketError::NotBefore => write!(p_fmt, "unit ticket is not valid yet"),
            TicketError::Expired => write!(p_fmt, "unit ticket is expired"),
            TicketError::Revoked(v_kind) => write!(p_fmt, "unit ticket is revoked by {}", v_kind),
            TicketError::NonceBadSignature => write!(p_fmt, "nonce signature does not match server_pub"),
            TicketError::IssuerKeyMismatch => write!(p_fmt, "signing key does not match the ticket issuer"),
        }
    }
}

impl std::error::Error for TicketError {}

pub type TicketResult<T> = Result<T, TicketError>;

fn malformed(p_detail: impl Into<String>) -> TicketError {
    TicketError::Malformed(p_detail.into())
}

/// The signed claims of one unit ticket. Public keys are the raw 32 bytes;
/// the JSON wire form carries them as standard base64 with padding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitTicketPayload {
    pub unit_id: String,
    pub server_pub: [u8; 32],
    pub aid: String,
    pub gid: String,
    pub prm: u32,
    pub level: u8,
    pub nbf: u64,
    pub exp: u64,
    pub issuer: [u8; 32],
}

impl UnitTicketPayload {
    /// Checks every field limit of the ticket specification.
    pub fn validate(&self) -> TicketResult<()> {
        validate_text("unit_id", &self.unit_id, 1, 255)?;
        validate_text("aid", &self.aid, 1, 64)?;
        validate_text("gid", &self.gid, 1, 200)?;
        if self.nbf > MESH_TICKET_MAX_JS_TIME {
            return Err(malformed("nbf is outside the JavaScript integer range"));
        }
        if self.exp > MESH_TICKET_MAX_JS_TIME {
            return Err(malformed("exp is outside the JavaScript integer range"));
        }
        if self.exp <= self.nbf {
            return Err(malformed("exp must be greater than nbf"));
        }
        Ok(())
    }

    /// The exact bytes covered by the Ed25519 ticket signature.
    pub fn signing_preimage(&self) -> TicketResult<Vec<u8>> {
        self.validate()?;
        let mut v_out = Vec::with_capacity(
            PREIMAGE_PREFIX.len()
                + 2
                + self.unit_id.len()
                + 32
                + 2
                + self.aid.len()
                + 2
                + self.gid.len()
                + 4
                + 1
                + 8
                + 8
                + 32,
        );
        v_out.extend_from_slice(PREIMAGE_PREFIX);
        push_text(&mut v_out, &self.unit_id);
        v_out.extend_from_slice(&self.server_pub);
        push_text(&mut v_out, &self.aid);
        push_text(&mut v_out, &self.gid);
        v_out.extend_from_slice(&self.prm.to_be_bytes());
        v_out.push(self.level);
        v_out.extend_from_slice(&self.nbf.to_be_bytes());
        v_out.extend_from_slice(&self.exp.to_be_bytes());
        v_out.extend_from_slice(&self.issuer);
        Ok(v_out)
    }

    /// Lowercase hexadecimal SHA-256 of the signing preimage. This is the
    /// ticket id used by the revocation list.
    pub fn ticket_hash(&self) -> TicketResult<String> {
        Ok(hex_lower(&Sha256::digest(&self.signing_preimage()?)))
    }
}

/// A complete unit ticket envelope: payload plus issuer signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitTicket {
    pub payload: UnitTicketPayload,
    pub signature: [u8; 64],
}

impl UnitTicket {
    /// Signs validated claims with the issuer key. The key must match
    /// `payload.issuer`; otherwise the ticket would be born invalid.
    pub fn sign(p_payload: UnitTicketPayload, p_issuer_key: &SigningKey) -> TicketResult<UnitTicket> {
        p_payload.validate()?;
        if p_issuer_key.verifying_key().to_bytes() != p_payload.issuer {
            return Err(TicketError::IssuerKeyMismatch);
        }
        let v_preimage = p_payload.signing_preimage()?;
        let v_signature = sign_bytes_with(p_issuer_key, &v_preimage);
        Ok(UnitTicket { payload: p_payload, signature: v_signature.to_bytes() })
    }

    /// The JSON envelope value. Payload keys are emitted in the documented
    /// order for readability; key order is not part of the signature.
    pub fn to_json_value(&self) -> Value {
        let mut v_payload = Map::new();
        v_payload.insert("unit_id".into(), Value::String(self.payload.unit_id.clone()));
        v_payload.insert("server_pub".into(), Value::String(STANDARD.encode(self.payload.server_pub)));
        v_payload.insert("aid".into(), Value::String(self.payload.aid.clone()));
        v_payload.insert("gid".into(), Value::String(self.payload.gid.clone()));
        v_payload.insert("prm".into(), Value::Number(self.payload.prm.into()));
        v_payload.insert("level".into(), Value::Number(self.payload.level.into()));
        v_payload.insert("nbf".into(), Value::Number(self.payload.nbf.into()));
        v_payload.insert("exp".into(), Value::Number(self.payload.exp.into()));
        v_payload.insert("issuer".into(), Value::String(STANDARD.encode(self.payload.issuer)));

        let mut v_out = Map::new();
        v_out.insert("v".into(), Value::Number(MESH_TICKET_VERSION.into()));
        v_out.insert("payload".into(), Value::Object(v_payload));
        v_out.insert("sig".into(), Value::String(STANDARD.encode(self.signature)));
        Value::Object(v_out)
    }

    pub fn to_json_string(&self) -> String {
        crate::util::js_stringify(&self.to_json_value())
    }

    /// Parses and validates a JSON envelope string. Unknown payload fields
    /// are rejected; unknown top-level fields are ignored as the spec allows.
    pub fn from_json_string(p_text: &str) -> TicketResult<UnitTicket> {
        let v_value: Value = serde_json::from_str(p_text).map_err(|e| malformed(format!("invalid JSON: {}", e)))?;
        Self::from_json_value(&v_value)
    }

    /// Validates a JSON envelope value. This checks the envelope shape and
    /// every field limit; it does not check issuer trust, the signature, or
    /// time validity. Use `verify_at` for those checks.
    pub fn from_json_value(p_value: &Value) -> TicketResult<UnitTicket> {
        let v_object = p_value.as_object().ok_or_else(|| malformed("top level is not an object"))?;
        if required_u64(v_object, "v")? != MESH_TICKET_VERSION {
            return Err(malformed("v must be 1"));
        }
        let v_payload_value = v_object.get("payload").ok_or_else(|| malformed("payload is missing"))?;
        let v_payload = v_payload_value.as_object().ok_or_else(|| malformed("payload is not an object"))?;
        for v_key in v_payload.keys() {
            if !matches!(
                v_key.as_str(),
                "unit_id" | "server_pub" | "aid" | "gid" | "prm" | "level" | "nbf" | "exp" | "issuer"
            ) {
                return Err(malformed(format!("unknown payload field {}", v_key)));
            }
        }

        let v_unit_id = required_string(v_payload, "unit_id")?;
        let v_server_pub = decode_fixed::<32>(&required_string(v_payload, "server_pub")?, "server_pub")?;
        let v_aid = required_string(v_payload, "aid")?;
        let v_gid = required_string(v_payload, "gid")?;
        let v_prm = required_u64(v_payload, "prm")?;
        if v_prm > u32::MAX as u64 {
            return Err(malformed("prm is outside the u32 range"));
        }
        let v_level = required_u64(v_payload, "level")?;
        if v_level > u8::MAX as u64 {
            return Err(malformed("level is outside the u8 range"));
        }
        let v_nbf = required_u64(v_payload, "nbf")?;
        let v_exp = required_u64(v_payload, "exp")?;
        let v_issuer = decode_fixed::<32>(&required_string(v_payload, "issuer")?, "issuer")?;
        let v_signature = decode_fixed::<64>(&required_string(v_object, "sig")?, "sig")?;

        let v_payload = UnitTicketPayload {
            unit_id: v_unit_id,
            server_pub: v_server_pub,
            aid: v_aid,
            gid: v_gid,
            prm: v_prm as u32,
            level: v_level as u8,
            nbf: v_nbf,
            exp: v_exp,
            issuer: v_issuer,
        };
        v_payload.validate()?;
        Ok(UnitTicket { payload: v_payload, signature: v_signature })
    }

    /// Verifies issuer trust, the issuer signature, validity time and the
    /// optional revocation list, in the order of the mesh specification.
    ///
    /// `p_now` is the validation time selected by the caller (fresh GPS time
    /// when available, otherwise system time).
    pub fn verify_at(
        &self,
        p_trusted_issuers: &[VerifyingKey],
        p_now: u64,
        p_revocations: Option<&TicketRevocations>,
    ) -> TicketResult<()> {
        self.payload.validate()?;
        let Some(v_issuer_key) = p_trusted_issuers.iter().find(|p_key| p_key.to_bytes() == self.payload.issuer) else {
            return Err(TicketError::UntrustedIssuer);
        };
        let v_preimage = self.payload.signing_preimage()?;
        let v_signature = Signature::from_bytes(&self.signature);
        if !verify_bytes_with(v_issuer_key, &v_preimage, &v_signature) {
            return Err(TicketError::BadSignature);
        }
        if p_now < self.payload.nbf {
            return Err(TicketError::NotBefore);
        }
        if p_now >= self.payload.exp {
            return Err(TicketError::Expired);
        }
        if let Some(v_revocations) = p_revocations {
            if let Some(v_kind) = v_revocations.revoked_kind(self)? {
                return Err(TicketError::Revoked(v_kind));
            }
        }
        Ok(())
    }

    /// Verifies the handshake nonce signature against the ticket's bound
    /// board public key (`server_pub`). The signed bytes are the ASCII nonce.
    pub fn verify_nonce_signature(&self, p_nonce: &str, p_signature_base64: &str) -> TicketResult<()> {
        let v_key = VerifyingKey::from_bytes(&self.payload.server_pub).map_err(|_| TicketError::NonceBadSignature)?;
        if verify_base64_bytes_with(&v_key, p_nonce.as_bytes(), p_signature_base64) {
            Ok(())
        } else {
            Err(TicketError::NonceBadSignature)
        }
    }
}

/// The authenticator-owned revocation list distributed with tickets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketRevocations {
    pub seq: u64,
    pub issued_at: u64,
    pub unit_ids: BTreeSet<String>,
    pub server_pubs: BTreeSet<[u8; 32]>,
    pub ticket_hashes: BTreeSet<String>,
}

impl TicketRevocations {
    pub fn empty() -> TicketRevocations {
        TicketRevocations {
            seq: 0,
            issued_at: 0,
            unit_ids: BTreeSet::new(),
            server_pubs: BTreeSet::new(),
            ticket_hashes: BTreeSet::new(),
        }
    }

    pub fn from_json_string(p_text: &str) -> TicketResult<TicketRevocations> {
        let v_value: Value =
            serde_json::from_str(p_text).map_err(|e| malformed(format!("invalid revocation JSON: {}", e)))?;
        Self::from_json_value(&v_value)
    }

    pub fn from_json_value(p_value: &Value) -> TicketResult<TicketRevocations> {
        let v_object = p_value.as_object().ok_or_else(|| malformed("revocation list top level is not an object"))?;
        for v_key in v_object.keys() {
            if !matches!(v_key.as_str(), "v" | "seq" | "issued_at" | "unit_ids" | "server_pubs" | "ticket_hashes") {
                return Err(malformed(format!("unknown revocation field {}", v_key)));
            }
        }
        if required_u64(v_object, "v")? != MESH_TICKET_REVOCATIONS_VERSION {
            return Err(malformed("revocation v must be 1"));
        }
        let v_seq = required_u64(v_object, "seq")?;
        let v_issued_at = required_u64(v_object, "issued_at")?;
        let v_unit_ids = string_set(v_object, "unit_ids")?;
        let mut v_server_pubs = BTreeSet::new();
        for v_value in required_array(v_object, "server_pubs")? {
            let v_text = v_value.as_str().ok_or_else(|| malformed("revocation server_pubs entries must be strings"))?;
            v_server_pubs.insert(decode_fixed::<32>(v_text, "revocation server_pub")?);
        }
        let mut v_ticket_hashes = BTreeSet::new();
        for v_value in required_array(v_object, "ticket_hashes")? {
            let v_text =
                v_value.as_str().ok_or_else(|| malformed("revocation ticket_hashes entries must be strings"))?;
            if v_text.len() != 64
                || !v_text.bytes().all(|p_byte| p_byte.is_ascii_digit() || (b'a'..=b'f').contains(&p_byte))
            {
                return Err(malformed("revocation ticket hash must be 64 lowercase hexadecimal characters"));
            }
            v_ticket_hashes.insert(v_text.to_string());
        }
        Ok(TicketRevocations {
            seq: v_seq,
            issued_at: v_issued_at,
            unit_ids: v_unit_ids,
            server_pubs: v_server_pubs,
            ticket_hashes: v_ticket_hashes,
        })
    }

    pub fn to_json_value(&self) -> Value {
        let mut v_out = Map::new();
        v_out.insert("v".into(), Value::Number(MESH_TICKET_REVOCATIONS_VERSION.into()));
        v_out.insert("seq".into(), Value::Number(self.seq.into()));
        v_out.insert("issued_at".into(), Value::Number(self.issued_at.into()));
        v_out.insert("unit_ids".into(), Value::Array(self.unit_ids.iter().cloned().map(Value::String).collect()));
        v_out.insert(
            "server_pubs".into(),
            Value::Array(self.server_pubs.iter().map(|p_key| Value::String(STANDARD.encode(p_key))).collect()),
        );
        v_out.insert(
            "ticket_hashes".into(),
            Value::Array(self.ticket_hashes.iter().cloned().map(Value::String).collect()),
        );
        Value::Object(v_out)
    }

    /// Returns which revocation entry matches the ticket, or None.
    pub fn revoked_kind(&self, p_ticket: &UnitTicket) -> TicketResult<Option<&'static str>> {
        if self.unit_ids.contains(&p_ticket.payload.unit_id) {
            return Ok(Some("unit_id"));
        }
        if self.server_pubs.contains(&p_ticket.payload.server_pub) {
            return Ok(Some("server_pub"));
        }
        if self.ticket_hashes.contains(&p_ticket.payload.ticket_hash()?) {
            return Ok(Some("ticket_hash"));
        }
        Ok(None)
    }
}

fn validate_text(p_name: &str, p_value: &str, p_min: usize, p_max: usize) -> TicketResult<()> {
    let v_len = p_value.len();
    if v_len < p_min || v_len > p_max {
        return Err(malformed(format!("{} must be {}..={} UTF-8 bytes, got {}", p_name, p_min, p_max, v_len)));
    }
    Ok(())
}

fn push_text(p_out: &mut Vec<u8>, p_text: &str) {
    let v_len = p_text.len() as u16;
    p_out.extend_from_slice(&v_len.to_be_bytes());
    p_out.extend_from_slice(p_text.as_bytes());
}

fn hex_lower(p_bytes: &[u8]) -> String {
    p_bytes.iter().map(|p_byte| format!("{:02x}", p_byte)).collect()
}

fn required_string(p_object: &Map<String, Value>, p_name: &str) -> TicketResult<String> {
    match p_object.get(p_name) {
        Some(Value::String(v_text)) => Ok(v_text.clone()),
        Some(_) => Err(malformed(format!("{} must be a string", p_name))),
        None => Err(malformed(format!("{} is missing", p_name))),
    }
}

fn required_u64(p_object: &Map<String, Value>, p_name: &str) -> TicketResult<u64> {
    match p_object.get(p_name) {
        Some(v_value) => v_value.as_u64().ok_or_else(|| malformed(format!("{} must be an unsigned integer", p_name))),
        None => Err(malformed(format!("{} is missing", p_name))),
    }
}

fn required_array<'a>(p_object: &'a Map<String, Value>, p_name: &str) -> TicketResult<&'a Vec<Value>> {
    match p_object.get(p_name) {
        Some(Value::Array(v_items)) => Ok(v_items),
        Some(_) => Err(malformed(format!("{} must be an array", p_name))),
        None => Err(malformed(format!("{} is missing", p_name))),
    }
}

fn string_set(p_object: &Map<String, Value>, p_name: &str) -> TicketResult<BTreeSet<String>> {
    let mut v_out = BTreeSet::new();
    for v_value in required_array(p_object, p_name)? {
        let Some(v_text) = v_value.as_str() else {
            return Err(malformed(format!("{} entries must be strings", p_name)));
        };
        v_out.insert(v_text.to_string());
    }
    Ok(v_out)
}

fn decode_fixed<const N: usize>(p_text: &str, p_name: &str) -> TicketResult<[u8; N]> {
    let v_bytes = STANDARD.decode(p_text).map_err(|_| malformed(format!("{} is not standard base64", p_name)))?;
    <[u8; N]>::try_from(v_bytes.as_slice()).map_err(|_| malformed(format!("{} must decode to {} bytes", p_name, N)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s2s_auth::sign_with;
    use serde_json::json;

    const SPEC_EXAMPLE: &str = r#"{
  "v": 1,
  "payload": {
    "unit_id": "rescueboat1",
    "server_pub": "ZI9MuDk0YVsSGCVKp3ZeYw8jgy8NvpU1wCODxPff6TY=",
    "aid": "1xx",
    "gid": "sar",
    "prm": 4294967295,
    "level": 10,
    "nbf": 1796860800,
    "exp": 1797465600,
    "issuer": "4LskMICHDkzbBXV7G5+ky0DycllH5XcvctFnLYCWiOc="
  },
  "sig": "Su6xDItnj8QkwiAIdwCTtG/vr12pgcdlQvZhuyy/AbO3sorUdw9Sbk91vkT1jqmHvaIp3MPI6fuo5cHinfikCg=="
}"#;

    fn generated_keys() -> (SigningKey, SigningKey) {
        (SigningKey::generate(&mut rand::rngs::OsRng), SigningKey::generate(&mut rand::rngs::OsRng))
    }

    fn test_payload(p_issuer: &SigningKey, p_board: &SigningKey, p_nbf: u64, p_exp: u64) -> UnitTicketPayload {
        UnitTicketPayload {
            unit_id: "rescueboat1".into(),
            server_pub: p_board.verifying_key().to_bytes(),
            aid: "1xx".into(),
            gid: "sar".into(),
            prm: 0xffff_ffff,
            level: 10,
            nbf: p_nbf,
            exp: p_exp,
            issuer: p_issuer.verifying_key().to_bytes(),
        }
    }

    fn signed_test_ticket() -> (SigningKey, SigningKey, UnitTicket) {
        let (v_issuer, v_board) = generated_keys();
        let v_payload = test_payload(&v_issuer, &v_board, 100, 200);
        let v_ticket = UnitTicket::sign(v_payload, &v_issuer).unwrap();
        (v_issuer, v_board, v_ticket)
    }

    #[test]
    fn spec_example_decodes_hashes_and_verifies() {
        let v_ticket = UnitTicket::from_json_string(SPEC_EXAMPLE).unwrap();
        assert_eq!(v_ticket.payload.unit_id, "rescueboat1");
        assert_eq!(v_ticket.payload.aid, "1xx");
        assert_eq!(v_ticket.payload.level, 10);
        assert_eq!(
            v_ticket.payload.ticket_hash().unwrap(),
            "60c1f1df22a2825575fbd8549ca9d64ef36ba03d3e3932ff8afe22de2e15168c"
        );
        let v_issuer = VerifyingKey::from_bytes(&v_ticket.payload.issuer).unwrap();
        v_ticket.verify_at(&[v_issuer], 1_797_000_000, None).unwrap();
    }

    #[test]
    fn sign_encode_decode_roundtrip_and_time_bounds_verify() {
        let (v_issuer, _v_board, v_ticket) = signed_test_ticket();
        let v_encoded = v_ticket.to_json_string();
        let v_decoded = UnitTicket::from_json_string(&v_encoded).unwrap();
        assert_eq!(v_decoded, v_ticket);
        v_decoded.verify_at(&[v_issuer.verifying_key()], 100, None).unwrap();
        v_decoded.verify_at(&[v_issuer.verifying_key()], 199, None).unwrap();

        let v_early = v_decoded.verify_at(&[v_issuer.verifying_key()], 99, None).unwrap_err();
        assert_eq!(v_early, TicketError::NotBefore);
        assert_eq!(v_early.reason(), MESH_TICKET_NOT_BEFORE);
        let v_late = v_decoded.verify_at(&[v_issuer.verifying_key()], 200, None).unwrap_err();
        assert_eq!(v_late, TicketError::Expired);
        assert_eq!(v_late.reason(), MESH_TICKET_EXPIRED);
    }

    #[test]
    fn untrusted_issuer_and_changed_field_have_distinct_reasons() {
        let (v_issuer, _v_board, v_ticket) = signed_test_ticket();
        let v_wrong_issuer = SigningKey::generate(&mut rand::rngs::OsRng);
        let v_wrong_payload = test_payload(&v_wrong_issuer, &_v_board, 100, 200);
        let v_wrong_ticket = UnitTicket::sign(v_wrong_payload, &v_wrong_issuer).unwrap();
        let v_untrusted = v_wrong_ticket.verify_at(&[v_issuer.verifying_key()], 150, None).unwrap_err();
        assert_eq!(v_untrusted, TicketError::UntrustedIssuer);
        assert_eq!(v_untrusted.reason(), MESH_TICKET_UNTRUSTED_ISSUER);

        let mut v_changed = v_ticket.clone();
        v_changed.payload.gid = "changed".into();
        let v_bad_signature = v_changed.verify_at(&[v_issuer.verifying_key()], 150, None).unwrap_err();
        assert_eq!(v_bad_signature, TicketError::BadSignature);
        assert_eq!(v_bad_signature.reason(), MESH_TICKET_BAD_SIGNATURE);
        assert_ne!(v_untrusted.reason(), v_bad_signature.reason());
    }

    #[test]
    fn signing_key_must_match_ticket_issuer() {
        let (v_issuer, v_board) = generated_keys();
        let v_wrong_issuer = SigningKey::generate(&mut rand::rngs::OsRng);
        let v_payload = test_payload(&v_issuer, &v_board, 100, 200);
        assert_eq!(UnitTicket::sign(v_payload, &v_wrong_issuer).unwrap_err(), TicketError::IssuerKeyMismatch);
    }

    #[test]
    fn nonce_signature_is_bound_to_server_pub() {
        let (v_issuer, v_board) = generated_keys();
        let v_other_board = SigningKey::generate(&mut rand::rngs::OsRng);
        let v_payload = test_payload(&v_issuer, &v_board, 100, 200);
        let v_ticket = UnitTicket::sign(v_payload, &v_issuer).unwrap();
        let v_nonce = "0123456789abcdef";

        let v_good = sign_with(&v_board, v_nonce);
        v_ticket.verify_nonce_signature(v_nonce, &v_good).unwrap();

        let v_wrong_key = sign_with(&v_other_board, v_nonce);
        let v_error = v_ticket.verify_nonce_signature(v_nonce, &v_wrong_key).unwrap_err();
        assert_eq!(v_error, TicketError::NonceBadSignature);
        assert_eq!(v_error.reason(), MESH_NONCE_BAD_SIGNATURE);
    }

    #[test]
    fn malformed_envelope_and_unknown_payload_field_are_refused() {
        assert!(matches!(UnitTicket::from_json_string("not json").unwrap_err(), TicketError::Malformed(_)));
        assert!(matches!(
            UnitTicket::from_json_string(r#"{"v":2,"payload":{},"sig":""}"#).unwrap_err(),
            TicketError::Malformed(_)
        ));

        let (_v_issuer, _v_board, v_ticket) = signed_test_ticket();
        let mut v_json = v_ticket.to_json_value();
        v_json["payload"]["future_field"] = json!(1);
        assert!(matches!(UnitTicket::from_json_value(&v_json).unwrap_err(), TicketError::Malformed(_)));

        let mut v_json = v_ticket.to_json_value();
        v_json["future_top_level"] = json!(true);
        assert!(UnitTicket::from_json_value(&v_json).is_ok());
    }

    #[test]
    fn revocation_list_refuses_unit_server_and_ticket_hash() {
        let (v_issuer, v_board, v_ticket) = signed_test_ticket();
        let v_trusted = [v_issuer.verifying_key()];

        let mut v_revocations = TicketRevocations::empty();
        v_revocations.unit_ids.insert("rescueboat1".into());
        let v_error = v_ticket.verify_at(&v_trusted, 150, Some(&v_revocations)).unwrap_err();
        assert_eq!(v_error, TicketError::Revoked("unit_id"));
        assert_eq!(v_error.reason(), MESH_TICKET_REVOKED);

        let mut v_revocations = TicketRevocations::empty();
        v_revocations.server_pubs.insert(v_board.verifying_key().to_bytes());
        assert_eq!(
            v_ticket.verify_at(&v_trusted, 150, Some(&v_revocations)).unwrap_err(),
            TicketError::Revoked("server_pub")
        );

        let mut v_revocations = TicketRevocations::empty();
        v_revocations.ticket_hashes.insert(v_ticket.payload.ticket_hash().unwrap());
        assert_eq!(
            v_ticket.verify_at(&v_trusted, 150, Some(&v_revocations)).unwrap_err(),
            TicketError::Revoked("ticket_hash")
        );

        let v_json = v_revocations.to_json_value();
        let v_decoded = TicketRevocations::from_json_value(&v_json).unwrap();
        assert_eq!(v_decoded, v_revocations);
    }
}
