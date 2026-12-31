use log::*;
use std::collections::HashSet;
use base64::{Engine as _, engine::general_purpose};
use ssh_agent::proto::KeyTypeEnum;
use super::{trusted_keys, wire};
use ssh_agent::proto::public_key::PublicKey;

use super::error::RsshErr;

type ErrType = Box<dyn std::error::Error>;

/// One entry of an `authorized_keys` file: the public key together with the
/// options that precede it on the same line.
#[derive(Debug, Clone)]
pub struct AuthorizedKey {
    pub pubkey: PublicKey,
    /// The entry carries the OpenSSH `no-touch-required` option, meaning a
    /// security-key (FIDO2/U2F) signature may be accepted even when its
    /// user-presence bit is clear, i.e. the key was created with
    /// `ssh-keygen -O no-touch-required` and signed without a touch.
    pub no_touch_required: bool,
    /// Require the signed FIDO user-verification flag (e.g. PIN or biometrics).
    pub verify_required: bool,
}

impl AuthorizedKey {
    /// Whether the signature of this key must carry the FIDO user-presence
    /// bit. This mirrors sshd, which requires it unless the matching
    /// `authorized_keys` entry says `no-touch-required`.
    pub fn requires_user_presence(&self) -> bool {
        !self.no_touch_required
    }

    pub fn requires_user_verification(&self) -> bool {
        self.verify_required
    }
}

fn parse_pubkey_fields(line: &str) -> Result<PublicKey, ErrType> {
    let mut fields = line.split_ascii_whitespace();
    if let Some(algo) = fields.next() {
        if let Some(b64key) = fields.next() {
            let b64trimmed = b64key.trim_end();
            if b64trimmed.len() > ((wire::MAX_KEY_BLOB + 2) / 3) * 4 {
                return Err(RsshErr::ParsePubkeyErr.into_ptr());
            }
            let key = general_purpose::STANDARD.decode(b64trimmed)
                .map_err(|_| RsshErr::ParsePubkeyErr)
                .and_then(|blob| wire::public_key(&blob).map_err(|_| RsshErr::ParsePubkeyErr))?;
            if key.key_type() != algo {
                return Err(RsshErr::ParsePubkeyErr.into_ptr());
            }
            debug!("Parsed authorized key type: {}", algo);
            return Ok(key);
        }
    }
    debug!("At least two fields are required for an authorized key");
    return Err(RsshErr::ParsePubkeyErr.into_ptr());
}

pub fn is_fido_key(key: &PublicKey) -> bool {
    matches!(key, PublicKey::SkEd25519(_) | PublicKey::SkEcDsa(_))
}

/// This is a dedicated PAM policy, not the sshd authorized_keys language.
/// Only the two exact, implemented flags are accepted. Unknown options,
/// duplicate flags and ambiguous syntax invalidate the complete policy file.
fn parse_line(line: &str) -> Result<AuthorizedKey, ErrType> {
    if let Ok(pubkey) = parse_pubkey_fields(line) {
        return Ok(AuthorizedKey { pubkey, no_touch_required: false, verify_required: false });
    }
    let mut fields = line.splitn(2, |c: char| c == ' ' || c == '\t');
    let options = fields.next().ok_or(RsshErr::ParsePubkeyErr)?;
    let rest = fields.next().ok_or(RsshErr::ParsePubkeyErr)?;
    let pubkey = parse_pubkey_fields(rest)?;
    if !is_fido_key(&pubkey) {
        return Err(RsshErr::ParsePubkeyErr.into_ptr());
    }
    let mut no_touch_required = false;
    let mut verify_required = false;
    for option in options.split(',') {
        match option {
            "no-touch-required" if !no_touch_required => no_touch_required = true,
            "verify-required" if !verify_required => verify_required = true,
            _ => return Err(RsshErr::ParsePubkeyErr.into_ptr()),
        }
    }
    Ok(AuthorizedKey { pubkey, no_touch_required, verify_required })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FidoPolicy {
    PerKey,
    Touch,
    Verify,
}

/// Enforce the administrator's global FIDO policy on every entry, rather than
/// falling back to a weaker key or silently changing a no-touch policy.
pub fn enforce_fido_policy(entries: &mut [AuthorizedKey], policy: FidoPolicy) -> Result<(), ErrType> {
    if policy == FidoPolicy::PerKey {
        return Ok(());
    }
    for entry in entries.iter_mut() {
        if !is_fido_key(&entry.pubkey) || entry.no_touch_required {
            return Err(RsshErr::ParsePubkeyErr.into_ptr());
        }
        if policy == FidoPolicy::Verify {
            entry.verify_required = true;
        }
    }
    Ok(())
}

pub fn parse_content_of_authorized_keys(content: &str) -> Result<Vec<AuthorizedKey>, ErrType> {
    if content.len() > trusted_keys::MAX_FILE_BYTES || content.contains('\0') {
        return Err(RsshErr::ParsePubkeyErr.into_ptr());
    }
    let mut res: Vec<AuthorizedKey> = vec![];
    let mut seen = HashSet::new();
    for (index, line) in content.lines().enumerate() {
        if line.len() > trusted_keys::MAX_LINE_BYTES {
            return Err(RsshErr::ParsePubkeyErr.into_ptr());
        }
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with("#") {
            continue;
        }
        let entry = parse_line(trimmed).map_err(|e| {
            error!("Invalid or unsupported authorization policy at line {}", index + 1);
            e
        })?;
        if res.len() >= trusted_keys::MAX_ENTRIES || !seen.insert(entry.pubkey.clone()) {
            error!("Duplicate key or too many keys in authorization policy at line {}", index + 1);
            return Err(RsshErr::ParsePubkeyErr.into_ptr());
        }
        res.push(entry);
    }
    if res.is_empty() {
        return Err(RsshErr::ParsePubkeyErr.into_ptr());
    }
    Ok(res)
}

pub fn parse_authorized_keys(filename: &str) -> Result<Vec<AuthorizedKey>, ErrType> {
    let content = trusted_keys::read(filename)?;
    parse_content_of_authorized_keys(&content)
}

#[cfg(test)]
const SK: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBRogHNAvK4P9f8EKulnxrF8SfKIdqNrIleHdj0wvAU5AAAADXNzaDpUb3VjaE9ubHk=";
#[cfg(test)]
const PLAIN: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV";

#[test]
fn test_authorized_fido_flags() {
    let parse = |options: &str| parse_content_of_authorized_keys(&format!("{} {}", options, SK)).unwrap();
    let default = parse_content_of_authorized_keys(SK).unwrap();
    assert!(default[0].requires_user_presence());
    assert!(!default[0].requires_user_verification());
    let touchless = parse("no-touch-required");
    assert!(!touchless[0].requires_user_presence());
    let uv = parse("verify-required");
    assert!(uv[0].requires_user_presence());
    assert!(uv[0].requires_user_verification());
    let both = parse("no-touch-required,verify-required");
    assert!(!both[0].requires_user_presence());
    assert!(both[0].requires_user_verification());
}

#[test]
fn rejects_unsupported_options_and_malformed_policy() {
    for option in ["verify-requred", "from=\"192.0.2.1\"", "expiry-time=\"20000101\"",
                   "cert-authority", "restrict", "command=\"verify-required\"",
                   "verify-required,verify-required", ",no-touch-required", "no-touch-required,",
                   "\"verify-required\"", "verify\\-required"] {
        assert!(parse_content_of_authorized_keys(&format!("{} {}", option, SK)).is_err(), "{}", option);
    }
    for option in ["verify-required", "no-touch-required"] {
        assert!(parse_content_of_authorized_keys(&format!("{} {}", option, PLAIN)).is_err());
    }
    // A bad line must not silently disappear and leave a permissive entry.
    assert!(parse_content_of_authorized_keys(&format!("{}\nssh-ed25519 invalid", SK)).is_err());
    assert!(parse_content_of_authorized_keys("# no keys\n").is_err());
    assert!(parse_content_of_authorized_keys(&format!("{}\0", SK)).is_err());
}

#[test]
fn rejects_duplicate_keys_even_with_different_policy() {
    for content in [format!("{}\n{}", SK, SK),
                    format!("{}\nverify-required {}", SK, SK),
                    format!("verify-required {}\nno-touch-required {}", SK, SK)] {
        assert!(parse_content_of_authorized_keys(&content).is_err());
    }
}

#[test]
fn global_fido_policy_never_downgrades() {
    let mut keys = parse_content_of_authorized_keys(SK).unwrap();
    enforce_fido_policy(&mut keys, FidoPolicy::Touch).unwrap();
    assert!(keys[0].requires_user_presence());
    assert!(!keys[0].requires_user_verification());
    enforce_fido_policy(&mut keys, FidoPolicy::Verify).unwrap();
    assert!(keys[0].requires_user_verification());
    enforce_fido_policy(&mut keys, FidoPolicy::Touch).unwrap();
    assert!(keys[0].requires_user_verification());
    let mut plain = parse_content_of_authorized_keys(PLAIN).unwrap();
    assert!(enforce_fido_policy(&mut plain, FidoPolicy::Touch).is_err());
    assert!(enforce_fido_policy(&mut plain, FidoPolicy::Verify).is_err());
    let mut weaker = parse_content_of_authorized_keys(&format!("no-touch-required {}", SK)).unwrap();
    assert!(enforce_fido_policy(&mut weaker, FidoPolicy::Touch).is_err());
    assert!(enforce_fido_policy(&mut weaker, FidoPolicy::Verify).is_err());
}

#[test]
fn test_parse_authorized_keys() {
    let one = format!("# comment\n  {}\tmy key\n", PLAIN);
    assert_eq!(parse_content_of_authorized_keys(&one).unwrap().len(), 1);
    let content = concat!(
        "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBOs1kRdss9EmY9MPMA/e5HC10mtxnkXbU6wSdlIMugAweQc7ckFPvY+y1F86Z2eR4X42Qo/85bMDjlM/2BAJqbYAAAAEc3NoOg== test@n\n",
        "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBRogHNAvK4P9f8EKulnxrF8SfKIdqNrIleHdj0wvAU5AAAADXNzaDpUb3VjaE9ubHk=    \n",
        "ssh-rsa              AAAAB3NzaC1yc2EAAAADAQABAAABgQCx3nZIDXpjn68tl0McPq8WCoTio1iVaAlAE7NnQRn9js8+T/dhiE1s4T7qMqf3iSNDzfq/qY8paAWips5z8t/Soy2x5xTcSWBX2zoCcM1H4R/jYcnfUTvfsTfjCVkUiQxX3wkyThe5biU/NjrB92NbQH6ZFf53SjXL6ax/9Q1e5938uKQnE+bBBHDBPBixRQzGT6NbTiegjDf6tyQaKNzPhATTlAqDaQzUIVHvoVPuJ2hT7OiDr72wwdrnIkobKtykbrGITobd4XujhIMje024gqlTucWUzA91m2LgBx4pfOzYlVUZcXorVAL0wpTPN4ursiEEtU/kYZN5xUDX1anp0GeNK74SBvUfq8mm9nx7evPMEH9Cdl3SFa9oQsqOSOHJNICW6svfaDweGTsI51KJptSuF1jq/V9VlLZmIOFezPEXiM13Q6ZqAigzPBggzNI4KgtSzztFnEKwvV1RO/GfaMn5xp2Cdovpfb0FhIsZ7i6wTXCk4ZqfvUDuKRoDE+k=\n",
        "ecdsa-sha2-nistp256  AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBF279yp1qnjADnYs+muktz26HuNwznkDf6vQT6WKJ42GwD4GHhFLCj2CIL26qkroEynLAqt19XUMBnb/JGPCThw=    test\n",
        "ssh-dss AAAAB3NzaC1kc3MAAACBAOPA1udikQuPhCemarDkDj5ZIinN3quZty5Y0/APTdhOVQ8Ad5aJ7Bz0cCNzjeaTYrZh92nT8PJzIFnn/bT0sPcao8ApLu3OgeYdXx9tofw53o5bcUEkcVaKiSgVTYXIYTJmDFTTgTaQWNAjag+zcfZGRXVyuHfhOLYzIUuJEZmjAAAAFQDq6w2ThuInZSY3FEAynryDfNjAuwAAAIALvNCORC5qigYfNpqJ68P21GDQ3II9FeOa3zo4vV2h0htJb9OY8MpUEAMFyOuhtJ97OvbjjTBQY6WLycOwoJnsf8wZcVJFR5/R0DrVzil9sPLduAVkzrHGbH0ESAxWsymlLDWYywycCtCEFEGouyBNgsgzMgRycDPH2akQeX+vGAAAAIEAurSBK5tyWFvdGQUlhPQwmGnT4iGaYsElDLjRSFe4qNFJ1vJ+m8FEaoNudR0JLx/AtlyP2GNdDddnsxNvusr2x+uXzyc5PRKhZ82xSlGDSkrPPxDl4s24KE3c6jY8Lu5JZ/dEjjW2SsydY3nrlY12toLCtFAMMojcf0pNQMqnh6s= \n",
    );
    assert_eq!(parse_content_of_authorized_keys(content).unwrap().len(), 5);
}

#[test]
fn rejects_oversized_key_content() {
    assert!(parse_content_of_authorized_keys(&" ".repeat(trusted_keys::MAX_LINE_BYTES + 1)).is_err());
    assert!(parse_content_of_authorized_keys(&"# comment\n".repeat(trusted_keys::MAX_FILE_BYTES)).is_err());
}

#[test]
fn rejects_excessive_unique_key_entries() {
    use ssh_agent::proto::{to_bytes, public_key::Ed25519PublicKey};
    let mut content = String::new();
    for i in 0..=trusted_keys::MAX_ENTRIES {
        let mut bytes = vec![0u8; 32];
        bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let key = PublicKey::Ed25519(Ed25519PublicKey { enc_a: bytes });
        let blob = general_purpose::STANDARD.encode(to_bytes(&key).unwrap());
        content.push_str(&format!("ssh-ed25519 {}\n", blob));
        if i + 1 == trusted_keys::MAX_ENTRIES {
            assert_eq!(parse_content_of_authorized_keys(&content).unwrap().len(), trusted_keys::MAX_ENTRIES);
        }
    }
    assert!(parse_content_of_authorized_keys(&content).is_err());
}
