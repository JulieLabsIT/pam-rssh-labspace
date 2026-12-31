//! Strict decoder for the untrusted portion of the SSH agent protocol.
//! The pinned ssh-agent crate is used for message types and serialization only
//! on this path. Never pass bytes received from the agent to its generic decoder.
use std::io::{self, ErrorKind};
use ssh_agent::proto::{self, Message};
use ssh_agent::proto::message::Identity;
use ssh_agent::proto::public_key::*;

pub const MAX_FRAME: usize = 256 * 1024;
pub const MAX_KEY_BLOB: usize = 16 * 1024;
const MAX_SIGNATURE: usize = 16 * 1024;
const MAX_IDENTITIES: usize = 1024;
const MAX_COMMENT: usize = 4096;
const MAX_NAME: usize = 128;
const MAX_APPLICATION: usize = 1024;
const MAX_MPINT: usize = 2049;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, reason)
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8], max: usize) -> io::Result<Self> {
        if input.len() > max {
            return Err(invalid("SSH message exceeds size limit"));
        }
        Ok(Self { rest: input })
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if n > self.rest.len() {
            return Err(invalid("truncated SSH message"));
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> io::Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn string(&mut self, max: usize) -> io::Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(invalid("SSH field exceeds size limit"));
        }
        self.take(len)
    }

    fn text(&mut self, max: usize) -> io::Result<String> {
        String::from_utf8(self.string(max)?.to_vec())
            .map_err(|_| invalid("invalid UTF-8 in SSH field"))
    }

    fn exact(&mut self, len: usize) -> io::Result<Vec<u8>> {
        let value = self.string(len)?;
        if value.len() != len {
            return Err(invalid("incorrect SSH field size"));
        }
        Ok(value.to_vec())
    }

    fn mpint(&mut self, max: usize) -> io::Result<Vec<u8>> {
        let value = self.string(max)?;
        if value.is_empty() || value[0] & 0x80 != 0 || value.iter().all(|&b| b == 0) {
            return Err(invalid("invalid positive SSH mpint"));
        }
        Ok(value.to_vec())
    }

    fn finish(self) -> io::Result<()> {
        if !self.rest.is_empty() {
            return Err(invalid("trailing bytes in SSH message"));
        }
        Ok(())
    }
}

pub fn public_key(input: &[u8]) -> io::Result<PublicKey> {
    let mut r = Reader::new(input, MAX_KEY_BLOB)?;
    let algorithm = r.text(MAX_NAME)?;
    let key = match algorithm.as_str() {
        "ssh-ed25519" => PublicKey::Ed25519(Ed25519PublicKey {
            enc_a: r.exact(32)?,
        }),
        "sk-ssh-ed25519@openssh.com" => PublicKey::SkEd25519(SkEd25519PublicKey {
            enc_a: r.exact(32)?,
            application: r.text(MAX_APPLICATION)?,
        }),
        "ssh-rsa" => PublicKey::Rsa(RsaPublicKey {
            e: r.mpint(MAX_MPINT)?,
            n: r.mpint(MAX_MPINT)?,
        }),
        "ssh-dss" => PublicKey::Dss(DssPublicKey {
            p: r.mpint(MAX_MPINT)?,
            q: r.mpint(MAX_MPINT)?,
            g: r.mpint(MAX_MPINT)?,
            y: r.mpint(MAX_MPINT)?,
        }),
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            let identifier = r.text(MAX_NAME)?;
            if algorithm != format!("ecdsa-sha2-{}", identifier) {
                return Err(invalid("ECDSA curve does not match key type"));
            }
            PublicKey::EcDsa(EcDsaPublicKey { identifier, q: r.string(133)?.to_vec() })
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            let identifier = r.text(MAX_NAME)?;
            if identifier != "nistp256" {
                return Err(invalid("unsupported security-key curve"));
            }
            PublicKey::SkEcDsa(SkEcDsaPublicKey {
                identifier,
                q: r.string(65)?.to_vec(),
                application: r.text(MAX_APPLICATION)?,
            })
        }
        "ssh-mldsa44-ed25519" => PublicKey::MlDsa44Ed25519(MlDsa44Ed25519PublicKey {
            pk: r.exact(1344)?,
        }),
        _ => return Err(invalid("unsupported SSH public-key algorithm")),
    };
    r.finish()?;
    Ok(key)
}

pub fn signature(input: &[u8]) -> io::Result<proto::Signature> {
    let mut r = Reader::new(input, MAX_SIGNATURE)?;
    let algorithm = r.text(MAX_NAME)?;
    let blob = r.string(MAX_SIGNATURE)?.to_vec();
    r.finish()?;
    Ok(proto::Signature { algorithm, blob })
}

pub fn sk_signature(input: &[u8]) -> io::Result<proto::SkSignature> {
    let mut r = Reader::new(input, MAX_SIGNATURE)?;
    let algorithm = r.text(MAX_NAME)?;
    let blob = r.string(MAX_SIGNATURE)?.to_vec();
    let flags = r.u8()?;
    let counter = r.u32()?;
    r.finish()?;
    Ok(proto::SkSignature { algorithm, blob, flags, counter })
}

pub fn ecdsa_signature(input: &[u8]) -> io::Result<proto::EcDsaSignatureData> {
    let mut r = Reader::new(input, MAX_SIGNATURE)?;
    // P-521 is the largest supported curve (66 bytes, plus mpint sign padding).
    let a = r.mpint(67)?;
    let b = r.mpint(67)?;
    r.finish()?;
    Ok(proto::EcDsaSignatureData { r: a, s: b })
}

pub fn agent_response(input: &[u8]) -> io::Result<Message> {
    let mut r = Reader::new(input, MAX_FRAME)?;
    let result = match r.u8()? {
        5 => Message::Failure,
        12 => {
            let count = r.u32()? as usize;
            // Each identity contains at least two length fields; reject before allocation.
            if count > MAX_IDENTITIES || count > r.rest.len() / 8 {
                return Err(invalid("invalid SSH agent identity count"));
            }
            let mut keys = Vec::with_capacity(count);
            for _ in 0..count {
                let pubkey_blob = r.string(MAX_KEY_BLOB)?.to_vec();
                // Comments are not authentication data, but bound their size too.
                let comment = r.text(MAX_COMMENT)?;
                keys.push(Identity { pubkey_blob, comment });
            }
            Message::IdentitiesAnswer(keys)
        }
        14 => Message::SignResponse(r.string(MAX_SIGNATURE)?.to_vec()),
        _ => return Err(invalid("unexpected SSH agent response type")),
    };
    r.finish()?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_agent::proto::to_bytes;

    #[test]
    fn rejects_bad_lengths_and_trailing_bytes() {
        assert!(agent_response(&[12, 255, 255, 255, 255]).is_err());
        assert!(agent_response(&[12, 0, 0, 0, 1, 255, 255, 255, 255, 0, 0, 0, 0]).is_err());
        assert!(agent_response(&[14, 255, 255, 255, 255]).is_err());
        assert!(agent_response(&[5, 0]).is_err());
        assert!(agent_response(&[17]).is_err());
        assert!(public_key(&[255, 255, 255, 255]).is_err());
        assert!(sk_signature(&[255, 255, 255, 255]).is_err());
        assert!(signature(&[255, 255, 255, 255]).is_err());
        assert!(ecdsa_signature(&[255, 255, 255, 255]).is_err());
        assert!(agent_response(&vec![0; MAX_FRAME + 1]).is_err());
    }

    #[test]
    fn compatible_with_agent_encoder() {
        let key = PublicKey::SkEd25519(SkEd25519PublicKey {
            enc_a: vec![7; 32],
            application: "ssh:labspace".into(),
        });
        let blob = to_bytes(&key).unwrap();
        assert_eq!(public_key(&blob).unwrap(), key);
        let response = Message::IdentitiesAnswer(vec![Identity {
            pubkey_blob: blob,
            comment: "test".into(),
        }]);
        let encoded = to_bytes(&response).unwrap();
        assert_eq!(agent_response(&encoded).unwrap(), response);
        for len in 0..encoded.len() {
            assert!(agent_response(&encoded[..len]).is_err());
        }
    }

    #[test]
    fn mutated_valid_messages_do_not_panic() {
        let key = PublicKey::SkEd25519(SkEd25519PublicKey {
            enc_a: vec![7; 32], application: "ssh:labspace".into(),
        });
        let key_blob = to_bytes(&key).unwrap();
        let sig_blob = to_bytes(&proto::SkSignature {
            algorithm: "sk-ssh-ed25519@openssh.com".into(), blob: vec![3; 64], flags: 5, counter: 1,
        }).unwrap();
        let reply = to_bytes(&Message::IdentitiesAnswer(vec![Identity {
            pubkey_blob: key_blob.clone(), comment: "example".into(),
        }])).unwrap();
        for original in [&key_blob, &sig_blob, &reply] {
            for i in 0..original.len() {
                for mask in [1u8, 0x80, 0xff] {
                    let mut data = original.to_vec();
                    data[i] ^= mask;
                    let _ = agent_response(&data);
                    let _ = public_key(&data);
                    let _ = signature(&data);
                    let _ = sk_signature(&data);
                    let _ = ecdsa_signature(&data);
                }
            }
        }
    }

    #[test]
    fn malformed_corpus_does_not_panic() {
        // Deterministic pseudo-random corpus, not a coverage-guided fuzzer.
        let mut state = 0x1234_5678u32;
        for len in 0..256 {
            let data: Vec<u8> = (0..len).map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            }).collect();
            let _ = agent_response(&data);
            let _ = public_key(&data);
            let _ = signature(&data);
            let _ = sk_signature(&data);
            let _ = ecdsa_signature(&data);
        }
    }
}
