use log::*;
use ssh_agent::proto;
use ssh_agent::proto::public_key::PublicKey;
use ssh_agent::proto::signature;
use ssh_agent::proto::{to_bytes, Message};

use std::io::{self, Read, Write};
use std::collections::HashSet;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use super::error::RsshErr;
use super::wire;

type ErrType = Box<dyn std::error::Error>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const LIST_TIMEOUT: Duration = Duration::from_secs(5);
// Leave enough time for Windows Hello, PIN entry and touching the key.
const SIGN_TIMEOUT: Duration = Duration::from_secs(60);
const AUTH_TIMEOUT: Duration = Duration::from_secs(65);

enum AgentStream {
    Unix(UnixStream),
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "SSH agent deadline exceeded")
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        Err(timed_out())
    } else {
        Ok(duration)
    }
}

// On Linux a blocking Unix socket connection can hang if the listener's
// backlog is full. Open it nonblocking and fail or wait only until the deadline.
#[cfg(target_os = "linux")]
fn connect_unix(path: &str, deadline: Instant) -> io::Result<UnixStream> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid Unix socket path"));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in address.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    // SAFETY: socket returns a new descriptor, transferred to UnixStream
    // immediately, which closes it on every exit path.
    let fd = unsafe {
        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0)
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: address is initialized and valid for the supplied length.
    let result = unsafe {
        libc::connect(
            stream.as_raw_fd(),
            &address as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if result != 0 {
        let err = io::Error::last_os_error();
        // EAGAIN for a full Unix listening queue fails immediately.
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(err);
        }
        let mut pfd = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
        loop {
            let duration = remaining(deadline)?;
            let timeout = duration.as_millis().max(1).min(i32::MAX as u128) as i32;
            // SAFETY: a single valid pollfd lives for the duration of poll.
            let n = unsafe { libc::poll(&mut pfd, 1, timeout) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(timed_out());
            }
            if let Some(err) = stream.take_error()? {
                return Err(err);
            }
            if pfd.revents & libc::POLLOUT == 0 {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "SSH agent connect failed"));
            }
            break;
        }
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

// Keep portability for existing non-Linux targets. Subsequent reads and writes
// have deadlines on all supported Unix targets; connect is bounded on Linux.
#[cfg(not(target_os = "linux"))]
fn connect_unix(path: &str, _deadline: Instant) -> io::Result<UnixStream> {
    UnixStream::connect(path)
}

/// On Linux obtain credentials from the connected socket, not from a path
/// supplied by the caller. This is checked before any SSH agent message is sent.
#[cfg(target_os = "linux")]
fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the live fd and the writable buffer/length remain valid for getsockopt.
    let result = unsafe {
        libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void, &mut len)
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() || credentials.uid != expected_uid {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SSH agent peer UID does not match PAM_USER"));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn verify_peer_uid(_stream: &UnixStream, _expected_uid: u32) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "SSH agent peer verification requires Linux"))
}

fn socket_path(addr: &str) -> io::Result<&str> {
    let path = addr.strip_prefix("unix:").unwrap_or(addr);
    if !path.starts_with('/') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "SSH agent must be an absolute Unix socket"));
    }
    Ok(path)
}

impl AgentStream {
    fn connect(addr: &str, deadline: Instant, expected_uid: u32) -> io::Result<Self> {
        let path = socket_path(addr)?;
        // Reject non-sockets, final symlinks and foreign-owned socket files
        // before connect. This is a preliminary check, not a race-free binding.
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() || meta.uid() != expected_uid {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SSH agent socket is not owned by PAM_USER"));
        }
        let timeout = remaining(deadline)?.min(CONNECT_TIMEOUT);
        let stream = connect_unix(path, Instant::now() + timeout)?;
        verify_peer_uid(&stream, expected_uid)?;
        Ok(Self::Unix(stream))
    }

    fn read_exact_until(&mut self, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
        while !buf.is_empty() {
            let timeout = Some(remaining(deadline)?);
            let result = match self {
                Self::Unix(s) => { s.set_read_timeout(timeout)?; s.read(buf) }
            };
            match result {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "SSH agent closed connection")),
                Ok(n) => buf = &mut buf[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn write_all_until(&mut self, mut buf: &[u8], deadline: Instant) -> io::Result<()> {
        while !buf.is_empty() {
            let timeout = Some(remaining(deadline)?);
            let result = match self {
                Self::Unix(s) => { s.set_write_timeout(timeout)?; s.write(buf) }
            };
            match result {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "SSH agent write failed")),
                Ok(n) => buf = &buf[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn frame_length(header: [u8; 4]) -> io::Result<usize> {
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > wire::MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SSH agent frame length"));
    }
    Ok(length)
}

pub struct AgentClient<'a> {
    addr: &'a str,
    stream: Option<AgentStream>,
    expected_uid: u32,
    deadline: Instant,
}

impl<'a> AgentClient<'a> {
    #[cfg(test)]
    pub fn new(addr: &str) -> AgentClient<'_> {
        AgentClient::for_user(addr, unsafe { libc::getuid() })
    }

    pub fn for_user(addr: &str, expected_uid: u32) -> AgentClient<'_> {
        AgentClient { addr, stream: None, expected_uid, deadline: Instant::now() + AUTH_TIMEOUT }
    }

    fn read_message(stream: &mut AgentStream, deadline: Instant) -> Result<Message, ErrType> {
        let mut header = [0; 4];
        stream.read_exact_until(&mut header, deadline)?;
        let length = frame_length(header)?;
        let mut buffer = vec![0; length];
        stream.read_exact_until(&mut buffer, deadline)?;
        debug!("SSH agent response length={}", length);
        Ok(wire::agent_response(&buffer)?)
    }

    fn write_message(stream: &mut AgentStream, msg: &Message, deadline: Instant) -> Result<(), ErrType> {
        let bytes = to_bytes(msg)?;
        if bytes.is_empty() || bytes.len() > wire::MAX_FRAME {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "SSH agent request exceeds frame limit").into());
        }
        stream.write_all_until(&(bytes.len() as u32).to_be_bytes(), deadline)?;
        stream.write_all_until(&bytes, deadline)?;
        debug!("SSH agent request length={}", bytes.len());
        Ok(())
    }

    fn call_agent(&mut self, cmd: &Message, timeout: Duration) -> Result<Message, ErrType> {
        let deadline = (Instant::now() + timeout).min(self.deadline);
        if let Err(e) = remaining(deadline) {
            self.stream = None;
            return Err(e.into());
        }
        if self.stream.is_none() {
            self.stream = Some(AgentStream::connect(self.addr, deadline, self.expected_uid)?);
        }
        let result: Result<Message, ErrType> = if let Some(stream) = self.stream.as_mut() {
            Self::write_message(stream, cmd, deadline)
                .and_then(|_| Self::read_message(stream, deadline))
        } else {
            Err(RsshErr::InvalidRspErr.into_ptr() as ErrType)
        };
        // Never retry on a potentially desynchronized stream or replay a
        // signature request after timeout. A later request gets a new connection.
        if result.is_err() {
            self.stream = None;
        }
        result
    }

    pub fn list_identities(&mut self) -> Result<Vec<PublicKey>, ErrType> {
        match self.call_agent(&Message::RequestIdentities, LIST_TIMEOUT)? {
            Message::IdentitiesAnswer(keys) => {
                let mut result = Vec::new();
                let mut seen = HashSet::new();
                for item in keys {
                    // Ignore unsupported key types (including certificates),
                    // but do not log full key material or arbitrary comments.
                    if let Ok(pubkey) = wire::public_key(&item.pubkey_blob) {
                        if seen.insert(pubkey.clone()) {
                            result.push(pubkey);
                        }
                    }
                }
                Ok(result)
            }
            Message::Failure => Err(RsshErr::AgentFailureErr.into_ptr()),
            _ => {
                self.stream = None;
                Err(RsshErr::InvalidRspErr.into_ptr())
            }
        }
    }

    pub fn sign_data(&mut self, data: &[u8], pubkey: &PublicKey) -> Result<Vec<u8>, ErrType> {
        let flags = if matches!(pubkey, PublicKey::Rsa(_)) {
            signature::RSA_SHA2_256
        } else {
            0
        };
        let request = proto::SignRequest {
            pubkey_blob: to_bytes(pubkey)?,
            data: data.to_vec(),
            flags,
        };
        match self.call_agent(&Message::SignRequest(request), SIGN_TIMEOUT)? {
            Message::SignResponse(val) => Ok(val),
            Message::Failure => Err(RsshErr::AgentFailureErr.into_ptr()),
            _ => {
                self.stream = None;
                Err(RsshErr::InvalidRspErr.into_ptr())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_frame_lengths() {
        assert!(frame_length(0u32.to_be_bytes()).is_err());
        assert!(frame_length(u32::MAX.to_be_bytes()).is_err());
        assert!(frame_length((wire::MAX_FRAME as u32 + 1).to_be_bytes()).is_err());
        assert_eq!(frame_length((wire::MAX_FRAME as u32).to_be_bytes()).unwrap(), wire::MAX_FRAME);
    }

    #[test]
    fn rejects_bad_frame_from_peer_without_body() {
        let (client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(&u32::MAX.to_be_bytes()).unwrap();
        let err = AgentClient::read_message(&mut AgentStream::Unix(client), Instant::now() + Duration::from_secs(1));
        assert!(err.is_err());
    }

    #[test]
    fn stalled_peer_times_out() {
        let (client, _peer) = UnixStream::pair().unwrap();
        let start = Instant::now();
        let result = AgentClient::read_message(&mut AgentStream::Unix(client), start + Duration::from_millis(100));
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn partial_frame_times_out() {
        let (client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(&[0, 0, 0, 5, 14]).unwrap();
        let start = Instant::now();
        let result = AgentClient::read_message(&mut AgentStream::Unix(client), start + Duration::from_millis(100));
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_secs(3));
    }
    #[test]
    fn refuses_non_unix_agent_addresses() {
        for address in ["127.0.0.1:1234", "[::1]:1234", "relative.sock", "unix:relative.sock"] {
            assert!(socket_path(address).is_err());
        }
        assert_eq!(socket_path("unix:/tmp/agent.sock").unwrap(), "/tmp/agent.sock");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn validates_connected_peer_uid() {
        let (client, _peer) = UnixStream::pair().unwrap();
        let uid = unsafe { libc::geteuid() };
        assert!(verify_peer_uid(&client, uid).is_ok());
        assert_eq!(verify_peer_uid(&client, uid.wrapping_add(1)).unwrap_err().kind(),
                   io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn expired_authentication_budget_does_not_connect() {
        let mut agent = AgentClient::new("/unavailable");
        agent.deadline = Instant::now();
        let err = agent.list_identities().unwrap_err();
        assert_eq!(err.downcast_ref::<io::Error>().unwrap().kind(), io::ErrorKind::TimedOut);
        assert!(agent.stream.is_none());
    }

}
