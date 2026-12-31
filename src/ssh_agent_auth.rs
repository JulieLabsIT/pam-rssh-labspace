use log::*;
use ssh_agent::proto;
use ssh_agent::proto::public_key::PublicKey;
use ssh_agent::proto::signature;
use ssh_agent::proto::{to_bytes, Message};

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use super::error::RsshErr;
use super::wire;

type ErrType = Box<dyn std::error::Error>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const LIST_TIMEOUT: Duration = Duration::from_secs(5);
// Leave enough time for Windows Hello, PIN entry and touching the key.
const SIGN_TIMEOUT: Duration = Duration::from_secs(60);

enum AgentStream {
    Unix(UnixStream),
    Tcp(TcpStream),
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

impl AgentStream {
    fn connect(addr: &str, deadline: Instant) -> io::Result<Self> {
        let timeout = remaining(deadline)?.min(CONNECT_TIMEOUT);
        let connect_deadline = Instant::now() + timeout;
        if let Some(path) = addr.strip_prefix("unix:") {
            if !path.starts_with('/') {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "Unix socket path must be absolute"));
            }
            return Ok(Self::Unix(connect_unix(path, connect_deadline)?));
        }
        if addr.starts_with('/') {
            return Ok(Self::Unix(connect_unix(addr, connect_deadline)?));
        }
        // TCP is only allowed when an administrator explicitly configured
        // ssh_agent_addr. No DNS resolution is performed in the PAM process.
        let address: SocketAddr = addr.parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SSH agent address"))?;
        Ok(Self::Tcp(TcpStream::connect_timeout(&address, timeout)?))
    }

    fn read_exact_until(&mut self, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
        while !buf.is_empty() {
            let timeout = Some(remaining(deadline)?);
            let result = match self {
                Self::Unix(s) => { s.set_read_timeout(timeout)?; s.read(buf) }
                Self::Tcp(s) => { s.set_read_timeout(timeout)?; s.read(buf) }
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
                Self::Tcp(s) => { s.set_write_timeout(timeout)?; s.write(buf) }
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
}

impl<'a> AgentClient<'a> {
    pub fn new(addr: &str) -> AgentClient<'_> {
        AgentClient { addr, stream: None }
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
        let deadline = Instant::now() + timeout;
        if self.stream.is_none() {
            self.stream = Some(AgentStream::connect(self.addr, deadline)?);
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
                for item in keys {
                    // Ignore unsupported key types (including certificates),
                    // but do not log full key material or arbitrary comments.
                    if let Ok(pubkey) = wire::public_key(&item.pubkey_blob) {
                        result.push(pubkey);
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
}
