//! Root-controlled authorization file loading for privileged PAM services.
//! Linux only: the ownership/mode policy assumes a trusted local filesystem
//! with POSIX permissions. Never resolve a path using the caller's cwd or home.

use std::io::{self, Read};

const MAX_PATH_BYTES: usize = 4096;
const MAX_COMPONENTS: usize = 64;
pub const MAX_FILE_BYTES: usize = 256 * 1024;
pub const MAX_LINE_BYTES: usize = 32 * 1024;
pub const MAX_ENTRIES: usize = 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// Only the authenticated user's name can be interpolated into a key path.
/// Reject separators and other unexpected syntax before it can affect lookup.
pub fn expand_path(template: &str, user: &str) -> io::Result<String> {
    let literal = template.replace("${user}", "");
    if literal.contains('$') {
        return Err(invalid("auth_key_file supports only ${user} substitution"));
    }
    if template.contains("${user}")
        && (user.is_empty()
            || user.len() > 255
            || user == "."
            || user == ".."
            || !user.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b)))
    {
        return Err(invalid("invalid username for auth_key_file"));
    }
    let path = template.replace("${user}", user);
    path_components(&path)?;
    Ok(path)
}

fn path_components(path: &str) -> io::Result<Vec<&str>> {
    if path.len() > MAX_PATH_BYTES || path.contains('\0') {
        return Err(invalid("invalid authorized key path"));
    }
    let relative = path.strip_prefix('/').ok_or_else(|| invalid("auth_key_file must be absolute"))?;
    let parts: Vec<_> = relative.split('/').collect();
    if parts.len() > MAX_COMPONENTS
        || parts.iter().any(|part| part.is_empty() || *part == "." || *part == ".." || part.len() > 255)
    {
        return Err(invalid("invalid component in authorized key path"));
    }
    Ok(parts)
}

fn read_bounded<R: Read>(reader: R) -> io::Result<String> {
    let mut bytes = Vec::new();
    reader.take((MAX_FILE_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(invalid("authorized key file exceeds size limit"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("authorized key file is not UTF-8"))
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::CString;
    use std::fs::{File, Metadata, OpenOptions};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::{AsRawFd, FromRawFd};

    fn check_owner_and_mode(meta: &Metadata) -> io::Result<()> {
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(denied("authorized key path must be root-owned and not group/world writable"));
        }
        Ok(())
    }

    fn check_dir(meta: &Metadata) -> io::Result<()> {
        check_owner_and_mode(meta)?;
        if !meta.is_dir() {
            return Err(denied("authorized key path component is not a directory"));
        }
        Ok(())
    }

    fn check_file(meta: &Metadata) -> io::Result<()> {
        check_owner_and_mode(meta)?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(denied("authorized key file must be a regular file with one hard link"));
        }
        if meta.len() > MAX_FILE_BYTES as u64 {
            return Err(invalid("authorized key file exceeds size limit"));
        }
        Ok(())
    }

    /// The caller passes a validated single path component, not a path.
    /// O_NOFOLLOW applies to that component, and the parent descriptor is
    /// already open and checked. O_NONBLOCK prevents waiting on a FIFO.
    fn open_component(parent: &File, component: &str, directory: bool) -> io::Result<File> {
        let name = CString::new(component).map_err(|_| invalid("invalid path component"))?;
        let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        if directory {
            flags |= libc::O_DIRECTORY;
        }
        // SAFETY: name is NUL-terminated, parent is a live descriptor,
        // and O_CREAT is not set. A successful descriptor is owned by File.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub(super) fn read(path: &str) -> io::Result<String> {
        let parts = path_components(path)?;
        let (filename, parents) = parts.split_last().ok_or_else(|| invalid("missing filename"))?;
        let mut dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/")?;
        check_dir(&dir.metadata()?)?;

        // Walk from /, opening each component relative to the previous
        // directory descriptor. No check-then-reopen of a pathname.
        for component in parents {
            let next = open_component(&dir, component, true)?;
            check_dir(&next.metadata()?)?;
            dir = next;
        }
        let file = open_component(&dir, filename, false)?;
        let before = file.metadata()?;
        check_file(&before)?;
        let content = read_bounded(&file)?;
        let after = file.metadata()?;
        check_file(&after)?;
        // Detect ordinary in-place changes while reading. Root and the
        // backing filesystem remain trusted; use atomic replacement to edit.
        if before.len() != after.len()
            || after.len() != content.len() as u64
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return Err(denied("authorized key file changed during the read"));
        }
        Ok(content)
    }
}

pub fn read(path: &str) -> io::Result<String> {
    #[cfg(target_os = "linux")]
    {
        linux::read(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "strict authorized key loading is currently supported only on Linux",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_relative_and_ambiguous_paths() {
        for path in ["", "/", "keys", "/etc//keys", "/etc/./keys",
                     "/etc/../keys", "//etc/keys", "/etc/keys/", "/etc/ke\0ys"] {
            assert!(path_components(path).is_err(), "accepted {}", path);
        }
        assert!(path_components(&format!("/{}", "x".repeat(256))).is_err());
        assert!(path_components(&format!("/{}keys", "d/".repeat(MAX_COMPONENTS))).is_err());
        assert_eq!(path_components("/etc/labspace/julie.keys").unwrap(),
                   vec!["etc", "labspace", "julie.keys"]);
    }

    #[test]
    fn validates_key_file_substitution() {
        assert_eq!(expand_path("/etc/labspace/${user}-touch.keys", "julie").unwrap(),
                   "/etc/labspace/julie-touch.keys");
        assert_eq!(expand_path("/etc/labspace/keys", "").unwrap(), "/etc/labspace/keys");
        for user in ["", ".", "..", "a/b", "../root", "a\0b", "$other", "a b"] {
            assert!(expand_path("/etc/${user}/keys", user).is_err(), "accepted {:?}", user);
        }
        for template in ["/etc/$user.keys", "/etc/${ruser}.keys", "/etc/${user:root}.keys"] {
            assert!(expand_path(template, "julie").is_err());
        }
    }

    #[test]
    fn read_limit_applies_to_actual_bytes() {
        assert_eq!(read_bounded(&vec![b'a'; MAX_FILE_BYTES][..]).unwrap().len(), MAX_FILE_BYTES);
        assert!(read_bounded(&vec![b'a'; MAX_FILE_BYTES + 1][..]).is_err());
        assert!(read_bounded(&[0xff][..]).is_err());
    }
}
