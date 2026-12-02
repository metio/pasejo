// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What the kernel says about the process at the other end of a unix
//! socket: its user and its control group.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// The peer's user and the contents of its `/proc/<pid>/cgroup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub cgroup: String,
}

/// Reads who is connected to a stream. The server takes it as a parameter
/// so its tests can name a peer without a service manager.
pub trait PeerReader {
    fn read(&self, stream: &UnixStream) -> io::Result<Peer>;
}

/// Asks the kernel. The peer is pinned by the pidfd `SO_PEERPIDFD` returns
/// (Linux 6.5 and later): its cgroup is read through the pid the pidfd
/// names, and the pidfd is checked afterwards to still refer to a running
/// process, so a peer that exited and whose pid was reused by another
/// process cannot lend that process's cgroup. A kernel without
/// `SO_PEERPIDFD` fails the read, and the request is refused.
pub struct Kernel;

impl PeerReader for Kernel {
    fn read(&self, stream: &UnixStream) -> io::Result<Peer> {
        let fd = stream.as_raw_fd();
        let uid = peer_credentials(fd)?.uid;
        let pidfd = peer_pidfd(fd)?;
        let pid = pid_of(&pidfd)?;
        let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
        if has_exited(&pidfd)? {
            return Err(io::Error::other("the peer exited while it was checked"));
        }
        Ok(Peer { uid, cgroup })
    }
}

fn peer_credentials(fd: RawFd) -> io::Result<libc::ucred> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut length = libc::socklen_t::try_from(size_of::<libc::ucred>())
        .map_err(|_| io::Error::other("ucred does not fit a socklen_t"))?;
    // SAFETY: the buffer is a live `ucred` and `length` holds its size.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &raw mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(credentials)
}

fn peer_pidfd(fd: RawFd) -> io::Result<OwnedFd> {
    let mut pidfd: libc::c_int = -1;
    let mut length = libc::socklen_t::try_from(size_of::<libc::c_int>())
        .map_err(|_| io::Error::other("c_int does not fit a socklen_t"))?;
    // SAFETY: the buffer is a live `c_int` and `length` holds its size.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut pidfd).cast(),
            &raw mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if pidfd < 0 {
        return Err(io::Error::other("the kernel returned no pidfd"));
    }
    // SAFETY: a successful SO_PEERPIDFD hands us a new descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(pidfd) })
}

/// The pid a pidfd refers to, from its `fdinfo`. The kernel writes `-1`
/// once the process has exited and `0` when it lives in a pid namespace
/// this process cannot see; neither names a process to check.
fn pid_of(pidfd: &OwnedFd) -> io::Result<libc::pid_t> {
    let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    let pid = fdinfo_pid(&fdinfo).ok_or_else(|| io::Error::other("the pidfd names no pid"))?;
    if pid <= 0 {
        return Err(io::Error::other("the peer has exited or is not visible"));
    }
    Ok(pid)
}

fn fdinfo_pid(fdinfo: &str) -> Option<libc::pid_t> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse().ok())
}

/// A pidfd becomes readable once its process has exited.
fn has_exited(pidfd: &OwnedFd) -> io::Result<bool> {
    let mut poll = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one live `pollfd`, and a timeout of 0 never blocks.
    let result = unsafe { libc::poll(&raw mut poll, 1, 0) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result > 0)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use assert_fs::TempDir;

    use super::*;

    #[test]
    fn fdinfo_names_the_pid_of_a_pidfd() {
        assert_eq!(
            fdinfo_pid(
                "pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1\nPid:\t4242\nNSpid:\t4242\n"
            ),
            Some(4242)
        );
        assert_eq!(fdinfo_pid("Pid:\t-1\n"), Some(-1));
        assert_eq!(fdinfo_pid("pos:\t0\n"), None);
    }

    /// The kernel names this test process as the peer of its own
    /// connection. Kernels before 6.5 lack `SO_PEERPIDFD`; the read fails
    /// there, which the server treats as a refusal.
    #[test]
    fn the_kernel_names_the_connecting_process() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        match Kernel.read(&server) {
            Ok(peer) => {
                // SAFETY: geteuid has no preconditions.
                assert_eq!(peer.uid, unsafe { libc::geteuid() });
                assert_eq!(
                    peer.cgroup,
                    fs::read_to_string("/proc/self/cgroup").unwrap()
                );
            }
            Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => {
                eprintln!("SO_PEERPIDFD is not supported by this kernel: {error}");
            }
            Err(error) => panic!("{error}"),
        }
    }
}
