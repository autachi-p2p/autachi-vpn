//! Batched TUN I/O on macOS and iOS with `recvmsg_x`/`sendmsg_x`.
//!
//! XNU's `recvmsg_x` and `sendmsg_x` move an array of datagrams in one
//! syscall. They are exported by libSystem but not declared in the public SDK
//! headers, so they are resolved at runtime with `dlsym`; if either is
//! missing, callers fall back to tun-rs's per-packet I/O.
//!
//! Both devices this is used on carry utun framing: every packet is preceded
//! by a 4-byte big-endian address family. On macOS that is the utun control
//! socket itself; on iOS it is the datagram socketpair that the app's
//! `PacketFlowBridge` fills with the same framing. Each message is therefore
//! read and written as two iovecs, the family header and the IP packet.
//!
//! The reader and writer each own a duplicate of the device fd registered
//! with tokio, so readiness is cleared correctly when a batch syscall reports
//! `EAGAIN` (tun-rs's readiness API cannot be paired with a raw syscall).

use std::ffi::{c_int, c_uint, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::OnceLock;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::unix::AsyncFd;
use tracing::warn;

use crate::log_rate::RateLimit;
use crate::packet::Packet;

/// Messages per batch syscall; matches the TUN batch size.
pub const BATCH: usize = 64;

/// Length of the utun address-family header.
const FAMILY_LEN: usize = 4;

static TRUNCATED_LOG: RateLimit = RateLimit::new(Duration::from_secs(10));
static WRITE_ERROR_LOG: RateLimit = RateLimit::new(Duration::from_secs(10));

/// XNU's `struct msghdr_x` (`bsd/sys/socket_private.h`): `struct msghdr`
/// plus the per-message byte count the kernel fills in.
#[repr(C)]
struct MsghdrX {
    msg_name: *mut c_void,
    msg_namelen: libc::socklen_t,
    msg_iov: *mut libc::iovec,
    msg_iovlen: c_int,
    msg_control: *mut c_void,
    msg_controllen: libc::socklen_t,
    msg_flags: c_int,
    msg_datalen: usize,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<MsghdrX>() == 56);

type BatchFn = unsafe extern "C" fn(c_int, *mut MsghdrX, c_uint, c_int) -> isize;

struct Syscalls {
    recvmsg_x: BatchFn,
    sendmsg_x: BatchFn,
}

fn syscalls() -> Option<&'static Syscalls> {
    static SYSCALLS: OnceLock<Option<Syscalls>> = OnceLock::new();
    SYSCALLS
        .get_or_init(|| {
            // SAFETY: dlsym with RTLD_DEFAULT and NUL-terminated names only
            // looks symbols up; a non-null result is the libSystem function
            // with the documented XNU signature.
            unsafe {
                let recv = libc::dlsym(libc::RTLD_DEFAULT, c"recvmsg_x".as_ptr());
                let send = libc::dlsym(libc::RTLD_DEFAULT, c"sendmsg_x".as_ptr());
                if recv.is_null() || send.is_null() {
                    return None;
                }
                Some(Syscalls {
                    recvmsg_x: std::mem::transmute::<*mut c_void, BatchFn>(recv),
                    sendmsg_x: std::mem::transmute::<*mut c_void, BatchFn>(send),
                })
            }
        })
        .as_ref()
}

/// Duplicates `fd` (close-on-exec) and registers the copy with tokio.
fn register_dup(fd: RawFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: F_DUPFD_CLOEXEC on a caller-provided open fd returns a new fd
    // (or -1) and has no other effect.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dup` is a freshly created fd that nothing else owns. It shares
    // the open file description, and thus O_NONBLOCK, with the device fd.
    let dup = unsafe { OwnedFd::from_raw_fd(dup) };
    // SAFETY: the AsyncFd owns `dup`, which stays open and returns the same
    // raw fd until the AsyncFd is dropped.
    unsafe { AsyncFd::register(dup) }.map_err(|e| e.into_parts().1)
}

fn empty_msghdr() -> MsghdrX {
    MsghdrX {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: std::ptr::null_mut(),
        msg_iovlen: 2,
        msg_control: std::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
        msg_datalen: 0,
    }
}

/// The utun address family for an IP packet, from its version nibble.
fn family_header(packet: &[u8]) -> Option<[u8; FAMILY_LEN]> {
    let family = match packet.first()? >> 4 {
        6 => libc::AF_INET6,
        4 => libc::AF_INET,
        _ => return None,
    };
    Some((family as u32).to_be_bytes())
}

/// Reads batches of packets with `recvmsg_x`.
pub struct BatchReader {
    fd: AsyncFd<OwnedFd>,
    slot: usize,
    bufs: Vec<u8>,
    families: [[u8; FAMILY_LEN]; BATCH],
}

impl BatchReader {
    /// Returns `None` if the batch syscalls are unavailable or the fd cannot
    /// be duplicated; the caller then uses per-packet I/O. `max_packet` is
    /// the largest IP packet expected (the TUN MTU).
    pub fn new(fd: RawFd, max_packet: usize) -> Option<Self> {
        syscalls()?;
        let fd = register_dup(fd)
            .inspect_err(|e| warn!("Batched TUN reads unavailable: {e}"))
            .ok()?;
        // Leave headroom over the MTU: a larger packet is truncated and
        // dropped, never split.
        let slot = max_packet.max(1500) + 64;
        Some(Self {
            fd,
            slot,
            bufs: vec![0; BATCH * slot],
            families: [[0; FAMILY_LEN]; BATCH],
        })
    }

    /// Waits until at least one packet is readable and appends up to
    /// [`BATCH`] packets to `out`. Returns `None` if the device reports end of
    /// stream. (A datagram socketpair whose other end closed reports nothing
    /// and the reader keeps waiting; on iOS the core closes its end first.)
    /// Cancel safe.
    pub async fn read_batch(&mut self, out: &mut Vec<Bytes>) -> Option<io::Result<()>> {
        let Self {
            fd,
            slot,
            bufs,
            families,
        } = self;
        loop {
            let mut guard = match fd.readable().await {
                Ok(guard) => guard,
                Err(e) => return Some(Err(e)),
            };
            match guard.try_io(|fd| recv_batch(fd.as_raw_fd(), *slot, bufs, families, out)) {
                Ok(Ok(0)) => return None,
                Ok(Ok(_)) => return Some(Ok(())),
                Ok(Err(e)) => return Some(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

/// One `recvmsg_x` call. Returns the number of messages received (0 at end
/// of stream); `WouldBlock` if none was ready.
fn recv_batch(
    fd: RawFd,
    slot: usize,
    bufs: &mut [u8],
    families: &mut [[u8; FAMILY_LEN]; BATCH],
    out: &mut Vec<Bytes>,
) -> io::Result<usize> {
    let syscalls = syscalls().expect("checked in BatchReader::new");
    let mut iovs = [[libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; 2]; BATCH];
    let mut msgs: [MsghdrX; BATCH] = std::array::from_fn(|_| empty_msghdr());
    for (i, ((iov, msg), family)) in iovs
        .iter_mut()
        .zip(msgs.iter_mut())
        .zip(families.iter_mut())
        .enumerate()
    {
        iov[0].iov_base = family.as_mut_ptr().cast();
        iov[0].iov_len = FAMILY_LEN;
        iov[1].iov_base = bufs[i * slot..].as_mut_ptr().cast();
        iov[1].iov_len = slot;
        msg.msg_iov = iov.as_mut_ptr();
    }
    // SAFETY: every message points at two live iovecs into `families` and
    // `bufs` (each `slot` bytes, inside `bufs`), all of which outlive the call.
    let received = unsafe { (syscalls.recvmsg_x)(fd, msgs.as_mut_ptr(), BATCH as c_uint, 0) };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    let received = received as usize;
    for (i, msg) in msgs.iter().take(received).enumerate() {
        // Not every socket type sets MSG_TRUNC per message (AF_UNIX does
        // not), but a slot has headroom over the MTU, so a full slot means
        // the packet did not fit.
        if msg.msg_flags & libc::MSG_TRUNC != 0 || msg.msg_datalen >= FAMILY_LEN + slot {
            if TRUNCATED_LOG.allow() {
                warn!("Dropping TUN packet larger than {slot} bytes");
            }
            continue;
        }
        let Some(len) = msg.msg_datalen.checked_sub(FAMILY_LEN) else {
            continue;
        };
        if len > 0 {
            out.push(Bytes::copy_from_slice(&bufs[i * slot..i * slot + len]));
        }
    }
    Ok(received)
}

/// Writes batches of packets with `sendmsg_x`.
pub struct BatchWriter {
    fd: AsyncFd<OwnedFd>,
}

impl BatchWriter {
    /// Returns `None` if the batch syscalls are unavailable or the fd cannot
    /// be duplicated; the caller then uses per-packet I/O.
    pub fn new(fd: RawFd) -> Option<Self> {
        syscalls()?;
        let fd = register_dup(fd)
            .inspect_err(|e| warn!("Batched TUN writes unavailable: {e}"))
            .ok()?;
        Some(Self { fd })
    }

    /// Writes all packets, at most [`BATCH`] per syscall, waiting while the
    /// device is not writable. A packet the kernel rejects is logged
    /// (rate-limited) and dropped; the rest of the batch is still written.
    pub async fn write(&mut self, packets: &[Packet]) {
        for chunk in packets.chunks(BATCH) {
            let families: Vec<Option<[u8; FAMILY_LEN]>> =
                chunk.iter().map(|p| family_header(p.as_bytes())).collect();
            // Only well-formed IP packets can be framed.
            let framed: Vec<(&[u8], [u8; FAMILY_LEN])> = chunk
                .iter()
                .zip(&families)
                .filter_map(|(p, f)| Some((p.as_bytes(), (*f)?)))
                .collect();
            let mut sent = 0;
            while sent < framed.len() {
                let mut guard = match self.fd.writable().await {
                    Ok(guard) => guard,
                    Err(e) => {
                        warn!("TUN device not writable: {e}");
                        return;
                    }
                };
                match guard.try_io(|fd| send_batch(fd.as_raw_fd(), &framed[sent..])) {
                    Ok(Ok(count)) => sent += count.max(1).min(framed.len() - sent),
                    Ok(Err(e)) => {
                        // The first remaining message failed; skip it so one
                        // bad packet cannot stall the queue.
                        if WRITE_ERROR_LOG.allow() {
                            warn!("Failed to write packet to TUN: {e}");
                        }
                        sent += 1;
                    }
                    Err(_would_block) => {}
                }
            }
        }
    }
}

/// One `sendmsg_x` call. Returns the number of messages sent.
fn send_batch(fd: RawFd, packets: &[(&[u8], [u8; FAMILY_LEN])]) -> io::Result<usize> {
    let syscalls = syscalls().expect("checked in BatchWriter::new");
    let count = packets.len().min(BATCH);
    let mut families: [[u8; FAMILY_LEN]; BATCH] = [[0; FAMILY_LEN]; BATCH];
    let mut iovs = [[libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; 2]; BATCH];
    let mut msgs: [MsghdrX; BATCH] = std::array::from_fn(|_| empty_msghdr());
    for (i, (packet, family)) in packets.iter().take(count).enumerate() {
        families[i] = *family;
        iovs[i][0].iov_base = families[i].as_mut_ptr().cast();
        iovs[i][0].iov_len = FAMILY_LEN;
        // The kernel only reads from send iovecs.
        iovs[i][1].iov_base = packet.as_ptr().cast_mut().cast();
        iovs[i][1].iov_len = packet.len();
        msgs[i].msg_iov = iovs[i].as_mut_ptr();
    }
    // SAFETY: the first `count` messages point at live iovecs over
    // `families` and the borrowed packets, which outlive the call.
    let sent = unsafe { (syscalls.sendmsg_x)(fd, msgs.as_mut_ptr(), count as c_uint, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sent as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A datagram socketpair carries the same framing as utun (and is what
    /// the iOS bridge uses), so it exercises the real syscalls without root.
    fn socketpair() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        // SAFETY: socketpair writes two new fds into the array.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0);
        for fd in fds {
            // SAFETY: fcntl/setsockopt on fds we own. The default 2 KiB send
            // buffer holds one packet; size it like the iOS bridge does.
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                let size: c_int = 2 * 1024 * 1024;
                for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        opt,
                        (&size as *const c_int).cast(),
                        std::mem::size_of::<c_int>() as libc::socklen_t,
                    );
                }
            }
        }
        // SAFETY: both fds were just created and are owned here.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn ipv6_packet(seq: u16, len: usize) -> Packet {
        let mut data = vec![0u8; len];
        data[0] = 0x60;
        data[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
        data[40..42].copy_from_slice(&seq.to_be_bytes());
        Packet::new(data)
    }

    #[test]
    fn batch_syscalls_are_available() {
        assert!(syscalls().is_some());
    }

    #[test]
    fn family_header_follows_ip_version() {
        assert_eq!(
            family_header(&[0x60]),
            Some((libc::AF_INET6 as u32).to_be_bytes())
        );
        assert_eq!(
            family_header(&[0x45]),
            Some((libc::AF_INET as u32).to_be_bytes())
        );
        assert_eq!(family_header(&[0x10]), None);
        assert_eq!(family_header(&[]), None);
    }

    #[tokio::test]
    async fn writes_and_reads_batches_with_family_headers() {
        let (a, b) = socketpair();
        let mut writer = BatchWriter::new(a.as_raw_fd()).unwrap();
        let mut reader = BatchReader::new(b.as_raw_fd(), 1280).unwrap();

        // More than one batch, mixed sizes.
        let packets: Vec<Packet> = (0..150u16)
            .map(|i| ipv6_packet(i, 60 + (i as usize * 7) % 1200))
            .collect();
        let expected = packets.clone();
        let write = tokio::spawn(async move { writer.write(&packets).await });

        let mut received = Vec::new();
        while received.len() < expected.len() {
            reader.read_batch(&mut received).await.unwrap().unwrap();
        }
        write.await.unwrap();
        let packets = expected;
        assert_eq!(received.len(), packets.len());
        for (sent, got) in packets.iter().zip(&received) {
            assert_eq!(sent.as_bytes(), &got[..]);
        }
    }

    #[tokio::test]
    async fn reader_sees_header_and_strips_it() {
        let (a, b) = socketpair();
        let mut writer = BatchWriter::new(a.as_raw_fd()).unwrap();
        writer.write(&[ipv6_packet(1, 80)]).await;
        let mut raw = [0u8; 200];
        // SAFETY: reading into a local buffer from an fd we own.
        let n = unsafe { libc::read(b.as_raw_fd(), raw.as_mut_ptr().cast(), raw.len()) };
        assert_eq!(n, 84);
        assert_eq!(raw[..4], (libc::AF_INET6 as u32).to_be_bytes());
        assert_eq!(raw[4], 0x60);
    }

    #[tokio::test]
    async fn oversized_packet_is_dropped_not_split() {
        let (a, b) = socketpair();
        let mut writer = BatchWriter::new(a.as_raw_fd()).unwrap();
        let mut reader = BatchReader::new(b.as_raw_fd(), 1280).unwrap();
        writer
            .write(&[ipv6_packet(1, 4000), ipv6_packet(2, 100)])
            .await;
        let mut received = Vec::new();
        while received.is_empty() {
            reader.read_batch(&mut received).await.unwrap().unwrap();
        }
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].len(), 100);
    }
}
