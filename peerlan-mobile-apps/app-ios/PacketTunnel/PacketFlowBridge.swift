import Darwin
import NetworkExtension
import os

/// Bridges the extension's `NEPacketTunnelFlow` (raw IP packets) to a real
/// fd, which is what the Rust core's tun-rs expects.
///
/// A datagram socketpair provides the fd: the core reads/writes packets on
/// one end (`tunFd`), while this object moves packets between the other end
/// and the packet flow.  `Node.start` takes ownership of `tunFd` and closes it
/// when the tunnel stops, which unblocks the read loop below.
///
/// Each datagram uses utun framing, like the macOS TUN device: a 4-byte
/// big-endian address family followed by the IP packet.  The core reads and
/// writes this framing (tun-rs and its batched `recvmsg_x`/`sendmsg_x` path
/// expect it on Apple platforms).
final class PacketFlowBridge {
    /// Packets handed to `writePackets` per call.  One call per batch instead
    /// of per packet saves the NetworkExtension round trip, which costs far
    /// more than the socketpair read.
    private static let batchSize = 64
    private static let familyLength = 4

    /// The fd handed to the Rust core.
    let tunFd: Int32

    private let flowFd: Int32
    private let packetFlow: NEPacketTunnelFlow
    private let logger = Logger(subsystem: "com.ensody.peerlan", category: "PacketFlowBridge")

    private let stateLock = NSLock()
    private var stopped = false
    private var fdPumpThread: Thread?

    init?(packetFlow: NEPacketTunnelFlow) {
        var fds: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0 else { return nil }

        for fd in fds {
            // One packet per datagram; size the buffers for full-size IP
            // packets under load.
            var size = 2 * 1024 * 1024
            setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
            // The core closes its end without warning; don't die on SIGPIPE.
            var noSigpipe: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigpipe, socklen_t(MemoryLayout<Int32>.size))
        }

        self.packetFlow = packetFlow
        tunFd = fds[0]
        flowFd = fds[1]
    }

    func start() {
        stopped = false
        // packetFlow -> fd.  Chained via the completion handler (no blocking
        // thread), so it keeps pumping as long as packets arrive.
        pumpFlowToFd()
        // fd -> packetFlow.  Blocking read on a dedicated thread; returns 0
        // (EOF) once the core closes tunFd.
        fdPumpThread = Thread { [weak self] in self?.pumpFdToFlow() }
        fdPumpThread?.name = "vpn.fd-to-flow"
        fdPumpThread?.start()
    }

    private func pumpFlowToFd() {
        if isStopped() { return }
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self = self, !self.isStopped() else { return }
            for (packet, proto) in zip(packets, protocols) {
                var family = UInt32(bitPattern: proto.int32Value).bigEndian
                packet.withUnsafeBytes { buf in
                    withUnsafeMutableBytes(of: &family) { header in
                        var iov = [
                            iovec(iov_base: header.baseAddress, iov_len: header.count),
                            iovec(iov_base: UnsafeMutableRawPointer(mutating: buf.baseAddress),
                                  iov_len: buf.count),
                        ]
                        _ = writev(self.flowFd, &iov, Int32(iov.count))
                    }
                }
            }
            self.pumpFlowToFd()
        }
    }

    private func pumpFdToFlow() {
        var buf = [UInt8](repeating: 0, count: 65536)
        var packets: [Data] = []
        var protocols: [NSNumber] = []
        packets.reserveCapacity(Self.batchSize)
        protocols.reserveCapacity(Self.batchSize)
        while !isStopped() {
            // Block for the first packet, then drain what is already queued
            // without waiting, so one writePackets call covers the burst.
            var flags: Int32 = 0
            while packets.count < Self.batchSize {
                let n = buf.withUnsafeMutableBytes { ptr in
                    recv(flowFd, ptr.baseAddress, ptr.count, flags)
                }
                if n <= 0 {
                    // EAGAIN after the first packet ends the batch; anything
                    // else (EOF/reset after the core closed tunFd) ends the
                    // pump once the batch is delivered.
                    if flags == 0 { return }
                    break
                }
                flags = MSG_DONTWAIT
                guard n > Self.familyLength else { continue }
                let family = buf.withUnsafeBytes { ptr in
                    UInt32(bigEndian: ptr.loadUnaligned(as: UInt32.self))
                }
                packets.append(Data(buf[Self.familyLength..<n]))
                protocols.append(NSNumber(value: Int32(bitPattern: family)))
            }
            if !packets.isEmpty {
                packetFlow.writePackets(packets, withProtocols: protocols)
                packets.removeAll(keepingCapacity: true)
                protocols.removeAll(keepingCapacity: true)
            }
        }
    }

    func stop() {
        stateLock.lock()
        stopped = true
        stateLock.unlock()
        // The core owns tunFd; closing flowFd ends the pump once the core's
        // EOF (after node.stop) has been observed.
        close(flowFd)
    }

    private func isStopped() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopped
    }
}
