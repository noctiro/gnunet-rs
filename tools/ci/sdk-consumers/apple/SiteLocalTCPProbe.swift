#if (os(iOS) && !targetEnvironment(macCatalyst)) || os(visionOS)
import Darwin
import Dispatch
import Foundation

/// A bounded DNS-over-TCP exchange from the signed consumer's own process.
struct SiteLocalTCPProbe: Sendable {
    private static let messageSize = 12...512
    private static let timeout = DispatchTimeInterval.seconds(15)

    let address: String
    let interface: String
    let scope: UInt32
    let token: String
    let query: [UInt8]
    let expected: [UInt8]

    init?(_ arguments: [String]) {
        guard arguments.count == 8, arguments[1] == "--gnunet-site-tcp",
              let scope = UInt32(arguments[4]), let query = Self.frame(arguments[6]),
              let expected = Self.frame(arguments[7]) else { return nil }
        let token = arguments[5]
        guard token.utf8.count == 16,
              token.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
        else { return nil }
        address = arguments[2]
        interface = arguments[3]
        self.scope = scope
        self.token = token
        self.query = query
        self.expected = expected
    }

    func run() -> String {
        let result: String
        var binding: UInt32?
        do {
            try exchange { binding = $0 }
            result = "matched"
        } catch let failure as Failure {
            result = "failed \(failure.receipt)"
        } catch {
            result = "failed stage=internal kind=unexpected"
        }
        let bindingField = binding.map { " binding=\($0)" } ?? ""
        let receipt = "GNUNET_SITE_TCP \(token) \(result) scope=\(scope)" + bindingField
        FileHandle.standardOutput.write(Data((receipt + "\n").utf8))
        return receipt
    }

    private func exchange(recordBinding: (UInt32) -> Void) throws {
        var peer = sockaddr_in6()
        peer.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        peer.sin6_family = sa_family_t(AF_INET6)
        peer.sin6_port = UInt16(53).bigEndian
        peer.sin6_scope_id = scope
        guard inet_pton(AF_INET6, address, &peer.sin6_addr) == 1,
              withUnsafeBytes(of: peer.sin6_addr, { $0[0] == 0xfe && $0[1] & 0xc0 == 0xc0 }) else {
            throw Failure(.input, "invalid_address")
        }

        let stream = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP)
        guard stream >= 0 else { throw Failure.system(.socket, "socket") }
        defer { close(stream) }
        guard fcntl(stream, F_SETFL, O_NONBLOCK) == 0 else {
            throw Failure.system(.socket, "fcntl")
        }
        try option(stream, SOL_SOCKET, SO_NOSIGPIPE, Int32(1), stage: .socket)
        let index: UInt32
        if interface == "-" {
            index = 0
        } else {
            index = if_nametoindex(interface)
            guard index != 0 else { throw Failure(.bind, "unknown_interface") }
            try option(stream, IPPROTO_IPV6, IPV6_BOUND_IF, index, stage: .bind)
        }
        var bound: UInt32 = 0
        var size = socklen_t(MemoryLayout<UInt32>.size)
        guard getsockopt(stream, IPPROTO_IPV6, IPV6_BOUND_IF, &bound, &size) == 0 else {
            throw Failure.system(.bind, "getsockopt")
        }
        guard size == MemoryLayout<UInt32>.size, bound == index else {
            throw Failure(.bind, "binding_mismatch")
        }
        recordBinding(bound)
        let deadline = DispatchTime.now() + Self.timeout
        let status = withUnsafePointer(to: &peer) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(stream, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if status != 0 {
            let code = errno
            guard code == EINPROGRESS || code == EINTR else {
                throw Failure.system(.connect, "connect", code)
            }
            try waitReady(stream, events: Int16(POLLOUT), until: deadline, stage: .connect)
            var connectError: Int32 = 0
            var size = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(stream, SOL_SOCKET, SO_ERROR, &connectError, &size) == 0 else {
                throw Failure.system(.connect, "getsockopt")
            }
            guard connectError == 0 else { throw Failure.system(.connect, "connect", connectError) }
        }

        try query.withUnsafeBytes { bytes in
            try transfer(stream, count: bytes.count, until: deadline, stage: .send) { offset in
                send(stream, bytes.baseAddress?.advanced(by: offset), bytes.count - offset, 0)
            }
        }
        guard shutdown(stream, SHUT_WR) == 0 else { throw Failure.system(.send, "shutdown") }
        let prefix = try read(stream, count: 2, until: deadline)
        let length = Int(prefix[0]) << 8 | Int(prefix[1])
        guard Self.messageSize.contains(length) else { throw Failure(.read, "invalid_response") }
        let response = try read(stream, count: length, until: deadline)
        guard expected.dropFirst(2).elementsEqual(response) else {
            throw Failure(.verify, "mismatch")
        }
        try checkEnd(stream, until: deadline)
    }

    private func checkEnd(_ stream: Int32, until deadline: DispatchTime) throws {
        var byte: UInt8 = 0
        while DispatchTime.now() < deadline {
            let count = recv(stream, &byte, 1, 0)
            if count == 0 { return }
            if count > 0 { throw Failure(.close, "extra_response") }
            let code = errno
            if code == EINTR { continue }
            guard code == EAGAIN || code == EWOULDBLOCK else {
                throw Failure.system(.close, "recv", code)
            }
            try waitReady(stream, events: Int16(POLLIN), until: deadline, stage: .close)
        }
        throw Failure(.close, "timeout")
    }

    private func read(_ stream: Int32, count: Int, until deadline: DispatchTime) throws -> [UInt8] {
        var response = [UInt8](repeating: 0, count: count)
        try response.withUnsafeMutableBytes { bytes in
            try transfer(stream, count: count, until: deadline, stage: .read) { offset in
                recv(stream, bytes.baseAddress?.advanced(by: offset), count - offset, 0)
            }
        }
        return response
    }

    private func transfer(
        _ stream: Int32, count: Int, until deadline: DispatchTime, stage: Stage,
        _ operation: (Int) -> Int
    ) throws {
        var offset = 0
        while offset < count {
            guard DispatchTime.now() < deadline else { throw Failure(stage, "timeout") }
            let transferred = operation(offset)
            if transferred > 0 {
                offset += transferred
                continue
            }
            guard transferred != 0 else { throw Failure(stage, stage == .read ? "eof" : "no_progress") }
            let code = errno
            if code == EINTR { continue }
            guard code == EAGAIN || code == EWOULDBLOCK else {
                throw Failure.system(stage, stage == .read ? "recv" : "send", code)
            }
            let events = Int16(stage == .read ? POLLIN : POLLOUT)
            try waitReady(stream, events: events, until: deadline, stage: stage)
        }
    }

    private func waitReady(_ stream: Int32, events: Int16, until deadline: DispatchTime, stage: Stage) throws {
        var interest = pollfd(fd: stream, events: events, revents: 0)
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline.uptimeNanoseconds else { throw Failure(stage, "timeout") }
            let remaining = deadline.uptimeNanoseconds - now
            let milliseconds = Int32(clamping: (remaining + 999_999) / 1_000_000)
            let status = poll(&interest, 1, milliseconds)
            if status > 0 { return }
            if status == 0 { throw Failure(stage, "timeout") }
            let code = errno
            if code != EINTR { throw Failure.system(stage, "poll", code) }
        }
    }

    private func option<T>(_ stream: Int32, _ level: Int32, _ key: Int32, _ value: T, stage: Stage) throws {
        let status = withUnsafeBytes(of: value) {
            setsockopt(stream, level, key, $0.baseAddress, socklen_t($0.count))
        }
        guard status == 0 else { throw Failure.system(stage, "setsockopt") }
    }

    private static func frame(_ hex: String) -> [UInt8]? {
        let size = hex.utf8.count
        guard size.isMultiple(of: 2), messageSize.contains(size / 2 - 2) else { return nil }
        let digits = Array(hex.utf8)
        var bytes = [UInt8]()
        bytes.reserveCapacity(size / 2)
        for i in stride(from: 0, to: size, by: 2) {
            guard let byte = UInt8(String(decoding: digits[i...i + 1], as: UTF8.self), radix: 16)
            else { return nil }
            bytes.append(byte)
        }
        let length = Int(bytes[0]) << 8 | Int(bytes[1])
        return length == bytes.count - 2 ? bytes : nil
    }

    private enum Stage: String {
        case input, socket, bind, connect, send, read, verify, close
    }

    private struct Failure: Error {
        let receipt: String

        init(_ stage: Stage, _ kind: String, detail: String = "") {
            receipt = "stage=\(stage.rawValue) kind=\(kind)" + detail
        }

        static func system(_ stage: Stage, _ operation: String, _ code: Int32 = errno) -> Self {
            let kind = code == ETIMEDOUT ? "os_timeout" : "os_error"
            return Self(stage, kind, detail: " errno=\(code) operation=\(operation)")
        }
    }
}
#endif
