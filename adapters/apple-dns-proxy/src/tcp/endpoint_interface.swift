import Darwin
import Foundation
import Network
import class NetworkExtension.NEAppProxyTCPFlow

// The C hostname accessor can truncate a decoded NUL. Decode the complete
// URL host before passing a checked string to Network's numeric parser.
@_cdecl("gnunet_dns_proxy_copy_url_address")
public func copyURLAddress(_ rawURL: UnsafePointer<CChar>,
                           _ result: UnsafeMutablePointer<UnsafeMutableRawPointer?>,
                           _ hasZone: UnsafeMutablePointer<Bool>) -> Int32 {
    result.pointee = nil
    hasZone.pointee = false
    guard #available(macOS 15, iOS 18, visionOS 2, *) else { return ENOTSUP }
    guard let url = String(validatingCString: rawURL),
          let host = urlHost(url) else { return EINVAL }
    guard !host.isEmpty else { return 0 }
    let separator = host.firstIndex(of: "%")
    let literal = separator.map { String(host[..<$0]) } ?? host
    let parsed: nw_endpoint_t? = nw_endpoint_create_host(literal, "0")
    guard let endpoint = parsed else { return EINVAL }
    guard nw_endpoint_get_type(endpoint) == nw_endpoint_type_address else {
        return separator != nil || host.contains(":") ? EINVAL : 0
    }
    let qualified: nw_endpoint_t
    if let separator {
        guard ipv6Scope(endpoint) != nil,
              let zone = URLZone(host[host.index(after: separator)...]) else { return EINVAL }
        hasZone.pointee = true
        // Preserve a resolved native zone only if Network parsed it exactly.
        // Site-local routing can use the selector later even when this
        // observation has no zone; other scoped URLs require the native zone.
        let scoped: nw_endpoint_t? = nw_endpoint_create_host(host, "0")
        if let scoped, let index = ipv6Scope(scoped), index != 0, zone.matches(index) {
            qualified = scoped
        } else {
            qualified = endpoint
        }
    } else {
        qualified = endpoint
    }
    result.pointee = Unmanaged.passRetained(qualified).toOpaque()
    return 0
}

private func ipv6Scope(_ endpoint: nw_endpoint_t) -> UInt32? {
    guard nw_endpoint_get_type(endpoint) == nw_endpoint_type_address else { return nil }
    let address = nw_endpoint_get_address(endpoint)
    guard address.pointee.sa_family == sa_family_t(AF_INET6),
          Int(address.pointee.sa_len) >= MemoryLayout<sockaddr_in6>.size else { return nil }
    return UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_scope_id
}

private enum URLZone {
    case number(UInt32)
    case name(String)

    init?(_ text: Substring) {
        guard !text.isEmpty else { return nil }
        if text.utf8.allSatisfy({ (48...57).contains($0) }) {
            guard let value = UInt32(text), value != 0 else { return nil }
            self = .number(value)
        } else {
            guard text.utf8.count < Int(IFNAMSIZ), text.utf8.allSatisfy({
                switch $0 {
                // URI unreserved ASCII.
                case 45, 46, 48...57, 65...90, 95, 97...122, 126: return true
                default: return false
                }
            }) else { return nil }
            self = .name(String(text))
        }
    }

    func matches(_ index: UInt32) -> Bool {
        switch self {
        case .number(let number): index == number
        case .name: true  // The checked native host parser supplied the named interface's scope.
        }
    }

    func resolve() -> NWInterface? {
        switch self {
        case .number(let index):
            guard let interface = interfaceForZone(String(index)), interface.index == index else { return nil }
            return interface
        case .name(let name):
            guard let interface = interfaceForZone(name), interface.name == name else { return nil }
            return interface
        }
    }
}

private func urlHost(_ url: String) -> String? {
    guard let components = URLComponents(string: url) else { return nil }
    guard let encoded = components.percentEncodedHost else { return "" }
    guard var host = encoded.removingPercentEncoding, !host.utf8.contains(0) else { return nil }
    if host.hasPrefix("["), host.hasSuffix("]") {
        host.removeFirst()
        host.removeLast()
    }
    return host
}

// Network's required interface constrains the path; it does not erase a
// conflicting selector carried by the destination. Copy only the dial target.
@_cdecl("gnunet_dns_proxy_copy_application_site_endpoint")
public func copyApplicationSiteEndpoint(
    _ rawEndpoint: UnsafeRawPointer,
    _ result: UnsafeMutablePointer<UnsafeMutableRawPointer?>
) -> Int32 {
    result.pointee = nil
    let endpoint = Unmanaged<nw_endpoint_t>.fromOpaque(rawEndpoint).takeUnretainedValue()
    let destination: nw_endpoint_t?
    switch nw_endpoint_get_type(endpoint) {
    case nw_endpoint_type_address:
        let raw = nw_endpoint_get_address(endpoint)
        guard raw.pointee.sa_family == sa_family_t(AF_INET6),
              Int(raw.pointee.sa_len) >= MemoryLayout<sockaddr_in6>.size else { return EINVAL }
        var address = UnsafeRawPointer(raw).assumingMemoryBound(to: sockaddr_in6.self).pointee
        // Recreate even an address with zero scope: the original endpoint can
        // carry a Network interface independently of its sockaddr.
        address.sin6_scope_id = 0
        destination = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1, nw_endpoint_create_address)
        }
    case nw_endpoint_type_url:
        guard let url = String(validatingCString: nw_endpoint_get_url(endpoint)),
              let host = urlHost(url),
              var components = URLComponents(string: url) else { return EINVAL }
        guard let zone = host.firstIndex(of: "%") else { return 0 }
        let literal = String(host[..<zone])
        guard IPv6Address(literal) != nil else { return EINVAL }
        components.percentEncodedHost = "[\(literal)]"
        guard let unscoped = components.string else { return EINVAL }
        destination = nw_endpoint_create_url(unscoped)
    default:
        return EINVAL
    }
    guard let destination else { return ENOMEM }
    result.pointee = Unmanaged.passRetained(destination).toOpaque()
    return 0
}

// Only the Network overlay exposes NWEndpoint.interface. Qualify the original
// route or its configured default before transferring the retained interface.
@_cdecl("gnunet_dns_proxy_copy_site_interface")
public func copySiteInterface(_ rawFlow: UnsafeRawPointer, _ hint: UInt32,
                              _ zoneURL: UnsafePointer<CChar>?,
                              _ defaultName: UnsafePointer<CChar>?,
                              _ rawOriginal: UnsafeRawPointer?,
                              _ result: UnsafeMutablePointer<UnsafeMutableRawPointer?>,
                              _ installed: UnsafeMutablePointer<UnsafeMutableRawPointer?>,
                              _ source: UnsafeMutablePointer<UInt8>) -> Int32 {
    result.pointee = nil
    installed.pointee = nil
    source.pointee = 0
    guard #available(macOS 15, iOS 18, visionOS 2, *) else { return ENOTSUP }
    let flow = Unmanaged<NEAppProxyTCPFlow>.fromOpaque(rawFlow).takeUnretainedValue()

    // This is an original binding only while this attempt has not installed
    // an interface. Report the snapshot together with its authority.
    func applicationBinding() -> Int32 {
        if flow.isBound, let interface = flow.networkInterface, flow.isBound {
            result.pointee = Unmanaged.passRetained(interface).toOpaque()
        }
        return EALREADY
    }
    if flow.isBound { return applicationBinding() }
    let opened = flow.networkInterface
    let original = rawOriginal.map { Unmanaged<nw_interface_t>.fromOpaque($0).takeUnretainedValue() }
        ?? opened
    let observed = original.map(InterfaceIdentity.init)
    if let opened, InterfaceIdentity(opened) != observed {
        return flow.isBound ? applicationBinding() : EINVAL
    }

    var installation: nw_interface_t?
    defer {
        if let installation, result.pointee == nil, !flow.isBound,
           flow.networkInterface === installation, !flow.isBound {
            flow.networkInterface = nil
        }
    }

    func install(_ identity: InterfaceIdentity, set: () -> Void) -> Int32? {
        guard flow.networkInterface == nil, !flow.isBound else {
            return flow.isBound ? applicationBinding() : EINVAL
        }
        set()
        // The setter may store a copy. Remember the actual post-write object
        // so rollback does not clear any later observation of the same route.
        guard !flow.isBound, let current = flow.networkInterface,
              InterfaceIdentity(current) == identity else { return EINVAL }
        installation = current
        return nil
    }

    let originalURL = zoneURL.flatMap { String(validatingCString: $0) }
    if zoneURL != nil && originalURL == nil { return EINVAL }
    let expected: InterfaceIdentity
    let authority: SiteSource
    let selection = selectSiteInterface(
        flow.remoteFlowEndpoint, hint: hint, zoneURL: originalURL,
        defaultName: defaultName.flatMap { String(validatingCString: $0) }, observed: observed)
    if flow.isBound { return applicationBinding() }
    switch selection {
    case .missing: return ENOTSUP
    case .unavailable: return ENODEV
    case .conflict: return EINVAL
    case .original:
        guard let original, let observed else { return EINVAL }
        if opened == nil, let error = install(observed, set: { flow.networkInterface = original }) {
            return error
        }
        expected = observed
        authority = .flowInterface
    case .selected(let interface, let selectedBy):
        guard let identity = InterfaceIdentity(interface) else { return EINVAL }
        if let error = install(identity, set: { flow.interface = interface }) {
            return error
        }
        expected = identity
        authority = selectedBy
    }
    if flow.isBound { return installation == nil ? applicationBinding() : EINVAL }
    guard let current = flow.networkInterface,
          InterfaceIdentity(current) == expected else { return EINVAL }
    result.pointee = Unmanaged.passRetained(original ?? current).toOpaque()
    installed.pointee = installation.map { Unmanaged.passRetained($0).toOpaque() }
    source.pointee = authority.rawValue
    return 0
}

// Compare interface observations across the C and Swift overlays without
// manufacturing a new native object for a retained original interface.
struct InterfaceIdentity: Equatable {
    let index: UInt32
    let name: String

    init(_ native: nw_interface_t) {
        index = nw_interface_get_index(native)
        name = String(cString: nw_interface_get_name(native))
    }

    init?(_ interface: NWInterface) {
        guard let index = UInt32(exactly: interface.index), index != 0 else { return nil }
        self.index = index
        name = interface.name
    }
}

@available(macOS 15, iOS 18, visionOS 2, *)
enum SiteInterface: Equatable {
    case original, selected(NWInterface, SiteSource), missing, unavailable, conflict
}

// Success codes shared with tcp/sdk.rs. Zero is reserved for no result.
enum SiteSource: UInt8 {
    case flowInterface = 1, endpointInterface, addressScope, urlZone, configuredDefault
}

@available(macOS 15, iOS 18, visionOS 2, *)
func selectSiteInterface(_ endpoint: @autoclosure () -> NWEndpoint, hint: UInt32, zoneURL: String? = nil,
                         defaultName: String? = nil,
                         observed: InterfaceIdentity? = nil) -> SiteInterface {
    // URL endpoints discard the interface projection. Resolve a checked zone
    // from the retained endpoint so a recycled index cannot stand in for
    // a named interface or the Swift projection change the URL.
    let peer: NWInterface?
    if let zoneURL {
        guard let host = urlHost(zoneURL), let separator = host.firstIndex(of: "%"),
              let zone = URLZone(host[host.index(after: separator)...]) else { return .conflict }
        guard let interface = zone.resolve() else { return .unavailable }
        peer = interface
    } else {
        peer = endpoint().interface
    }
    if let observed {
        guard observed.index != 0, hint == 0 || hint == observed.index,
              peer == nil || peer.flatMap(InterfaceIdentity.init) == observed else { return .conflict }
        return .original
    }
    if let peer {
        guard let peerIdentity = InterfaceIdentity(peer),
              hint == 0 || hint == peerIdentity.index else { return .conflict }
        return .selected(peer, zoneURL == nil ? .endpointInterface : .urlZone)
    }
    // Darwin uses an explicit scope as the interface selector for unbound
    // site-local TCP. The overlay can omit its interface projection (for
    // example on an opaque endpoint); resolve the original scope in that case.
    if hint != 0 {
        guard let interface = interfaceForZone(String(hint)),
              InterfaceIdentity(interface)?.index == hint else { return .unavailable }
        return .selected(interface, .addressScope)
    }
    guard let defaultName else { return .missing }
    guard let fallback = interfaceForZone(defaultName),
          let identity = InterfaceIdentity(fallback), identity.name == defaultName else { return .unavailable }
    return .selected(fallback, .configuredDefault)
}

// The Network overlay resolves the selector without opening a connection.
private func interfaceForZone(_ zone: String) -> NWInterface? {
    IPv6Address("fe80::%\(zone)")?.interface
}
