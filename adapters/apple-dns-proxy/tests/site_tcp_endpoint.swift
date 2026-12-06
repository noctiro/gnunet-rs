import Darwin
import Foundation
import Network
import class NetworkExtension.NENetworkRule

// Exercise the public SDK interface without constructing an OS-owned proxy flow.
@main
struct SiteTCPTest {
    static func main() {
        guard #available(macOS 15, *) else { fatalError("macOS 15 required") }
        let index = if_nametoindex("lo0")
        let peer = endpoint(scope: index)
        guard index > 0, let interface = peer.interface, interface.index == index,
              let observed = InterfaceIdentity(interface) else {
            fatalError("could not construct an endpoint on the loopback interface")
        }
        let unscoped = endpoint(scope: 0)
        let wrongHint: UInt32 = index == 1 ? 2 : 1

        precondition(selectSiteInterface(unscoped, hint: 0) == .missing)
        precondition(selectSiteInterface(unscoped, hint: index) == .selected(interface, .addressScope))
        precondition(selectSiteInterface(unscoped, hint: index, defaultName: "gnunetNoIface")
                     == .selected(interface, .addressScope))
        precondition(selectSiteInterface(peer, hint: wrongHint) == .conflict)
        for hint in [0, index] {
            precondition(selectSiteInterface(peer, hint: hint) == .selected(interface, .endpointInterface))
            precondition(selectSiteInterface(unscoped, hint: hint, observed: observed) == .original)
            precondition(selectSiteInterface(peer, hint: hint, observed: observed) == .original)
        }
        precondition(selectSiteInterface(unscoped, hint: wrongHint, observed: observed) == .conflict)
        precondition(selectSiteInterface(peer, hint: wrongHint, observed: observed) == .conflict)

        // A configured site supplies authority only when no original flow or peer does.
        let missing = "gnunetNoIface"
        precondition(if_nametoindex(missing) == 0)
        let unavailableIndex = UInt32.max
        var nameBuffer = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        precondition(if_indextoname(unavailableIndex, &nameBuffer) == nil)
        for (name, hint, expected): (String, UInt32, SiteInterface) in [
            (missing, 0, .unavailable), ("lo0", unavailableIndex, .unavailable),
        ] {
            precondition(selectSiteInterface(unscoped, hint: hint, defaultName: name) == expected)
        }
        for hint in [0, index] {
            let authority: SiteSource = hint == 0 ? .configuredDefault : .addressScope
            precondition(selectSiteInterface(unscoped, hint: hint, defaultName: "lo0") == .selected(interface, authority))
            precondition(selectSiteInterface(peer, hint: hint, defaultName: missing) == .selected(interface, .endpointInterface))
            precondition(selectSiteInterface(unscoped, hint: hint, defaultName: missing,
                                             observed: observed) == .original)
        }

        // A literal URL zone identifies an interface even though the URL
        // case of NWEndpoint doesn't expose one through its interface getter.
        let scopedURL = "http://[fec0::53%25lo0]:53/"
        guard let url = URL(string: scopedURL) else { fatalError("invalid test URL") }
        let urlEndpoint = NWEndpoint.url(url)
        precondition(selectSiteInterface(urlEndpoint, hint: 0) == .missing)
        let opaqueURL = NWEndpoint.opaque(nw_endpoint_create_url(scopedURL))
        for projection in [urlEndpoint, opaqueURL] {
            precondition(selectSiteInterface(projection, hint: 0, zoneURL: scopedURL) == .selected(interface, .urlZone))
            precondition(selectSiteInterface(projection, hint: 0, zoneURL: scopedURL,
                                             observed: observed) == .original)
            precondition(selectSiteInterface(projection, hint: 0, zoneURL: "http://[fec0::53%25gnunetNoIface]",
                                             defaultName: "lo0") == .unavailable)
        }
        checkURLQualification(index: index, scopedURL: scopedURL)
        checkApplicationSiteDestination(scope: index)

        if let other = differentInterface(from: interface), let conflicting = InterfaceIdentity(other) {
            precondition(selectSiteInterface(urlEndpoint, hint: 0, zoneURL: scopedURL,
                                             observed: conflicting) == .conflict)
            for hint in [0, index, conflicting.index] {
                precondition(selectSiteInterface(peer, hint: hint, defaultName: "lo0",
                                                 observed: conflicting) == .conflict)
            }
        }
    }

    private static func checkApplicationSiteDestination(scope: UInt32) {
        let original = nativeAddress(scope: scope)
        let destination = unscopedDestination(original)
        let oldAddress = nw_endpoint_get_address(original)
        let newAddress = nw_endpoint_get_address(destination)
        precondition(newAddress.pointee.sa_family == sa_family_t(AF_INET6))
        let old = UnsafeRawPointer(oldAddress).assumingMemoryBound(to: sockaddr_in6.self).pointee
        let new = UnsafeRawPointer(newAddress).assumingMemoryBound(to: sockaddr_in6.self).pointee
        precondition(old.sin6_scope_id == scope && new.sin6_scope_id == 0)
        precondition(old.sin6_port == new.sin6_port && old.sin6_flowinfo == new.sin6_flowinfo)
        precondition(withUnsafeBytes(of: old.sin6_addr) { oldBytes in
            withUnsafeBytes(of: new.sin6_addr) { oldBytes.elementsEqual($0) }
        })
        for zone in ["lo0", String(scope), "gnunetNoIface"] {
            let tail = ":5353/a%2Fb?q=a%00b#fragment"
            let original = nw_endpoint_create_url("http://user:pass@[fec0::53%25\(zone)]" + tail)
            let destination = unscopedDestination(original)
            precondition(nw_endpoint_get_type(destination) == nw_endpoint_type_url)
            precondition(String(cString: nw_endpoint_get_url(destination)) == "http://user:pass@[fec0::53]" + tail)
            precondition(String(cString: nw_endpoint_get_url(original)).contains("%25\(zone)"))
        }
        let url = nw_endpoint_create_url("http://[fec0::53]:53/")
        var replacement: UnsafeMutableRawPointer?
        precondition(copyApplicationSiteEndpoint(Unmanaged.passUnretained(url).toOpaque(), &replacement) == 0)
        precondition(replacement == nil)
    }

    private static func unscopedDestination(_ original: nw_endpoint_t) -> nw_endpoint_t {
        var replacement: UnsafeMutableRawPointer?
        precondition(copyApplicationSiteEndpoint(Unmanaged.passUnretained(original).toOpaque(), &replacement) == 0)
        guard let replacement else { fatalError("site-local endpoint retained its original selector") }
        return Unmanaged<nw_endpoint_t>.fromOpaque(replacement).takeRetainedValue()
    }

    // Cover the C-callable parser used by Rust before selecting a URL route.
    private static func checkURLQualification(index: UInt32, scopedURL: String) {
        for (url, expectedScope, expectedZone) in [
            (scopedURL, index, true), ("http://[fec0::53%25\(index)]:53/", index, true),
            ("http://[fec0::53%25gnunetNoIface]:53/", 0, true), ("http://[fec0::53]:53/", 0, false),
        ] {
            var raw: UnsafeMutableRawPointer?
            var hasZone = false
            precondition(url.withCString { copyURLAddress($0, &raw, &hasZone) } == 0, "rejected \(url)")
            precondition(hasZone == expectedZone)
            guard let raw else { fatalError("lost numeric endpoint for \(url)") }
            let endpoint = Unmanaged<nw_endpoint_t>.fromOpaque(raw).takeRetainedValue()
            let address = nw_endpoint_get_address(endpoint)
            precondition(address.pointee.sa_family == sa_family_t(AF_INET6))
            let ipv6 = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in6.self).pointee
            precondition(ipv6.sin6_scope_id == expectedScope, "incorrect scope for \(url)")
        }

        var raw: UnsafeMutableRawPointer?
        var hasZone = false
        precondition("http://dns.example:53/".withCString { copyURLAddress($0, &raw, &hasZone) } == 0
                     && raw == nil && !hasZone)
        for url in ["http://[fec0::53%250]:53/", "http://[fec0::53%254294967297]:53/",
                    "http://[fec0::53%25lo0%00other]:53/", "http://[fec0::53%25]:53/"] {
            precondition(url.withCString { copyURLAddress($0, &raw, &hasZone) } == EINVAL && raw == nil && !hasZone,
                         "accepted invalid numeric host \(url)")
        }
    }

    private static func nativeAddress(scope: UInt32) -> nw_endpoint_t {
        var address = sockaddr_in6()
        address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        address.sin6_family = sa_family_t(AF_INET6)
        address.sin6_port = UInt16(53).bigEndian
        address.sin6_flowinfo = UInt32(0x1234).bigEndian
        address.sin6_scope_id = scope
        precondition(inet_pton(AF_INET6, "fec0::53", &address.sin6_addr) == 1)
        return withUnsafePointer(to: &address) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1, nw_endpoint_create_address)
        }
    }

    // A NetworkExtension getter projects the original nw_endpoint_t into Swift,
    // just as remoteFlowEndpoint does. Constructing a rule does not install it.
    @available(macOS 15, *)
    private static func endpoint(scope: UInt32) -> NWEndpoint {
        let native = nativeAddress(scope: scope)
        let rule = NENetworkRule(destinationNetworkEndpoint: .opaque(native), prefix: 128, protocol: .TCP)
        guard let endpoint = rule.matchRemoteHostOrNetworkEndpoint else {
            fatalError("could not project a native TCP endpoint")
        }
        return endpoint
    }

    // Some runners expose only loopback. Inspect the kernel's local interface
    // list; no route, address assignment, or connection is needed.
    @available(macOS 15, *)
    private static func differentInterface(from original: NWInterface) -> NWInterface? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { fatalError("getifaddrs failed") }
        defer { freeifaddrs(first) }
        var cursor = list
        while let entry = cursor {
            let index = if_nametoindex(entry.pointee.ifa_name)
            if index > 0, index != original.index, let candidate = endpoint(scope: index).interface {
                return candidate
            }
            cursor = entry.pointee.ifa_next
        }
        return nil
    }
}
