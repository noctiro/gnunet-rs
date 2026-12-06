import GNUnetNode

final class DnsProxyProvider: GNUnetDNSProxyProvider, @unchecked Sendable {
    override class var defaultConfigurationResource: String? { "dns.conf" }
}
