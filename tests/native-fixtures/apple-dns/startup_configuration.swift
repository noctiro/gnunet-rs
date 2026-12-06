import Foundation

@main
enum StartupConfigurationCheck {
    static func main() throws {
        let files = FileManager.default
        let directory = files.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let contents = directory.appendingPathComponent("Provider.bundle/Contents")
        let resources = contents.appendingPathComponent("Resources")
        try files.createDirectory(at: resources, withIntermediateDirectories: true)
        defer { try? files.removeItem(at: directory) }
        let info = try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleIdentifier": "org.gnunet.tests.dns-proxy",
            "CFBundlePackageType": "BNDL",
        ], format: .xml, options: 0)
        try info.write(to: contents.appendingPathComponent("Info.plist"))
        for name in ["default.conf", "override.conf"] {
            try Data(name.utf8).write(to: resources.appendingPathComponent(name))
        }
        guard let bundle = Bundle(url: contents.deletingLastPathComponent()) else {
            fatalError("could not open the fixture extension bundle")
        }

        func select(_ options: [String: Any]? = nil, defaultResource: String? = "default.conf") throws -> String {
            try DnsProxyConfiguration.filename(options: options, defaultResource: defaultResource, bundle: bundle)
        }
        func read(_ options: [String: Any]? = nil) throws -> String {
            try String(contentsOfFile: select(options), encoding: .utf8)
        }

        try requireValue("default.conf") { try read() }
        try requireValue("default.conf") { try read([:]) }
        try requireValue("override.conf") { try read(["GNUNET_CONFIG": "override.conf"]) }
        try requireValue("/explicit/dns.conf") { try select(["GNUNET_CONFIG": "/explicit/dns.conf"]) }
        try requireFailure(.missingSelection) { try select(defaultResource: nil) }
        try requireFailure(.invalidOption) { try select(["GNUNET_CONFIG": NSNull()]) }
        try requireFailure(.invalidOption) { try select(["GNUNET_CONFIG": "/bad\0path"]) }
        try requireFailure(.invalidResourceName) { try select(["GNUNET_CONFIG": "../default.conf"]) }
        try requireFailure(.invalidResourceName) { try select(defaultResource: "/explicit/dns.conf") }
        try requireFailure(.resourceNotFound) { try select(["GNUNET_CONFIG": "missing.conf"]) }
    }

    private static func requireValue(_ expected: String, _ select: () throws -> String) throws {
        let actual = try select()
        precondition(actual == expected, "expected \(expected), got \(actual)")
    }

    private static func requireFailure(
        _ expected: DnsProxyConfiguration.Failure, _ select: () throws -> String
    ) throws {
        do {
            let actual = try select()
            fatalError("accepted invalid configuration: \(actual)")
        } catch let error as DnsProxyConfiguration.Failure {
            precondition(error == expected, "expected \(expected), got \(error)")
        }
    }
}
