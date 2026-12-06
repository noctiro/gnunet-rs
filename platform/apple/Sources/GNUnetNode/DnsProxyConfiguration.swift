import Foundation

enum DnsProxyConfiguration {
    enum Failure: LocalizedError, Equatable {
        case missingSelection
        case invalidOption
        case invalidResourceName
        case resourceNotFound

        var errorDescription: String? {
            switch self {
            case .missingSelection: "DNS Proxy requires GNUNET_CONFIG or a default bundle resource."
            case .invalidOption: "GNUNET_CONFIG must be a bounded path or bundle resource name."
            case .invalidResourceName: "DNS Proxy configuration must name one bundle resource."
            case .resourceNotFound: "The DNS Proxy configuration resource is missing from the extension bundle."
            }
        }
    }

    static func filename(options: [String: Any]?, defaultResource: String?, bundle: Bundle) throws -> String {
        let name: String
        if let value = options?["GNUNET_CONFIG"] {
            guard let supplied = value as? String else { throw Failure.invalidOption }
            if supplied.hasPrefix("/") {
                guard supplied.utf8.count <= 4096, !supplied.utf8.contains(0) else {
                    throw Failure.invalidOption
                }
                return supplied
            }
            name = supplied
        } else if let defaultResource {
            name = defaultResource
        } else {
            throw Failure.missingSelection
        }
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/"),
              name.utf8.count <= 255, !name.utf8.contains(0) else {
            throw Failure.invalidResourceName
        }
        guard let resource = bundle.url(forResource: name, withExtension: nil) else {
            throw Failure.resourceNotFound
        }
        return resource.path
    }
}
