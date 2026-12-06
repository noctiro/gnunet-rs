import Foundation

/// A read-only client for the official GNUnet GNS REST endpoint.
public struct GNUnetGNSClient: Sendable {
    private static let timeout: TimeInterval = 30
    private static let maxQueryBytes = 1024
    static let maxResponseBytes = 256 * 1024
    private static let pathCharacters = CharacterSet(
        charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
    )
    private static let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        return URLSession(configuration: configuration)
    }()

    private let origin: URL

    /// `origin` identifies a deployment's HTTPS endpoint, without credentials,
    /// a path prefix, query or fragment. The deployment performs GNS resolution.
    public init(origin: URL) throws {
        guard let parts = URLComponents(url: origin, resolvingAgainstBaseURL: false),
              parts.scheme?.lowercased() == "https", let host = parts.host, !host.isEmpty,
              parts.port.map({ (1...65535).contains($0) }) ?? true,
              parts.user == nil, parts.password == nil,
              parts.percentEncodedPath.isEmpty || parts.percentEncodedPath == "/",
              parts.query == nil, parts.fragment == nil
        else { throw GNUnetGNSClientError.invalidOrigin }
        self.origin = origin
    }

    /// Looks up `name` and optionally requests a GNUnet record type, such as
    /// `A` or `AAAA`. An empty result is distinct from an unknown zone (404).
    public func lookup(_ name: String, recordType: String? = nil) async throws -> GNUnetGNSAnswer {
        try Task.checkCancellation()
        let request = try request(name, recordType: recordType)
        do {
            let (bytes, response) = try await Self.session.bytes(for: request, delegate: NoRedirects.shared)
            let task = bytes.task
            defer { task.cancel() }
            return try await withTaskCancellationHandler {
                let answer = try await Self.read(bytes, response: response, name: name)
                try Task.checkCancellation()
                return answer
            } onCancel: {
                task.cancel()
            }
        } catch {
            try Task.checkCancellation()
            throw error
        }
    }

    func request(_ name: String, recordType: String?) throws -> URLRequest {
        guard Self.validQuery(name), name != ".", name != "..",
              !name.contains("/"), !name.contains("\\"),
              recordType.map(Self.validQuery) ?? true,
              let path = name.addingPercentEncoding(withAllowedCharacters: Self.pathCharacters),
              var parts = URLComponents(url: origin, resolvingAgainstBaseURL: false)
        else { throw GNUnetGNSClientError.invalidQuery }
        parts.percentEncodedPath = "/gns/" + path
        parts.queryItems = recordType.map { [URLQueryItem(name: "record_type", value: $0)] }
        guard let url = parts.url else { throw GNUnetGNSClientError.invalidQuery }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        return request
    }

    private static func validQuery(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.prefix(maxQueryBytes + 1).count <= maxQueryBytes
            && value.unicodeScalars.allSatisfy { !CharacterSet.controlCharacters.contains($0) }
    }

    static func read<Bytes: AsyncSequence>(
        _ bytes: Bytes, response: URLResponse, name: String
    ) async throws -> GNUnetGNSAnswer where Bytes.Element == UInt8 {
        guard let response = response as? HTTPURLResponse else {
            throw GNUnetGNSClientError.unexpectedResponse
        }
        switch response.statusCode {
        case 200: break
        case 404: throw GNUnetGNSClientError.nameNotFound
        default: throw GNUnetGNSClientError.httpStatus(response.statusCode)
        }
        guard response.mimeType?.lowercased() == "application/json" else {
            throw GNUnetGNSClientError.unexpectedResponse
        }
        guard response.expectedContentLength <= maxResponseBytes else {
            throw GNUnetGNSClientError.responseTooLarge
        }
        var data = Data()
        for try await byte in bytes {
            guard data.count < maxResponseBytes else { throw GNUnetGNSClientError.responseTooLarge }
            data.append(byte)
        }
        try Task.checkCancellation()
        guard let answer = try? JSONDecoder().decode(GNUnetGNSAnswer.self, from: data),
              answer.name == name
        else { throw GNUnetGNSClientError.invalidResponse }
        return answer
    }
}

public enum GNUnetGNSClientError: Error, Equatable, Sendable {
    case invalidOrigin
    case invalidQuery
    case nameNotFound
    case httpStatus(Int)
    case unexpectedResponse
    case responseTooLarge
    case invalidResponse
}

private final class NoRedirects: NSObject, URLSessionTaskDelegate {
    static let shared = NoRedirects()

    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}
