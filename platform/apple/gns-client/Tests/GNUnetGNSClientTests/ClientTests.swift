import Foundation
import Testing
@testable import GNUnetGNSClient

struct ClientTests {
    private let url = URL(string: "https://gns.example")!

    @Test func isolatesTheGNSEndpoint() throws {
        let client = try GNUnetGNSClient(origin: url)
        let request = try client.request("café.example", recordType: "A")
        #expect(request.url?.absoluteString == "https://gns.example/gns/caf%C3%A9.example?record_type=A")
        #expect(request.httpMethod == "GET")
        #expect(throws: GNUnetGNSClientError.invalidQuery) {
            try client.request("../config", recordType: nil)
        }
        for origin in ["http://gns.example", "https://user@gns.example", "https://gns.example/config"] {
            #expect(throws: GNUnetGNSClientError.invalidOrigin) {
                try GNUnetGNSClient(origin: URL(string: origin)!)
            }
        }
    }

    @Test func decodesTheOfficialResponse() async throws {
        let body = """
            {"record_name":"test.example","data":[
              {"record_type":"A","value":"192.0.2.1","absolute_expiration":-1,
               "is_relative_expiration":false,"is_maintenance":false,"is_private":false,
               "is_supplemental":false,"is_shadow":false},
              {"record_type":"A","value":"192.0.2.2","relative_expiration":3600000000,
               "is_relative_expiration":true,"is_maintenance":false,"is_private":false,
               "is_supplemental":true,"is_shadow":true}
            ]}
            """
        let answer = try await read(body.utf8)
        #expect(answer.name == "test.example")
        #expect(answer.records.map(\.value) == ["192.0.2.1", "192.0.2.2"])
        #expect(answer.records.map(\.expiration) == [
            .absolute(microseconds: UInt64.max), .relative(microseconds: 3_600_000_000)
        ])
        #expect(answer.records.map(\.isSupplemental) == [false, true])
        #expect(answer.records.map(\.isShadow) == [false, true])
        await #expect(throws: GNUnetGNSClientError.invalidResponse) {
            try await read(body.replacingOccurrences(of: "absolute_expiration", with: "relative_expiration").utf8)
        }
    }

    @Test func distinguishesEmptyResultsAndRefusesWrongOrLargeResponses() async throws {
        let empty = #"{"record_name":"test.example","data":[]}"#
        #expect(try await read(empty.utf8).records.isEmpty)
        await #expect(throws: GNUnetGNSClientError.nameNotFound) {
            try await read("{}".utf8, status: 404)
        }
        await #expect(throws: GNUnetGNSClientError.httpStatus(302)) {
            try await read("{}".utf8, status: 302)
        }
        await #expect(throws: GNUnetGNSClientError.invalidResponse) {
            try await read(empty.replacingOccurrences(of: "test.example", with: "other.example").utf8)
        }
        await #expect(throws: GNUnetGNSClientError.responseTooLarge) {
            try await read(repeatElement(UInt8(32), count: GNUnetGNSClient.maxResponseBytes + 1))
        }
    }

    @Test func refusesAnAlreadyCancelledLookup() async throws {
        let client = try GNUnetGNSClient(origin: url)
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await client.lookup("test.example")
        }
        await #expect(throws: CancellationError.self) { try await task.value }
    }

    private func read<Body: Sequence>(
        _ body: Body, status: Int = 200
    ) async throws -> GNUnetGNSAnswer where Body.Element == UInt8 {
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: [
            "Content-Type": "application/json"
        ])!
        return try await GNUnetGNSClient.read(ResponseBody(body: body), response: response, name: "test.example")
    }
}

/// Finite asynchronous input for the response reader without a network session.
private struct ResponseBody<Body: Sequence>: AsyncSequence where Body.Element == UInt8 {
    let body: Body

    func makeAsyncIterator() -> Iterator {
        Iterator(input: body.makeIterator())
    }

    struct Iterator: AsyncIteratorProtocol {
        var input: Body.Iterator
        mutating func next() async -> UInt8? { input.next() }
    }
}
