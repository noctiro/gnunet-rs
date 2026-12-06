/// The GNUnet deployment's response to an official GNS lookup.
public struct GNUnetGNSAnswer: Decodable, Equatable, Sendable {
    public let name: String
    public let records: [GNUnetGNSRecord]

    private enum CodingKeys: String, CodingKey {
        case name = "record_name"
        case records = "data"
    }
}

public struct GNUnetGNSRecord: Decodable, Equatable, Sendable {
    public enum Expiration: Equatable, Sendable {
        /// Microseconds since the Unix epoch; `UInt64.max` means forever.
        case absolute(microseconds: UInt64)
        /// Duration in microseconds; `UInt64.max` means forever.
        case relative(microseconds: UInt64)
    }

    public let value: String
    public let type: String
    public let expiration: Expiration
    public let isMaintenance: Bool
    public let isPrivate: Bool
    public let isSupplemental: Bool
    public let isShadow: Bool

    private enum CodingKeys: String, CodingKey {
        case value
        case type = "record_type"
        case absolute = "absolute_expiration"
        case relative = "relative_expiration"
        case isRelative = "is_relative_expiration"
        case isMaintenance = "is_maintenance"
        case isPrivate = "is_private"
        case isSupplemental = "is_supplemental"
        case isShadow = "is_shadow"
    }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        value = try fields.decode(String.self, forKey: .value)
        type = try fields.decode(String.self, forKey: .type)
        isMaintenance = try fields.decode(Bool.self, forKey: .isMaintenance)
        isPrivate = try fields.decode(Bool.self, forKey: .isPrivate)
        isSupplemental = try fields.decode(Bool.self, forKey: .isSupplemental)
        isShadow = try fields.decode(Bool.self, forKey: .isShadow)
        let isRelative = try fields.decode(Bool.self, forKey: .isRelative)
        let expected: CodingKeys = isRelative ? .relative : .absolute
        let unexpected: CodingKeys = isRelative ? .absolute : .relative
        guard !fields.contains(unexpected) else {
            throw DecodingError.dataCorruptedError(
                forKey: unexpected, in: fields, debugDescription: "Inconsistent GNS expiration"
            )
        }
        // Jansson in the C server encodes the unsigned wire value as a signed
        // integer. The Rust server also uses -1 for the forever sentinel.
        let value = try (try? fields.decode(UInt64.self, forKey: expected))
            ?? UInt64(bitPattern: fields.decode(Int64.self, forKey: expected))
        expiration = isRelative ? .relative(microseconds: value) : .absolute(microseconds: value)
    }
}
