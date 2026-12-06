//! Lossless, order-preserving mappings between GNUnet counters and SQL BIGINT.

/// Encode an unsigned value so signed SQL comparison preserves unsigned order.
pub const fn encode_u64(value: u64) -> i64 {
    value.cast_signed() ^ i64::MIN
}

/// Decode an unsigned value stored with [`encode_u64`].
pub const fn decode_u64(value: i64) -> u64 {
    (value ^ i64::MIN).cast_unsigned()
}
