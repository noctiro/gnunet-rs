//! Signed MPI display for SCALARPRODUCT requester results.
use crate::run::Failure;
use gnunet_scalarproduct_client_host::Response;

/// C scans signed MPI STD, then adds for range>0 and subtracts otherwise.
/// A leading sign-padding byte and a negative MPI are not unsigned magnitudes.
fn result_value(response: &Response) -> num_bigint::BigInt {
    let value = num_bigint::BigInt::from_signed_bytes_be(&response.product);
    if response.range > 0 { value } else { -value }
}

pub(super) fn result_line(response: &Response, limit: usize) -> Result<Vec<u8>, Failure> {
    use num_bigint::Sign;

    let value = result_value(response);
    // GCRYMPI_FMT_HEX emits whole magnitude octets. A magnitude with its
    // high bit set gets a leading zero octet even after a minus sign.
    let octets = usize::try_from(value.bits() / 8)? + 1;
    let negative = value.sign() == Sign::Minus;
    let len = octets * 2 + usize::from(negative) + 1;
    if len > limit {
        return Err("SCALARPRODUCT signed result display exceeds stdout budget".into());
    }
    let mut line = Vec::new();
    line.try_reserve_exact(len)?;
    if negative {
        line.push(b'-');
    }
    let start = line.len();
    line.resize(len - 1, b'0');
    let digits = b"0123456789ABCDEF";
    let bytes = value.iter_u32_digits().flat_map(u32::to_le_bytes);
    for (pair, byte) in line[start..].rchunks_exact_mut(2).zip(bytes) {
        pair[0] = digits[usize::from(byte >> 4)];
        pair[1] = digits[usize::from(byte & 0x0f)];
    }
    line.push(b'\n');
    Ok(line)
}

#[cfg(test)]
mod mpi_cases {
    use super::{result_line, result_value};
    use gnunet_scalarproduct_client_host::{Response, ResponseStatus};
    #[test]
    fn signed_std_bytes_and_independent_range_follow_c_result_operation() {
        let cases: &[(&[u8], i32, &str)] = &[
            (&[0xff], 1, "-1"),
            (&[0x80], -1, "128"),
            (&[0x00, 0x80], 0, "-128"),
            (&[], -1, "0"),
        ];
        for &(bytes, range, expected) in cases {
            let response = Response {
                status: ResponseStatus::SUCCESS,
                range,
                product: bytes.to_vec(),
            };
            assert_eq!(result_value(&response).to_str_radix(10), expected);
        }
    }

    #[test]
    fn requester_stdout_uses_gcrypt_hex_octets() {
        let cases: &[(&[u8], i32, &[u8])] = &[
            (&[], 0, b"00\n"),
            (&[0x0f], 1, b"0F\n"),
            (&[0x00, 0x80], 1, b"0080\n"),
            (&[0xff], 1, b"-01\n"),
            (&[0x80], 1, b"-0080\n"),
            (&[0x80], -1, b"0080\n"),
            (&[0xff, 0x7f], 1, b"-0081\n"),
            (&[0, 0, 0], -1, b"00\n"),
            (&[0x80, 0, 0, 0], 1, b"-0080000000\n"),
            (&[1, 0x23, 0x45, 0x67, 0x89], -1, b"-0123456789\n"),
            (&[0, 0x80, 0, 0, 0, 0, 0, 0, 1], 1, b"008000000000000001\n"),
        ];
        for &(product, range, expected) in cases {
            let response = Response {
                status: ResponseStatus::SUCCESS,
                range,
                product: product.to_vec(),
            };
            assert_eq!(
                result_line(&response, expected.len()).ok().as_deref(),
                Some(expected)
            );
            assert!(result_line(&response, expected.len() - 1).is_err());
        }
    }
}
