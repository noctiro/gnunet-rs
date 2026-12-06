# Third-party notices

## Bundled data

Original project sources use [MPL-2.0](LICENSE). Bundled data and derived tables
retain the following notices; preserve them in distributions.

| Package | Notices |
| --- | --- |
| `gnunet-idna` | [Unicode license](crates/gnunet-idna/data/LICENSE-UNICODE.txt), [libidn2 Unicode notice](crates/gnunet-idna/data/COPYING.unicode-libidn2) |
| `gnunet-identity` | [Unicode license](crates/gnunet-identity/data/LICENSE-UNICODE.txt), [bundled Unicode notice](crates/gnunet-identity/COPYING.unicode) |
| `gnunet-gnscrypto` | [Unicode license](crates/gnunet-gnscrypto/third-party/UNICODE-LICENSE.txt) |
| `gnunet-fs-host` | [JIS 1978 mapping notice](adapters/fs-std/src/extraction/formats/iptc/encoding/multibyte/JIS-1978-NOTICE.txt), [Project X0213 mapping notice](adapters/fs-std/src/extraction/formats/iptc/encoding/multibyte/JIS0213-NOTICE.txt), [CNS 11643 mapping notice](adapters/fs-std/src/extraction/formats/iptc/encoding/multibyte/CNS11643-NOTICE.txt), [ISO-IR 165 mapping notice](adapters/fs-std/src/extraction/formats/iptc/encoding/multibyte/ISO-IR-165-NOTICE.txt), [Nikon decryption table notice](adapters/fs-std/src/extraction/formats/tiff/maker/nikon/NIKON-TABLES-NOTICE.txt) |
| `gnunet-native` | [musl copyright](adapters/native-std/licenses/musl-COPYRIGHT) for its protocol-name table |
| Native node bootstrap HELLO | [GNUnet source attribution](tools/xtask/node/hellos/UPSTREAM.md), [upstream AGPL license](tools/xtask/node/hellos/COPYING.GNUNET) |

## Dependencies

The TLS adapter uses `rscrypto`, distributed under
[Apache-2.0](adapters/rustls-provider/licenses/rscrypto/LICENSE-APACHE) and
[ISC](adapters/rustls-provider/licenses/rscrypto/LICENSE-ISC).

Native node and SDK packages include `THIRD_PARTY_LICENSES.txt` for bundled
materials and selected Cargo dependencies. Separately built C reference
programs retain their upstream licenses.
