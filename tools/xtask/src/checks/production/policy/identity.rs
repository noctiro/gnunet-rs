//! Peer signatures, PILS key exchange, Windows startup and DNSSEC.

use super::{ProductionBoundary, TargetScope, UNIX_DESKTOP, WINDOWS};

const EDDSA: &str = "gnunet-eddsa";
const STARTUP: &str = "gnunet-service-startup";
const PIPE: &str = "gnunet-service-runtime/named-pipe";
const PROCESS: &str = "gnunet-service-runtime/process";
const SIGNALS: &str = "gnunet-service-runtime/signals";
const DNSSEC_BACKENDS: &[&str] = &[
    EDDSA,
    "ed448-goldilocks",
    "p256",
    "p384",
    "crypto-bigint",
    "sha1",
    "sha2",
];

// Catch an unrelated primitive even if a new dependency bypasses gnunet-crypto.
const OTHER_CRYPTO: &[&str] = &[
    "gnunet-crypto",
    "gnunet-session-crypto",
    "aes",
    "ctr",
    "salsa20",
    "poly1305",
    "crypto-bigint",
    "argon2",
];

const fn required(
    package: &'static str,
    capabilities: &'static [&'static str],
) -> ProductionBoundary {
    ProductionBoundary::new(package, capabilities, &[]).on(TargetScope::All)
}

const fn excluded(
    package: &'static str,
    capabilities: &'static [&'static str],
) -> ProductionBoundary {
    ProductionBoundary::new(package, &[], capabilities).on(TargetScope::Combined)
}

const HELLO: &str = "gnunet-hello";
const HASH: &str = "gnunet-hash";
const HELLO_SIGNATURES: ProductionBoundary = required(HELLO, &[EDDSA, "sha2"]);

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    excluded("gnunet-cli", &["gnunet-crypto", "argon2"]).with_features("regex"),
    excluded(
        "gnunet-regex-server-host",
        &["gnunet-crypto", "argon2", "crypto-bigint"],
    ),
    excluded("gnunet-transport-ipc-host", &["gnunet-crypto"]),
    excluded("gnunet-transport-service-host", &["gnunet-crypto"]).with_features("program"),
    excluded(HASH, OTHER_CRYPTO),
    excluded(HASH, &[EDDSA, "gnunet-wire", "getrandom", "gnunet-native"]),
    excluded("gnunet-rps", &[HASH, "gnunet-wire", "getrandom"]),
    excluded("gnunet-rps", &[HASH, "getrandom"]).with_features("alloc"),
    required("gnunet-rps", &[HASH]).with_features("crypto"),
    excluded("gnunet-rps", &["gnunet-wire", "gnunet-native", "getrandom"]).with_features("crypto"),
    excluded("gnunet-rps-client-host", OTHER_CRYPTO),
    excluded("gnunet-rps-host", OTHER_CRYPTO),
    excluded("gnunet-consensus", OTHER_CRYPTO).with_features("alloc"),
    excluded("gnunet-testbed-host", OTHER_CRYPTO),
    HELLO_SIGNATURES,
    HELLO_SIGNATURES.with_features("alloc"),
    excluded(HELLO, OTHER_CRYPTO),
    excluded(HELLO, OTHER_CRYPTO).with_features("alloc"),
    required("gnunet-dns", &["gnunet-wire"]),
    excluded("gnunet-dns", DNSSEC_BACKENDS),
    required("gnunet-dns", DNSSEC_BACKENDS).with_features("dnssec-crypto"),
    excluded(
        "gnunet-dns",
        &[
            "gnunet-crypto",
            "gnunet-session-crypto",
            "aes",
            "salsa20",
            "poly1305",
        ],
    )
    .with_features("dnssec-crypto"),
    excluded(EDDSA, OTHER_CRYPTO),
    required(EDDSA, &["ed25519-dalek", "gnunet-types", "zeroize"]),
    excluded(
        EDDSA,
        &["gnunet-wire", "gnunet-native", "getrandom", "tokio"],
    ),
    excluded(STARTUP, OTHER_CRYPTO),
    excluded(STARTUP, OTHER_CRYPTO).with_features("supervisor"),
    ProductionBoundary::new(STARTUP, &[EDDSA, PIPE, SIGNALS], &[PROCESS]).on(WINDOWS),
    ProductionBoundary::new(STARTUP, &[EDDSA, PIPE, SIGNALS, PROCESS], &[])
        .with_features("supervisor")
        .on(WINDOWS),
    ProductionBoundary::new(STARTUP, &[SIGNALS], &[EDDSA, PIPE, PROCESS]).on(UNIX_DESKTOP),
    ProductionBoundary::new(STARTUP, &[SIGNALS], &[EDDSA, PIPE])
        .with_features("supervisor")
        .on(UNIX_DESKTOP),
];
