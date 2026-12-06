"""The finite private Unix PILS comparison used by release evidence."""

PROFILE = "pils"
KIND = "official-c-pils"
CONFIG = "pils.conf"
GATE = "GNUNET_PILS_EVIDENCE_GATE"
GATE_READY = b"PILS evidence ready\n"
PHASES = ("ready_images", "pre_stop_images")
FED_ADDRESSES = (
    b"addresses=tcp://127.0.0.1:1234,tcp://[::1]:1234,udp://127.0.0.1:1235,udp://[::1]:1235"
)
OBSERVATIONS = (
    ("pils-client", "reference", b"signature=verified ecdh=matched kem=matched feed=matched " + FED_ADDRESSES),
    ("hello-replay", "observe-fed", FED_ADDRESSES),
    ("hello-after-restart", "observe-empty", b"addresses=empty"),
)
RUST_TARGETS = {
    "rust_client": ("example", "pils-client", "adapters/pils-std", "examples/pils-client.rs", "gnunet-pils-host"),
    "rust_service": ("bin", "gnunet-service-pils", "apps/gnunet-service-pils", "src/main.rs", "gnunet-service-pils"),
    "rust_identity": ("bin", "gnunet-pils", "apps/gnunet-pils", "src/main.rs", "gnunet-pils-cli"),
}
DIRECTIONS = {
    "C-to-Rust": ("rust_service", "c_client", "c_identity"),
    "Rust-to-C": ("c_service", "rust_client", "rust_identity"),
}


def transcript(peer, suffix):
    return b"PILS peer=" + peer + b" " + suffix + b"\n"
