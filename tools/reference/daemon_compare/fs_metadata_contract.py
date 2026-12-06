"""Inputs and expected observations for the official FS metadata comparison."""

PROFILE = "fs_metadata"
RUST_TARGETS = {
    "rust_publish": ("gnunet-publish", "apps/gnunet-cli/Cargo.toml"),
    "rust_identity": ("gnunet-identity", "apps/gnunet-cli/Cargo.toml"),
    "rust_identity_service": ("gnunet-service-identity", "apps/gnunet-service-identity/Cargo.toml"),
    "rust_datastore": ("gnunet-service-datastore", "apps/gnunet-service-datastore/Cargo.toml"),
}
RUST_CLI_FEATURES = {"rust_publish": "fs", "rust_identity": "identity"}
ACTORS = tuple(role.replace("_", "-") for role in RUST_TARGETS)
SERVICE_ROLES = {"identity": "rust_identity_service", "datastore": "rust_datastore"}
CONNECTION_ROLES = {
    "create-ego": ("rust_identity", "identity"),
    "show-public-ego": ("rust_identity", "identity"),
    "publish-uri": ("rust_publish", "datastore"),
    "read-ksk": ("c_reader", "datastore"),
    "read-sks": ("c_reader", "datastore"),
}

EGO = "publisher"
KEYWORD, IDENTIFIER = "fs-metadata-word", "fs-metadata-label"
# Direct URI publication stores references without fetching the referenced content.
TARGET = "gnunet://fs/chk/" + "2" * 102 + "0." + "1" * 102 + "0.7"
DESCRIPTION = "A compressible publication annotation. " * 32
ANNOTATIONS = ("title:Atlas", "comment:North", f"description:{DESCRIPTION}",
               "original filename:folder/report.txt", r"original filename:folder\report.txt")
CASES = {"ksk": (KEYWORD, 4), "sks": (IDENTIFIER, 5)}
PUBLIC_EGO_SIZE = len(EGO) + len(b" - ") + 58 + len(b" - EdDSA\n")


def cargo_feature_args(role):
    feature = RUST_CLI_FEATURES.get(role)
    return ("--no-default-features", "--features", feature) if feature else ()


def publisher_arguments():
    annotations = tuple(arg for item in ANNOTATIONS for arg in ("-m", item))
    return ("-u", TARGET, "-k", KEYWORD, "-P", EGO, "-t", IDENTIFIER, *annotations)


def reader_arguments(kind, public_ego, block):
    label, _ = CASES[kind]
    selector = "anonymous" if kind == "ksk" else public_ego
    return (kind, label, selector, TARGET, DESCRIPTION, str(block))


def reader_stdout(kind):
    _, count = CASES[kind]
    return (f"READ {kind} signature=valid aead=valid uri=matched compressed=v2 "
            f"wire-items={count} decoded-items=4\n").encode("ascii")
