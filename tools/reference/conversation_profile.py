"""Participants of the two-node, no-device Conversation reference profile."""
from typing import NamedTuple

REVISION = "346358e26d4dcc2dc4f51bef5d52dca29c7d8165"
RELEASE = "v0.29.1"
HANDBOOK = "cede13d10fb1ca0c1b33d8ed8a21507eda41d03b"
CADET_PROFILES = {
    "c": "first-normal-no-device-c-caller-to-rust-callee",
    "rust": "first-normal-no-device-c-caller-to-rust-callee-rust-cadet-backbone",
}


class Service(NamedTuple):
    name: str
    implementation: str = "c"

    @property
    def artifact(self):
        return f"{self.implementation}.service.{self.name}"


CALLER_ARM = Service("arm")
CALLER_CONVERSATION = Service("conversation")
CALLEE_CONVERSATION = Service("conversation", "rust")
TCP_COMMUNICATOR = "c.communicator.tcp"
PHONE_LOOKUP = "rust.cli.gns"
LAUNCHER = "rust.helper.launcher"

_BACKBONE = ("resolver", "statistics", "peerstore", "pils", "setu", "revocation",
             "nat", "transport", "core", "dht", "cadet", "identity", "namestore",
             "namecache", "zonemaster", "gns")
NODE_ENDPOINTS = (*_BACKBONE, CALLER_ARM.name, CALLER_CONVERSATION.name)


def backbone(cadet_backend):
    """Services in startup order on each node. ARM has a separate caller-only owner."""
    if cadet_backend not in CADET_PROFILES:
        raise ValueError(f"unknown CADET backend: {cadet_backend}")
    return tuple(Service(name, cadet_backend if name == "cadet" else "c") for name in _BACKBONE)


def _services(cadet_backend):
    return (CALLER_ARM, *backbone(cadet_backend), CALLER_CONVERSATION, CALLEE_CONVERSATION)


_C_TOOLS = {"c.cli." + name: "gnunet-" + name
            for name in ("pils", "hello", "identity", "namestore", "transport", "conversation")}
_C_TOOLS[TCP_COMMUNICATOR] = "gnunet-communicator-tcp"
C_TARGETS = {service.artifact: "gnunet-service-" + service.name
             for service in _services("c") if service.implementation == "c"} | _C_TOOLS


def required_participants(cadet_backend):
    return {*_C_TOOLS, *(service.artifact for service in _services(cadet_backend)),
            "rust.cli.conversation", PHONE_LOOKUP, LAUNCHER}
