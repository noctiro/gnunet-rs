"""Contract for application-triggered ARM socket activation on Linux."""

from typing import NamedTuple

from .arm_contract import ACTORS as EXPLICIT_ACTORS


COMPARISON = "arm_activation"
RUN_KIND = "official-c-arm-on-demand-ipc"
REFERENCE_PROFILE = "arm"
GENERATIONS = ("initial", "restarted")


class Actors(NamedTuple):
    arm_client: str
    manager: str
    statistics_service: str
    helper: str | None
    statistics_client: str


_STATISTICS_CLIENTS = {"c_client": "c_statistics_client", "rust_client": "rust_statistics_client"}
ACTORS = {direction: Actors(*roles, _STATISTICS_CLIENTS[roles[0]])
          for direction, roles in EXPLICIT_ACTORS.items()}


def command_names(generation):
    steps = ["arm", "list", "trigger", "active-list"]
    if generation == "initial":
        steps.extend(("set", "get"))
    return tuple(f"{generation}-{step}" for step in (*steps, "shutdown"))


MANAGERS = tuple(f"{generation}-arm" for generation in GENERATIONS)
COMMANDS = tuple(name for generation in GENERATIONS for name in command_names(generation))
CLIENTS = tuple(name for name in COMMANDS if name not in MANAGERS)
CHECKS = frozenset(
    {"configuration-unchanged", "owned-runtime-removed", "initial-database-absent",
     "initial-set-output", "initial-get-output"}
    | {name + "-exit" for name in CLIENTS}
    | {f"{generation}-{check}" for generation in GENERATIONS for check in (
        "arm-listening", "list-status", "dormant-listener", "trigger-output", "inherited-listener",
        "active-list-status", "shutdown-silent", "shutdown-arm-exit", "child-retired",
        "statistics-socket-removed", "arm-socket-removed",
    )}
)
