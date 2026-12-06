#!/usr/bin/env python3
"""Verify frozen Linux RESOLVER PTR lookups through the original Unix stream."""

from dataclasses import replace

from resolver_forward_hosts import Capture, PROFILES, receipt_main
from resolver_ptr_contract import check_query, check_stdout
from statistics_watch_initial import require


RESOLV_INPUT = "tools/ci/reference/resolver.resolv.conf"
RESOLV_FILE = "resolv-fixture"
NAMESERVER = "127.0.0.1"
RESOLV = f"nameserver {NAMESERVER}\n".encode("ascii")


def check_context(artifacts, inputs, run, namespace):
    require(run["private_dns"] == {**namespace, "nameserver": NAMESERVER},
            "PTR did not use the verified private loopback namespace")
    resolv = run["resolv"]
    require(resolv["path"] == "/etc/resolv.conf" and resolv["artifact"]["path"] == RESOLV_FILE
            and resolv["sha256"] == resolv["artifact"]["sha256"] == inputs[RESOLV_INPUT]
            and artifacts.observed(resolv["artifact"]) == RESOLV,
            "wrong original private PTR nameserver fixture")


PTR_CAPTURE = Capture(
    "reverse-ptr", "resolver-private-unix-reverse-ptr", "resolver-reverse-ptr-linux",
    ("resolver-service", "reverse-ipv4", "reverse-ipv6"),
    {direction: replace(profile, case=f"resolver.reverse-ptr:case:{index}")
     for index, (direction, profile) in enumerate(PROFILES.items(), start=1)},
    ("resolv",), check_context, check_query, lambda query: ["-r", query["address"]], check_stdout,
    lambda queries: sum(len(query["exchanges"]) for query in queries),
)


if __name__ == "__main__":
    receipt_main(PTR_CAPTURE, __doc__)
