"""Extract answers from the official and Rust `gnunet-gns --raw` commands."""

import re


# The official CLI can print a progress frame every 100 ms during a lookup.
MAX_LOOKUP_OUTPUT = 4096
PROGRESS = re.compile(rb"(?:[|/\\-]\rResolving\.\.\. )*")
CANCELLED = re.compile(rb"\nResolution cancelled after (?:forever|[0-9]+ (?:\xc2\xb5s|ms|s|m|h|days?))\n")


def lookup_answers(stdout, *, official_c, exit_code=0):
    if len(stdout) > MAX_LOOKUP_OUTPUT:
        raise ValueError("GNS lookup transcript exceeds its expected bound")
    if official_c:
        # v0.29.1 writes the spinner to stdout even under --raw. Its exit-3
        # timeout prints one cancellation line without invoking the result callback.
        stdout = stdout[PROGRESS.match(stdout).end():]
        if exit_code == 3 and CANCELLED.fullmatch(stdout):
            return b""
    if len(stdout) > 128:
        raise ValueError("GNS lookup answers exceed their expected bound")
    return stdout
