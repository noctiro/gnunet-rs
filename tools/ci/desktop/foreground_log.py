"""Read bounded foreground observations from a desktop evidence bundle."""

import json


def bounded_lines(path, maximum):
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum or not raw.endswith(b"\n"):
        raise ValueError(f"{path}: truncated or oversized observation log")
    return raw.splitlines()


def observations(path, maximum, prefix=b""):
    result = []
    for line in bounded_lines(path, maximum):
        if line.startswith(prefix):
            row = json.loads(line[len(prefix):])
            if not isinstance(row, dict):
                raise ValueError(f"{path}: expected an observation object")
            result.append(row)
    return result


def string_list(value):
    return (isinstance(value, list) and all(isinstance(item, str) and item for item in value)
            and len(value) == len(set(value)))
