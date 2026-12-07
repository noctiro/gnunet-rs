"""Render private GNUnet comparison configurations."""


def unix_service_options(path):
    # The official C client reads HOSTNAME even when port zero disables TCP.
    return {"UNIXPATH": path, "PORT": 0, "HOSTNAME": "localhost", "START_ON_DEMAND": "NO",
            "UNIX_MATCH_UID": "YES", "UNIX_MATCH_GID": "NO"}


def configuration_text(sections):
    rows = []
    for section, values in sections.items():
        rows.append(f"[{section}]\n")
        for key, value in values.items():
            value = str(value)
            if any(char in value for char in "\n\r\0"):
                raise ValueError("comparison configuration values must fit on one line")
            rows.append(f"{key} = {value}\n")
        rows.append("\n")
    return "".join(rows)


def configuration_bytes(sections):
    return configuration_text(sections).encode("utf-8")
