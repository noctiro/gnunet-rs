"""Validate lifecycle receipts from archive-linked Apple apps."""

import argparse
import json
from pathlib import Path
import re


DEVICE_RECEIPT_PREFIX = "GNUNET_NODE_LIFECYCLE "
LAUNCH_TOKEN = re.compile(r"[0-9a-f]{32}")
LOOPBACK_LISTENERS = {("tcp", "127.0.0.1"), ("udp", "127.0.0.1"), ("udp", "::1")}


def require_ok_receipt(text, token, operation):
    receipt = json.loads(text)
    actual = receipt.get("token") if isinstance(receipt, dict) else None
    if (not isinstance(actual, str) or not LAUNCH_TOKEN.fullmatch(actual)
            or (token is not None and token != actual)):
        raise ValueError(f"{operation} receipt has a missing or unexpected token")
    if receipt.get("ok") is not True:
        raise RuntimeError(f"{operation} failed: {receipt.get('error')}")
    return receipt


def lifecycle_receipt(text, token=None, *, outbound=False):
    receipt = require_ok_receipt(text, token, "GNUnet lifecycle")
    peer = receipt.get("peer")
    if not isinstance(peer, str) or not re.fullmatch(r"[0-9a-f]{64}", peer) or peer == "0" * 64:
        raise ValueError("Lifecycle receipt has an invalid peer identity")
    expected = set() if outbound else LOOPBACK_LISTENERS.copy()
    listeners = receipt.get("listeners")
    if not isinstance(listeners, list) or len(listeners) != len(expected):
        raise ValueError("Lifecycle receipt has an unexpected listener inventory")
    for listener in listeners:
        if not isinstance(listener, dict):
            raise ValueError("Lifecycle receipt has an invalid listener")
        transport, address, port = (listener.get(key) for key in ("transport", "address", "port"))
        if (not isinstance(transport, str) or not isinstance(address, str)
                or (transport, address) not in expected):
            raise ValueError("Lifecycle receipt has an unexpected listener address or transport")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Lifecycle receipt has an invalid listener port")
        fields = {"transport", "address", "port"}
        if address == "::1":
            fields.update(("scopeID", "flowInfo"))
            if any(type(listener.get(key)) is not int or listener[key] != 0 for key in ("scopeID", "flowInfo")):
                raise ValueError("Lifecycle receipt has unexpected IPv6 listener context")
        if listener.keys() != fields:
            raise ValueError("Lifecycle receipt has unexpected listener fields")
        expected.remove((transport, address))
    return receipt


def validate_receipt(text, token, *, outbound=False):
    return lifecycle_receipt(text, token, outbound=outbound)["peer"]


def validate_device_launch(path, token):
    text = None
    with path.open(encoding="utf-8") as console:
        for line in console:
            if line.startswith(DEVICE_RECEIPT_PREFIX):
                if text is not None:
                    raise ValueError(f"{path}: multiple GNUnet lifecycle receipts")
                text = line[len(DEVICE_RECEIPT_PREFIX):]
    if text is None:
        raise ValueError(f"{path}: missing GNUnet lifecycle receipt")
    return validate_receipt(text, token)


def verify_device_restart(first, first_token, second, second_token):
    tokens = (first_token, second_token)
    if first_token == second_token or not all(LAUNCH_TOKEN.fullmatch(token) for token in tokens):
        raise ValueError("Expected distinct 32-character lowercase hex launch tokens")
    peer = validate_device_launch(first, first_token)
    if validate_device_launch(second, second_token) != peer:
        raise ValueError("Relaunch changed the device's GNUnet peer identity")
    return peer


def main():
    parser = argparse.ArgumentParser(description="Verify two signed Apple app lifecycle receipts")
    parser.add_argument("first_log", type=Path)
    parser.add_argument("first_token")
    parser.add_argument("second_log", type=Path)
    parser.add_argument("second_token")
    args = parser.parse_args()
    try:
        peer = verify_device_restart(args.first_log, args.first_token, args.second_log, args.second_token)
    except (OSError, ValueError, RuntimeError) as error:
        raise SystemExit(str(error)) from error
    print(f"GNUnet node reached readiness and retired on both launches with peer {peer}")


if __name__ == "__main__":
    main()
