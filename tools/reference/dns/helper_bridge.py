"""Relay the production helper's pipe bytes to a private test socket."""
import os
from pathlib import Path
import select
import signal
import socket
import sys


def stop(_signal, _frame):
    raise SystemExit(0)


if __name__ == "__main__":
    if len(sys.argv) != 7 or sys.argv[6] != "1":
        raise SystemExit("the DNS test bridge requires SKIP_ROUTING_SETUP=YES")
    # Match the normal helper's clean exit when the service requests shutdown.
    signal.signal(signal.SIGTERM, stop)
    with socket.socket(socket.AF_UNIX) as driver:
        driver.connect(str(Path(__file__).with_name("helper.sock")))
        while True:
            readable, _, _ = select.select([driver, 0], [], [])
            if driver in readable:
                data = driver.recv(4096)
                if not data:
                    break
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            if 0 in readable:
                data = os.read(0, 4096)
                if not data:
                    break
                driver.sendall(data)
