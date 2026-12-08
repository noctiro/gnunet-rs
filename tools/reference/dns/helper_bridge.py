"""Relay the production helper's pipe bytes to a private test socket."""
import os
from pathlib import Path
import select
import signal
import socket
import sys


def stop(_signal, _frame):
    os._exit(0)


if __name__ == "__main__":
    if len(sys.argv) != 7 or sys.argv[6] != "1":
        raise SystemExit("the DNS test bridge requires SKIP_ROUTING_SETUP=YES")
    # The service can close the pipes and send SIGTERM in the same shutdown.
    # Exit directly so the signal cannot race interpreter teardown on EOF.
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
    os._exit(0)
