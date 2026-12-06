"""Exercise exact queries against the configured volatile DATACACHE."""

from dataclasses import dataclass
import os
from pathlib import Path
import stat
import time

from daemon_compare.dht_contract import CacheMode
from dht.node import new_key, node_session
from dht.operations import Block, monitored_miss

SQLITE_HEADER = b"SQLite format 3\x00"


@dataclass(frozen=True)
class Database:
    path: Path
    device: int
    inode: int
    unlinked: bool

    def evidence(self):
        return {"path": str(self.path), "device": self.device, "inode": self.inode, "unlinked": self.unlinked}


def open_nonblocking(path, flags):
    return os.open(path, flags | os.O_NONBLOCK)


def open_databases(process, directory):
    """Observe only SQLite files held by this live daemon in its private directory."""
    if process.poll() is not None:
        raise ValueError("DHT service exited before the SQLite observation")
    databases = {}
    for fd in (Path("/proc") / str(process.pid) / "fd").iterdir():
        try:
            target = os.readlink(fd)
            path = Path(target.removesuffix(" (deleted)"))
            if path.parent != directory:
                continue
            with open(fd, "rb", buffering=0, opener=open_nonblocking) as candidate:
                identity = os.fstat(candidate.fileno())
                if not stat.S_ISREG(identity.st_mode) or os.readlink(fd) != target:
                    continue
                if os.pread(candidate.fileno(), len(SQLITE_HEADER), 0) != SQLITE_HEADER:
                    continue
                if identity.st_nlink and not os.path.samestat(identity, path.lstat()):
                    continue
                key = identity.st_dev, identity.st_ino
                databases[key] = Database(path, *key, unlinked=identity.st_nlink == 0)
        except FileNotFoundError:
            # A native descriptor may retire during enumeration.
            continue
    if process.poll() is not None:
        raise ValueError("DHT service exited during the SQLite observation")
    return tuple(databases.values())


def fill_page_cache(node):
    # SQLite may defer the Rust temporary file until its 512 KiB page cache
    # spills. Write 768 KiB below DHT's configured 4 MiB quota, using the same
    # real client as the small record. Observe a cache hit for the final PUT.
    value = "a" * (24 * 1024)
    for _ in range(32):
        block = Block(new_key(), value)
        block.put(node)
    block.observe(node, "sqlite-pressure-hit", present=True)


def observe_mode(node, process, directory, mode):
    if mode is CacheMode.TEMPORARY:
        deadline = time.monotonic() + 3
        while not (databases := open_databases(process, directory)) and time.monotonic() < deadline:
            time.sleep(.02)
        expected = 1
    else:
        databases = open_databases(process, directory)
        expected = 0
    # A memory run establishes that no backing file was exposed during this
    # workload. The selected backend comes from the unchanged configuration.
    node.harness.check("sqlite-mode-observed", len(databases) == expected,
                       {"mode": mode.value, "owned_pid": process.pid,
                        "databases": [database.evidence() for database in databases]})
    return databases[0] if databases else None


def compare_sqlite(output, row, clients, services, *, port, mode, rust_service, images=None):
    with node_session(output, row, clients, services, port=port, cache=mode, images=images) as session:
        node = session.node
        block = Block.fresh()
        row["test_block"] = {"key": block.key, "data": block.data}
        with session.dht.running("dht", capture=False) as original:
            hello = node.hello()
            block.observe(node, "sqlite-cache-empty", present=False)
            block.put(node)
            block.observe(node, "sqlite-cache-hit", present=True)
            if rust_service:
                fill_page_cache(node)
            database = observe_mode(node, original["process"], session.cache_directory, mode)
            # A listening socket alone does not prove that the C SQLite plugin loaded.
            node.harness.capture_images(original, "ready_images")
            block.observe(node, "sqlite-cache-hit-before-stop", present=True)
        if database is not None:
            node.harness.check("sqlite-temporary-retired",
                               original["process"].returncode == 0 and not os.path.lexists(database.path),
                               {**database.evidence(), "owned_pid": original["process"].pid})

        with session.dht.running("dht-restarted", capture=False) as restarted:
            restarted_hello = node.hello()
            node.harness.check("sqlite-restart-same-peer", restarted_hello.identity == hello.identity,
                               {"identity": hello.identity.decode("ascii"), "original_stdout": hello.stdout,
                                "restarted_stdout": restarted_hello.stdout})
            listener = session.dht.socket.stat()
            # Some clients exit 0 on a timeout. Require the restarted daemon
            # to report this exact GET before interpreting the absence of data.
            with node.monitor() as monitor:
                monitored_miss(node, node, monitor, block.key, miss="sqlite-cache-restart-miss",
                               observed="sqlite-restart-get-observed")
            node.harness.ready_owned_unix(restarted, session.dht.socket, capture=False)
            node.harness.check("sqlite-restart-same-listener", os.path.samestat(listener, session.dht.socket.stat()))
            block.put(node)
            block.observe(node, "sqlite-cache-restart-hit", present=True)
            node.harness.capture_images(restarted, "ready_images")
