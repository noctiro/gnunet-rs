"""Relay complete GNUnet MQ frames over a private Unix socket during tests."""

import asyncio
from contextlib import suppress
from enum import Enum, auto
from math import isfinite
from os.path import samestat
import socket
import struct
from threading import Thread


_HEADER = struct.Struct("!HH")
_MAX_FRAME = (1 << 16) - 1


class Direction(Enum):
    REQUEST = auto()
    REPLY = auto()


class RelayAction(Enum):
    DISCONNECT = auto()


class _RelayError(RuntimeError):
    """An error with a payload-free description safe for comparison reports."""


class UnixFrameRelay:
    """Forward plain frames unchanged; at most one per direction can await a gate.

    Pass fresh socket paths within a private directory. The observer runs in the
    relay thread as `observe(connection, direction, message_type, frame)`. It
    must return promptly: returning an unset threading.Event holds that frame,
    while other directions and connections continue. DISCONNECT drops that
    frame and closes both ends of just that connection. An idle peer may remain
    attached until scope exit; each partial frame, gate and write is bounded.
    The optional `connected(connection, client_socket, service_socket)` callback
    observes the original sockets before either direction starts forwarding.
    """

    def __init__(self, frontend, backend, observe, *, connected=None, max_connections=8, timeout=15):
        if max_connections < 1 or not isfinite(timeout) or timeout <= 0:
            raise ValueError("frame relay requires positive connection and time limits")
        self._frontend = frontend
        self._backend = backend
        self._observe = observe
        self._connected = connected
        self._max_connections = max_connections
        self._timeout = timeout
        self._active = {}
        self._next_connection = 0
        self._failure = None
        self._identity = None
        self._stop = asyncio.Event()

    def __enter__(self):
        self._listener = socket.socket(socket.AF_UNIX)
        try:
            self._listener.bind(str(self._frontend))
        except BaseException:
            self._listener.close()
            raise
        try:
            self._identity = self._frontend.lstat()
            self._listener.listen(self._max_connections)
            self._listener.setblocking(False)
            self._loop = asyncio.new_event_loop()
            self._thread = Thread(target=self._run, name="gnunet-test-frame-relay")
            try:
                self._thread.start()
            except BaseException:
                self._loop.close()
                raise
        except BaseException:
            self._remove_listener()
            raise
        return self

    def __exit__(self, _type, original, _traceback):
        try:
            self._loop.call_soon_threadsafe(self._stop.set)
        except RuntimeError:
            if not self._loop.is_closed():
                raise
        finally:
            self._thread.join()
            self._remove_listener()
        if self._failure is not None:
            if original is None:
                raise _RelayError(self._failure)
            if hasattr(original, "add_note"):
                original.add_note(self._failure)
            elif original.__cause__ is None:
                original.__cause__ = _RelayError(self._failure)

    def _remove_listener(self):
        self._listener.close()
        try:
            if self._identity is not None and samestat(self._identity, self._frontend.lstat()):
                self._frontend.unlink()
        except FileNotFoundError:
            pass

    def _run(self):
        try:
            self._loop.run_until_complete(self._serve())
        except Exception as error:
            self._failure = f"Unix frame relay failed ({type(error).__name__})"
        finally:
            self._loop.close()

    async def _serve(self):
        server = await asyncio.start_unix_server(
            self._accept, sock=self._listener, limit=_MAX_FRAME
        )
        try:
            await self._stop.wait()
        finally:
            server.close()
            for task, writer in self._active.items():
                writer.transport.abort()
                task.cancel()
            await asyncio.gather(
                *self._active, *(writer.wait_closed() for writer in self._active.values()),
                return_exceptions=True,
            )
            await server.wait_closed()

    def _accept(self, reader, writer):
        if self._stop.is_set():
            writer.transport.abort()
            return
        if len(self._active) == self._max_connections:
            writer.transport.abort()
            self._fail("Unix frame relay exceeded its connection limit")
            return
        self._next_connection += 1
        task = asyncio.create_task(self._bridge(self._next_connection, reader, writer))
        self._active[task] = writer
        task.add_done_callback(self._retire)

    def _retire(self, task):
        del self._active[task]
        if not task.cancelled() and (error := task.exception()) is not None:
            self._record_connection_failure(error)
            self._stop.set()

    def _record_connection_failure(self, error):
        if self._failure is None:
            self._failure = str(error) if isinstance(error, _RelayError) else (
                f"Unix frame relay connection failed ({type(error).__name__})"
            )

    def _fail(self, message):
        if self._failure is None:
            self._failure = message
        self._stop.set()

    async def _bridge(self, connection, client_reader, client_writer):
        writers = [client_writer]
        pipes = ()
        try:
            service_reader, service_writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self._backend), limit=_MAX_FRAME), self._timeout
            )
            writers.append(service_writer)
            if self._connected is not None:
                try:
                    self._connected(connection, client_writer.get_extra_info("socket"),
                                    service_writer.get_extra_info("socket"))
                except Exception as error:
                    raise _RelayError(f"Unix relay connection observer failed ({type(error).__name__})") from None
            pipes = (
                asyncio.create_task(self._forward(connection, Direction.REQUEST, client_reader, service_writer)),
                asyncio.create_task(self._forward(connection, Direction.REPLY, service_reader, client_writer)),
            )
            completed, _ = await asyncio.wait(pipes, return_when=asyncio.FIRST_COMPLETED)
            for pipe in completed:
                with suppress(BrokenPipeError, ConnectionResetError):
                    pipe.result()
        except (BrokenPipeError, ConnectionResetError):
            # GNUnet MQ retires the connection when either side disconnects.
            pass
        except Exception as error:
            # The caller can exit the relay scope as soon as the socket closes.
            self._record_connection_failure(error)
            raise
        finally:
            for pipe in pipes:
                pipe.cancel()
            for writer in writers:
                writer.transport.abort()
            await asyncio.gather(
                *pipes, *(writer.wait_closed() for writer in writers), return_exceptions=True
            )

    async def _forward(self, connection, direction, reader, writer):
        while prefix := await reader.read(1):
            kind, frame = await asyncio.wait_for(_read_frame(prefix, reader), self._timeout)
            action = await asyncio.wait_for(self._send(connection, direction, kind, frame, writer), self._timeout)
            if action is RelayAction.DISCONNECT:
                return
            del frame

    async def _send(self, connection, direction, kind, frame, writer):
        try:
            gate = self._observe(connection, direction, kind, frame)
        except Exception as error:
            raise _RelayError(f"Unix relay observer failed ({type(error).__name__})") from None
        if gate is RelayAction.DISCONNECT:
            return gate
        while gate is not None and not gate.is_set():
            await asyncio.sleep(0.01)
        writer.write(frame)
        await writer.drain()


async def _read_frame(prefix, reader):
    try:
        header = prefix + await reader.readexactly(_HEADER.size - 1)
        size, message_type = _HEADER.unpack(header)
        if size < _HEADER.size:
            raise _RelayError("invalid Unix relay frame length")
        return message_type, header + await reader.readexactly(size - _HEADER.size)
    except asyncio.IncompleteReadError:
        raise _RelayError("Unix relay peer closed inside a frame") from None
