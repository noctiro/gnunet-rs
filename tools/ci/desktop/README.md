# Desktop package qualification

The package and deployment commands run foreground and native service checks
against the archive. CI records each passing archive in the candidate manifest;
deployment checks retain their logs for offline review.

The foreground node starts and restarts with separate state for TCP and UDP
and for QUIC and HTTP/3 on each loopback family (IPv4 and IPv6). For each run,
the packaged `gnunet-hello` reads the node's current HELLO over local PILS IPC.
The probe matches its peer identity and exact advertised endpoints to the
kernel-selected endpoints reported at startup.

The RESOLVER probe compares native and packaged `localhost` A and AAAA
answers over private IPC. For both loopback addresses it checks that the
packaged CLI returns the PTR name or the expected numeric fallback. An
unavailable native AAAA or PTR does not count as a positive lookup.

The ARM probe uses the packaged service selection with private state and
bundled HELLO import disabled. It verifies on-demand STATISTICS activation and
readback after restart with the same database. It also checks that an invalid
GNS import leaves the zone unchanged and the shipped transport certificate
command emits a loadable PEM pair.

The FS probe publishes a nested tree with the packaged `gnunet-publish` and
downloads it with `gnunet-download -R -o album.gnd` and `-R -o album/.gnd`.
It checks the member paths and bytes and matches both root and nested indexes
to plain downloads of their published CHKs.

The automatic sharing probe retrieves the original file after a storage
restart, then restarts the publisher with its original catalog and one new
source file. Only the new CHK may be emitted. Removing the catalog must stop
publication without recreating it, changing its WAL or writing fallback state
into the source.

On GNU/Linux and FreeBSD the foreground probe runs native `ldd` on every staged
executable. The probe checks those observations against the tar archive's
executable paths. The startup checks exercise the executed programs directly.

On Windows the foreground probe also starts every executable in `bin/` and
`lib/gnunet/libexec/` under the native debugger. The
[initial breakpoint](https://learn.microsoft.com/windows-hardware/drivers/debugger/initial-breakpoint)
follows resolution of ordinary imports and precedes DLL initialization. The probe
uses an empty working directory and the staged `bin/` as its only `PATH` entry,
then terminates the suspended process. The probe verifies that the observed
executables match the ZIP inventory. Delay-loaded imports and calls to load DLLs
at runtime require exercise of their calling paths.
