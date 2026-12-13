# Native platform adapter API

The native adapter provides OS observations and owned resources to GNUnet hosts.
Use [rustdoc](README.md#api-documentation) for signatures and per-item constraints.

## Windows packet capture

[WinDivert](WINDIVERT.md) owns the selected provider, original filters and native
I/O loans. The [DNS host](../dns-service-std/README.md#windows-automatic-capture)
selects capture rules and handles queries.

## Darwin PF states

[PF](PF.md) owns bounded state snapshots and exact DNS-flow deletion. The DNS
host owns rule installation, interface selection and the recovery journal.

## Hostnames and name resolution

`hostname` and `local_fqdn` return native `OsString` values. Unix follows the
[reference](../../spec/gnunet/compatibility.md#reference-versions)'s
`src/lib/util/resolver_api.c` and `GNUNET_OS_get_hostname_max_length` (including the
255-byte fallback). Windows uses `GetHostNameW` and scoped Winsock startup.
`local_fqdn` resolves the native hostname with null service and hints, selects
the first result's canonical name if present and falls back to the original name
only on successful resolution. It can block on native name services and is
separate from ordinary GNUnet RESOLVER IPC.

## Unix address snapshots

ARM's `Hints::arm(Families)` selects `AF_INET` or `AF_UNSPEC` before
resolution, with protocol `IPPROTO_TCP` and zero socket type and flags. Named
`BINDTO` addresses can reach native name services. See
[native address resolution](#native-address-resolution-and-readiness).

## Interface snapshots and datagrams

`interfaces::snapshot` returns bounded unicast address records from
`getifaddrs` or `GetAdaptersAddresses`, retaining scopes and prefixes.
On macOS, iOS and FreeBSD, an IP row uses the index of its matching `AF_LINK`
record in the same snapshot; missing or conflicting indices leave it at zero.
`is_usable` requires an up interface and, on Windows, preferred or deprecated
DAD state. Invalid native records or capacity exhaustion fail the snapshot.

On macOS and FreeBSD, the read-only `network::route_notifications` socket emits
address, interface and default-route events. Reuse its `ReceiveBuffer`; the
consumer decides when to rescan or invalidate an interface scope.

`network::LocalReplyPath` binds replies to the original listener, peer,
local destination and ingress. Sending selects the observed local source and
the original zone when either endpoint is IPv6 link-local. FreeBSD supplies
IPv4 destination and ingress separately; Winsock resolves its packet-information
entry points on the original socket. Invalid paths and failed source selection
return errors. Windows UDP setup suppresses port-unreachable resets; TTL expiry
remains a packet-local receive error.

Windows `interfaces::Identity` captures LUID, GUID, index and the calling
thread's compartment. Revalidation rejects identity or compartment changes.
This is an observation, not a device lease. [WinDivert](WINDIVERT.md#packet-metadata-and-injection)
uses capture-time views; [Wintun](WINTUN.md#interface-administration) grants
control only through its adapter owner.

## Native address resolution and readiness

`addresses::resolve` calls native getaddrinfo with explicit hints and a null
service. It copies the full ordered list, including native socket metadata and
canonical names, or fails without returning partial results.

`network::socket_readiness` takes a zero-timeout snapshot of read/write,
hangup and exceptional flags without consuming work or changing notification
state. `is_listener` observes the original socket's listening role using
libproc on Darwin and native socket options elsewhere.

## Socket initialization

`network::initialize_accepted_stream` applies the official socket setup;
`initialize_reactor_stream` omits the C select descriptor-number limit. Both
set inheritance and nonblocking flags, TCP NODELAY, and Darwin NOSIGPIPE.
A fatal failure leaves the original socket with the caller and preserves earlier
nonfatal diagnostics. Windows services select exclusive address use before bind.

`unix_address_layout` supplies native local address sizes for diagnostics.
Windows `ipv6_text` uses bounded numeric
[InetNtopW](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-inetntopw)
conversion without a Winsock startup reference.

## Windows local socket observations

`local_socket` reads the original borrowed AF_UNIX socket's local/peer
address, listener role and connected PID with
[`SIO_AF_UNIX_GETPEERPID`](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/afunix.h).
Names must be native UTF-8; unnamed endpoints are preserved. A PID alone does not
authenticate the peer. The caller retains the socket and its Winsock lifetime.

## Windows identities

`process_user` and `process_primary_group` read the primary token's actual
SIDs. `account_sid` resolves a native account name into a validated SID;
`process_account_name` resolves the token's user into a native name. Account
lookups can block and return the original Win32 error. The API neither changes
credentials nor infers peer identity from a process account.

## Windows TUN devices

[Wintun](WINTUN.md) owns the provider, adapter and packet session. Packet I/O,
device administration and route or DAD observations have separate results.

## Unix command leases

`process::inherit_file` arranges for `std::process::Command` to pass an owned
duplicate above standard I/O. The child clears only its copy's close-on-exec
flag and must retain that copy until guarded work finishes. In DNS PF recovery,
that duplicate keeps the original lock held even if the launcher dies.

On macOS and FreeBSD, `process::EffectiveUser` selects a child's effective UID
before exec using its inherited credentials. The parent keeps its identity,
and an unavailable credential fails spawn. The DNS host uses it for the
trusted PF control command while the packet pump keeps its reduced UID.

## Windows process ownership

`process::Spawn` takes an absolute executable, separate argv0, literal
UTF-16 arguments, explicit environment and selected handles. It applies CRT
quoting, native ordinal environment ordering and a restricted inheritance list.
Launchers must exclude concurrent unrestricted inheritance while the private
copies are inheritable.

`process::Process` owns the original process handle. Exit observation confirms
termination before reading the unsigned code, including 259. `ProcessWait` uses
native threadpool notification; canceled callback storage stays live until
callback return, independently of the child's lifetime. See the
[runtime process contract](../service-runtime/PROCESS.md#windows-exit-notification)
for registry credit, termination and retirement.

## Windows directory observations

`paths::exists` reads final-node attributes, including AF_UNIX reparse points.
`system_directory` comes from `GetSystemDirectoryW`.
`internet_database_directory` uses the configured Windows `DatabasePath`:
`REG_SZ` remains literal, `REG_EXPAND_SZ` is expanded, and only a missing entry
selects `drivers/etc` under the system directory. Invalid paths and native
errors are reported. These calls return observations rather than directory
handles.

## Windows DNS configuration

`dns::servers` retains the native order of active adapter endpoints, deduplicating
exact address/port/scope tuples. An unscoped link-local server uses that adapter's
IPv6 index. Malformed native records or exceeded limits fail the snapshot.

`dns::configuration` uses the same adapter snapshot for servers and suffixes.
A genuinely empty primary domain permits the first nonempty operational-adapter
suffix. `SearchDomain` retains the origin and native interface indices. Server
and domain errors are independent. Use this for startup or explicit refresh,
rather than Windows search-list or per-query routing emulation.

## Anchored filesystem operations

`filesystem::Directory` owns an original directory on Unix and Windows.
Use `from_owned_file` to transfer a directory handle without duplicating or
reopening it. This preserves its existing access and sharing mode. Use
`from_source_file` when a borrowed handle needs a separate source lease.
Children are opened, created and removed relative to that owner. Unix callers
serialize name mutations around identity checks and name-based link/unlink
operations. Windows captures the original file object for rename or deletion.

### Publication and durability

- `publication::publish` writes and flushes a private stage, closes its writer,
  applies the caller's selection/deadline fence and publishes it. `Create`
  refuses replacement; `Replace` requires the caller to own namespace mutation.
  No-replace uses one rename on Windows and on FreeBSD with `renameat2`;
  other Unix paths use exclusive link then stage-name removal. Failure retains
  the original stage, close error, possible publication and cleanup state.
- `replace_file` atomically switches the destination name to the qualified
  single-link source. Old destination handles still refer to their old objects.
  There is no copy fallback. An error can follow visible replacement.
- `publish_directory` installs an original prepared sibling at an absent name;
  `remove_directory` retires only an empty matching directory. Linux/Android,
  Apple and Windows use their native rename paths. FreeBSD serializes both
  operations with an independent original parent descriptor; without
  `renameat2` the held lock covers the absence check. External administration
  requires independent exclusion. `AlreadyExists` means unpublished; other
  errors can follow publication. Neither operation syncs or recursively cleans
  the directory.
- Android `PrivatePublication` serializes cooperating publishers on an
  independent original parent descriptor in an owner-only directory. A
  competing lock returns `WouldBlock`. When native no-replace rename is
  unavailable, the lock covers the no-follow absence check and relative
  rename. Other mutations remain caller-excluded. Refusal permits stage
  cleanup; a failed attempt can leave an uncertain publication.

Sync data and names independently. `publication::publish` returns the actual
published file's read lease. If directory synchronization is unavailable, it
flushes the file at its published name and reports `DirectorySync::Unavailable`.
On Windows, `Directory::sync` qualifies local NTFS and reopens the original
directory with `FILE_ADD_FILE` access, trying `FILE_ADD_SUBDIRECTORY` on access
denial. A completed
[`NtFlushBuffersFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntflushbuffersfileex)
barrier reports `Synchronized`. Other filesystems or access/sharing constraints
that deny a writable lease report `Unavailable`; other errors keep their
native cause.

### Source and writer leases

Use `open_source`, `from_source_file` and `open_source_directory` when
Windows must deny competing generic-write directory opens. This sharing fence
does not freeze children. Mutation owners instead permit the write sharing
needed for native replacement.

`BoundDirectory` checks that the canonical path still names the held
directory. `WriterNamespace` also holds the exclusive native lock and
requalifies its original private, single-link file at the relative lock name.
These checks observe current state; callers still serialize namespace
administration around use. Dropping the owner releases the lock without unlinking.

`PrivateFileSnapshot::confirm_read` uses metadata captured before reading to
bind verified bytes to the selected name and held file. After a complete
`SnapshotStream` read, use `SnapshotContents::confirm_regular_read` to check
the extent, held file and name without imposing private-file permissions.
`FileSnapshot` holds a regular replacement target. FreeBSD can update ctime
after rename or unlink; a ctime-only change requires bounded readback of the
same bytes before updating the cached observation. Regular files beyond the
caller's readback budget still require exact metadata.

### File observations and reads

`entries` uses an independent cursor on the original directory and retains
native names, including isolated Windows UTF-16 surrogates. Query and record
errors remain errors; callers bound collection and revalidate the source.
`entry_info` observes a child without following name surrogates; `file_info`
observes a held object. `open_file_with_info` returns a regular file and its
opening observation together. Recheck after reading or handing control to a
callback. `FileIdentity` carries Unix device/inode or Windows
volume/128-bit file ID. `FileTimes` compares original identity's native
modification/change values, without access time or wall-clock conversion.

`private_single_file_identity` qualifies a private regular file and requires
a single link. `private_data_file_info` also qualifies readable data and
reports length and change fences. Unix checks effective ownership and modes;
Windows checks process-token ownership, restrictive DACL and original link
count. Callers still exclude administrative replacement.

`FileReader` performs exact positional reads without moving the caller's cursor
and rejects premature EOF. `validate_readonly` checks granted data-write access;
it does not prove immutability. Windows `ReadMapping` loans a raw address for
trusted synchronous native users without copying the file. Concurrent data
changes and native in-page exceptions remain possible. Close unmaps before
releasing the section and retains a failed view for retry.

`ExclusiveFile` locks the original file without blocking and explicitly unlocks
before closing, since a temporarily inherited Unix descriptor can keep the lock
held. Unix locks are advisory; Windows locks also constrain data access. The
lock name is left in place; borrowing does not grant unlock or replace authority.

## Windows file security

`local_path::prepare_parents` creates protected directories and qualifies the
existing parent's owner and mutation grants without rewriting ACLs.
`LocalPath::inspect` observes only; `capture` owns cleanup for a new node.
`set_access` sets owner and DACL before listen, and `remove` applies extended
POSIX disposition to the original object under a DELETE lease. Sharing/volume
errors retain the handle for retry. The runtime owns bind/stale-probe/close
ordering; callers exclude concurrent namespace and ACL changes and impersonation.
A socket ACL does not establish peer identity.

`paths::profile_directory` reads the process-token user's profile path.
`open_directory` opens and checks a selected path with traverse and optional
listing access.
`identity::file_owner` uses `READ_CONTROL` on the original handle, rather than
a path lookup, and returns an ownership observation.

`paths::Directory` keeps native UTF-16 names and rejects traversal, alternate
streams, name surrogates and AF_UNIX entries. Private creation installs a
protected process-user DACL; existing private directories require qualification.
`create_directory_all` follows native inheritance and can leave ancestors
created before a later error. Hard-link publication uses a captured file and
refuses replacement; file removal matches the original link before disposition.
These operations do not supply a durability barrier.

`paths::create_private_file` creates a noninheritable handle under a protected
process-user DACL. The caller owns data write, sync and close. The pathname
`paths::publish_file` API distinguishes creation from replacement:
`ReplaceFileW` merges the existing destination ACL and metadata. A failed merge
can have changed the namespace; inspect both names and retain the surviving
prepared file. There is no fallback that discards the destination ACL.

## Locale readers

`LocaleSnapshot` shares an immutable native locale and never installs it.
Conversion reports consumed input and range failure independently. Windows
configuration floats use a private C locale, check remaining whitespace and
format with bounded native `%f`. CRT errno remains distinct from Win32 errors.

The POSIX current-thread capability installs numeric-C for one conversion and
restores the previous selection before freeing its temporary locale. Unsafe
acquisition requires excluding external mutation and lifetime changes; Windows
current-thread observation uses the same exclusion. See the
[PROGRAM locale contract](../program-std/NATIVE-CONTRACT.md#posix-locale-and-regular-expressions)
for configuration and regex composition.

## Windows regular-expression locale

`locale::regex::Locale` owns CRT classification and named ICU collation;
regex syntax and matching remain with PROGRAM. C collation is ordinal; NLS
classifies supplementary scalars.

Named collation loads system `icu.dll` on Windows 10 1903 and later. The older
1703–1809 split provider uses a same-thread COM reference; a failed combined
provider does not fall back. Modules remain pinned while individual collators
and sets close normally. Full language tags and exact alternate-sort mappings
preserve the selected culture; only ICU parent-data inheritance is allowed.
ICU data can differ from NLS and POSIX data.

The contraction inventory is bounded to 16,384 items, with 128 UTF-16 units and
64 scalars per entry. The adapter supplies the widths and membership needed
by the regex engine. See [Windows ICU](https://learn.microsoft.com/en-us/windows/win32/intl/international-components-for-unicode--icu-).

## Native library references

`library::Library::load` takes an absolute path and requires trusting the code,
dependencies and loader state. Unix uses `RTLD_NOW | RTLD_LOCAL`; Windows uses
the DLL directory and System32 without changing process search settings. Unix
`load_basename` explicitly opts into trusted loader search paths. Symbol
addresses and library-owned bytes stay within the live owning-thread reference.
`close` attempts release once; actual unloading depends on the native loader.
Windows errors retain their code; POSIX diagnostics retain a lossless prefix up
to 1 KiB and report truncation.

Windows `pin_for_process` irreversibly retains the original module mapping
through process exit. Use it before launching native work with no join API,
as in [Wintun](WINTUN.md). The original reference still closes normally; pinning
does not report callback completion.

## Windows calendars

`calendar::Calendar` covers the full GNUnet microsecond domain and formats
through bounded native UTF-16. `format_in` borrows a locale; `format` uses the
current selection. UTC zone fields are emitted explicitly. Local conversion uses
UCRT when available and Microsoft TZ or Windows dynamic-year metadata elsewhere.
Repeated hours use daylight bias; skipped hours use standard bias. Expanded
years keep their actual calendar/ISO values. Localized `%c` and `%x` outside
1900..9999 are unsupported. Unsupported format codes are rejected before native
formatting; see the [UCRT format vocabulary](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strftime-wcsftime-strftime-l-wcsftime-l).

`calendar::DateParser` retains LC_TIME names and a CRT locale snapshot under
native-locale mutation exclusion. It accepts ISO dates (omitted month/day mean
January/first day), localized ctime and native locale dates. Cultures with a
unique LCID use OLE Automation; supplemental cultures use named NLS pictures.
Named-calendar conversion preserves the era and calendar month until Gregorian
conversion; round-trip verification rejects normalized or out-of-era dates.
Supplemental data is shared after first load; OLE reads regional settings at
parse time. There is no fallback to the user's default culture. Native calendar
ranges and era data follow the installed provider.

Both UTC and local conversion accept expanded ISO years with checked fields.
Parsing rejects NUL and trailing ISO text and never changes locale, time zone
or system time. OLE HRESULT, Win32 status and CRT errno remain separate. See
[calendar conversion](https://learn.microsoft.com/en-us/windows/win32/intl/convertcaldatetimetosystemtime)
and [year-specific timezone rules](https://learn.microsoft.com/en-us/windows/win32/api/timezoneapi/nf-timezoneapi-gettimezoneinformationforyear)
for native inputs, and [PROGRAM input](../program-std/NATIVE-CONTRACT.md#absolute-calendar-input)
for command-facing behavior.

## Local command and path bytes

`os_bytes` borrows Unix bytes and Unicode strings, preserving isolated Windows
surrogates as canonical WTF-8. Decoding checks that representation before native
construction and preserves NUL for the final consumer to qualify. The encoding
is local to native arguments and paths, separate from wire and text encodings.
`strip_ascii_prefix` borrows the native suffix and preserves its code units.

## Process standard streams

`stdio::stdin_file` and `stdout_file` duplicate the original OS routes for
binary I/O. Capture stdin before buffered reads. `stdin_ready` polls Unix
descriptors or peeks Windows pipes without consuming bytes. Windows
`cancel_synchronous_read` requests cancellation on the retained worker handle;
the read and original file close have independent outcomes. The
[PROGRAM I/O host](../program-std/BINARY_IO.md) owns blocking execution and
retirement. `filesystem::close` reports one consuming native close attempt.

`stdio::Output` binds the original stdout route. Files and pipes retain bytes;
Windows consoles use bounded UTF-16 without splitting scalars. Hold its handle
and buffer through actual blocking completion. Flush is not a durability barrier.
For child launch, `Stdio` distinguishes inherited, closed, NUL and borrowed
routes. `PreparedStderr` captures file/pipe routes, selects NUL for character
devices and preserves absent stderr.

Windows `ProcessStderr` requires unsafe acquisition under process-wide stream
quiescence. It installs two independent owners from the borrowed file: an
inheritable Win32 standard handle and binary UCRT fd2. Dropping the caller's file
or capability leaves both live; `GetStdHandle` borrows the installed native
owner. Temporary CRT descriptors stay above the standard slots, and preparation
restores their native table values. Replacement installs CRT before publishing
Win32 because CRT operations can affect that table. `InstallationError` reports
the failed phase and any separate restoration/publication error; failure does
not imply rollback.

`detach_console` uses the same installation rules, preserving file, pipe and
absent stderr. It refuses native slot aliases before making changes. Call with
flushed streams before starting handlers and async users, with no cached
native handles. [FreeConsole resets control handlers](https://learn.microsoft.com/en-us/windows/console/setconsolectrlhandler);
register them afterward. Later failure identifies its failed stage.

## Windows private process pipes

`pipe::Endpoint` accepts only canonical local names generated from OS entropy.
`PrivateSecurityDescriptor` supplies a protected process-token-owner DACL and
noninheritable attributes. The endpoint name is just a location.
`ProcessIdentity` qualifies a connected peer against a held original process
object rather than reopening a numeric PID. Higher layers own
[async channels](../service-runtime/PROCESS.md) and
[bootstrap policy](../service-startup/README.md#windows-parent-bootstrap).

`request_cancellation` reports only the native request outcome. I/O ownership
continues until completion returns the original buffer and OVERLAPPED loan;
see [CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/fileio/cancelioex-func).

## Windows socket activation

The [native transfer contract](SOCKET-ACTIVATION.md) defines one-shot listener
publication, import and failure retirement for a suspended original child.

## Entropy

`entropy::fill_native` uses the OS CSPRNG, clearing the buffer and returning
the original provider error on failure. `fill` exposes the same cause through
I/O errors. For engines, `NativeEntropy` implements `gnunet_types::Entropy`
and retains its first native error for `take_error`.

## Text input

`stdio::TextInput` owns the original input file. Windows consoles use bounded
[`ReadConsoleW`](https://learn.microsoft.com/en-us/windows/console/readconsole)
conversion without changing the console mode or code page. Redirected input and
Unix retain raw bytes. [PROGRAM binary I/O](../program-std/BINARY_IO.md)
owns the capacity-one worker, cancellation and actual exit.

## Special entry removal

`filesystem::Directory::remove_special` removes a selected symlink, socket, pipe
or other special link without following it, and refuses ordinary files and
directories. The caller excludes concurrent replacement. Unix unlinks relative
to the original directory; Windows applies disposition to the captured link.
