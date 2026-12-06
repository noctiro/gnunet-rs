#ifndef GNUNET_NODE_SDK_H
#define GNUNET_NODE_SDK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct GnNode GnNode;
typedef struct GnVpn GnVpn;

typedef struct GnBytes {
    const uint8_t *data;
    size_t len;
} GnBytes;

typedef struct GnNodeOptions {
    GnBytes state_dir;
    GnBytes ipc_dir;
    GnBytes config_file;
    GnBytes bootstrap_data_dir;
    GnBytes tcp_bind;
    GnBytes udp4_bind;
    GnBytes udp6_bind;
    GnBytes dns_servers;
    uint32_t peer_mode;
    uint32_t startup_timeout_ms;
    uint32_t drain_timeout_ms;
} GnNodeOptions;

typedef struct GnNodeSnapshot {
    uint32_t phase;
    uint32_t has_ready;
    /* The peer identity at initial readiness. */
    uint8_t peer[32];
    uint16_t unix_mtu; /* Zero when the UNIX communicator is disabled. */
    size_t listener_count; /* IP listeners present at initial readiness. */
} GnNodeSnapshot;

typedef struct GnNodeListener {
    uint8_t transport;
    uint8_t family; /* 4 for IPv4, 6 for IPv6. */
    uint16_t port;
    uint32_t scope_id;
    uint32_t flow_info;
    /* Address octets in network order. IPv4 uses the first four octets;
     * remaining octets, scope_id and flow_info are zero. Integers are native. */
    uint8_t address[16];
} GnNodeListener;

typedef struct GnVpnOptions {
    uint32_t packet_source;
    uint16_t maximum_packet;
    uint16_t ingress_packets;
} GnVpnOptions;

#if !defined(_WIN32)
typedef struct GnSocketProtection {
    void *context;
    int32_t (*protect)(void *context, int32_t socket_fd);
    void (*release)(void *context);
} GnSocketProtection;
#endif

typedef struct GnVpnToken {
    uint64_t epoch;
    uint64_t revision;
} GnVpnToken;

typedef struct GnVpnPrefix {
    uint8_t family; /* 0 for absent, 4 or 6 for IP. */
    uint8_t bits;
    uint8_t network[16];
    uint8_t interface_address[16];
} GnVpnPrefix;

typedef struct GnVpnCommand {
    uint32_t kind;
    uint32_t mtu;
    GnVpnToken token;
    GnVpnPrefix ipv4;
    GnVpnPrefix ipv6;
    uint32_t packet_len;
    uint32_t remaining_ms; /* Advisory snapshot; not a native submission deadline. */
} GnVpnCommand;

enum {
    GNUNET_NODE_OK = 0,
    GNUNET_NODE_INVALID = 1,
    GNUNET_NODE_SETUP_ERROR = 2,
};

enum {
    GNUNET_NODE_PEERS_LISTENING = 1,
    GNUNET_NODE_PEERS_OUTBOUND_TCP = 2,
};

enum {
    GNUNET_VPN_APPLICATION_PACKETS = 1,
    GNUNET_VPN_UNIX_DESCRIPTOR = 2,
};

enum {
    GNUNET_VPN_APPLY_ROUTES = 1,
    GNUNET_VPN_REMOVE_ROUTES = 2,
    GNUNET_VPN_WRITE_PACKET = 3,
    GNUNET_VPN_CLOSED = 4,
};

enum {
    GNUNET_VPN_ROUTES_INSTALLED = 1,
    GNUNET_VPN_ROUTES_REMOVED = 2,
    GNUNET_VPN_ROUTES_FAILED = 3,
    GNUNET_VPN_ROUTES_FAILED_ABSENT = 4,
    GNUNET_VPN_PACKET_WRITTEN = 1,
    GNUNET_VPN_PACKET_UNSENT = 2,
    GNUNET_VPN_PACKET_UNKNOWN = 3,
    GNUNET_VPN_WAIT = 3,
    GNUNET_VPN_WOULD_BLOCK = 4,
    GNUNET_VPN_EXPIRED = 5,
    GNUNET_VPN_RETIRED = 6,
};

enum {
    GNUNET_NODE_STARTING = 0,
    GNUNET_NODE_READY = 1,
    GNUNET_NODE_STOPPING = 2,
    GNUNET_NODE_STOPPED = 3,
    GNUNET_NODE_FAILED = 4,
};

enum {
    GNUNET_NODE_LISTENER_TCP = 1,
    GNUNET_NODE_LISTENER_UDP = 2,
    GNUNET_NODE_LISTENER_QUIC = 3,
    GNUNET_NODE_LISTENER_HTTP3 = 4,
};

/* All ranges contain UTF-8 without a NUL terminator. Empty optional ranges
 * are permitted and may have a null pointer. Paths are absolute; state_dir
 * and ipc_dir are existing private directories. config_file is an optional
 * GNUnet configuration file. bootstrap_data_dir optionally selects an
 * absolute, stable application resource directory whose hellos child supplies
 * PEERSTORE bootstrap records. Select an explicit peer_mode for either start
 * entry point. In LISTENING each bind is optional; the binds and config_file
 * must select at least one peer communicator together. Bind strings contain
 * numeric IP:port, with brackets for IPv6.
 * OUTBOUND_TCP requires all three binds to be empty and ignores configured
 * peer listeners. Direct-IP DHTU must be disabled in configuration.
 * dns_servers is an optional whitespace-separated list of numeric endpoints
 * or bare numeric IP addresses (port 53). IPv6 interface scopes are numeric.
 * Both timeouts must be positive. All inputs are copied before start returns.
 * On failure, *out is null. A successful start transfers one GnNode owner.
 */
int32_t gnunet_node_start(const GnNodeOptions *options, GnNode **out);

/* The application owns detour routing or socket protection for all upstream
 * traffic throughout the VPN. Establish it before any node sockets open.
 * Application packets require a positive ingress_packets. Descriptor mode sets ingress_packets
 * to zero; the kernel owns the receive queue. Supply two distinct writable
 * output slots; on failure both handles are null. The original controller
 * exists while the node is starting, so the provider can service route commands
 * before waiting for node readiness.
 */
int32_t gnunet_node_start_with_vpn(const GnNodeOptions *options, const GnVpnOptions *vpn_options,
                                  GnNode **out, GnVpn **vpn_out);

#if !defined(_WIN32)
/* A live context and both callbacks are required. Valid protection transfers
 * one original context to Rust, including on option or startup failure.
 * protect borrows each original Internet socket before its first native use.
 * Return 1 on success; every other result rejects that socket. The callback
 * never closes the fd or retains it after returning. The callbacks may run
 * on the node worker and the context must remain live until release.
 */
int32_t gnunet_node_start_with_protected_vpn(const GnNodeOptions *options,
                                            const GnVpnOptions *vpn_options,
                                            const GnSocketProtection *protection,
                                            GnNode **out, GnVpn **vpn_out);
#endif

/* One consumer claims complete commands. Application packet mode requires
 * capacity >= maximum_packet on every call. Descriptor mode can pass null/0.
 * timeout_ms is an observation wait, zero polls immediately. WAIT has no
 * command. A copied write carries the original immutable packet and token.
 */
int32_t gnunet_vpn_next(const GnVpn *vpn, uint32_t timeout_ms, GnVpnCommand *command,
                        uint8_t *packet, size_t capacity);

/* Check the original token after preparing native arguments, just before an
 * install or write. EXPIRED reports the original deadline; RETIRED reports
 * cancellation, fencing or source retirement. INVALID means the token does
 * not identify a current claim. The check does not consume the claim. Keep
 * its exact completion, and always retire any original native settings. */
int32_t gnunet_vpn_check_submission(const GnVpn *vpn, GnVpnToken token);

/* Echo the original command token and a settled native outcome. Error details
 * are optional UTF-8 for failed operations. Removal asserts absence of the
 * original routes, including effects from late platform callbacks. RETIRED
 * means the source has closed or a successful install only owes cleanup.
 */
int32_t gnunet_vpn_route_complete(const GnVpn *vpn, GnVpnToken token, uint32_t outcome,
                                 GnBytes diagnostic);
#if !defined(_WIN32)
/* Successful install in descriptor mode. Rust duplicates the original live
 * nonblocking raw IP descriptor during this call. RETIRED leaves the original
 * resource with the application for cleanup and does not retain a duplicate.
 */
int32_t gnunet_vpn_install_descriptor(const GnVpn *vpn, GnVpnToken token, int32_t fd);
#endif
int32_t gnunet_vpn_write_complete(const GnVpn *vpn, GnVpnToken token, uint32_t outcome,
                                 GnBytes diagnostic);
/* Submit one complete raw packet in application mode. WOULD_BLOCK preserves
 * application ownership. Packets are copied only after admission.
 */
int32_t gnunet_vpn_receive(const GnVpn *vpn, const uint8_t *packet, size_t size);
/* Permanently fence new packet I/O on this handle. Idempotent. Original routing
 * commands and claimed writes can still complete. Request node stop separately
 * and continue servicing route commands through native retirement.
 */
int32_t gnunet_vpn_fence(const GnVpn *vpn);
/* Fence the source. Report routes_absent=1 only after actual native removal. */
int32_t gnunet_vpn_revoke(const GnVpn *vpn, uint32_t routes_absent, GnBytes diagnostic);

/* Release this control handle. Exclude destruction from all other calls.
 * For orderly stop, request node stop, service final native route commands,
 * then join/destroy the node and release the original control handle.
 */
void gnunet_vpn_destroy(GnVpn *vpn);

/* Stops are idempotent. The handle remains live while readiness and retirement
 * are observed. Stop, network notification, snapshot and error may run
 * concurrently. Exclude destroy from all other access to the same handle.
 */
int32_t gnunet_node_stop(GnNode *node);

/* Request an address rescan of a starting or running worker. Returns once the
 * notification is accepted. Pending notices may be coalesced. This is a no-op
 * for workers that are stopping or terminal.
 */
int32_t gnunet_node_notify_network_change(const GnNode *node);

/* Supply the current network's DNS endpoints in the same UTF-8 syntax as
 * GnNodeOptions.dns_servers. An empty range revokes upstreams. The worker
 * copies the list and can coalesce updates before applying it. Also requests
 * an address rescan. A stopping or terminal worker discards the snapshot.
 */
int32_t gnunet_node_set_dns_servers(const GnNode *node, GnBytes dns_servers);

/* Copy the current phase and metadata from the first readiness observation.
 * Check has_ready before reading readiness fields. The initial observation is
 * retained through stop and failure. */
int32_t gnunet_node_snapshot(const GnNode *node, GnNodeSnapshot *out);

/* Copy every IP listener from initial readiness in transport and bind order.
 * Size the caller's storage from a snapshot with has_ready set. No copy is
 * made before readiness or when capacity is insufficient; returns INVALID.
 * A null output is accepted only for an empty inventory with zero capacity.
 * Additional slots beyond listener_count are left untouched. */
int32_t gnunet_node_listeners(const GnNode *node, GnNodeListener *out, size_t capacity);

/* Returns the total UTF-8 diagnostic length. Copies at most capacity bytes
 * without adding a NUL terminator. Query with a null pointer and zero capacity.
 * Read the complete byte range to decode UTF-8. A terminal failure is immutable.
 */
size_t gnunet_node_error(const GnNode *node, uint8_t *out, size_t capacity);

/* Consumes the handle, requests stop and joins the original worker. Runs on
 * a background queue. A null handle is accepted.
 */
void gnunet_node_destroy(GnNode *node);

#ifdef __cplusplus
}
#endif

#endif
