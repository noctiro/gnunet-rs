#ifndef GNUNET_DNS_PROXY_SDK_H
#define GNUNET_DNS_PROXY_SDK_H

#include "gnunet_node.h"

#if defined(__BLOCKS__)
#ifdef __cplusplus
extern "C" {
#endif

typedef struct GnDnsProxy GnDnsProxy;
typedef struct GnDnsProxyPaths {
    GnBytes configuration;
    GnBytes resources;
    GnBytes binaries;
} GnDnsProxyPaths;

enum { GNUNET_DNS_START_UNAVAILABLE = 3 };

/* iOS/iPadOS 18+ and visionOS 2+ app extension entry. Lend the original
 * NEDNSProxyProvider object and a start block receiving an NSError on failure. Paths
 * are absolute UTF-8 and copied by the call. Success transfers one host handle
 * and ownership of the completion; the block can run before start returns.
 * If submission fails, *out is null and the caller completes its own block.
 * GNUNET_DNS_START_UNAVAILABLE means an abnormal exit prevents provider reuse.
 */
int32_t gnunet_dns_proxy_start(const GnDnsProxyPaths *paths, void *provider,
                               void (^completion)(void *error), GnDnsProxy **out);

/* Lend the original callback's provider and NEAppProxyFlow. The host retains
 * the flow on a true verdict. Returning false leaves it with NetworkExtension.
 */
int32_t gnunet_dns_proxy_accept(const GnDnsProxy *proxy, void *provider, void *flow);

/* Close admission from the original platform stop callback. A failed
 * submission asks the worker to terminate and reports failure. */
int32_t gnunet_dns_proxy_stop(const GnDnsProxy *proxy, void *provider, intptr_t reason);

enum {
    GNUNET_DNS_WORKER_RETURNED = 0,
    GNUNET_DNS_WORKER_SERVICE_ERROR = 1,
    GNUNET_DNS_WORKER_PANICKED = 2,
    GNUNET_DNS_WORKER_INVALID = 3
};
typedef struct GnDnsProxyExit {
    int32_t worker;
    uint8_t stop_completed;     /* The original native stop receipt was observed. */
    uint8_t resources_retired;  /* Admission is terminal and all native loans retired. */
    size_t diagnostic_len;
} GnDnsProxyExit;

/* Consume once, off the worker and its callbacks, after stop or failed start.
 * Copies a UTF-8 prefix of the service diagnostic into the optional buffer;
 * diagnostic_len counts copied bytes, without a NUL terminator. Worker exit,
 * native stop completion and native resource retirement are independent.
 * A platform stop completion requires confirmed resource retirement.
 * A panic or outstanding resources preclude reuse.
 */
GnDnsProxyExit gnunet_dns_proxy_finish(GnDnsProxy *proxy, uint8_t *diagnostic, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
#endif
