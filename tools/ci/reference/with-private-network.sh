#!/bin/sh
# Run the selected comparison unprivileged with only loopback available.
set -eu
case ${1-} in
    resolver|dht|gns|gns_local|gns_local_delegation|nat_test|dns_caller|peer_tcp|peer_udp|peer_quic) profile=$1; shift ;;
    *) echo "usage: $0 <resolver|dht|gns|gns_local|gns_local_delegation|nat_test|dns_caller|peer_tcp|peer_udp|peer_quic> command [args ...]" >&2; exit 2 ;;
esac
if [ "$#" -eq 0 ]; then
    echo "missing comparison command" >&2
    exit 2
fi
fixtures=$(dirname "$0")
uid=$(id -u)
gid=$(id -g)
parent_netns=$(stat -Lc %i /proc/self/ns/net)
if [ "$uid" = 0 ]; then
    echo "run the comparison as the unprivileged CI user" >&2
    exit 1
fi
set -- -- /bin/sh -ec '
    PATH=/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin:/run/current-system/sw/sbin
    profile=$1 fixtures=$2 uid=$3 gid=$4 parent_netns=$5
    shift 5
    test "$(stat -Lc %i /proc/self/ns/net)" != "$parent_netns"
    ip link set dev lo up
    if [ "$profile" = resolver ]; then
        mount -o bind,ro -- "$fixtures/resolver.hosts" /etc/hosts
        mount -o bind,ro -- "$fixtures/resolver.resolv.conf" /etc/resolv.conf
        printf "53\n" > /proc/sys/net/ipv4/ip_unprivileged_port_start
    fi
    exec setpriv --reuid "$uid" --regid "$gid" --clear-groups --bounding-set=-all \
        --no-new-privs --reset-env -- /usr/bin/env "PATH=$PATH" "GNUNET_REFERENCE_PARENT_NETNS=$parent_netns" "$@"
' private-namespace "$profile" "$fixtures" "$uid" "$gid" "$parent_netns" "$@"
if [ "$profile" = resolver ]; then
    set -- --mount --propagation private "$@"
fi
unshare=$(PATH=/usr/bin:/run/current-system/sw/bin command -v unshare)
exec sudo -n "$unshare" --net "$@"
