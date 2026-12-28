#!/bin/sh
#
# The two nftables rules every pod that reaches gateways carries.
#
#   netguard.sh IFACE...        e.g.  netguard.sh wg0
#
# Runs with NET_ADMIN in the pod's network namespace, from hub.sh (or as an
# init container of a pod whose tunnel client is somebody else's image).
# Rules installed in a pod's namespace hold for the pod's life, whichever
# container put them there.
#
# Interface names are matched as strings, so a rule naming tun* holds from the
# moment a VPN client raises the interface, even though it does not exist when
# this runs.
#
#   NETGUARD_ALLOW_INBOUND   "IFACE:PORT ..." new TCP connections allowed in
#                            from a tunnel (default none), for a plugin that
#                            listens on one
#
# Failures are loud and not fatal. Management of a whole network runs through
# the pod; refusing to start would turn a missing defense-in-depth layer into
# an outage. But it must never pass silently, and it carries nft's own reason.

set -u

[ "$#" -gt 0 ] || { echo "netguard: name at least one interface" >&2; exit 2; }
# The names are spliced into an eval below, so they are held to what an
# interface pattern can be.
for iface in "$@"; do
    case "${iface}" in
        ''|*[!A-Za-z0-9_.+*-]*) echo "netguard: not an interface name: ${iface}" >&2; exit 2 ;;
    esac
done

log() { echo "netguard: $*"; }

# ── nothing is forwarded ──────────────────────────────────────────────────
#
# A tunnel interface carries a whole subnet and every gateway is a /32 inside
# it, so a packet from one gateway to another is an ordinary forward out the
# same interface, and WireGuard would carry it: the source is inside the
# sending peer's allowed IPs and the destination selects the receiving peer.
# A gateway's own config keeps it from trying, but that config is on hardware
# on somebody else's roof, and it is the first thing an attacker who has one
# gateway would change. This is what decides whether they got one or all.
#
# Everything, not just tunnel to tunnel: this pod originates its own traffic
# and routes nothing for anyone.
#
# The one way through is the `vpn_devices` chain, empty here and on every pod but
# a WireGuard hub, where hub.sh fills it with the forwards a person's device
# on the network may make: to the gateways its peer entry names, nothing else.
# Empty, it changes nothing above. Jumped to once: a restarted container
# re-runs this in the same namespace.
if nft_error="$( { nft add table inet gateway_link \
                   && nft add chain inet gateway_link forward \
                        '{ type filter hook forward priority 0; policy drop; }' \
                   && nft add chain inet gateway_link vpn_devices \
                   && { nft list chain inet gateway_link forward 2>/dev/null | grep -q 'jump vpn_devices' \
                        || nft add rule inet gateway_link forward jump vpn_devices ; } ; } 2>&1 )"; then
    log "forwarding blocked"
else
    log "ERROR: could not install the forwarding block -- gateways are NOT isolated from each other: ${nft_error}"
fi

# ── gateways cannot open connections into this pod ────────────────────────
#
# The app listens on every interface, so without this a gateway could connect
# to it over the tunnel. Every exchange is this pod calling out and the
# gateway answering, so from a tunnel only replies come in, except the ports
# NETGUARD_ALLOW_INBOUND names. WireGuard's own handshakes arrive on the pod's
# ordinary interface and are untouched.
rules="nft add chain inet gateway_link input '{ type filter hook input priority 0; policy accept; }'"
for iface in "$@"; do
    rules="${rules} && nft add rule inet gateway_link input iifname '\"${iface}\"' ct state established,related accept"
done
for allow in ${NETGUARD_ALLOW_INBOUND:-}; do
    iface="${allow%:*}"
    port="${allow##*:}"
    case "${iface}" in
        ''|*[!A-Za-z0-9_.+*-]*) echo "netguard: not an interface name: ${iface}" >&2; exit 2 ;;
    esac
    case "${port}" in
        ''|*[!0-9]*) echo "netguard: not a port: ${port}" >&2; exit 2 ;;
    esac
    rules="${rules} && nft add rule inet gateway_link input iifname '\"${iface}\"' tcp dport ${port} ct state new accept"
done
for iface in "$@"; do
    rules="${rules} && nft add rule inet gateway_link input iifname '\"${iface}\"' drop"
done
if nft_error="$(eval "${rules}" 2>&1)"; then
    log "connections from $* into this pod blocked"
else
    log "ERROR: could not block connections from gateways into this pod: ${nft_error}"
fi
