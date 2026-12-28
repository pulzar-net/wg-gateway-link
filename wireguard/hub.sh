#!/bin/sh
#
# The management tunnel's hub: WireGuard in gateway-link's pod.
#
# Runs as the sidecar, the only container in the pod with NET_ADMIN. It shares
# the pod's network namespace with gateway-link, so wg0 and the route to the
# tunnel subnet it installs are gateway-link's routes too — which is the whole
# point: gateway-link reaches a gateway at its tunnel address directly.
#
# It holds no idea of which gateways exist. The caller pushes the peer set to
# gateway-link, which writes it to the shared directory; this applies whatever
# is there and writes the interface's view back beside it:
#
#   $DIR/peers.json    {"version": "...", "peers": [{"publicKey", "address"}]}
#   $DIR/status.json   {"version": "<applied>", "peers": {"<key>": {...}}}
#
# `version` is echoed so the caller can tell the hub holds a stale set (after
# a pod restart without a volume it holds none) and push again.

set -eu

DIR="${WIREGUARD_STATE_DIR:-/run/wireguard}"
IFACE=wg0
KEY="${WIREGUARD_PRIVATE_KEY_FILE:-/etc/wireguard-hub/private.key}"
PORT="${WIREGUARD_LISTEN_PORT:-51820}"
ADDRESS="${WIREGUARD_HUB_ADDRESS:?the hub address, e.g. 100.96.0.1/16}"
INTERVAL="${WIREGUARD_SYNC_INTERVAL:-5}"

log() { echo "wireguard-hub: $*"; }

# With WIREGUARD_GENERATE_KEY=1 the hub makes its own key on first start, on
# its own volume, and reports the public half (status.json) for the caller to
# hand to gateways. Nobody ever holds the private half but this container.
# Otherwise the key is supplied at deploy, as a secret mounted read-only.
if [ ! -s "${KEY}" ] && [ "${WIREGUARD_GENERATE_KEY:-0}" = "1" ]; then
    mkdir -p "$(dirname "${KEY}")"
    ( umask 077 && wg genkey > "${KEY}.tmp" && mv "${KEY}.tmp" "${KEY}" ) \
        && log "generated this hub's key"
fi

[ -s "${KEY}" ] || { log "no hub private key at ${KEY}; the tunnel cannot start"; exec sleep infinity; }
PUBLIC_KEY="$(wg pubkey < "${KEY}")"

mkdir -p "${DIR}"

# Kernel WireGuard. The node's kernel has it built in; nothing is loaded here.
ip link del dev "${IFACE}" 2>/dev/null || true
ip link add dev "${IFACE}" type wireguard
wg set "${IFACE}" private-key "${KEY}" listen-port "${PORT}"
# The /16 on the interface is the route to every gateway: one connected route,
# and WireGuard's per-peer allowed IPs decide which peer a packet goes to.
ip address add "${ADDRESS}" dev "${IFACE}"
ip link set "${IFACE}" up
log "listening on udp/${PORT} as ${ADDRESS}"

# ── the firewall ─────────────────────────────────────────────────────────
#
# Nothing forwarded, and nothing a gateway starts gets in: see netguard.sh.
# NETGUARD_INTERFACES names every tunnel in this pod's namespace (default
# wg0); a deploy whose pod holds another tunnel too names it as well.
# Split on spaces but never globbed: tun* is a pattern for nft, not the shell.
# shellcheck disable=SC2086
( set -f; "$(dirname "$0")/../netguard.sh" ${NETGUARD_INTERFACES:-wg0} )

# ── people's devices on the network ──────────────────────────────────────
#
# A person's device is a peer that may open connections to its organization's
# gateways (device-rules.sh, applied with each peer set below). A gateway's
# tunnel should admit only the hub's address (the hub's /32 as its only
# allowed IP), so what a device sends a gateway leaves the hub
# from the hub's address, and the replies find their way back by conntrack.
# Only what crosses wg0 to wg0 is rewritten, and only a device's packets ever
# get that far; this pod's own connections to gateways are not forwarded and
# are untouched. A failure here costs the devices, never the gateways.
if nat_error="$(nft -f - 2>&1 <<NAT
table ip gateway_link_nat
delete table ip gateway_link_nat
table ip gateway_link_nat {
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        iifname "${IFACE}" oifname "${IFACE}" masquerade
    }
}
NAT
)"; then
    log "devices reach gateways from ${ADDRESS%/*}"
else
    log "ERROR: no address translation for devices; they cannot reach gateways: ${nat_error}"
fi

apply_devices() {
    rules="$(mktemp)"
    nft_error=""
    if sh "$(dirname "$0")/device-rules.sh" "$1" "${IFACE}" > "${rules}" \
            && nft_error="$(nft -f "${rules}" 2>&1)"; then
        log "device rules for $(jq '[.peers[] | select(.reach)] | length' "$1") devices"
    else
        # Closed, not stale: a rule left from the last set could be a device
        # still reaching a gateway that has since left its organization.
        nft flush chain inet gateway_link vpn_devices 2>/dev/null || true
        log "ERROR: could not apply device rules; devices reach nothing: ${nft_error}"
    fi
    rm -f "${rules}"
}

applied=""
conf="$(mktemp)"
trap 'rm -f "${conf}"; ip link del dev "${IFACE}" 2>/dev/null' EXIT INT TERM

while :; do
    if [ -s "${DIR}/peers.json" ]; then
        version="$(jq -r '.version // ""' "${DIR}/peers.json" 2>/dev/null || echo)"
        if [ -n "${version}" ] && [ "${version}" != "${applied}" ]; then
            # syncconf makes the interface match this file exactly: new peers
            # are added, removed ones dropped, and live sessions of the rest
            # are left alone. "Exactly" includes the interface section, so the
            # private key is repeated — omitted, it would be cleared. The file
            # is mktemp's 0600 and this container is the only one that sees it.
            {
                printf '[Interface]\nPrivateKey = %s\nListenPort = %s\n' "$(cat "${KEY}")" "${PORT}"
                jq -r '.peers[] | "\n[Peer]\nPublicKey = \(.publicKey)\nAllowedIPs = \(.address)/32"' \
                    "${DIR}/peers.json"
            } > "${conf}"
            if wg syncconf "${IFACE}" "${conf}"; then
                applied="${version}"
                log "applied peer set ${version} ($(jq '.peers | length' "${DIR}/peers.json") peers)"
            else
                log "could not apply peer set ${version}"
            fi
            # After the peers, whichever way that went: the rules name only
            # addresses, and a device that is no longer a peer sends nothing.
            apply_devices "${DIR}/peers.json"
        fi
    fi

    # `wg show dump`: the interface line, then one line per peer —
    # key, psk, endpoint, allowed-ips, latest-handshake, rx, tx, keepalive.
    wg show "${IFACE}" dump | tail -n +2 | jq -R -s --arg version "${applied}" --arg publicKey "${PUBLIC_KEY}" '
        {version: $version,
         publicKey: $publicKey,
         peers: (split("\n") | map(select(length > 0) | split("\t")) |
                 map({key: .[0], value: {
                     endpoint: (if .[2] == "(none)" then null else .[2] end),
                     latestHandshake: (.[4] | tonumber),
                     rx: (.[5] | tonumber),
                     tx: (.[6] | tonumber)}}) | from_entries)}' \
        > "${DIR}/status.json.tmp" && mv "${DIR}/status.json.tmp" "${DIR}/status.json"

    sleep "${INTERVAL}"
done
