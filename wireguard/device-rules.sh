#!/bin/sh
#
# The forwards people's devices may make, as an nft script for `nft -f`.
#
#   device-rules.sh PEERS_JSON IFACE
#
# A peer in peers.json with `reach` is a person's device; `reach` is the
# gateway addresses it may open connections to on this hub (its
# organization's, as the caller decided). Each device may open connections to those and receive the
# replies, and nothing else: the forward chain's policy is still drop
# (netguard.sh), so a gateway reaches no device and no gateway, and a device
# reaches no other device. The source address is the device's identity here
# because WireGuard admits a peer's packet only from that peer's own address.
#
# Devices that reach the same gateways share a rule, so the shared hub holds a
# rule per organization rather than per device.
#
# Whatever the file says, only dotted-quad addresses reach nft: peers.json is
# written by the application container, and the firewall must not be a way
# for it to say anything but addresses. The script starts by emptying the
# chain, so `nft -f` replaces the rules in one transaction or not at all.

set -eu

PEERS="${1:?peers.json}"
IFACE="${2:?interface}"

case "${IFACE}" in
    ''|*[!A-Za-z0-9_.-]*) echo "device-rules: not an interface name: ${IFACE}" >&2; exit 2 ;;
esac

jq -r --arg iface "${IFACE}" '
    def ip: type == "string" and test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$");
    "flush chain inet gateway_link vpn_devices",
    ([(.peers // [])[]
      | select(type == "object" and (.reach | type) == "array" and (.address | ip))
      | {address, reach: ([.reach[] | select(ip)] | unique)}
      | select(.reach | length > 0)]
     | group_by(.reach)[]
     | ([.[].address] | unique | join(", ")) as $from
     | (.[0].reach | join(", ")) as $to
     | "add rule inet gateway_link vpn_devices iifname \"\($iface)\" oifname \"\($iface)\" ip saddr { \($from) } ip daddr { \($to) } accept",
       "add rule inet gateway_link vpn_devices iifname \"\($iface)\" oifname \"\($iface)\" ip saddr { \($to) } ip daddr { \($from) } ct state established,related accept")
' "${PEERS}"
