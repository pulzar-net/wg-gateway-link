"""Reachability guard.

Every address this service connects to arrives from the caller, and this
process is the one holding the tunnel's route. Every SSH connect, proxied
request and peer set checks the address against the allowed ranges first;
otherwise one bad record turns this service into an SSRF pivot onto
everything the tunnel reaches.

  GATEWAY_VPN_CIDRS      the ranges gateways live in, comma-separated.
                         Required: unset, nothing is reachable.
  GATEWAY_CLUSTER_CIDRS  ranges subtracted from them, whatever they are
                         (default: k3s's pod and service ranges).
  WIREGUARD_HUB_ADDRESS  the hub's own tunnel address, which is this pod and
                         never a gateway.

Loopback, link-local (cloud metadata), multicast and unspecified addresses
are refused even when a configured range contains them.
"""

import ipaddress
import os


def _env_list(name, default=''):
    return [c.strip() for c in os.getenv(name, default).split(',') if c.strip()]


GATEWAY_VPN_CIDRS = _env_list('GATEWAY_VPN_CIDRS')
CLUSTER_CIDRS = _env_list('GATEWAY_CLUSTER_CIDRS', '10.42.0.0/16,10.43.0.0/16')
HUB_ADDRESS = os.getenv('WIREGUARD_HUB_ADDRESS', '').strip()

_ALLOWED = [ipaddress.ip_network(c, strict=False) for c in GATEWAY_VPN_CIDRS]
_CLUSTER = [ipaddress.ip_network(c, strict=False) for c in CLUSTER_CIDRS]
_SELF = [ipaddress.ip_interface(HUB_ADDRESS).ip] if HUB_ADDRESS else []


class UnreachableHost(Exception):
    pass


def parse(cidrs):
    return [ipaddress.ip_network(c.strip(), strict=False) for c in cidrs if c.strip()]


def _never(address):
    return (address.is_loopback or address.is_link_local or address.is_multicast
            or address.is_unspecified or address.is_reserved)


def check(host, allowed=None, excluded=None, own=None):
    """The address, when `host` is a literal IP inside an allowed range;
    UnreachableHost otherwise.

    `allowed`, `excluded` and `own` exist for the tests, and `allowed` also
    narrows a check the service has already passed with its own ranges: the
    tunnel speed test takes WireGuard addresses only.
    """
    allowed = _ALLOWED if allowed is None else allowed
    excluded = _CLUSTER if excluded is None else excluded
    own = _SELF if own is None else own
    if not host:
        raise UnreachableHost('Gateway has no management address')
    try:
        # Literal IPs only: a hostname would let DNS decide the target after
        # the check has already passed.
        address = ipaddress.ip_address(str(host))
    except ValueError:
        raise UnreachableHost(f'Management address must be a literal IP: {host}')
    if not allowed:
        raise UnreachableHost('No gateway ranges are configured (GATEWAY_VPN_CIDRS)')
    if not any(address in network for network in allowed):
        raise UnreachableHost(f'{address} is outside the gateway VPN')
    if any(address in network for network in excluded):
        raise UnreachableHost(f'{address} is inside the cluster')
    # A subnet's network and broadcast addresses name no gateway, and the
    # hub's is this pod.
    if _never(address) or address in own or any(
            address in network and network.num_addresses > 2
            and address in (network.network_address, network.broadcast_address)
            for network in allowed):
        raise UnreachableHost(f'{address} is not a gateway address')
    return address
