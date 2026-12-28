"""The firewall every gateway-reaching pod installs, run against a fake nft.

Pinned: both scripts parse (`sh -n`); netguard.sh issues exactly the rules
hub.sh used to issue inline -- forward policy drop, and from each tunnel
interface only established/related in -- for the interfaces it is given and no
others, plus the one jump to the vpn_devices chain a hub fills
(test_vpn_devices.py); a tun* pattern reaches nft as a pattern, never expanded
by the shell; an interface name that could smuggle shell into the eval is
refused; and new connections come in only on the ports
NETGUARD_ALLOW_INBOUND names, from the interface it names.

    python test_netguard.py
"""

import os
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NETGUARD = os.path.join(HERE, 'netguard.sh')
HUB = os.path.join(HERE, 'wireguard', 'hub.sh')


def run(*interfaces, cwd=None, env=None):
    with tempfile.TemporaryDirectory() as tmp:
        log = os.path.join(tmp, 'nft.log')
        fake = os.path.join(tmp, 'nft')
        with open(fake, 'w') as handle:
            handle.write(f'#!/bin/sh\necho "$*" >> {log}\n')
        os.chmod(fake, stat.S_IRWXU)
        result = subprocess.run(
            ['sh', NETGUARD, *interfaces], cwd=cwd or tmp, capture_output=True, text=True,
            env={**os.environ, **(env or {}), 'PATH': f'{tmp}:{os.environ["PATH"]}'})
        lines = open(log).read().splitlines() if os.path.exists(log) else []
        return result, lines


def main():
    for script in (NETGUARD, HUB):
        subprocess.run(['sh', '-n', script], check=True)

    with tempfile.TemporaryDirectory() as tmp:
        # A file named like the pattern: an unquoted expansion would turn
        # tun* into "tun0" and leave every other tun interface open.
        open(os.path.join(tmp, 'tun0'), 'w').close()
        result, lines = run('tun*', cwd=tmp)
    assert result.returncode == 0, result.stderr
    assert lines == [
        'add table inet gateway_link',
        'add chain inet gateway_link forward { type filter hook forward priority 0; policy drop; }',
        'add chain inet gateway_link vpn_devices',
        'list chain inet gateway_link forward',
        'add rule inet gateway_link forward jump vpn_devices',
        'add chain inet gateway_link input { type filter hook input priority 0; policy accept; }',
        'add rule inet gateway_link input iifname "tun*" ct state established,related accept',
        'add rule inet gateway_link input iifname "tun*" drop',
    ], lines

    _, lines = run('wg0', 'tun*', env={'NETGUARD_ALLOW_INBOUND': 'tun*:5201'})
    assert 'add rule inet gateway_link input iifname "wg0" drop' in lines
    assert 'add rule inet gateway_link input iifname "tun*" drop' in lines
    # A plugin's listener opens on the interface it names only, never on wg0.
    assert [l for l in lines if 'dport' in l] == [
        'add rule inet gateway_link input iifname "tun*" tcp dport 5201 ct state new accept'], lines
    for bad in ('tun*:22; reboot', 'wg0:$(id)', ':80'):
        result, lines = run('wg0', env={'NETGUARD_ALLOW_INBOUND': bad})
        assert result.returncode == 2, (bad, result)
    # Accepts before drops, or the drop would eat the replies.
    assert max(i for i, l in enumerate(lines) if 'accept' in l and 'iifname' in l) \
        < min(i for i, l in enumerate(lines) if l.endswith('drop') and 'iifname' in l)

    for bad in ('wg0; reboot', '$(id)', '', 'a b'):
        result, lines = run(bad)
        assert result.returncode == 2 and not lines, (bad, result, lines)

    result, lines = run()
    assert result.returncode == 2 and not lines

    print('netguard: ok')


if __name__ == '__main__':
    sys.exit(main())
