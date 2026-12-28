"""Run every test_*.py here, each in its own interpreter, as CI does.

    python tests/run.py [name ...]

Each file is a plain script that raises on a failure. The service reads its
configuration once at import, so every file gets a fresh process with the
defaults below; a file that needs another instance starts its own.
"""

import glob
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))

ENV = {
    'GATEWAY_VPN_CIDRS': '100.96.0.0/16,10.0.0.0/8',
    'LOG_LEVEL': 'WARNING',
    # The device-session tests send secrets inline; test_grants.py and
    # openbao_live.py cover grants.
    'CREDENTIAL_INLINE_SECRETS': '1',
    'PYTHONDONTWRITEBYTECODE': '1',
    'PYTHONUNBUFFERED': '1',
}


def main(names):
    files = sorted(glob.glob(os.path.join(HERE, 'test_*.py')))
    if names:
        files = [f for f in files if os.path.basename(f)[5:-3] in names
                 or os.path.basename(f) in names]
    failed = []
    for path in files:
        name = os.path.basename(path)
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, **ENV, 'GATEWAY_EPHEMERAL_DIR': os.path.join(tmp, 'keys'),
                   'WIREGUARD_STATE_DIR': os.path.join(tmp, 'wireguard'),
                   'SESSION_SEAL_KEY_FILE': os.path.join(tmp, 'seal.key')}
            started = time.monotonic()
            result = subprocess.run([sys.executable, path], cwd=HERE, env=env,
                                    capture_output=True, text=True, timeout=600)
        took = time.monotonic() - started
        if result.returncode == 0:
            print(f'pass  {name}  ({took:.1f}s)')
        else:
            failed.append(name)
            print(f'FAIL  {name}  ({took:.1f}s)\n{result.stdout}\n{result.stderr}')
    print(f'\n{len(files) - len(failed)} passed, {len(failed)} failed')
    return 1 if failed or not files else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
