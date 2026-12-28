# Contributing

Issues and pull requests are welcome. For a security problem, see
[SECURITY.md](SECURITY.md) instead of opening an issue.

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[test]'
python tests/run.py            # or: python tests/run.py reach auth
```

Python 3.11 or later. Each `tests/test_*.py` is a plain script that raises on
a failure; `tests/run.py` runs each in its own interpreter, because the
service reads its configuration once at start.

## Changes

- Anything that decides whether a call, an address or a credential is
  accepted fails closed.
- No vendor code. A device's sign-in belongs in a login recipe, a device's
  commands in the models catalog, a deploy's extras in a plugin.
- A credential is used once and dropped. Never log it, never return it,
  never put it in a URL.
- A new route goes in `spec/openapi.yaml` in the same change; CI checks that
  every route is there.
- Keep comments short; the background goes in `docs/`.
