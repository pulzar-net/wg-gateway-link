"""Per-model gateway behaviour: a catalog, supplied at deploy.

A gateway's `model` names an entry. The entry says which command reports its
status, which restarts its service, and which port its own web UI listens on.
Adding a model is adding an entry; there is no class per model.

    GATEWAY_MODELS_PATH   a JSON file of entries (the Helm chart mounts
                          `models` from its values); unset, the generic
                          catalog shipped beside this file

    {
      "<model>": {
        "label": "Human name",
        "serviceName": "unit-or-init-script",
        "uiPort": 443,                      # null: no web UI to proxy
        "statusCommand": "...",            # optional; default systemd
        "restartCommand": "..."            # optional; default systemd
      }
    }

Keys starting with `$` are comments.
"""

import json
import os
from dataclasses import dataclass
from pathlib import Path

_BUNDLED = Path(__file__).resolve().parent / 'models.json'


def _read():
    path = Path(os.getenv('GATEWAY_MODELS_PATH') or _BUNDLED)
    return json.loads(path.read_text())


@dataclass(frozen=True)
class GatewayAdapter:
    key: str
    label: str
    service_name: str
    # Local port the gateway's own web UI listens on, if it has one.
    default_ui_port: int | None
    status: str | None = None
    restart: str | None = None

    def status_command(self) -> str:
        return self.status or f'systemctl is-active {self.service_name}; uptime; df -h /'

    def restart_command(self) -> str:
        return self.restart or f'systemctl restart {self.service_name}'


def load(raw):
    return {
        key: GatewayAdapter(
            key=key,
            label=entry['label'],
            service_name=entry['serviceName'],
            default_ui_port=entry.get('uiPort'),
            status=entry.get('statusCommand'),
            restart=entry.get('restartCommand'),
        )
        for key, entry in raw.items()
        if not key.startswith('$')
    }


ADAPTERS = load(_read())


def for_model(model: str) -> GatewayAdapter:
    adapter = ADAPTERS.get(model)
    if adapter is None:
        raise KeyError(f'Unknown gateway model: {model}')
    return adapter
