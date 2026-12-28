"""Plugins: code a deploy adds without forking this service.

    GATEWAY_LINK_PLUGINS=my_package.my_plugin,other_plugin

Each named module is imported at start and its `register(link)` called with
a Link. A plugin may add routes behind the same authentication as every
other route, start and stop background work with the service, and add fields
to /health. Build an image FROM this one with the plugin installed, and set
the variable. A plugin that fails to import or register stops the service
from starting: a deploy that asked for it must not run without it.
"""

import importlib
import logging
import os

log = logging.getLogger(__name__)


class Link:
    """What a plugin is given."""

    def __init__(self, app, router, reach):
        self.app = app
        # Routes added here are behind the caller check.
        self.router = router
        # reach.check: the guard every address must pass.
        self.check_reachable = reach.check
        self.startup = []
        self.shutdown = []
        self.health = []

    def on_startup(self, fn):
        self.startup.append(fn)
        return fn

    def on_shutdown(self, fn):
        self.shutdown.append(fn)
        return fn

    def health_fields(self, fn):
        """fn() -> dict, merged into /health."""
        self.health.append(fn)
        return fn


def load(link, names=None):
    names = names if names is not None else [
        n.strip() for n in os.getenv('GATEWAY_LINK_PLUGINS', '').split(',') if n.strip()]
    loaded = []
    for name in names:
        module = importlib.import_module(name)
        module.register(link)
        loaded.append(name)
        log.info('plugin %s registered', name)
    return loaded
