"""Audit events: one for each use of a credential, and for each device
session opened and closed.

Written as a JSON log line on the `wg_gateway_link.audit` logger, which
logs.py marks `audit: true`, and, when AUDIT_WEBHOOK_URL is set, POSTed there
too (best effort, from a queue, never holding up the request; signed with
HMAC-SHA256 of the body in X-Audit-Signature when AUDIT_WEBHOOK_SECRET is set).

An event never carries a secret, a cookie or a session id: the session is
named by a short digest, which is enough to tie its events together.

    {"event": "credential.use", "kind": "form", "purpose": "ui-session",
     "result": "ok" | "refused" | "error", "gatewayId": "...",
     "caller": "<client id>", "target": "100.96.0.7:443",
     "recipe": "vendor/model@1", "session": "a1b2c3d4e5f6",
     "person": "...", "tenant": "...", "credential": "...", "grant": "<jti>",
     "issuer": "...", "device": "...", "use": "web" | "shell" | "rotate",
     "context": {"actor": "...", ...}, "at": "2026-12-28T10:00:00Z"}
"""

import hashlib
import hmac
import json
import logging
import os
import queue
import threading
from datetime import datetime, timezone

import requests

log = logging.getLogger('wg_gateway_link.audit')

WEBHOOK = os.getenv('AUDIT_WEBHOOK_URL', '').strip()
_SECRET = os.getenv('AUDIT_WEBHOOK_SECRET', '').encode()
_queue = queue.Queue(maxsize=10000)
_started = threading.Lock()
_thread = None

# For the tests: every event emitted, newest last, when set to a list.
sink = None


def session_tag(session_id):
    """What an event calls a session: never the id itself."""
    if not session_id:
        return None
    return hashlib.sha256(session_id.encode()).hexdigest()[:12]


def _post():
    with requests.Session() as http:
        while True:
            event = _queue.get()
            body = json.dumps(event, separators=(',', ':'), sort_keys=True).encode()
            headers = {'Content-Type': 'application/json'}
            if _SECRET:
                headers['X-Audit-Signature'] = 'sha256=' + hmac.new(
                    _SECRET, body, hashlib.sha256).hexdigest()
            try:
                http.post(WEBHOOK, data=body, headers=headers, timeout=5)
            except requests.RequestException as e:
                log.warning('audit webhook failed: %s', type(e).__name__)


def emit(event, **fields):
    global _thread
    record = {'event': event, 'at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
              **{k: v for k, v in fields.items() if v is not None}}
    log.info(event, extra={'audit_event': record})
    if sink is not None:
        sink.append(record)
    if WEBHOOK:
        with _started:
            if _thread is None:
                _thread = threading.Thread(target=_post, name='audit-webhook', daemon=True)
                _thread.start()
        try:
            _queue.put_nowait(record)
        except queue.Full:
            log.error('audit webhook queue full; event kept in the log only')


def credential_use(credential, *, purpose, result, gateway_id, caller=None, target=None,
                   session=None, detail=None):
    # The grant's person, tenant, credential and jti (as `grant`), issuer,
    # device and use; the recipe. Never the grant itself.
    fields = credential.audit_fields()
    emit('credential.use', kind=credential.kind, purpose=purpose, result=result,
         gatewayId=gateway_id, caller=caller, target=target, session=session_tag(session),
         detail=detail, context=credential.context or None, **fields)


def binder(credential, *, purpose, gateway_id, caller=None, target=None, session=None):
    """Give `credential` its report(result, detail=...) for this use."""
    def report(result, detail=None, session_id=None):
        credential_use(credential, purpose=purpose, result=result, gateway_id=gateway_id,
                       caller=caller, target=target, session=session_id or session,
                       detail=detail)
    credential.report = report
    return credential
