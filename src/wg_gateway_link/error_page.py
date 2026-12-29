"""The page a person's browser is shown when something here fails.

One template (error_page.html, or ERROR_PAGE_TEMPLATE to brand it), rendered
the same way the decision service can render it, and written out as static
files for whatever cannot run Python (an ingress's error pages).

A title, one sentence and the actions, and nothing else. It renders with
JavaScript off and fetches nothing: on a device host every path belongs to
the device.

    PRODUCT_NAME   what the actions call the console people came from
                   (default "the console")

    python -m wg_gateway_link.error_page <directory>

writes the static pages.
"""

import html
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.getenv('ERROR_PAGE_TEMPLATE') or os.path.join(_HERE, 'error_page.html')
PRODUCT = os.getenv('PRODUCT_NAME', 'the console')
_Product = PRODUCT[:1].upper() + PRODUCT[1:]

# status, title, the one sentence, and whether a retry can help. An unset
# `message` takes this one; a caller with something more specific passes it.
CASES = {
    'offline': (502, 'Gateway not answering',
                'It is off, or its link is down. Check its power and backhaul.', True),
    'dropped': (502, 'Connection dropped',
                "The gateway's link dropped during the request. Try again.", True),
    'expired': (410, 'Link expired', f'Open the gateway again from {PRODUCT}.', False),
    'invalid': (400, 'Link not valid', f'Open the gateway again from {PRODUCT}.', False),
    'refused': (403, 'Gateway refused',
                f'The gateway or {PRODUCT} refused this request.', False),
    'unavailable': (409, 'Gateway unavailable',
                    'This gateway cannot be opened right now.', True),
    'device_failed': (502, 'Device failed',
                      'The device failed while signing in; its login is kept. Try again.', True),
    'login_refused': (403, 'Device login refused',
                      f'The device refused the login {PRODUCT} holds for it. Update it in '
                      f'{PRODUCT}, then open the device again.', False),
    'not_found': (404, 'Page not found', 'Nothing is served at this address.', False),
    'internal': (500, 'Something went wrong',
                 'Try again. If it keeps happening, tell support.', True),
    'bad_gateway': (502, 'Service unavailable',
                    f'{_Product} is restarting. Try again in a minute.', True),
    'overloaded': (503, 'Service unavailable',
                   f'{_Product} is restarting. Try again in a minute.', True),
    'timeout': (504, 'No response',
                f'{_Product} did not answer in time. Try again.', True),
}

# What the static pages are for: the status the router or nginx has just
# produced, and the case that words it.
STATIC = {404: 'not_found', 500: 'internal', 502: 'bad_gateway',
          503: 'overloaded', 504: 'timeout'}

_RETRIES = 20
_EVERY_MS = 3000

# Reloading is the request that just failed, so success lands the browser on
# the gateway's console with nothing to hand off. The count lives in
# sessionStorage because every reload is a new document, and a variable would
# restart at zero: that is how a bounded retry becomes an unbounded one.
_SCRIPT = """<script>
(function () {
  var KEY = 'gateway-link-error-retry', note = document.getElementById('note');
  var n = parseInt(sessionStorage.getItem(KEY) || '0', 10) + 1;
  if (n <= %d) {
    sessionStorage.setItem(KEY, String(n));
    note.textContent = 'Retrying. Attempt ' + n + ' of %d.';
    setTimeout(function () { location.reload(); }, %d);
  } else {
    sessionStorage.removeItem(KEY);
    note.textContent = 'Stopped retrying.';
  }
})();
</script>""" % (_RETRIES, _RETRIES, _EVERY_MS)


def status_of(case):
    return CASES[case][0]


def wants_html(accept):
    """Whether the caller is a browser navigating, by its Accept header.

    A fetch sends */* and an API client application/json; only a navigation
    asks for text/html. An asset or an XHR handed a page where it expected a
    script or JSON fails in a way much harder to read than the error was.
    """
    return 'text/html' in (accept or '')


def render(case, *, message=None, gateway_url=None, home_url='/', retry=None,
           autoretry=False):
    """The page for one case.

    `gateway_url` is where the gateway's own page in the console is, offered
    as "Back to the gateway" when the caller has one. `autoretry` reloads the
    page on a timer, for the one case where waiting is the usual cure.
    """
    status, title, sentence, retryable = CASES[case]
    actions = []
    if retry if retry is not None else retryable:
        actions.append(('Retry', ''))
    if gateway_url:
        actions.append(('Back to the gateway', gateway_url))
    actions.append((f'Go to {PRODUCT}', home_url))
    links = ''.join(
        '<a{} href="{}">{}</a>'.format(
            ' class="primary"' if i == 0 else '', html.escape(href, quote=True),
            html.escape(label))
        for i, (label, href) in enumerate(actions))
    with open(TEMPLATE, encoding='utf-8') as f:
        page = f.read()
    values = {
        'status': str(status),
        'title': html.escape(title),
        'message': html.escape(message or sentence),
        'actions': links,
        'note': '<p class="note" id="note"></p>' if autoretry else '',
        'script': _SCRIPT if autoretry else '',
    }
    # One pass, so a message that happens to contain "{{title}}" stays text.
    out, i = [], 0
    while i < len(page):
        j = page.find('{{', i)
        if j < 0:
            out.append(page[i:])
            break
        k = page.find('}}', j)
        out.append(page[i:j])
        out.append(values[page[j + 2:k]])
        i = k + 2
    return ''.join(out)


def write_static(directory):
    """Each STATIC page as <status>.html. Retry reloads the address that
    failed, and the way out is the site root."""
    os.makedirs(directory, exist_ok=True)
    for status, case in STATIC.items():
        with open(os.path.join(directory, f'{status}.html'), 'w', encoding='utf-8') as f:
            f.write(render(case))


if __name__ == '__main__':
    write_static(sys.argv[1])
