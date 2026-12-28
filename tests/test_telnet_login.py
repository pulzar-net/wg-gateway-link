"""AutoLogin: a telnet sign-in answers each prompt once, then forgets.

Pinned:

  - the username goes on the login prompt, the secret on the password
    prompt, each once, even when the prompt arrives in pieces;
  - a recipe's prompts are literal text, never a pattern, and its user and
    password are templates;
  - after the password the credential is dropped and the use is audited ok,
    or as the recipe's success and failure text says;
  - no password prompt in time: audited as an error, nothing sent.

    python test_telnet_login.py
"""

from wg_gateway_link import audit, credentials, recipes, telnet


def credential(**extra):
    block = {'kind': 'telnet', 'username': 'admin', 'secret': 's3cret-pass', **extra}
    c = credentials.parse(block, allowed=('telnet',))
    audit.binder(c, purpose='lan-telnet', gateway_id='g1', caller='console',
                 target='192.0.2.5:23')
    return c


def check(name, ok, detail=''):
    if not ok:
        raise AssertionError(f'{name}: {detail}')
    print(f'  ok    {name}')


def main():
    print('telnet login')
    audit.sink = []
    c = credential()
    login = telnet.AutoLogin(c, recipes.telnet_plan(c, 23))
    check('nothing typed on a banner', login.feed('Welcome\r\n') is None)
    check('a prompt in pieces waits', login.feed('route') is None)
    check('the username on the login prompt', login.feed('r login: ') == 'admin\r')
    check('...once', login.feed('router login: ') is None)
    check('the secret on the password prompt', login.feed('\r\nPassword: ') == 's3cret-pass\r')
    check('...once', login.feed('Password: ') is None)
    try:
        c.secret
        check('the credential is dropped', False)
    except Exception:
        check('the credential is dropped', True)
    events = [e for e in audit.sink if e.get('event') == 'credential.use']
    check('the use is audited ok', events and events[-1]['result'] == 'ok', events)
    check('the audit holds no secret', 's3cret-pass' not in repr(audit.sink), audit.sink)

    doc = {'id': 'console', 'credentials': ['username', 'password'],
           'telnet': {'user': 'op-{{credential.username}}', 'password': '{{credential.password}}',
                      'login_prompt': 'User (a+)+:', 'password_prompt': 'Key:',
                      'success': 'switch>', 'failure': 'Login invalid'}}
    audit.sink = []
    c = credential(recipeDocument=doc)
    login = telnet.AutoLogin(c, recipes.telnet_plan(c, 23))
    check('a recipe prompt is literal text', login.feed('User aaaa:') is None)
    check('...matched as written, the user a template',
          login.feed('\r\nuser (A+)+: ') == 'op-admin\r')
    check("...and the recipe's password prompt", login.feed('\r\nKey:') == 's3cret-pass\r')
    check('...not audited until the device answers',
          not [e for e in audit.sink if e.get('event') == 'credential.use'])
    login.feed('\r\n% Login invalid\r\n')
    events = [e for e in audit.sink if e.get('event') == 'credential.use']
    check("the recipe's failure text: refused", events and events[-1]['result'] == 'refused', events)

    audit.sink = []
    c = credential(recipeDocument=doc)
    login = telnet.AutoLogin(c, recipes.telnet_plan(c, 23))
    login.feed('User (a+)+:')
    login.feed('Key:')
    login.feed('\r\nSWITCH> ')
    events = [e for e in audit.sink if e.get('event') == 'credential.use']
    check("its success text: ok", events and events[-1]['result'] == 'ok', events)

    for bad in ({'user': '', 'password': '', 'login_prompt': ''},
                {'user': '', 'password': '', 'password_prompt': 3},
                {'user': '', 'password': '', 'login_prompt': 'x' * 65},
                {'user': '{{credential.username}}', 'password': ''},
                {'user': '', 'password': '', 'login_regex': '.*'}):
        try:
            recipes.check({'id': 'c', 'telnet': bad})
            check(f'telnet {bad!r} refused', False)
        except recipes.RecipeError:
            check(f'telnet {bad!r} refused', True)
    try:
        recipes.check({'id': 'c', 'telnet': {'user': '', 'password': ''}, 'check': {'path': '/'}})
        check('a telnet recipe with a check refused', False)
    except recipes.RecipeError:
        check('a telnet recipe with a check refused', True)

    audit.sink = []
    c = credential()
    login = telnet.AutoLogin(c, recipes.telnet_plan(c, 23))
    login.deadline = 0
    check('no prompt in time: nothing sent', login.feed('Password: ') is None)
    events = [e for e in audit.sink if e.get('event') == 'credential.use']
    check('...audited as an error', events and events[-1]['result'] == 'error', events)
    print('telnet login: ok')


if __name__ == '__main__':
    main()
