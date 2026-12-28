"""AutoLogin: a telnet sign-in answers each prompt once, then forgets.

Pinned:

  - the username goes on the login prompt, the secret on the password
    prompt, each once, even when the prompt arrives in pieces;
  - a recipe's prompts are literal text, never a pattern;
  - after the password the credential is dropped and the use is audited ok;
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
    login = telnet.AutoLogin(c, recipes.telnet_prompts(c))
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

    doc = {'recipe': 1, 'kind': 'telnet', 'telnet': {'usernamePrompt': 'User (a+)+:',
                                                     'passwordPrompt': 'Key:'}}
    c = credential(recipeDocument=doc)
    login = telnet.AutoLogin(c, recipes.telnet_prompts(c))
    check('a recipe prompt is literal text', login.feed('User aaaa:') is None)
    check('...matched as written', login.feed('\r\nuser (A+)+: ') == 'admin\r')
    check("...and the recipe's password prompt", login.feed('\r\nKey:') == 's3cret-pass\r')
    for bad in ({'usernamePrompt': ''}, {'passwordPrompt': 3}, {'usernamePrompt': 'x' * 65}):
        try:
            recipes.check({'recipe': 1, 'kind': 'telnet', 'telnet': bad})
            check(f'prompt {bad!r} refused', False)
        except recipes.RecipeError:
            check(f'prompt {bad!r} refused', True)

    audit.sink = []
    c = credential()
    login = telnet.AutoLogin(c, recipes.telnet_prompts(c))
    login.deadline = 0
    check('no prompt in time: nothing sent', login.feed('Password: ') is None)
    events = [e for e in audit.sink if e.get('event') == 'credential.use']
    check('...audited as an error', events and events[-1]['result'] == 'error', events)
    print('telnet login: ok')


if __name__ == '__main__':
    main()
