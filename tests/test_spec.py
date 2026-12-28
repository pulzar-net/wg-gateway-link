"""The spec: valid OpenAPI 3.1, valid JSON Schema, its examples are what it
describes, and every route the app serves is in it (and nothing else).

    python test_spec.py
"""

import glob
import json
import os
import re
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from openapi_spec_validator import validate
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / 'spec'
EXAMPLES = {
    'peer-set.json': 'wireguard.yaml#/$defs/PeerSet',
    'ui-session.json': 'sessions.yaml#/$defs/Open',
    'exec.json': 'commands.yaml#/$defs/Exec',
    'socks-grant.json': 'socks.yaml#/$defs/Open',
    'credential-grant.json': 'credential.yaml#/$defs/CredentialGrant',
}


def load(path):
    with open(path) as handle:
        return yaml.safe_load(handle)


def retrieve(uri):
    path = uri.removeprefix('file://')
    return Resource.from_contents(load(path), default_specification=DRAFT202012)


REGISTRY = Registry(retrieve=retrieve)


def validator(ref):
    name, _, pointer = ref.partition('#')
    uri = (SPEC / 'schemas' / name).as_uri()
    return Draft202012Validator({'$ref': f'{uri}#{pointer}'}, registry=REGISTRY)


def check(name, ok, detail=''):
    if not ok:
        raise AssertionError(f'{name}: {detail}')
    print(f'  ok    {name}')


def spec_routes(document):
    """(METHOD, /path/{}) for every operation, parameters named {}."""
    out = set()
    for path, item in document['paths'].items():
        for method in ('get', 'put', 'post', 'patch', 'delete'):
            if method in item:
                out.add((method.upper(), re.sub(r'\{[^}]+\}', '{}', path)))
    return out


def app_routes():
    from starlette.routing import WebSocketRoute

    from wg_gateway_link import app as link
    out = set()
    # Routers are mounted whole (newer FastAPI keeps each as one entry), all without a prefix.
    routes = []
    for router in (link.app, link.guarded, link.hub):
        routes += [r for r in router.routes if hasattr(r, 'path') and r not in routes]
    for route in routes:
        path = re.sub(r'\{[^}]+\}', '{}', route.path)
        if path.startswith(('/docs', '/openapi', '/redoc')):
            continue
        if isinstance(route, WebSocketRoute):
            out.add(('GET', path))
        else:
            out.update((m, path) for m in route.methods - {'HEAD', 'OPTIONS'})
    return out


def empty_keys(value, path=''):
    """Keys whose value is null: an unquoted comma in a flow mapping splits a
    sentence into keys of its own."""
    if isinstance(value, dict):
        for key, item in value.items():
            if item is None:
                yield f'{path}/{key}'
            yield from empty_keys(item, f'{path}/{key}')
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from empty_keys(item, f'{path}/{i}')


def main():
    print('spec')
    document = load(SPEC / 'openapi.yaml')
    validate(document, base_uri=(SPEC / 'openapi.yaml').as_uri())
    check('openapi.yaml is valid OpenAPI 3.1', document['openapi'].startswith('3.1'))
    empty = [f'{p.name}{key}' for p in sorted(SPEC.rglob('*.yaml')) for key in empty_keys(load(p))]
    check('no key is left empty', not empty, empty)

    for path in sorted((SPEC / 'schemas').glob('*.yaml')):
        Draft202012Validator.check_schema(load(path))
        for ref in re.findall(r"\$ref: '?([a-z]+\.yaml)#", path.read_text()):
            assert (SPEC / 'schemas' / ref).is_file(), f'{path.name} refers to a missing {ref}'
    check('every schema file is JSON Schema 2020-12', True)

    names = {p.name for p in (SPEC / 'examples').glob('*.json')}
    check('every example is checked', names == set(EXAMPLES), names ^ set(EXAMPLES))
    for name, ref in EXAMPLES.items():
        errors = list(validator(ref).iter_errors(json.loads((SPEC / 'examples' / name).read_text())))
        check(f'{name} is a {ref}', not errors, [e.message for e in errors])

    recipe = validator('credential.yaml#/$defs/Recipe')
    from wg_gateway_link import recipes
    for path in sorted(glob.glob(str(ROOT / 'examples' / 'recipes' / '*.json'))):
        manifest = json.loads(Path(path).read_text())
        for r in manifest['login']:
            errors = list(recipe.iter_errors(r))
            check(f"{os.path.basename(path)}: {r['id']} is a Recipe", not errors,
                  [e.message for e in errors])
        recipes.check_manifest(manifest)

    served, described = app_routes(), spec_routes(document)
    check('every route is in the spec', served <= described, sorted(served - described))
    check('the spec has no route the app lacks', described <= served, sorted(described - served))
    print('spec: ok')


if __name__ == '__main__':
    main()
