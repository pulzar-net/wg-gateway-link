"""A plugin for test_plugins.py: one route, one health field, start and stop."""

events = []


def register(link):
    @link.router.get('/demo-plugin/ping')
    def ping():
        return {'pong': True, 'reach': str(link.check_reachable('100.96.0.9'))}

    link.health_fields(lambda: {'demoPlugin': 'ready'})
    link.on_startup(lambda: events.append('start'))
    link.on_shutdown(lambda: events.append('stop'))
