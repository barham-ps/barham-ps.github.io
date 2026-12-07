"""WSGI server entrypoint. Missing runtime config intentionally fails startup."""
from portal_wsgi import from_environment
application = from_environment()
