"""Fixture request handlers. Line numbers here are asserted by the tests."""

from db import connection


def check_rate_limit(request):
    """Declared above every citation that names it."""
    return True


def get_user(request):
    row = connection.fetch(request.args["id"])
    return row


def update_user(request):
    connection.write(request.args["id"], request.body)
    return {"ok": True}
