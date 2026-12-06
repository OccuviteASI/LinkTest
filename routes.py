"""The API route table: path -> function, filled by decorators.

    @routes.get("/api/thing")
    def _thing(h, app, q):        # q: parsed query string, {name: [values]}
        return h._json({...})

    @routes.post("/api/thing/do")
    def _do(h, app, body):        # body: the request's JSON object
        ...

`h` is the request handler (h._json(obj, status=200)), `app` the shared App. linktest.py holds the
core routes; each feature module registers its own when linktest imports it. Raising ValueError or
RuntimeError answers 400 with the message; anything else answers 500.
"""
from __future__ import annotations

GET: dict = {}
POST: dict = {}


def _register(table: dict, path: str):
    def deco(fn):
        if path in table:
            raise RuntimeError(f"route {path} is registered twice")
        table[path] = fn
        return fn
    return deco


def get(path: str):
    return _register(GET, path)


def post(path: str):
    return _register(POST, path)
