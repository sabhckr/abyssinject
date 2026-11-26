"""HTTP handlers for the demo shop (synthetic code for the AbyssInject example)."""

from flask import request

from .db import list_orders, product_by_id, search_products


def search(conn):
    term = request.args.get("q")
    return {"items": search_products(conn, term)}


def product(conn):
    return product_by_id(conn, request.args.get("id"))


def orders(conn):
    sort = request.args.get("sort")
    return {"orders": list_orders(conn, sort)}
