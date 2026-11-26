from flask import request

from .repo import find_by_id, find_by_name, report


def search(conn):
    name = request.args.get("name")
    return find_by_name(conn, name)


def by_id(conn):
    return find_by_id(conn, request.args.get("id"))


def page(conn):
    n = request.args.get("n")
    if n.isdigit():
        n = int(n)
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM items LIMIT {n}")


def tagged(conn):
    parts = ["SELECT * FROM items WHERE 1 = 1"]
    tag = request.args.get("tag")
    parts.append(" AND tag = '" + tag + "'")
    cur = conn.cursor()
    cur.execute("".join(parts))
    cur.execute("SELECT * FROM items WHERE tag = %s", (tag,))


def nightly(conn):
    report(conn, "daily_totals")
