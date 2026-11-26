import sqlite3

from flask import request


def search(conn):
    term = request.args.get("q")
    cur = conn.cursor()
    cur.execute("SELECT * FROM items WHERE name = '" + term + "'")
    cur.execute(f"SELECT * FROM items WHERE id = {term}")
    cur.execute("SELECT * FROM items WHERE id = %s" % term)
    cur.execute("SELECT * FROM items WHERE id = ?", (term,))
    cur.execute("SELECT * FROM items WHERE id = :id", {"id": term})
    query = "SELECT * FROM items ORDER BY " + request.args["sort"]
    cur.execute(query)
    cur.execute("SELECT {} FROM items".format(term))
    return int(term)


class Reports:
    def run(self, executor, task):
        executor.execute(task)
