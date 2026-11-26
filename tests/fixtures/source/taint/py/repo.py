def find_by_name(conn, name):
    cur = conn.cursor()
    sql = "SELECT * FROM items WHERE name = '" + name + "'"
    return cur.execute(sql)


def find_by_id(conn, value):
    ident = int(value)
    cur = conn.cursor()
    return cur.execute(f"SELECT * FROM items WHERE id = {ident}")


def report(conn, table):
    cur = conn.cursor()
    return cur.execute("SELECT count(*) FROM " + table)


def export(conn, table):
    cur = conn.cursor()
    return cur.execute("SELECT * FROM " + table)
