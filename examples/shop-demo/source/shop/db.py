"""Database access for the demo shop (synthetic code for the AbyssInject example)."""


def search_products(conn, term):
    # Vulnerable: the search term is concatenated into the SQL text.
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM products WHERE name LIKE '%" + term + "%'")
    return cur.fetchall()


def product_by_id(conn, product_id):
    # Safe: the value is passed as a bound parameter.
    cur = conn.cursor()
    cur.execute("SELECT id, name, price FROM products WHERE id = %s", (product_id,))
    return cur.fetchone()


def list_orders(conn, sort):
    # Vulnerable: an identifier (ORDER BY column) taken from the request.
    cur = conn.cursor()
    cur.execute(f"SELECT id, total FROM orders ORDER BY {sort}")
    return cur.fetchall()
