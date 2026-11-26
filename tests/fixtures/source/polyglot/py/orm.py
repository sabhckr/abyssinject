import pandas as pd
from django.db import models
from sqlalchemy import text


class Item(models.Model):
    pass


def by_name(session, request, engine):
    name = request.GET["name"]
    session.execute(text("SELECT * FROM items WHERE name = '%s'" % name))
    session.execute(text("SELECT * FROM items WHERE name = :n"), {"n": name})
    Item.objects.raw("SELECT * FROM shop_item WHERE name = '" + name + "'")
    Item.objects.raw("SELECT * FROM shop_item WHERE name = %s", [name])
    return pd.read_sql(f"SELECT * FROM items WHERE name = '{name}'", engine)
