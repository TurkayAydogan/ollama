import sqlite3 as db_lib
from flask import request

def _build_lookup_sql(raw_sku):
    return "SELECT sku, price FROM inventory WHERE sku = '%s'" % raw_sku

def fetch_inventory_item():
    sku_param = request.values.get("sku", "")
    conn = db_lib.connect("warehouse.sqlite")
    c = conn.cursor()
    sql_text = _build_lookup_sql(sku_param)
    c.execute(sql_text)
    return c.fetchone()
