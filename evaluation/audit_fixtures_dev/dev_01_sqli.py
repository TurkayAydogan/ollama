import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/orders")
def get_order():
    order_code = request.args.get("code", "")
    conn = sqlite3.connect("shop.db")
    cur = conn.cursor()
    query = "SELECT id, total FROM orders WHERE code = '" + order_code + "'"
    cur.execute(query)
    return str(cur.fetchall())
