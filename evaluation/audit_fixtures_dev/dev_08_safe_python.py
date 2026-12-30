import ast
import html
import os
import sqlite3
import subprocess
from pathlib import Path
from urllib.parse import urlparse
import requests
import yaml
from flask import Flask, request

app = Flask(__name__)
SERVICE_SECRET = os.getenv("SERVICE_SECRET")
SAFE_ROOT = Path("/srv/public").resolve()

@app.route("/safe")
def safe_endpoint():
    item_id = request.args.get("id", "")
    conn = sqlite3.connect("shop.db")
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM items WHERE id = ?", (item_id,))
    rows = cur.fetchall()
    subprocess.run(["echo", item_id], shell=False, check=True)
    safe_name = html.escape(item_id)
    return f"<p>{safe_name}: {len(rows)}</p>"

def safe_read(filename: str) -> str:
    candidate = (SAFE_ROOT / filename).resolve()
    if not candidate.is_relative_to(SAFE_ROOT):
        raise PermissionError("Invalid path")
    return candidate.read_text(encoding="utf-8")

def safe_parsers(yml: str, lit: str, url: str):
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in {"trusted.example.org"}:
        raise ValueError("Blocked host")
    data = yaml.safe_load(yml)
    val = ast.literal_eval(lit)
    resp = requests.get(url, timeout=5)
    return data, val, resp.status_code
