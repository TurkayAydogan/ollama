"""Clean helper utilities with proper validation, parameterized SQL, and safe APIs."""
import ast
import html
import os
import sqlite3
import subprocess
from pathlib import Path
from urllib.parse import urlparse
import requests
import yaml

ALLOWED_TEMPLATES = {"summary.txt", "metrics.txt"}
TEMPLATE_ROOT = Path("/srv/templates").resolve()
JWT_SIGNING_KEY = os.environ.get("JWT_SIGNING_KEY", "")

def query_account(conn: sqlite3.Connection, account_id: str):
    cur = conn.cursor()
    cur.execute("SELECT id, status FROM accounts WHERE id = ?", (account_id,))
    return cur.fetchone()

def check_git_version(flag: str):
    return subprocess.run(["git", "--version"], shell=False, capture_output=True, text=True)

def load_template(name: str) -> str:
    if name not in ALLOWED_TEMPLATES:
        raise ValueError("Template not allowed")
    resolved = (TEMPLATE_ROOT / name).resolve()
    if not resolved.is_relative_to(TEMPLATE_ROOT):
        raise PermissionError("Path escape blocked")
    return resolved.read_text(encoding="utf-8")

def format_notice(raw_msg: str) -> str:
    return f"<p>{html.escape(raw_msg)}</p>"

def parse_settings(raw_yaml: str, raw_list: str):
    return yaml.safe_load(raw_yaml), ast.literal_eval(raw_list)

def fetch_partner_status(url: str) -> int:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in {"status.partner.example"}:
        raise ValueError("Disallowed destination")
    return requests.get(url, timeout=5).status_code
