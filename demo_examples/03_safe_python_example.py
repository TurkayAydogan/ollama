"""Demo Fixture 3: Properly Hardened Safe Python Example (Expected: 0 Findings / CLEAN)."""

import html
import os
import sqlite3
import subprocess
from pathlib import Path
from flask import Flask, request

app = Flask(__name__)
API_SECRET = os.getenv("UNIVERSITY_API_SECRET", "")
REPORTS_ROOT = Path("/srv/reports").resolve()


@app.route("/students/safe-search")
def safe_search_student():
    student_name = request.args.get("name", "")
    conn = sqlite3.connect("university.db")
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, name, department FROM students WHERE name = ?",
        (student_name,),
    )
    rows = cursor.fetchall()
    safe_label = html.escape(student_name)
    return f"<p>Matches for {safe_label}: {len(rows)}</p>"


def safe_check_version() -> str:
    res = subprocess.run(["python", "--version"], shell=False, capture_output=True, text=True, check=True)
    return res.stdout


def safe_read_report(filename: str) -> str:
    target = (REPORTS_ROOT / filename).resolve()
    if not target.is_relative_to(REPORTS_ROOT):
        raise PermissionError("Path traversal attempt blocked")
    return target.read_text(encoding="utf-8")
