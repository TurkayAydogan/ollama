"""Demo Fixture 1: Vulnerable Python SQL Injection (CWE-89)."""

import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/students/search")
def search_student():
    student_name = request.args.get("name", "")
    conn = sqlite3.connect("university.db")
    cursor = conn.cursor()
    query = f"SELECT id, name, department FROM students WHERE name = '{student_name}'"
    cursor.execute(query)
    return {"results": cursor.fetchall()}
