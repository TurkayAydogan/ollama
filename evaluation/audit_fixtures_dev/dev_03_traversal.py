from pathlib import Path
from flask import Flask, request

app = Flask(__name__)

@app.route("/download")
def download_invoice():
    rel_file = request.args.get("file", "")
    full = Path("/srv/invoices") / rel_file
    return full.read_text(encoding="utf-8")
