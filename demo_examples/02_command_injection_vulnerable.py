"""Demo Fixture 2: Vulnerable Python OS Command Injection (CWE-78)."""

import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/tools/ping")
def ping_server():
    target_host = request.args.get("host", "")
    output = subprocess.check_output(f"ping -c 1 {target_host}", shell=True)
    return {"stdout": output.decode("utf-8", errors="ignore")}
