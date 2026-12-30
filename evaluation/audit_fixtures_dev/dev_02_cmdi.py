import subprocess
from flask import Flask, request

app = Flask(__name__)

@app.route("/dns")
def check_dns():
    domain = request.form.get("domain", "")
    result = subprocess.check_output(f"nslookup {domain}", shell=True)
    return result.decode("utf-8", errors="ignore")
