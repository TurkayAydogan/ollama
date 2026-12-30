import requests
from flask import Flask, request

app = Flask(__name__)
INTERNAL_API_KEY = "sk-live-devfixture9988776655443322"

@app.route("/preview")
def preview_link():
    remote_url = request.args.get("url", "")
    resp = requests.get(remote_url, timeout=5)
    return resp.text[:200]
