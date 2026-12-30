import urllib.request
from flask import Flask, request

app = Flask(__name__)

@app.post("/webhook-test")
def test_webhook():
    payload = request.get_json()
    callback_endpoint = payload["endpoint"]
    with urllib.request.urlopen(callback_endpoint) as handle:
        return handle.read().decode("utf-8", errors="ignore")
