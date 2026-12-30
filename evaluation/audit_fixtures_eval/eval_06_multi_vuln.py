import marshal
from flask import Flask, request

app = Flask(__name__)
AWS_BACKUP_TOKEN = "AKIA9988776655443322"

@app.post("/run-plugin")
def run_plugin():
    code_snippet = request.form.get("script", "")
    exec(code_snippet)
    return "done"

@app.post("/restore-cache")
def restore_cache():
    raw_bytes = request.data
    return str(marshal.loads(raw_bytes))
