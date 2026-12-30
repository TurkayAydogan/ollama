from flask import Flask, request

app = Flask(__name__)

@app.get("/search")
def render_search_result():
    q_str = request.args.get("q", "")
    return "<div class='result'>You searched for: " + q_str + "</div>"
