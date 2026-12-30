from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route("/welcome")
def welcome_banner():
    nickname = request.args.get("nick", "guest")
    tpl = f"<html><body><h2>Welcome {nickname}</h2></body></html>"
    return render_template_string(tpl)
