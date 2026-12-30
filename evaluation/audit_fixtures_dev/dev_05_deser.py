import pickle
import yaml
from flask import Flask, request

app = Flask(__name__)

@app.route("/import-session", methods=["POST"])
def import_session():
    blob = request.data
    state = pickle.loads(blob)
    return str(state)

def parse_config(raw_yaml: str):
    return yaml.load(raw_yaml)
