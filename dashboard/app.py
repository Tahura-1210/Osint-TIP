from flask import Flask, render_template, request, redirect, url_for
import requests

app = Flask(__name__)

API_BASE = "http://localhost:8001"


def api_get(endpoint, params=None):
    """Helper to call the FastAPI backend."""
    try:
        r = requests.get(f"{API_BASE}{endpoint}", params=params, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        print(f"[API Error] {e}")
        return {}


@app.route("/")
def index():
    stats   = api_get("/iocs/stats")
    recent  = api_get("/iocs", params={"limit": 10})
    return render_template("index.html", stats=stats, recent=recent)


@app.route("/search")
def search():
    min_score    = request.args.get("min_score", "")
    max_score    = request.args.get("max_score", "")
    tactic       = request.args.get("tactic", "")
    label        = request.args.get("label", "")
    technique_id = request.args.get("technique_id", "")
    country      = request.args.get("country", "")

    params  = {}
    if min_score:    params["min_score"]    = min_score
    if max_score:    params["max_score"]    = max_score
    if tactic:       params["tactic"]       = tactic
    if label:        params["label"]        = label
    if technique_id: params["technique_id"] = technique_id
    if country:      params["country"]      = country

    results = api_get("/iocs/search", params=params) if params else {}

    return render_template("search.html",
        results=results,
        min_score=min_score, max_score=max_score,
        tactic=tactic, label=label,
        technique_id=technique_id, country=country
    )


@app.route("/ioc/<ip>")
def detail(ip):
    doc = api_get(f"/iocs/{ip}")
    if not doc:
        return "Indicator not found", 404
    return render_template("detail.html", doc=doc)


if __name__ == "__main__":
    app.run(debug=True, port=5000)