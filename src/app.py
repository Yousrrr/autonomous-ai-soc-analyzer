import json
import sys
from pathlib import Path
from flask import Flask, render_template, request, jsonify

sys.path.append(str(Path(__file__).resolve().parent.parent))

from src.ingestion import LogEntry, parse_log_raw
from src.database import SOCDatabase as LogDatabase
from src.analyzer import ThreatAnalyzer

app = Flask(__name__, template_folder="../templates", static_folder="../static")

db = LogDatabase()
analyzer = ThreatAnalyzer(db=db, model_name="mistral:7b")

RAW_LOGS_PATH = Path(__file__).resolve().parent.parent / "data" / "raw_logs.json"


@app.route("/")
def index():
    print("hello",flush=True)
    return render_template("index.html")


@app.route("/api/logs/feed", methods=["GET"])
def get_raw_feed():
    try:
        if not RAW_LOGS_PATH.exists():
            return jsonify({"status": "error", "message": "raw_logs.json introuvable"}), 404
        with open(RAW_LOGS_PATH, "r", encoding="utf-8") as f:
            logs = json.load(f)
        return jsonify({"status": "success", "logs": logs}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/analyze", methods=["POST"])
def analyze_log():
    data = request.get_json()

    if not data:
        return jsonify({"status": "error", "message": "Format JSON invalide"}), 400
    try:
        validated_log = parse_log_raw(data)
        db.add_logs([validated_log])
        verdict = analyzer.analyze_log(validated_log)

        return jsonify({
            "status": "success",
            "log": validated_log.model_dump(),
            "analysis": verdict
        }), 200

    except ValueError as ve:
        return jsonify({"status": "validation_error", "message": str(ve)}), 422
    except Exception as e:
        return jsonify({"status": "server_error", "message": f"Erreur interne: {str(e)}"}), 500


@app.route("/api/logs", methods=["GET"])
def get_recent_logs():
    try:
        results = db.collection.get(limit=20)
        logs = []
        if results and "documents" in results and results["documents"]:
            for doc, meta in zip(results["documents"], results["metadatas"]):
                logs.append({
                    "document": doc,
                    "metadata": meta
                })
        return jsonify({"status": "success", "count": len(logs), "logs": logs}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


if __name__ == "__main__":
    print("=== DÉMARRAGE DU SERVEUR FLASK SOC ===")
    app.run(host="0.0.0.0", port=5000, debug=False)