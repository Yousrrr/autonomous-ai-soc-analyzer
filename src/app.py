import json
import sys
from pathlib import Path
from flask import Flask, render_template, request, jsonify
from pydantic import ValidationError

ROOT_DIR = Path(__file__).resolve().parent.parent


if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.ingestion import parse_log_raw, load_raw_logs
from src.database import SOCDatabase as LogDatabase
from src.analyzer import ThreatAnalyzer

app = Flask(
    __name__,
    template_folder=str(ROOT_DIR / "templates"),
    static_folder=str(ROOT_DIR / "static"),
)

db = LogDatabase()
analyzer = ThreatAnalyzer(db=db)

RAW_LOGS_PATH = ROOT_DIR / "data" / "raw_logs.json"
OPENSSH_LOG_PATH = ROOT_DIR / "data" / "OpenSSH_2k.log"


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/logs/feed", methods=["GET"])
@app.route("/api/logs/feed", methods=["GET"])
def get_raw_feed():
    try:
        if not OPENSSH_LOG_PATH.exists():
            return jsonify({"status": "error", "message": "OpenSSH_2k.log introuvable"}), 404

        logs = []
        for entry in load_raw_logs(str(OPENSSH_LOG_PATH)):
            logs.append(entry.model_dump())
            if len(logs) >= 200:
                break

        return jsonify({"status": "success", "logs": logs}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/analyze", methods=["POST"])
def analyze_log():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"status": "error", "message": "Format JSON invalide"}), 400
    try:
        validated_log = parse_log_raw(data)
        db.add_logs([validated_log])
        verdict = analyzer.analyze_log(validated_log)

        return jsonify({
            "status": "success",
            "log": validated_log.model_dump(),
            "analysis": verdict,
        }), 200

    except ValidationError as ve:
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
                    "metadata": meta,
                })
        return jsonify({"status": "success", "count": len(logs), "logs": logs}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


if __name__ == "__main__":
    print("=== DÉMARRAGE DU SERVEUR FLASK SOC ===")
    app.run(host="0.0.0.0", port=5000, debug=False)
