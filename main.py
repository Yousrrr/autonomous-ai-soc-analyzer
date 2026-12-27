import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.ingestion import load_raw_logs
from src.database import SOCDatabase
from src.analyzer import ThreatAnalyzer


def run_soc():
    print("=== DÉMARRAGE DU SOC AUTONOME AI ===\n")

    db = SOCDatabase()
    analyzer = ThreatAnalyzer(db=db)

    log_file_path = ROOT_DIR / "data" / "OpenSSH_2k.log"
    print(f"[1/3] Ingestion des logs depuis {log_file_path}...")

    try:
        logs = list(load_raw_logs(str(log_file_path)))
    except FileNotFoundError:
        print(f"[ERREUR] Crée le fichier {log_file_path} avec des logs de test avant de lancer.")
        return

    if not logs:
        print("[INFO] Aucun log valide à traiter.")
        return

    print("\n[2/3] Sauvegarde des logs dans ChromaDB...")
    db.add_logs(logs)

    print("\n[3/3] Analyse des menaces avec Ollama...")
    for index, log in enumerate(logs, 1):
        print(f"\n--- Analyse du Log #{index} ---")
        print(f"Événement: {log.event_type} | Message: {log.message}")

        result = analyzer.analyze_log(log)

        print("Verdict IA :")
        print(f"  - Est une menace : {result.get('is_threat')}")
        print(f"  - Niveau de gravité : {result.get('threat_level')}")
        print(f"  - Type de menace : {result.get('threat_type')}")
        print(f"  - Résumé : {result.get('summary')}")

    print("\n=== ANALYSE TERMINÉE ===")


if __name__ == "__main__":
    run_soc()
