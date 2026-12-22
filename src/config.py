import os
from dotenv import load_dotenv

# Charger les variables du fichier .env
load_dotenv()
class Config:
    # Général
    PROJECT_NAME = os.getenv("PROJECT_NAME", "SOC-Autonome-AI")
    ENVIRONMENT = os.getenv("ENVIRONMENT", "development")
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

    # Ollama / LLM
    OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    MODEL_NAME = os.getenv("MODEL_NAME", "mistral:7b")


    # ChromaDB
    CHROMADB_HOST = os.getenv("CHROMADB_HOST", "localhost")
    CHROMADB_PORT = int(os.getenv("CHROMADB_PORT", 8000))

# Instance globale pour importer facilement la config
config = Config()

if __name__ == "__main__":
    print(f"[+] Configuration chargée pour : {config.PROJECT_NAME}")
    print(f"[+] Modèle LLM configuré : {config.MODEL_NAME}")
    print(f"[+] URL Ollama : {config.OLLAMA_BASE_URL}")