import chromadb
from chromadb.config import Settings
from typing import List, Dict, Any
from src.models import LogEntry

class SOCDatabase:
    def __init__(self, persist_directory: str = "data/chroma_db"):
        self.client = chromadb.PersistentClient(path=persist_directory)
        
        self.collection = self.client.get_or_create_collection(
            name="security_logs",
            metadata={"description": "Stockage des logs de sécurité du SOC"}
        )

    def add_logs(self, logs: List[LogEntry]):
        documents = []
        metadatas = []
        ids = []
        for log in logs:
    
            doc_text = f"Event: {log.event_type} | Severity: {log.severity_level} | IP: {log.ip_source} | Message: {log.message}"
            documents.append(doc_text)
            meta = {
                "timestamp": str(log.timestamp),
                "event_type": str(log.event_type),
                "severity_level": str(log.severity_level),
                "ip_source": str(log.ip_source),
                "message": str(log.message)
            }
            metadatas.append(meta)
            log_id = f"log_{log.timestamp}_{log.ip_source}_{hash(log.message)}"
            ids.append(log_id)
        self.collection.add(
            documents=documents,
            metadatas=metadatas,
            ids=ids
        )
        print(f"[DATABASE] {len(logs)} log(s) ajouté(s) avec succès dans ChromaDB.")

    def search_similar_logs(self, query_text: str, n_results: int = 3) -> List[Dict[str, Any]]:
       
        results = self.collection.query(
            query_texts=[query_text],
            n_results=n_results
        )
        
        formatted_results = []
        if results and "documents" in results and results["documents"]:
            for doc, meta in zip(results["documents"][0], results["metadatas"][0]):
                formatted_results.append({
                    "document": doc,
                    "metadata": meta
                })

        return formatted_results