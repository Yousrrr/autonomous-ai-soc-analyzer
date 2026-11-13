# Autonomous AI SOC Analyzer

Real-time Security Operations Center (SOC) log analyzer powered by **Mistral 7B** (via Ollama), **ChromaDB** (RAG vector memory), and **Flask**, containerized with **Docker**.

## Architecture
- **Ingestion & Validation:** Pydantic (`LogEntry`) & Flask REST API (`/api/analyze`, `/api/logs/feed`)
- **RAG Context:** ChromaDB vector store retrieving similar historical security events
- **AI Inference:** Local Mistral 7B LLM via Ollama (`host.docker.internal:11434`)
- **Dashboard:** Minimalist real-time log stream & threat diagnostic interface

## Prerequisites
1. Install [Ollama](https://ollama.com/) and pull the Mistral 7B model:
   ```bash
   ollama pull mistral:7b