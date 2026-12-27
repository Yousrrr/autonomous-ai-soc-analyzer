# Autonomous AI SOC Analyzer

Security Operations Center (SOC) log analyzer powered by **Mistral 7B** (via Ollama), **ChromaDB** (vector memory for RAG), and **Flask**, containerized with **Docker**.

## Architecture

- **Ingestion and validation**: OpenSSH log parser (regex, streaming) and the Pydantic `LogEntry` model.
- **Flask API**: `/api/analyze` (analyze one log) and `/api/logs/feed` (log feed).
- **RAG context**: ChromaDB retrieves similar past security events.
- **AI inference**: Mistral 7B running locally through Ollama (`localhost:11434`, or `host.docker.internal:11434` inside Docker).
- **Interface**: real-time log feed and threat diagnostic view.

## Prerequisites

1. Install [Ollama](https://ollama.com/) and pull the model:
   ```bash
   ollama pull mistral:7b
   ```
2. Install the Python dependencies:
   ```bash
   py -m pip install -r requirements.txt
   ```
3. Place the `OpenSSH_2k.log` dataset (Loghub) in `data/`. This file is not versioned.

## Running the project

- **Command-line analysis** (ingestion, database, analysis):
  ```bash
  py main.py
  ```
- **Web server**:
  ```bash
  py -m src.app
  ```
  Then open the address shown in the terminal (for example `http://127.0.0.1:5000`).

## Step 2: parsing real OpenSSH logs

- **Source**: Loghub dataset `OpenSSH_2k.log` (2,000 lines), placed in `data/`, not versioned.
- **Recognized event types** (regex):
  - failed password attempts: `SSH_LOGIN_FAILED`, severity `HIGH`
  - successful logins: `SSH_LOGIN_SUCCESS`, severity `LOW`
  - invalid users: `SSH_INVALID_USER`, severity `MEDIUM`
- **Ignored lines**: disconnections and technical lines (`[preauth]`).
- **Timestamp**: the OpenSSH format has no year, so the date is kept as is (e.g. `Dec 10 06:55:48`).
- **Severity**: provisional values, without context. A successful login after several failures is not yet flagged as suspicious.
- **Streaming**: `load_raw_logs` is a generator (`yield`), reading one line at a time.
- **Results**: 634 logs ingested from `OpenSSH_2k.log`. The total stays at 637 after two runs (including 3 legacy JSON logs).
- **Tests**: `py -m pytest -v` (4 tests).

## Roadmap

The full 21-step plan, with the difficulty of each step, is in the project notes. Step 2 is complete, and step 3 (FastAPI) is next.