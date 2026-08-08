AI-SecScan

A local, AI-assisted vulnerability scanner. Scans a target, generates a plain-English report with a local LLM, lets you chat about the findings, and proposes (with human confirmation) fixes for common issues. Runs fully offline — no cloud APIs, no GPU.

Stack: Nmap + vulners → NVD enrichment → Ollama (Qwen2.5 1.5B) for reports/chat → ChromaDB for RAG → Streamlit UI → SSH-based remediation with manual approval.

Setup

```bash curl -fsSL https://ollama.com/install.sh | sh ollama pull qwen2.5:1.5b ollama pull nomic-embed-text

python3 -m venv venv && source venv/bin/activate pip install -r requirements.txt sudo apt install nmap lynis sshpass -y ```

Run

```bash streamlit run app/streamlit_app.py ```

Notes
Target should be on an isolated network with no internet access.
Remediation only runs after explicit user confirmation — never automatic.
Built and tested against Metasploitable2.

For systems you own or are authorized to test only.