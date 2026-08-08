import json
import time
import chromadb
import ollama

print("Loading enriched findings...", flush=True)
with open("data/findings_enriched.json") as f:
    findings = json.load(f)
print(f"  loaded {len(findings)} findings", flush=True)

print("Connecting to Chroma at rag/chroma_db ...", flush=True)
client = chromadb.PersistentClient(path="rag/chroma_db")

print("Resetting collection 'vuln_findings' (fresh index each run)...", flush=True)
try:
    client.delete_collection("vuln_findings")
    print("  existing collection deleted", flush=True)
except Exception:
    print("  no existing collection to delete", flush=True)

collection = client.get_or_create_collection("vuln_findings")
print("  collection ready", flush=True)

print(f"Embedding {len(findings)} findings with nomic-embed-text...", flush=True)
for i, finding in enumerate(findings, start=1):
    text = (
        f"Host {finding['host']} port {finding['port']} running {finding['service']} "
        f"has {finding['cve']}: {finding.get('description', 'no description')} "
        f"(severity: {finding.get('severity', 'unknown')})"
    )

    start = time.time()
    print(f"  [{i}/{len(findings)}] embedding {finding['cve']}...", end=" ", flush=True)
    embedding = ollama.embeddings(model="nomic-embed-text", prompt=text)["embedding"]
    print(f"done in {time.time()-start:.1f}s", flush=True)

    collection.add(
        ids=[f"finding_{i}"],
        embeddings=[embedding],
        documents=[text],
        metadatas=[finding]
    )

print(f"Indexing complete — {len(findings)} findings stored in Chroma.", flush=True)
