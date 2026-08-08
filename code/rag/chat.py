import time
import chromadb
import ollama

print("Connecting to Chroma at rag/chroma_db ...", flush=True)
client = chromadb.PersistentClient(path="rag/chroma_db")
collection = client.get_or_create_collection("vuln_findings")
count = collection.count()
print(f"  collection loaded — {count} findings indexed", flush=True)

if count == 0:
    print("WARNING: index is empty. Run rag/build_index.py first.", flush=True)

def ask(question, n_results=3):
    print(f"\nEmbedding question...", flush=True)
    start = time.time()
    q_embedding = ollama.embeddings(model="nomic-embed-text", prompt=question)["embedding"]
    print(f"  done in {time.time()-start:.1f}s", flush=True)

    print(f"Retrieving top {n_results} relevant findings...", flush=True)
    start = time.time()
    results = collection.query(query_embeddings=[q_embedding], n_results=n_results)
    print(f"  done in {time.time()-start:.1f}s", flush=True)

    retrieved_docs = results["documents"][0]
    print(f"Retrieved context ({len(retrieved_docs)} findings):", flush=True)
    for doc in retrieved_docs:
        print(f"  - {doc[:90]}{'...' if len(doc) > 90 else ''}", flush=True)

    context = "\n".join(retrieved_docs)
    prompt = f"""You are a security remediation assistant. Use the following scan findings
as context to answer the user's question. Be specific and reference the actual host/service/CVE
when relevant. If the context doesn't cover the question, say so honestly.

Context:
{context}

Question: {question}
"""
    print("Generating answer...", flush=True)
    start = time.time()
    response = ollama.chat(model="qwen2.5:1.5b", messages=[{"role": "user", "content": prompt}])
    print(f"  done in {time.time()-start:.1f}s", flush=True)

    return response["message"]["content"]

if __name__ == "__main__":
    while True:
        q = input("\nAsk about your scan (or 'exit'): ")
        if q.lower() == "exit":
            break
        answer = ask(q)
        print("\n--- Answer ---")
        print(answer)
