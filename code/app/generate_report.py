import json
import ollama
import time

def summarize_finding(finding):
    prompt = f"""Vulnerability finding:
Host: {finding['host']}
Port: {finding['port']}
Service: {finding['service']}
CVE: {finding['cve']}
Severity: {finding.get('severity', 'unknown')}
Description: {finding.get('description', 'none')}

Write exactly 2-3 sentences: (1) what this vulnerability is, (2) why it matters, (3) how to fix it.
Only use the information given above. Do not suggest running external commands or searches."""

    start = time.time()
    print(f"Summarizing {finding['cve']}...", flush=True)
    response = ollama.chat(model="qwen2.5:1.5b", messages=[
        {"role": "user", "content": prompt}
    ], options={"num_ctx": 2048, "temperature": 0.1})
    print(f"  done in {time.time()-start:.1f}s", flush=True)
    return response["message"]["content"].strip()

def build_report(findings, outfile):
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    grouped = {s: [] for s in severity_order}
    for f in findings:
        sev = f.get("severity", "UNKNOWN").upper()
        grouped.setdefault(sev, []).append(f)

    total = len(findings)
    crit_count = len(grouped.get("CRITICAL", []))

    with open(outfile, "w") as out:
        out.write("# Vulnerability Report\n\n")
        out.write(f"## Executive Summary\n{total} findings identified, including {crit_count} critical issues requiring immediate attention.\n\n")
        out.flush()

        for sev in severity_order:
            items = grouped.get(sev, [])
            if not items:
                continue
            out.write(f"## {sev.title()} Findings\n\n")
            out.flush()

            for f in items:
                summary = summarize_finding(f)
                out.write(f"**{f['cve']} — {f['service']} (port {f['port']})**\n{summary}\n\n")
                out.flush()  # push to disk immediately, don't wait for buffer

if __name__ == "__main__":
    with open("data/findings_enriched.json") as f:
        findings = json.load(f)
    build_report(findings, "reports/report.md")
    print("Report saved.")
