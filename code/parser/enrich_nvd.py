import json
import time
import requests

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def enrich_cve(cve_id):
    try:
        resp = requests.get(
            NVD_API,
            params={"cveId": cve_id},
            timeout=10
        )
        resp.raise_for_status()

        data = resp.json()

        if not data.get("vulnerabilities"):
            return None

        vuln = data["vulnerabilities"][0]["cve"]

        description = vuln["descriptions"][0]["value"]

        metrics = vuln.get("metrics", {})

        severity = "UNKNOWN"
        cvss_score = None

        if "cvssMetricV31" in metrics:
            cvss = metrics["cvssMetricV31"][0]["cvssData"]
            severity = cvss["baseSeverity"]
            cvss_score = cvss["baseScore"]

        elif "cvssMetricV30" in metrics:
            cvss = metrics["cvssMetricV30"][0]["cvssData"]
            severity = cvss["baseSeverity"]
            cvss_score = cvss["baseScore"]

        elif "cvssMetricV2" in metrics:
            cvss = metrics["cvssMetricV2"][0]
            severity = cvss["baseSeverity"]
            cvss_score = cvss["cvssData"]["baseScore"]

        cwe = None
        if vuln.get("weaknesses"):
            try:
                cwe = vuln["weaknesses"][0]["description"][0]["value"]
            except (KeyError, IndexError):
                pass

        published = vuln.get("published")

        reference = None
        if vuln.get("references"):
            try:
                reference = vuln["references"][0]["url"]
            except (KeyError, IndexError):
                pass

        return {
            "description": description,
            "severity": severity,
            "cvss_score": cvss_score,
            "cwe": cwe,
            "published": published,
            "reference": reference
        }

    except requests.RequestException as e:
        print(f"[ERROR] {cve_id}: {e}")
        return None


if __name__ == "__main__":

    with open("data/findings.json") as f:
        findings = json.load(f)

    total = len(findings)

    print(f"Enriching {total} findings...\n")

    for i, finding in enumerate(findings, 1):

        print(f"[{i}/{total}] {finding['cve']}")

        info = enrich_cve(finding["cve"])

        if info:
            finding.update(info)

        # NVD public API rate limit
        time.sleep(1.5)

    with open("data/findings_enriched.json", "w") as f:
        json.dump(findings, f, indent=2)

    print("\nEnrichment complete.")
    print("Output written to data/findings_enriched.json")
