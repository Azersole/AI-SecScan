import xml.etree.ElementTree as ET
import json
import re

def parse_nmap_xml(xml_path):
    tree = ET.parse(xml_path)
    root = tree.getroot()
    findings = []

    for host in root.findall("host"):
        addr = host.find("address").get("addr")
        for port in host.findall(".//port"):
            portid = port.get("portid")
            service_el = port.find("service")
            service = service_el.get("product", "") if service_el is not None else ""
            version = service_el.get("version", "") if service_el is not None else ""

            for script in port.findall("script[@id='vulners']"):
                output = script.get("output", "")
                cves = re.findall(r"CVE-\d{4}-\d+", output)
                for cve in set(cves):
                    findings.append({
                        "host": addr,
                        "port": portid,
                        "service": f"{service} {version}".strip(),
                        "cve": cve,
                        "source": "nmap-vulners"
                    })
    return findings

if __name__ == "__main__":
    findings = parse_nmap_xml("data/nmap_scan.xml")
    with open("data/findings.json", "w") as f:
        json.dump(findings, f, indent=2)
    print(f"Extracted {len(findings)} findings")
