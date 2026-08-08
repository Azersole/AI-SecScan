import subprocess
import datetime
import os

def run_nmap(target, outdir="data"):
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    outfile = f"{outdir}/nmap_{timestamp}.xml"
    subprocess.run([
        "nmap", "-sV", "--script", "vulners",
        "-oX", outfile, target
    ], check=True)
    return outfile

if __name__ == "__main__":
    target = "10.10.20.30"
    xml_path = run_nmap(target)
    print(f"Scan complete: {xml_path}")
