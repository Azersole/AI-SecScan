import paramiko
import socket
import subprocess

SAFE_FIXES = {
    "outdated_package": "sudo apt update && sudo apt install --only-upgrade {package} -y",
    "weak_ssh_config": "sudo sed -i 's/PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config && sudo systemctl restart sshd",
    "test_connection": "whoami"
}

def propose_fix(finding_type, **kwargs):
    template = SAFE_FIXES.get(finding_type)
    if not template:
        return None
    return template.format(**kwargs)

def run_fix(host, username, password, command):
    result = subprocess.run(
        ["sshpass", "-p", password, "ssh",
         "-o", "StrictHostKeyChecking=no",
         "-o", "HostKeyAlgorithms=+ssh-rsa",
         "-o", "PubkeyAcceptedKeyTypes=+ssh-rsa",
         f"{username}@{host}", command],
        capture_output=True, text=True, timeout=15
    )
    return result.stdout if result.stdout else result.stderr

# Usage: always show the proposed command and require explicit confirmation before run_fix()

if __name__ == "__main__":
    finding_type = "weak_ssh_config"
    command = propose_fix(finding_type)

    if not command:
        print(f"No safe fix template for '{finding_type}'")
    else:
        print(f"Proposed command:\n  {command}")
        confirm = input("\nRun this on the target? (yes/no): ")
        if confirm.strip().lower() == "yes":
            output = run_fix(
                host="10.10.20.30",   # your Metasploitable2 IP, or another SSH-reachable test target
                username="msfadmin",
                password="msfadmin",
                command=command
            )
            print("Output:\n", output)
        else:
            print("Skipped — no changes made.")
