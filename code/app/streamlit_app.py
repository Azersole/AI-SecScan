import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
import subprocess
import json
from rag.chat import ask
from app.remediate import propose_fix, run_fix, SAFE_FIXES

st.set_page_config(page_title="AI-SecScan", layout="wide")
st.title("AI-SecScan: Vulnerability Scanner & Assistant")

tab1, tab2, tab3 = st.tabs(["Scan & Report", "Chat", "Remediation"])

with tab1:
    target = st.text_input("Target IP", "10.10.20.30")
    if st.button("Run Scan"):
        with st.spinner("Scanning..."):
            subprocess.run(["python", "scanner/run_scan.py"])
            subprocess.run(["python", "parser/parse_nmap.py"])
            subprocess.run(["python", "parser/enrich_nvd.py"])
            subprocess.run(["python", "app/generate_report.py"])
            subprocess.run(["python", "rag/build_index.py"])
        st.success("Scan complete")

    try:
        with open("reports/report.md") as f:
            st.markdown(f.read())
    except FileNotFoundError:
        st.info("No report yet. Run a scan first.")

with tab2:
    question = st.text_input("Ask about your latest scan")
    if question:
        with st.spinner("Thinking..."):
            answer = ask(question)
        st.markdown(answer)

with tab3:
    st.warning(
        "This section proposes remediation commands only. Nothing runs without "
        "your explicit confirmation below, and only against hosts you control."
    )

    st.subheader("1. Select a fix type")
    fix_type = st.selectbox("Available safe fixes", list(SAFE_FIXES.keys()))

    st.subheader("2. Provide any required details")
    extra_args = {}
    if fix_type == "outdated_package":
        extra_args["package"] = st.text_input("Package name", "openssh-server")

    proposed_command = propose_fix(fix_type, **extra_args)

    st.subheader("3. Review the proposed command")
    st.code(proposed_command, language="bash")

    st.subheader("4. Target & credentials")
    host = st.text_input("Target host", "10.10.20.30", key="remediate_host")
    username = st.text_input("SSH username", "msfadmin")
    password = st.text_input("SSH password", type="password")

    confirm = st.checkbox("I have reviewed this command and want to run it on the target above")

    if st.button("Execute Fix"):
        if not confirm:
            st.error("You must check the confirmation box before executing.")
        elif not password:
            st.error("Enter the SSH password for the target.")
        else:
            with st.spinner(f"Connecting to {host} and running command..."):
                try:
                    output = run_fix(host, username, password, proposed_command)
                    st.success("Command executed.")
                    st.code(output or "(no output returned)")
                except Exception as e:
                    st.error(f"Execution failed: {e}")
