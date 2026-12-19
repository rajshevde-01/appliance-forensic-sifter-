# Appliance Forensic Sifter (AFS)

## Overview
AFS is a modular forensic tool designed to ingest authentication and web logs to identify exploitation attempts against edge appliances. It specifically targets patterns associated with:
- **CVE-2020-29583**: Zyxel hardcoded credentials (`zyfuser`).
- **CVE-2019-8394**: Zoho ManageEngine ServiceDesk Plus file upload vulnerabilities.
- **CVE-2020-10189**: Zoho ManageEngine Desktop Central Java deserialization.

## Features
- **Multi-Format Parsing**: Supports Common Log Format (CLF), JSON, and Syslog.
- **Pattern Correlation**: Detects the sequence of events leading to a compromise (e.g., directory traversal followed by a POST to a servlet).
- **High-Fidelity Reporting**: Generates SOC-ready Markdown and JSON reports.

## Setup
1. Clone the repository.
2. Install dependencies: `pip install -r requirements.txt`.
3. Configure patterns in `config.yaml`.

## Usage
```bash
python -m src.cli --logs /var/log/nginx/access.log --output report.md
```