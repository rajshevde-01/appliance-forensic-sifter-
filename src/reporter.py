import json

class ReportGenerator:
    def __init__(self, findings):
        self.findings = findings

    def to_json(self, path):
        with open(path, 'w') as f:
            json.dump(self.findings, f, indent=4)

    def to_markdown(self, path):
        with open(path, 'w') as f:
            f.write("# AFS Forensic Triage Report\n\n")
            if not self.findings:
                f.write("No suspicious patterns detected.\n")
                return
            
            f.write("| ID | Name | Line | Raw Log |\n")
            f.write("|---|---|---|---|\n")
            for fnd in self.findings:
                f.write(f"| {fnd['id']} | {fnd['name']} | {fnd['line_number']} | `{fnd['raw_log'][:100]}...` |\n")