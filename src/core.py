import re
import os

class LogProcessor:
    def __init__(self, signatures):
        self.signatures = signatures
        self._compile_signatures()

    def _compile_signatures(self):
        for sig in self.signatures:
            sig['regex'] = re.compile(sig['pattern'])

    def scan_file(self, file_path):
        findings = []
        if not os.path.exists(file_path):
            return findings

        with open(file_path, 'r') as f:
            for line_num, line in enumerate(f, 1):
                result = self.check_line(line)
                if result:
                    result['line_number'] = line_num
                    result['raw_log'] = line.strip()
                    findings.append(result)
        return findings

    def check_line(self, line):
        for sig in self.signatures:
            if sig['regex'].search(line):
                return {
                    'id': sig['id'],
                    'name': sig['name'],
                    'description': sig['description']
                }
        return None