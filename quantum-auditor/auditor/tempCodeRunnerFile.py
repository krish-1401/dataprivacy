# auditor/scanner.py
import re
from typing import List, Tuple, Dict


# patterns to detect common PII in logs
PATTERNS = {
    "email": re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+'),
    "uuid": re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'),
    "user": re.compile(r'USER:\s*(\w+)'),
    "timestamp": re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z')
}

def scan_log(log_text: str) -> Dict[str, List[Tuple[int,str]]]:
    """Return dict mapping label -> list of (start_idx, match_str)"""
    findings = {}
    for label, pat in PATTERNS.items():
        matches = []
        for m in pat.finditer(log_text):
            matches.append((m.start(), m.group(0)))
        if matches:
            findings[label] = matches
    return findings
