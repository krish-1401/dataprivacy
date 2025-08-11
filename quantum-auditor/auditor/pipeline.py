# auditor/pipeline.py
# from .scanner import scan_log
# from .masker import apply_masks_to_log
# from .dp_utils import dp_mean

import re
from typing import List, Tuple, Dict

from diffprivlib.mechanisms import Laplace
import numpy as np

# auditor/masker.py
from typing import Dict, List, Tuple
import re
try:
    import anonyPy
except ImportError:
    anonyPy = None



# print("masker.py is being loaded")


def mask_email(email: str) -> str:
    local, domain = email.split("@",1)
    if len(local) <= 2:
        return "***@" + domain
    return local[0] + "***" + local[-1] + "@" + domain

def mask_uuid(u: str) -> str:
    return u[:8] + "-****-****-****-" + u[-12+16:] if "-" in u else "*****"

def mask_username(u: str) -> str:
    if len(u) <= 3:
        return u[0] + "***"
    return u[0] + "***" + u[-1]

def apply_masks_to_log(log: str, findings: Dict[str, List[Tuple[int,str]]]) -> str:
    # naive approach: perform replacements for known types
    out = log
    # email
    for _, email in findings.get("email", []):
        out = out.replace(email, mask_email(email))
    for _, u in findings.get("uuid", []):
        out = out.replace(u, mask_uuid(u))
    for _, user in findings.get("user", []):
        out = out.replace(user, mask_username(user))
    for _, ts in findings.get("timestamp", []):
        out = out.replace(ts, "<TIMESTAMP>")
    return out

# simple k-anonymity demonstration: group by quasi-identifiers and suppress small groups
def k_anonymize_table(rows: List[Dict], quasi_identifiers: List[str], k=2):
    # rows: list of dicts (e.g. [{'age':23, 'country':'IN', 'user':'alice'}, ...])
    # returns anonymized rows (suppresses values for small groups)
    from collections import defaultdict
    groups = defaultdict(list)
    for r in rows:
        key = tuple(r[q] for q in quasi_identifiers)
        groups[key].append(r)
    out = []
    for key, items in groups.items():
        if len(items) < k:
            # suppress quasi-ids
            for it in items:
                for q in quasi_identifiers:
                    it[q] = "SUPPRESSED"
                out.append(it)
        else:
            out.extend(items)
    return out


def dp_mean(data, epsilon=1.0, bounds=(0, 100)):
    # data: list of numeric values, add Laplace noise scaled to sensitivity/r
    if len(data) == 0:
        return None
    true_mean = float(np.mean(data))
    # sensitivity of mean with known bounds = (max-min) / n
    sensitivity = (bounds[1] - bounds[0]) / max(1, len(data))
    mech = Laplace(epsilon=epsilon, sensitivity=sensitivity)
    noisy = mech.randomise(true_mean)
    return noisy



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

def audit_single_log(log_text: str):
    findings = scan_log(log_text)
    masked = apply_masks_to_log(log_text, findings)
    # example: collect 'shots' numeric value to show DP mean
    import re
    m = re.search(r'SHOTS:\s*(\d+)', log_text)
    shots = int(m.group(1)) if m else None
    dp_shots = dp_mean([shots] if shots is not None else [], epsilon=1.0, bounds=(0,2000))
    return {
        "original": log_text,
        "masked": masked,
        "findings": findings,
        "dp_avg_shots": dp_shots
    }
