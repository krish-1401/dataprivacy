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
