# run_audit.py
from generate_logs import simulate_qiskit_log
from auditor.pipeline import audit_single_log
import json

def main():
    for i in range(3):
        log = simulate_qiskit_log()
        result = audit_single_log(log)
        print("---- ORIGINAL ----")
        print(result["original"])
        print("---- MASKED ----")
        print(result["masked"])
        print("---- DP AVG SHOTS ----")
        print(result["dp_avg_shots"])
        print("\n\n")

if __name__ == "__main__":
    print("=== Starting Quantum Privacy Auditor ===")

    main()
