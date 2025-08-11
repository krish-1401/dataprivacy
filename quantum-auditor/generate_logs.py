import random
import datetime
import uuid
from qiskit import QuantumCircuit
from qiskit_aer import Aer


def simulate_qiskit_log(job_id=None):
    job_id = job_id or str(uuid.uuid4())
    start = datetime.datetime.utcnow().isoformat() + "Z"
    backend = "qasm_simulator"

    qc = QuantumCircuit(2, 2)
    qc.h(0)
    qc.cx(0, 1)
    qc.measure([0, 1], [0, 1])

    shots = random.choice([256, 512, 1024])
    user = random.choice(["alice42", "bob_the_user", "charlie123"])
    email = f"{user}@example.com"

    log = f"""
    JOB_ID: {job_id}
    USER: {user}
    EMAIL: {email}
    BACKEND: {backend}
    START: {start}
    SHOTS: {shots}
    CIRCUIT: {qc}
    RESULT: counts={{'00': {shots//2}, '11': {shots//2}}}
    """
    return log

if __name__ == "__main__":
    for _ in range(3):
        print(simulate_qiskit_log())
