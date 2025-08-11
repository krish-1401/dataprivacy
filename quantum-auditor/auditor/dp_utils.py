# auditor/dp_utils.py
from diffprivlib.mechanisms import Laplace
import numpy as np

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
