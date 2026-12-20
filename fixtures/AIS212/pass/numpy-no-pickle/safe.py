import numpy as np

def load_arrays(path):
    a = np.load(path)
    b = np.load(path, allow_pickle=False)
    return a, b
