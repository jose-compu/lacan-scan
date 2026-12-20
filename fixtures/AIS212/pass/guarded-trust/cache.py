import pickle

def load_cache(path, trust=False):
    if not trust:
        raise RuntimeError("Refusing to unpickle untrusted cache")
    return pickle.load(open(path, "rb"))
