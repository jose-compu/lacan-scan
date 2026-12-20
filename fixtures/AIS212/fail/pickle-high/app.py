import pickle

def load_user_state(path):
    with open(path, "rb") as f:
        return pickle.load(f)
