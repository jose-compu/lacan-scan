import cloudpickle

def load_program(path, allow_pickle=False):
    if not allow_pickle:
        raise ValueError("Loading pickled programs requires allow_pickle=True")
    with open(path, "rb") as f:
        return cloudpickle.load(f)
