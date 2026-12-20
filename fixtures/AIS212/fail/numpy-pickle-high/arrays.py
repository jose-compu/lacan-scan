import numpy as np

def load_embeddings(db_row):
    return np.load(db_row["path"], allow_pickle=True)
