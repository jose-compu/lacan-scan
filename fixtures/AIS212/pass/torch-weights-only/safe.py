import torch

def load_weights(ckpt_path):
    return torch.load(ckpt_path, weights_only=True)
