import torch

local_ckpt = torch.load("weights/model.pt")

def load_checkpoint(ckpt_path):
    return torch.load(ckpt_path, weights_only=False)
