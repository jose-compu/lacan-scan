from transformers import AutoModel

model = AutoModel.from_pretrained("org/pinned", revision="abc123def456")
model2 = AutoModel.from_pretrained("org/unpinned")