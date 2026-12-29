from transformers import AutoModel

model = AutoModel.from_pretrained(
    "org/remote",
    trust_remote_code=True,
)
