from transformers import AutoModel
from tokenizers import Tokenizer
from huggingface_hub import hf_hub_download
from datasets import load_dataset

model = AutoModel.from_pretrained("org/model", revision="0123456789abcdef0123456789abcdef01234567", trust_remote_code=False)
t = Tokenizer.from_pretrained("org/tokenizer", revision="0123456789abcdef0123456789abcdef01234567")
cfg = hf_hub_download("org/data", "config.json", revision="0123456789abcdef0123456789abcdef01234567")
ds = load_dataset("org/data", trust_remote_code=False)
