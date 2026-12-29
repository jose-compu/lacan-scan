from transformers import AutoTokenizer
from vllm import LLM
from tokenizers import Tokenizer
from huggingface_hub import hf_hub_download

tok = AutoTokenizer.from_pretrained("org/plain")
pinned = AutoTokenizer.from_pretrained("org/pinned", revision="0123456789abcdef0123456789abcdef01234567", trust_remote_code=True)
llm = LLM(model="org/vllm", trust_remote_code=True)
t = Tokenizer.from_pretrained("org/tokenizer")
cfg = hf_hub_download("org/data", "config.json")
