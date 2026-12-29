from transformers import AutoModel
doc_model = AutoModel.from_pretrained("org/docs", trust_remote_code=True)
