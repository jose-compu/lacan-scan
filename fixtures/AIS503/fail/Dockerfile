FROM ghcr.io/ggml-org/llama.cpp:server
COPY model.gguf /models/model.gguf
CMD ["-m", "/models/model.gguf", "--host", "0.0.0.0", "--port", "8080"]
