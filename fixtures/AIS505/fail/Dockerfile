FROM nvidia/cuda:12.4.1-runtime-ubuntu22.04
WORKDIR /app
ENV LD_LIBRARY_PATH=/tmp/plugins:/usr/local/cuda/lib64
COPY . .
CMD ["python3", "serve.py"]
