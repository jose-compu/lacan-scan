FROM nvidia/cuda:12.4.1-runtime-ubuntu22.04
WORKDIR /app
ENV LD_LIBRARY_PATH=/usr/local/cuda/lib64:${LD_LIBRARY_PATH}
ENV NVIDIA_VISIBLE_DEVICES=all
COPY . .
CMD ["python3", "serve.py"]
