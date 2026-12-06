FROM python:3.12-slim
RUN python -m pip install --no-cache-dir mcp==2.3.0
WORKDIR /app
COPY runtime_server.py /app/runtime_server.py
USER 1000:1000
ENTRYPOINT ["python", "/app/runtime_server.py"]
