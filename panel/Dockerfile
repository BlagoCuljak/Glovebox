FROM python:3.13-slim
RUN pip install --no-cache-dir fastapi==0.118.* uvicorn==0.37.* httpx==0.28.* jinja2==3.1.* python-multipart==0.0.20 \
 && useradd -u 10001 -m panel && mkdir -m 700 /state && chown panel /state
COPY app.py /app/app.py
USER panel
WORKDIR /app
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8090", "--no-server-header"]
