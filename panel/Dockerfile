FROM python:3.13-slim
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt \
 && useradd -u 10001 -m panel && mkdir -m 700 /state && chown panel /state
COPY app.py /app/app.py
USER panel
WORKDIR /app
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8090", "--no-server-header"]
