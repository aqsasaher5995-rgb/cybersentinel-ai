FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
# The database lives in /data (a Docker volume), and the app runs as a normal user, not root.
RUN useradd --create-home app && mkdir /data && chown app /data
USER app
ENV AI_MODE=demo DB_PATH=/data/cybersentinel.db
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health')"
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
