# One container: the API and the website together, on port 7860 (the port Hugging Face Spaces expects).
FROM python:3.12-slim
RUN useradd -m -u 1000 user          # Spaces run containers as user 1000
WORKDIR /home/user/app
COPY --chown=user requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=user app ./app
COPY --chown=user static ./static
RUN mkdir -p /home/user/data && chown user /home/user/data
USER user
# Public demo settings. ADMIN_USERNAME and ADMIN_PASSWORD are NOT here: add them as Secrets in the Space settings.
ENV AI_MODE=demo \
    DEMO_MODE=1 \
    DEMO_ANALYST_USERNAME=demo \
    DEMO_ANALYST_PASSWORD=demo-viewer-2026 \
    STATIC_DIR=/home/user/app/static \
    DB_PATH=/home/user/data/cybersentinel.db \
    PORT=7860
EXPOSE 7860
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT}"]
