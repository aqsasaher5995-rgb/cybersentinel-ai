import os
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app import bootstrap, store
from app.core import config
from app.core.config import AI_MODE, CORS_ORIGINS
from app.routes.alerts import router as alerts_router
from app.routes.auth import router as auth_router
from app.routes.ingest import router

@asynccontextmanager
async def lifespan(_app):
    bootstrap.ensure_accounts()
    unfinished = store.unfinished_reports()     # read now, before new requests add their own pending events
    if unfinished:
        threading.Thread(target=bootstrap.resume_reports, args=(unfinished,), daemon=True).start()
    if config.RETENTION_DAYS > 0:
        threading.Thread(target=bootstrap.retention_loop, daemon=True).start()
    if config.DEMO_MODE:   # in the background, so the server answers right away
        threading.Thread(target=bootstrap.seed_demo, daemon=True).start()
    yield


def create_app(static_dir: str = "") -> FastAPI:
    api = FastAPI(title="CyberSentinel AI", version="1.0.0", lifespan=lifespan)
    api.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_credentials=True,
                       allow_methods=["*"], allow_headers=["*"])
    api.include_router(auth_router)
    api.include_router(alerts_router)
    api.include_router(router)

    @api.get("/health")
    def health():
        out = {"status": "ok", "ai_mode": AI_MODE, "demo": config.DEMO_MODE}
        if config.DEMO_MODE and config.DEMO_ANALYST_USERNAME and config.DEMO_ANALYST_PASSWORD:
            # Public on purpose: it is a read-only demo account, so visitors can sign in.
            out["demo_login"] = {"username": config.DEMO_ANALYST_USERNAME.strip().lower(),
                                 "password": config.DEMO_ANALYST_PASSWORD}
        return out

    if static_dir and os.path.isdir(static_dir):
        # Added last, so every API route above wins and only unknown paths fall through to the website.
        api.mount("/", StaticFiles(directory=static_dir, html=True), name="website")
    else:
        @api.get("/")
        def root():
            return {"status": "CyberSentinel AI running", "ai_mode": AI_MODE}

    return api


app = create_app(config.STATIC_DIR)
