import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import bootstrap
from app.core import config
from app.core.config import AI_MODE, CORS_ORIGINS
from app.routes.alerts import router as alerts_router
from app.routes.auth import router as auth_router
from app.routes.ingest import router

@asynccontextmanager
async def lifespan(_app):
    bootstrap.ensure_accounts()
    if config.DEMO_MODE:   # in the background, so the server answers right away
        threading.Thread(target=bootstrap.seed_demo, daemon=True).start()
    yield


app = FastAPI(title="CyberSentinel AI", version="1.0.0", lifespan=lifespan)

app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])
app.include_router(auth_router)
app.include_router(alerts_router)
app.include_router(router)


@app.get("/")
def root():
    return {"status": "CyberSentinel AI running", "ai_mode": AI_MODE}


@app.get("/health")
def health():
    out = {"status": "ok", "ai_mode": AI_MODE, "demo": config.DEMO_MODE}
    if config.DEMO_MODE and config.DEMO_ANALYST_USERNAME and config.DEMO_ANALYST_PASSWORD:
        # Public on purpose: it is a read-only demo account, so visitors can sign in.
        out["demo_login"] = {"username": config.DEMO_ANALYST_USERNAME.strip().lower(),
                             "password": config.DEMO_ANALYST_PASSWORD}
    return out
