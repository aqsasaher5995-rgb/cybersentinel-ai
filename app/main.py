from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import AI_MODE, CORS_ORIGINS
from app.routes.alerts import router as alerts_router
from app.routes.auth import router as auth_router
from app.routes.ingest import router

app = FastAPI(title="CyberSentinel AI", version="1.0.0")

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
    return {"status": "ok", "ai_mode": AI_MODE}
