from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.api.routes.auth import router as auth_router
from src.api.routes.dashboard import router as dashboard_router
from src.api.routes.prediction import router as prediction_router
from src.api.routes.historical import router as historical_router
from src.api.routes.threat_intelligence import router as threat_router
from src.api.routes.enterprise_soc import router as soc_router
from src.api.routes.brain import router as brain_router
from src.api.routes.agents import router as agents_router
from src.api.routes.health import router as health_router
from src.database.database import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(
    title="PhishGuard API",
    description="AI-powered Phishing URL Detection",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(
    prediction_router,
    prefix="/api",
    tags=["Prediction"],
)

app.include_router(
    auth_router,
    prefix="/api/auth",
    tags=["Authentication"],
)

app.include_router(
    dashboard_router,
    prefix="/api",
    tags=["Dashboard"],
)

app.include_router(
    historical_router,
    tags=["Historical Intelligence"],
)

app.include_router(
    threat_router,
    tags=["Global Threat Intelligence"],
)

app.include_router(
    soc_router,
    tags=["Enterprise SOC"],
)

app.include_router(
    brain_router,
    tags=["SOC Brain"],
)

app.include_router(
    agents_router,
    tags=["Multi-Agent"],
)

app.include_router(
    health_router,
    tags=["Health"],
)


@app.get("/")
def home():
    return {
        "message": "Welcome to PhishGuard API",
        "status": "running",
    }