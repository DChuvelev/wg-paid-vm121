from fastapi import FastAPI
from sqlalchemy import text

from app.config import settings
from app.db.session import engine
from app.api.admin import router as admin_router
from app.api.dev import router as dev_router
from app.api.agent import router as agent_router
from app.api.auth_v2 import router as auth_v2_router
from app.api.admin_broadcasts import router as admin_broadcast_router
from app.api.admin_diagnostics import router as admin_diagnostics_router
from app.api.admin_billing import router as admin_billing_router
from app.api.admin_user_workspace import router as admin_user_workspace_router

app = FastAPI(title="WG Access Backend", version="0.0.4")

app.include_router(admin_router)
app.include_router(dev_router)
app.include_router(agent_router)
app.include_router(auth_v2_router)
app.include_router(admin_broadcast_router)
app.include_router(admin_diagnostics_router)
app.include_router(admin_billing_router)
app.include_router(admin_user_workspace_router)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "wg-access-backend",
        "environment": settings.environment,
    }


@app.get("/health/db")
def health_db():
    with engine.connect() as conn:
        value = conn.execute(text("select 1")).scalar_one()
    return {
        "status": "ok",
        "db": value,
    }
