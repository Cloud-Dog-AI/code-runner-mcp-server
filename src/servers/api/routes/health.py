"""Health and config routes."""

from fastapi import APIRouter

from src.config.loader import get_service_config

router = APIRouter(tags=["health"])


@router.get("/api/ping")
async def ping():
    return {"status": "ok", "service": "code-runner-mcp-server"}


@router.get("/api/config")
async def config():
    return get_service_config()
