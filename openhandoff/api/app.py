"""Router assembly for the /v1 API."""

from fastapi import APIRouter

from . import audit, grants, handoffs, principals, secrets

api_router = APIRouter(prefix="/v1")
api_router.include_router(principals.router)
api_router.include_router(secrets.router)
api_router.include_router(handoffs.router)
api_router.include_router(grants.router)
api_router.include_router(audit.router)