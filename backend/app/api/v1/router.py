"""Version 1 API router.

New feature routers are mounted here so their URL shape is defined in one place.
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.health import router as health_router
from app.api.v1.analysis import router as analysis_router
from app.api.v1.emails import router as emails_router
from app.api.v1.mailbox import router as mailbox_router
from app.api.v1.report_export import router as report_export_router
from app.api.v1.settings import router as settings_router
from app.api.v1.websites import router as websites_router

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(health_router)
api_v1_router.include_router(emails_router)
api_v1_router.include_router(analysis_router)
api_v1_router.include_router(report_export_router)
api_v1_router.include_router(mailbox_router)
api_v1_router.include_router(settings_router)
api_v1_router.include_router(websites_router)
