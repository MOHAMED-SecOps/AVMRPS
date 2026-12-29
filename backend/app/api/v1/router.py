from fastapi import APIRouter

from app.api import reports
from app.api.v1 import analytics, assets, auth, comments, findings, scans, schedules, tokens, users, webhooks

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(assets.router)
api_router.include_router(scans.router)
api_router.include_router(schedules.router)
api_router.include_router(findings.router)
api_router.include_router(comments.router)
api_router.include_router(analytics.router)
api_router.include_router(reports.router)
api_router.include_router(tokens.router)
api_router.include_router(tokens.ci_router)
api_router.include_router(webhooks.router)
