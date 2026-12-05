from app.routes.ai import router as ai_router
from app.routes.approvals import router as approvals_router
from app.routes.audit import router as audit_router
from app.routes.dashboard import router as dashboard_router
from app.routes.documents import router as documents_router
from app.routes.email import router as email_router
from app.routes.events import router as events_router
from app.routes.health import router as health_router
from app.routes.honeytrap import router as honeytrap_router
from app.routes.incidents import router as incidents_router
from app.routes.policies import router as policies_router
from app.routes.security import router as security_router
from app.routes.settings import router as settings_router
from app.routes.simulator import router as simulator_router

__all__ = [
    "ai_router",
    "approvals_router",
    "audit_router",
    "dashboard_router",
    "documents_router",
    "email_router",
    "events_router",
    "health_router",
    "honeytrap_router",
    "incidents_router",
    "policies_router",
    "security_router",
    "settings_router",
    "simulator_router",
]
