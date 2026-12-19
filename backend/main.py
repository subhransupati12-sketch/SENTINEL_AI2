
import asyncio
import logging
import secrets
import time
from pathlib import Path

from collections import defaultdict, deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from sqlalchemy import text
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from backend.api.routes import router
from backend.config import get_settings
from backend.monitoring.monitoring_worker import run_monitoring
from backend.monitoring.telemetry import HTTP_REQUESTS
from backend.database.connection import platform_engine
from backend.services.realtime import event_hub
from backend.tools.database_monitor import PostgresMonitor


# --------------------------------------------------
# LOGGING AND REQUEST TRACKING
# --------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s"
)

logger = logging.getLogger("multiagent")

request_history: dict[str, deque[float]] = defaultdict(deque)


# --------------------------------------------------
# APPLICATION LIFESPAN
# --------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    stop = asyncio.Event()

    task = asyncio.create_task(
        run_monitoring(stop),
        name="monitoring-worker"
    )

    logger.info("Sentinel AI monitoring worker started")

    try:
        yield
    finally:
        stop.set()
        task.cancel()

        await asyncio.gather(
            task,
            return_exceptions=True
        )

        logger.info("Sentinel AI monitoring worker stopped")


# --------------------------------------------------
# FASTAPI APPLICATION
# --------------------------------------------------

app = FastAPI(
    title="Sentinel AI",
    description="Multi-Agent Incident Investigation and Recovery System",
    version="1.0.0",
    lifespan=lifespan
)


# --------------------------------------------------
# SECURITY HEADERS AND RATE LIMITING
# --------------------------------------------------

@app.middleware("http")
async def security_headers_and_rate_limit(
    request: Request,
    call_next
):
    settings = get_settings()

    client = (
        request.client.host
        if request.client
        else "unknown"
    )

    now = time.monotonic()
    history = request_history[client]

    # Remove requests older than 60 seconds
    while history and history[0] < now - 60:
        history.popleft()

    # Apply rate limiting
    if len(history) >= settings.max_request_per_minute:
        response = JSONResponse(
            status_code=429,
            content={
                "detail": "Request rate limit exceeded"
            }
        )
    else:
        history.append(now)

        try:
            response = await call_next(request)

        except Exception:
            logger.exception("Unhandled HTTP request error")

            response = JSONResponse(
                status_code=500,
                content={
                    "detail": "Internal server error"
                }
            )

    # Record request metrics
    route = request.scope.get("route")

    HTTP_REQUESTS.labels(
        request.method,
        getattr(route, "path", "unmatched"),
        str(response.status_code)
    ).inc()

    # Security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    return response


# --------------------------------------------------
# CORS CONFIGURATION
# Register AFTER custom HTTP middleware.
# --------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.get("/health", tags=["health"])
async def health():

    settings = get_settings()

    db_status, platform_status = await asyncio.gather(
        asyncio.to_thread(PostgresMonitor().status),
        asyncio.to_thread(_check_platform_storage)
    )

    return {
        "status": "ok",
        "service": settings.app_name,
        "platform_storage": platform_status,
        "monitored_postgresql": db_status.get(
            "status",
            "unavailable"
        ),
        "environment": settings.environment
    }


# --------------------------------------------------
# PLATFORM DATABASE CHECK
# --------------------------------------------------

def _check_platform_storage() -> str:

    try:
        with platform_engine().connect() as connection:
            connection.execute(text("SELECT 1"))

        return "available"

    except Exception:
        logger.exception("Platform database connection failed")
        return "unavailable"


# --------------------------------------------------
# PROMETHEUS METRICS
# --------------------------------------------------

@app.get("/metrics", include_in_schema=False)
async def prometheus_metrics():

    return Response(
        content=generate_latest(),
        media_type=CONTENT_TYPE_LATEST
    )


# --------------------------------------------------
# API ROUTES
# --------------------------------------------------

app.include_router(router)


# --------------------------------------------------
# WEBSOCKET EVENTS
# --------------------------------------------------

@app.websocket("/ws/events")
async def websocket_events(socket: WebSocket):

    settings = get_settings()

    client_host = (
        socket.client.host
        if socket.client
        else ""
    )

    # API key authentication
    if settings.api_key:

        await socket.accept()

        try:
            auth_message = await asyncio.wait_for(
                socket.receive_json(),
                timeout=5
            )

            token = (
                auth_message.get("token", "")
                if isinstance(auth_message, dict)
                else ""
            )

        except Exception:
            token = ""

        if not secrets.compare_digest(
            token,
            settings.api_key.get_secret_value()
        ):
            await socket.close(
                code=1008,
                reason="Unauthorized"
            )
            return

    # Local development access
    elif (
        settings.environment.lower() != "development"
        or client_host not in {
            "127.0.0.1",
            "::1",
            "testclient"
        }
    ):

        await socket.close(
            code=1008,
            reason="API_KEY is required outside local development"
        )
        return

    # Connect event hub
    await event_hub.connect(
        socket,
        accepted=bool(settings.api_key)
    )

    try:

        while True:
            # Keep connection alive and receive client pings
            await socket.receive_text()

    except WebSocketDisconnect:

        await event_hub.disconnect(socket)


# Serve the built React app from the same origin in single-service deployments.
frontend_dist = Path(__file__).resolve().parent.parent / "Frontend" / "dist"
if frontend_dist.is_dir():
    app.mount("/", StaticFiles(directory=frontend_dist, html=True), name="frontend")
