import logging
import os
import sys
from contextlib import asynccontextmanager
from math import ceil
from typing import Optional
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pymongo.errors import PyMongoError

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from src.database import Database
from src.auth import (
    AuthService,
    LoginRequest,
    _env_bool,
    get_allowed_origins,
    get_auth_service,
    get_client_ip,
    is_production_env,
    require_auth,
    require_csrf,
)
from src.csv_analysis import (
    MAX_UPLOAD_BYTES,
    CsvAnalysisError,
    CsvArtifactError,
    analyze_dataframe,
    load_baselines,
    validate_csv_bytes,
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("netraxis.api")

db = Database()
_enable_docs = _env_bool("ENABLE_API_DOCS", not is_production_env())


@asynccontextmanager
async def lifespan(fastapi_app: FastAPI):
    if getattr(fastapi_app.state, "auth_service", None) is None:
        fastapi_app.state.auth_service = AuthService(db.db)
    if is_production_env():
        if not fastapi_app.state.auth_service.config.cookie_secure:
            logger.warning("Production mode is active with AUTH_COOKIE_SECURE=false.")
        if not fastapi_app.state.auth_service.config.allowed_origins:
            logger.warning("Production mode is active with empty CORS_ALLOWED_ORIGINS.")
    logger.info("NETRAXIS API started (env=%s, db=%s)", "production" if is_production_env() else "development", db.db_name)
    try:
        yield
    finally:
        db.close()
        logger.info("NETRAXIS API stopped gracefully.")


app = FastAPI(
    title="NETRAXIS API",
    description="Advanced Behavioral Intrusion Detection & Lateral Movement Intelligence — REST API",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if _enable_docs else None,
    redoc_url="/redoc" if _enable_docs else None,
    openapi_url="/openapi.json" if _enable_docs else None,
)
app.state.auth_service = AuthService(db.db)

# Restrict CORS to explicit allowed origins so credentialed cookies are safe.
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept", "Authorization", "X-CSRF-Token"],
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception):
    logger.error("Unhandled server error: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "An internal server error occurred."})


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    if not request.url.path.startswith(("/docs", "/redoc")):
        response.headers.setdefault("X-Frame-Options", "DENY")
    auth_service = getattr(request.app.state, "auth_service", None)
    if auth_service and auth_service.config.cookie_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.url.path.startswith("/api/auth/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response


@app.get("/api/health")
def health_check():
    """Public liveness/readiness endpoint returning safe connectivity status only."""
    try:
        db.client.admin.command("ping")
        return {"status": "ok", "service": "netraxis-api", "database": "connected"}
    except PyMongoError:
        logger.warning("Health check failed: MongoDB unreachable.")
        return JSONResponse(
            status_code=503,
            content={"status": "degraded", "service": "netraxis-api", "database": "disconnected"},
        )


@app.post("/api/auth/login")
def auth_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    auth_service: AuthService = Depends(get_auth_service),
):
    auth_service.validate_origin(request)
    client_ip = get_client_ip(request)
    username = payload.username
    retry_after = auth_service.rate_limiter.check_blocked(client_ip, username)
    if retry_after > 0:
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Please wait before trying again.",
            headers={"Retry-After": str(retry_after)},
        )

    user = auth_service.authenticate_user(username, payload.password)
    if not user:
        auth_service.rate_limiter.record_failure(client_ip, username)
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password.",
        )

    auth_service.rate_limiter.reset_account(client_ip, username)
    raw_token, session = auth_service.create_session(user, remember_me=payload.remember_me)
    auth_service.set_auth_cookies(response, raw_token, session["csrf_token"], remember_me=payload.remember_me)
    return auth_service.build_session_payload(user, session)


@app.get("/api/auth/me")
def auth_me(
    request: Request,
    auth_service: AuthService = Depends(get_auth_service),
    _user: dict = Depends(require_auth),
):
    return auth_service.build_session_payload(request.state.auth_user, request.state.auth_session)


@app.post("/api/auth/logout")
def auth_logout(
    request: Request,
    response: Response,
    auth_service: AuthService = Depends(get_auth_service),
):
    raw_token = request.cookies.get(auth_service.config.cookie_name)
    resolved = auth_service.get_session_and_user(raw_token)
    if resolved:
        session, _user = resolved
        auth_service.validate_csrf(request, session)
        auth_service.revoke_session(raw_token)
    auth_service.clear_auth_cookies(response)
    return {"status": "logged_out"}


@app.get("/api/kpis", dependencies=[Depends(require_auth)])
def get_kpis():
    total_events = db.get_total_events_count()
    normal_events = db.get_normal_events_count()
    anomalies = db.get_anomalies_count()
    total_alerts = db.get_alerts_count()
    lm_alerts = db.get_alerts_count({"Alert_Type": "Potential Lateral Movement"})
    high_critical_alerts = db.get_alerts_count({"Risk_Level": {"$in": ["HIGH", "CRITICAL"]}})
    top_ips = db.get_top_suspicious_ips(limit=10)
    
    return {
        "total_events": total_events,
        "normal_events": normal_events,
        "anomalies": anomalies,
        "total_alerts": total_alerts,
        "lm_alerts": lm_alerts,
        "high_critical_alerts": high_critical_alerts,
        "suspicious_hosts": len(top_ips)
    }

@app.get("/api/risk-distribution", dependencies=[Depends(require_auth)])
def get_risk_distribution():
    return db.get_risk_distribution()

@app.get("/api/top-suspicious-ips", dependencies=[Depends(require_auth)])
def get_top_suspicious_ips(limit: int = Query(10, ge=1, le=100)):
    return db.get_top_suspicious_ips(limit=limit)

@app.get("/api/destination-analysis", dependencies=[Depends(require_auth)])
def get_destination_analysis(limit: int = Query(15, ge=1, le=100)):
    return db.get_destination_analysis(limit=limit)

@app.get("/api/protocol-distribution", dependencies=[Depends(require_auth)])
def get_protocol_distribution():
    return db.get_protocol_distribution()

@app.get("/api/port-distribution", dependencies=[Depends(require_auth)])
def get_port_distribution(limit: int = Query(10, ge=1, le=100)):
    return db.get_port_distribution(limit=limit)

@app.get("/api/timelines", dependencies=[Depends(require_auth)])
def get_timelines(resolution: str = Query("hourly", pattern="^(hourly|daily)$")):
    return db.get_synchronized_timeline(resolution=resolution)

@app.get("/api/events/sample", dependencies=[Depends(require_auth)])
def get_events_sample(limit: int = Query(500, ge=1, le=5000)):
    return db.get_events_sample(limit=limit)


async def _read_csv_upload(upload: UploadFile) -> bytes:
    """Read a bounded upload without creating a user-controlled filesystem path."""
    if not upload.filename or not upload.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=415, detail="Only .csv files are supported.")
    chunks: list[bytes] = []
    total = 0
    chunk_size = 1024 * 1024
    while True:
        chunk = await upload.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail=f"The uploaded file exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.")
        chunks.append(chunk)
    return b"".join(chunks)


@app.post("/api/analyze-csv", dependencies=[Depends(require_auth), Depends(require_csrf)])
async def analyze_csv(
    file: UploadFile = File(...),
    mode: str = Form("historical"),
    include_records: bool = Form(False),
):
    """Analyze one CSV without inserting its rows into MongoDB."""
    content = await _read_csv_upload(file)
    try:
        frame = validate_csv_bytes(file.filename, content)
        historical_baselines = load_baselines(db, set(frame["Source_IP"].dropna().astype(str).unique())) if mode == "historical" else {}
        return analyze_dataframe(
            frame,
            filename=file.filename or "upload.csv",
            mode=mode,
            historical_baselines=historical_baselines,
            include_detail_data=include_records,
        )
    except CsvAnalysisError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except CsvArtifactError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        # Do not expose stack traces, uploaded values, or connection details.
        logger.error("CSV analysis failed: %s", type(exc).__name__)
        raise HTTPException(status_code=500, detail="CSV analysis could not be completed. Check the file schema and server logs.") from exc

@app.get("/api/alerts", dependencies=[Depends(require_auth)])
def get_alerts(
    source_ip: Optional[str] = None,
    risk_level: Optional[str] = None,
    alert_type: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100)
):
    filters = {}
    if source_ip and source_ip.strip():
        filters["Source_IP"] = {"$regex": source_ip.strip(), "$options": "i"}
    if risk_level and risk_level.upper() != "ALL":
        filters["Risk_Level"] = risk_level.upper()
    if alert_type and alert_type.upper() != "ALL":
        filters["Alert_Type"] = alert_type
        
    date_filter = {}
    if start_date:
        date_filter["$gte"] = start_date
    if end_date:
        date_filter["$lte"] = end_date
    if date_filter:
        filters["Event_Timestamp"] = date_filter
        
    total = db.get_alerts_count(filters)
    return {
        "items": db.get_alerts(filters=filters, limit=page_size, skip=(page - 1) * page_size),
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": ceil(total / page_size) if total else 0,
    }

@app.get("/api/alerts/{alert_id}", dependencies=[Depends(require_auth)])
def get_alert_by_id(alert_id: str):
    alert = db.get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "src.api:app",
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8000")),
        reload=_env_bool("UVICORN_RELOAD", False),
    )
