import os
import hashlib
import secrets
from datetime import datetime, timedelta

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, Security, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from database import SessionLocal
from models import APIKey, Quota, RequestLog, User


# ---------- Environment ----------

load_dotenv()

SESSION_SECRET = os.environ.get("SESSION_SECRET")

if not SESSION_SECRET:
    raise RuntimeError(
        "SESSION_SECRET is missing. Check your project's .env file."
    )


# ---------- Application ----------

app = FastAPI(
    title="API Key & Usage Management Portal",
    description="Manage users, API keys, quotas, and request logs.",
    version="1.0.0",
)

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    session_cookie="api_portal_session",
    same_site="lax",
    https_only=False,
    max_age=3600,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key"],
)

api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
)


# ---------- Request Models ----------

class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class APIKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)


# ---------- Database Dependency ----------

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------- Login Session Verification ----------

def require_login(
    request: Request,
    db: Session = Depends(get_db),
):
    user_id = request.session.get("user_id")

    if not user_id:
        raise HTTPException(
            status_code=401,
            detail="Please log in first.",
        )

    user = db.query(User).filter(User.id == user_id).first()

    if user is None:
        request.session.clear()
        raise HTTPException(
            status_code=401,
            detail="Invalid login session. Please log in again.",
        )

    return user


# ---------- Automatic Request Logging ----------

@app.middleware("http")
async def log_requests(request: Request, call_next):
    response = await call_next(request)

    print(
        f"Method: {request.method} | "
        f"Path: {request.url.path} | "
        f"Status: {response.status_code}",
        flush=True,
    )


    api_key_id = getattr(request.state, "api_key_id", None)

    if api_key_id is not None:
        db = SessionLocal()
        try:
            log = RequestLog(
                api_key_id=api_key_id,
                endpoint=request.url.path,
                method=request.method,
                status_code=response.status_code,
            )
            db.add(log)
            db.commit()
        except Exception as exc:
            db.rollback()
            print(
                f"Could not save request log: {exc}",
                flush=True,
            )
        finally:
            db.close()

    return response


# ---------- API Key Authentication and Quotas ----------

def verify_api_key(
    request: Request,
    api_key: str = Security(api_key_header),
    db: Session = Depends(get_db),
):
    if not api_key:
        raise HTTPException(
            status_code=401,
            detail="API key is missing",
        )

    key_hash = hashlib.sha256(
        api_key.encode("utf-8")
    ).hexdigest()

    stored_key = (
        db.query(APIKey)
        .filter(APIKey.key_hash == key_hash)
        .first()
    )

    if stored_key is None or stored_key.is_revoked:
        raise HTTPException(
            status_code=401,
            detail="Invalid or revoked API key",
        )

    request.state.api_key_id = stored_key.id

    quota = (
        db.query(Quota)
        .filter(Quota.api_key_id == stored_key.id)
        .first()
    )

    if quota is None:
        raise HTTPException(
            status_code=403,
            detail="No quota configured for this API key",
        )

    now = datetime.utcnow()
    one_minute_ago = now - timedelta(minutes=1)

    start_of_day = now.replace(
        hour=0,
        minute=0,
        second=0,
        microsecond=0,
    )

    recent_requests = (
        db.query(func.count(RequestLog.id))
        .filter(
            RequestLog.api_key_id == stored_key.id,
            RequestLog.created_at >= one_minute_ago,
            RequestLog.created_at <= now,
        )
        .scalar()
    ) or 0

    if recent_requests >= quota.requests_per_minute:
        raise HTTPException(
            status_code=429,
            detail="Per-minute quota exceeded. Try again later.",
        )

    daily_requests = (
        db.query(func.count(RequestLog.id))
        .filter(
            RequestLog.api_key_id == stored_key.id,
            RequestLog.created_at >= start_of_day,
            RequestLog.created_at <= now,
        )
        .scalar()
    ) or 0

    if daily_requests >= quota.daily_limit:
        raise HTTPException(
            status_code=429,
            detail="Daily quota exceeded. Try again tomorrow.",
        )

    return stored_key


# ---------- Home ----------

@app.get("/")
def home():
    return {
        "message": "API Management Portal backend is running!"
    }


# ---------- Health Check ----------

@app.get("/health")
def health_check():
    return {"status": "healthy"}


# ---------- Login ----------

@app.post("/login")
def login_user(
    request: Request,
    user_data: UserLogin,
    db: Session = Depends(get_db),
):
    user = (
        db.query(User)
        .filter(User.email == user_data.email)
        .first()
    )

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
        )

    try:
        salt_hex, stored_hash = user.password_hash.split(":", 1)

        calculated_hash = hashlib.scrypt(
            user_data.password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=2**14,
            r=8,
            p=1,
        ).hex()
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
        )

    if not secrets.compare_digest(calculated_hash, stored_hash):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
        )

    request.session.clear()
    request.session["user_id"] = user.id

    return {
        "message": "Login successful",
        "user": {
            "id": user.id,
            "email": user.email,
        },
    }


# ---------- Logout ----------

@app.post("/logout")
def logout_user(request: Request):
    request.session.clear()
    return {"message": "Logged out successfully"}


# ---------- Register User ----------

@app.post("/users", status_code=201)
def create_user(
    user_data: UserCreate,
    db: Session = Depends(get_db),
):
    existing_user = (
        db.query(User)
        .filter(User.email == user_data.email)
        .first()
    )

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Email already registered",
        )

    salt = secrets.token_bytes(16)

    password_hash = hashlib.scrypt(
        user_data.password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
    ).hex()

    new_user = User(
        email=user_data.email,
        password_hash=f"{salt.hex()}:{password_hash}",
    )

    try:
        db.add(new_user)
        db.commit()
        db.refresh(new_user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Email already registered",
        )

    return {
        "message": "User created successfully",
        "user": {
            "id": new_user.id,
            "email": new_user.email,
            "created_at": new_user.created_at,
        },
    }


# ---------- List Users ----------

@app.get("/users")
def list_users(
    current_user: User = Depends(require_login),
):
    """
    Return only the currently logged-in user's information.
    Admin-only user listing can be added in the future.
    """
    return [
        {
            "id": current_user.id,
            "email": current_user.email,
            "created_at": current_user.created_at,
        }
    ]



# ---------- Create API Key ----------

@app.post("/api-keys", status_code=201)
def create_api_key(
    key_data: APIKeyCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_login),
):
    raw_key = "ak_" + secrets.token_urlsafe(32)

    key_hash = hashlib.sha256(
        raw_key.encode("utf-8")
    ).hexdigest()

    api_key = APIKey(
        user_id=user.id,
        name=key_data.name,
        key_hash=key_hash,
    )

    try:
        db.add(api_key)
        db.flush()

        quota = Quota(
            api_key_id=api_key.id,
            requests_per_minute=60,
            daily_limit=1000,
        )
        db.add(quota)

        db.commit()
        db.refresh(api_key)

    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Could not create API key",
        )

    return {
        "message": "API key created successfully",
        "key_id": api_key.id,
        "api_key": raw_key,
        "warning": "Copy this key now. It cannot be retrieved again.",
    }


# ---------- List API Keys ----------

@app.get("/api-keys")
def list_api_keys(
    db: Session = Depends(get_db),
    user: User = Depends(require_login),
):
    keys = (
        db.query(APIKey)
        .filter(APIKey.user_id == user.id)
        .order_by(APIKey.id)
        .all()
    )

    return [
        {
            "id": key.id,
            "user_id": key.user_id,
            "name": key.name,
            "is_revoked": key.is_revoked,
            "created_at": key.created_at,
        }
        for key in keys
    ]


# ---------- Revoke API Key ----------

@app.delete("/api-keys/{key_id}")
def revoke_api_key(
    key_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_login),
):
    api_key = (
        db.query(APIKey)
        .filter(
            APIKey.id == key_id,
            APIKey.user_id == user.id,
        )
        .first()
    )

    if api_key is None:
        raise HTTPException(
            status_code=404,
            detail="API key not found",
        )

    if api_key.is_revoked:
        return {"message": "API key is already revoked"}

    api_key.is_revoked = True
    db.commit()

    return {
        "message": "API key revoked successfully",
        "key_id": api_key.id,
    }


# ---------- View Usage Logs ----------

@app.get("/usage-logs")
def get_usage_logs(
    db: Session = Depends(get_db),
    user: User = Depends(require_login),
):
    user_key_ids = (
        db.query(APIKey.id)
        .filter(APIKey.user_id == user.id)
        .subquery()
    )

    logs = (
        db.query(RequestLog)
        .filter(RequestLog.api_key_id.in_(user_key_ids))
        .order_by(RequestLog.created_at.desc())
        .limit(100)
        .all()
    )

    return [
        {
            "id": log.id,
            "api_key_id": log.api_key_id,
            "endpoint": log.endpoint,
            "method": log.method,
            "status_code": log.status_code,
            "created_at": log.created_at,
        }
        for log in logs
    ]


# ---------- Protected API Key Test Endpoint ----------

@app.get("/protected-test")
def protected_test(
    api_key: APIKey = Security(verify_api_key),
):
    """
    Test endpoint protected by API-key authentication and quota checks.
    """
    return {
        "message": "API key is valid",
        "api_key_id": api_key.id,
        "name": api_key.name,
    }
