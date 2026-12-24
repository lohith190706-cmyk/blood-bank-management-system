import hashlib
import logging
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import wraps

import bcrypt
import jwt
from dotenv import load_dotenv
from flask import Flask, g, jsonify, request
from flask_cors import CORS
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

load_dotenv()

# ============================================================
# LOGGING CONFIGURATION
# ============================================================

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("bloodbank_api")

# ============================================================
# APPLICATION & ENVIRONMENT CONFIGURATION
# ============================================================

app = Flask(__name__)

FLASK_ENV = os.getenv("FLASK_ENV", "development").lower()
IS_PRODUCTION = FLASK_ENV == "production"

_raw_jwt_secret = os.getenv("JWT_SECRET_KEY", "").strip()
if not _raw_jwt_secret:
    if IS_PRODUCTION:
        raise RuntimeError(
            "JWT_SECRET_KEY environment variable is required in production."
        )
    _raw_jwt_secret = secrets.token_hex(32)
    logger.warning(
        "JWT_SECRET_KEY not set; using ephemeral key for non-production mode."
    )

JWT_SECRET_KEY = _raw_jwt_secret
JWT_ALGORITHM = "HS256"
JWT_ACCESS_EXPIRES_MINUTES = int(os.getenv("JWT_ACCESS_EXPIRES_MINUTES", "30"))
JWT_REFRESH_EXPIRES_DAYS = int(os.getenv("JWT_REFRESH_EXPIRES_DAYS", "7"))

VALID_ROLES = {"donor", "recipient", "hospital", "blood_bank", "admin", "user"}
STAFF_ROLES = {"admin", "blood_bank", "hospital"}
VALID_BLOOD_GROUPS = {"A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"}
VALID_URGENCY_LEVELS = {"Normal", "Urgent", "Emergency"}
ALLOWED_REQUEST_STATUSES = {
    "Pending",
    "Approved",
    "Rejected",
    "Fulfilled",
    "Cancelled",
}
VALID_STATUS_TRANSITIONS = {
    "Pending": {"Approved", "Rejected", "Cancelled"},
    "Approved": {"Fulfilled"},
    "Rejected": set(),
    "Fulfilled": set(),
    "Cancelled": set(),
}

_raw_origins = os.getenv(
    "ALLOWED_ORIGINS",
    "http://localhost:3000,http://localhost:8080,http://127.0.0.1:8080",
)
ALLOWED_ORIGINS = [o.strip() for o in _raw_origins.split(",") if o.strip()]
CORS(
    app,
    resources={r"/*": {"origins": ALLOWED_ORIGINS}},
    supports_credentials=True,
)

# ============================================================
# RATE LIMITING (IN-MEMORY SLIDING WINDOW)
# ============================================================

RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "120"))
_rate_limit_store: dict[str, deque[float]] = defaultdict(deque)


@app.before_request
def enforce_rate_limit():
    """Apply per-IP sliding-window rate limiting."""
    if request.path in ("/health", "/api/v1/health"):
        return None

    client_ip = (
        request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        or request.remote_addr
        or "unknown"
    )
    now = time.time()
    window_start = now - 60.0
    timestamps = _rate_limit_store[client_ip]

    while timestamps and timestamps[0] < window_start:
        timestamps.popleft()

    if len(timestamps) >= RATE_LIMIT_PER_MINUTE:
        return jsonify({
            "success": False,
            "message": "Too many requests. Please try again later.",
        }), 429

    timestamps.append(now)
    return None


# ============================================================
# LOGIN BRUTE-FORCE PROTECTION (THREAD-SAFE PER-ACCOUNT)
# ============================================================

MAX_FAILED_LOGIN_ATTEMPTS = int(os.getenv("MAX_FAILED_LOGIN_ATTEMPTS", "5"))
LOGIN_LOCKOUT_SECONDS = int(os.getenv("LOGIN_LOCKOUT_SECONDS", "900"))
_login_lock = threading.Lock()
_login_attempts: dict[str, dict[str, float | int]] = {}


def _is_account_locked(username: str) -> bool:
    key = username.strip().lower()
    now = time.time()
    with _login_lock:
        entry = _login_attempts.get(key)
        if not entry:
            return False
        locked_until = float(entry.get("locked_until", 0.0))
        if locked_until > now:
            return True
        if locked_until > 0.0:
            # Lockout expired naturally; reset counter
            _login_attempts.pop(key, None)
        return False


def _record_failed_login(username: str) -> None:
    key = username.strip().lower()
    now = time.time()
    with _login_lock:
        entry = _login_attempts.get(key)
        if not entry or (float(entry.get("locked_until", 0.0)) <= now and float(entry.get("locked_until", 0.0)) > 0.0):
            entry = {"count": 0, "locked_until": 0.0}
        count = int(entry.get("count", 0)) + 1
        entry["count"] = count
        if count >= MAX_FAILED_LOGIN_ATTEMPTS:
            entry["locked_until"] = now + LOGIN_LOCKOUT_SECONDS
        _login_attempts[key] = entry


def _clear_failed_logins(username: str) -> None:
    key = username.strip().lower()
    with _login_lock:
        _login_attempts.pop(key, None)


# ============================================================
# POSTGRESQL / SUPABASE CONNECTION POOLING (WITH SSL)
# ============================================================

_pool: ConnectionPool | None = None


def _build_conninfo() -> str:
    database_url = os.getenv("DATABASE_URL", "").strip()
    sslmode = os.getenv("DB_SSLMODE", "require").strip()
    if database_url:
        if "sslmode=" not in database_url:
            sep = "&" if "?" in database_url else "?"
            return f"{database_url}{sep}sslmode={sslmode}"
        return database_url

    host = os.getenv("DB_HOST", "127.0.0.1")
    port = os.getenv("DB_PORT", "5432")
    user = os.getenv("DB_USER", "postgres")
    password = os.getenv("DB_PASSWORD", "")
    dbname = os.getenv("DB_NAME", "postgres")
    return (
        f"host={host} port={port} user={user} password={password} "
        f"dbname={dbname} sslmode={sslmode}"
    )


def get_pool() -> ConnectionPool:
    """Lazily initialize the psycopg ConnectionPool."""
    global _pool
    if _pool is None:
        min_size = int(os.getenv("DB_POOL_MIN", "1"))
        max_size = int(os.getenv("DB_POOL_MAX", "10"))
        _pool = ConnectionPool(
            conninfo=_build_conninfo(),
            min_size=min_size,
            max_size=max_size,
            open=True,
            kwargs={"row_factory": dict_row, "connect_timeout": 10},
        )
    return _pool


@contextmanager
def get_connection():
    """Borrow a pooled PostgreSQL connection with automatic commit/rollback."""
    pool = get_pool()
    with pool.connection() as conn:
        try:
            yield conn
        except Exception:
            conn.rollback()
            raise


# ============================================================
# JWT & RBAC HELPERS
# ============================================================


def create_access_token(user: dict) -> str:
    """Issue a signed short-lived JWT access token."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["user_id"]),
        "username": user.get("username", ""),
        "role": user.get("role", "donor"),
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=JWT_ACCESS_EXPIRES_MINUTES),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def create_refresh_token(user: dict) -> str:
    """Issue a signed JWT refresh token."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["user_id"]),
        "username": user.get("username", ""),
        "role": user.get("role", "donor"),
        "type": "refresh",
        "jti": secrets.token_hex(16),
        "iat": now,
        "exp": now + timedelta(days=JWT_REFRESH_EXPIRES_DAYS),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def hash_refresh_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a raw refresh token (never store raw tokens)."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def issue_and_store_refresh_token(cursor, user: dict) -> str:
    """Create a refresh token and persist its SHA-256 hash in refresh_tokens."""
    raw_token = create_refresh_token(user)
    expires_at = datetime.now(timezone.utc) + timedelta(days=JWT_REFRESH_EXPIRES_DAYS)
    cursor.execute(
        """
        INSERT INTO refresh_tokens (user_id, token_hash, expires_at, revoked)
        VALUES (%s, %s, %s, FALSE)
        """,
        (int(user["user_id"]), hash_refresh_token(raw_token), expires_at),
    )
    return raw_token


def _extract_bearer_token() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    return None


def _get_optional_access_user() -> dict | None:
    """Decode Bearer access token if present and valid; return None otherwise."""
    token = _extract_bearer_token()
    if not token:
        return None
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        if payload.get("type") == "access":
            return payload
    except jwt.InvalidTokenError:
        return None
    return None


def _mask_phone(phone: str | None) -> str | None:
    if not phone:
        return phone
    cleaned = phone.strip()
    if len(cleaned) <= 4:
        return "****"
    return f"{'*' * (len(cleaned) - 4)}{cleaned[-4:]}"


def _mask_address(address: str | None) -> str | None:
    if not address:
        return address
    parts = [p.strip() for p in address.split(",") if p.strip()]
    if len(parts) >= 2:
        return parts[-1]
    single = re.sub(r"\s+", " ", address).strip()
    # Keep coarse city-only entries searchable while masking street addresses with house/unit numbers.
    if single and not re.search(r"\d", single) and len(single) <= 40:
        return single
    return "Protected (login as authorized staff)"


def _sanitize_donor_record(donor: dict, include_contact: bool) -> dict:
    if donor.get("last_donation_date"):
        donor["last_donation_date"] = str(donor["last_donation_date"])
    if not include_contact:
        donor["phone"] = _mask_phone(donor.get("phone"))
        donor["address"] = _mask_address(donor.get("address"))
    return donor


def require_auth(fn):
    """Require a valid JWT access token."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = _extract_bearer_token()
        if not token:
            return jsonify({
                "success": False,
                "message": "Authentication required",
            }), 401
        try:
            payload = jwt.decode(
                token,
                JWT_SECRET_KEY,
                algorithms=[JWT_ALGORITHM],
            )
            if payload.get("type") != "access":
                return jsonify({
                    "success": False,
                    "message": "Invalid token type",
                }), 401
            g.current_user = payload
        except jwt.ExpiredSignatureError:
            return jsonify({
                "success": False,
                "message": "Token expired",
            }), 401
        except jwt.InvalidTokenError:
            return jsonify({
                "success": False,
                "message": "Invalid authentication token",
            }), 401
        return fn(*args, **kwargs)

    return wrapper


def require_roles(*allowed_roles: str):
    """Require that the authenticated user has one of the allowed roles."""
    allowed = {r.lower() for r in allowed_roles}

    def decorator(fn):
        @wraps(fn)
        @require_auth
        def wrapper(*args, **kwargs):
            role = str(g.current_user.get("role", "")).lower()
            if role not in allowed:
                return jsonify({
                    "success": False,
                    "message": "Insufficient permissions",
                }), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


# ============================================================
# CENTRALIZED ERROR HANDLERS
# ============================================================


@app.errorhandler(404)
def handle_404(_err):
    return jsonify({"success": False, "message": "Endpoint not found"}), 404


@app.errorhandler(405)
def handle_405(_err):
    return jsonify({"success": False, "message": "Method not allowed"}), 405


@app.errorhandler(500)
def handle_500(err):
    logger.exception("Unhandled server error: %s", err)
    return jsonify({"success": False, "message": "Internal server error"}), 500


# ============================================================
# HEALTH & HOME ENDPOINTS
# ============================================================


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "success": True,
        "message": "Blood Bank API Running Successfully",
        "version": "v1",
    })


@app.route("/health", methods=["GET"])
@app.route("/api/v1/health", methods=["GET"])
def health():
    try:
        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT 1 AS ok")
                cursor.fetchone()
        return jsonify({
            "success": True,
            "status": "healthy",
            "database": "connected",
        }), 200
    except Exception:
        logger.exception("Health check database failure")
        return jsonify({
            "success": False,
            "status": "unhealthy",
            "database": "disconnected",
        }), 503


# ============================================================
# AUTHENTICATION ENDPOINTS
# ============================================================


@app.route("/register", methods=["POST"])
@app.route("/api/v1/auth/register", methods=["POST"])
def register():
    try:
        data = request.get_json(silent=True)
        if not data:
            return jsonify({"success": False, "message": "No data received"}), 400

        username = str(data.get("username") or "").strip()
        password = str(data.get("password") or "")
        name = str(data.get("name") or "").strip()
        email = str(data.get("email") or "").strip() or None
        phone = str(data.get("phone") or "").strip() or None
        blood_group = str(data.get("blood_group") or "").strip().upper() or None
        city = str(data.get("city") or "").strip() or None
        requested_role = str(data.get("role") or "donor").strip().lower()

        if not username or not password or not name:
            return jsonify({
                "success": False,
                "message": "Username, password and name are required",
            }), 400

        if len(username) > 50:
            return jsonify({
                "success": False,
                "message": "Username must be 50 characters or fewer",
            }), 400

        if phone is not None and len(phone) > 15:
            return jsonify({
                "success": False,
                "message": "Phone number must be 15 characters or fewer",
            }), 400

        if len(password) < 8:
            return jsonify({
                "success": False,
                "message": "Password must be at least 8 characters",
            }), 400

        if blood_group and blood_group not in VALID_BLOOD_GROUPS:
            return jsonify({
                "success": False,
                "message": "Invalid blood group",
            }), 400

        role = requested_role if requested_role in {"donor", "recipient", "user"} else "donor"

        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT user_id
                    FROM users
                    WHERE username=%s
                       OR (CAST(%s AS VARCHAR) IS NOT NULL AND email=%s)
                       OR (CAST(%s AS VARCHAR) IS NOT NULL AND phone=%s)
                    """,
                    (username, email, email, phone, phone),
                )
                if cursor.fetchone():
                    return jsonify({
                        "success": False,
                        "message": "Username, email or phone already exists",
                    }), 409

                hashed_password = bcrypt.hashpw(
                    password.encode("utf-8"),
                    bcrypt.gensalt(),
                ).decode("utf-8")

                cursor.execute(
                    """
                    INSERT INTO users
                    (username, password, role, name, email, phone, blood_group, city, verified)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING user_id
                    """,
                    (
                        username,
                        hashed_password,
                        role,
                        name,
                        email,
                        phone,
                        blood_group,
                        city,
                        False,
                    ),
                )
                inserted = cursor.fetchone()
                user_id = inserted["user_id"]
            conn.commit()

        return jsonify({
            "success": True,
            "message": "Registration Successful",
            "user_id": user_id,
        }), 201

    except Exception:
        logger.exception("REGISTER ERROR")
        return jsonify({
            "success": False,
            "message": "Registration failed",
        }), 500


@app.route("/login", methods=["POST"])
@app.route("/api/v1/auth/login", methods=["POST"])
def login():
    try:
        data = request.get_json(silent=True)
        if not data:
            return jsonify({"success": False, "message": "No data received"}), 400

        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))

        if not username or not password:
            return jsonify({
                "success": False,
                "message": "Username and password are required",
            }), 400

        if _is_account_locked(username):
            return jsonify({
                "success": False,
                "message": "Too many failed login attempts. Please try again later.",
            }), 429

        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT * FROM users WHERE username=%s", (username,))
                user = cursor.fetchone()

                if not user:
                    _record_failed_login(username)
                    return jsonify({
                        "success": False,
                        "message": "Invalid Username or Password",
                    }), 401

                stored_password = str(user.get("password", ""))
                password_correct = False
                try:
                    password_correct = bcrypt.checkpw(
                        password.encode("utf-8"),
                        stored_password.encode("utf-8"),
                    )
                except Exception:
                    password_correct = False

                if not password_correct:
                    _record_failed_login(username)
                    return jsonify({
                        "success": False,
                        "message": "Invalid Username or Password",
                    }), 401

                _clear_failed_logins(username)
                access_token = create_access_token(user)
                refresh_token = issue_and_store_refresh_token(cursor, user)
            conn.commit()

        return jsonify({
            "success": True,
            "message": "Login Successful",
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "user_id": user["user_id"],
            "username": user["username"],
            "name": user["name"],
            "role": user["role"],
            "email": user["email"],
            "phone": user["phone"],
            "blood_group": user["blood_group"],
            "city": user["city"],
        }), 200

    except Exception:
        logger.exception("LOGIN ERROR")
        return jsonify({
            "success": False,
            "message": "Login failed",
        }), 500


@app.route("/api/v1/auth/refresh", methods=["POST"])
def refresh_token_endpoint():
    data = request.get_json(silent=True) or {}
    token = str(data.get("refresh_token", "")).strip()
    if not token:
        return jsonify({"success": False, "message": "Refresh token required"}), 400
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        if payload.get("type") != "refresh":
            return jsonify({"success": False, "message": "Invalid token type"}), 401
    except jwt.ExpiredSignatureError:
        return jsonify({"success": False, "message": "Refresh token expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"success": False, "message": "Invalid refresh token"}), 401

    token_hash = hash_refresh_token(token)
    user_stub = {
        "user_id": int(payload["sub"]),
        "username": payload.get("username", ""),
        "role": payload.get("role", "donor"),
    }

    try:
        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT token_id, user_id, expires_at, revoked
                    FROM refresh_tokens
                    WHERE token_hash=%s
                    FOR UPDATE
                    """,
                    (token_hash,),
                )
                stored = cursor.fetchone()
                if not stored:
                    return jsonify({"success": False, "message": "Invalid or unknown refresh token"}), 401

                if stored.get("revoked"):
                    return jsonify({"success": False, "message": "Refresh token has been revoked"}), 401

                expires_at = stored.get("expires_at")
                if expires_at is not None:
                    if expires_at.tzinfo is None:
                        expires_at = expires_at.replace(tzinfo=timezone.utc)
                    if expires_at <= datetime.now(timezone.utc):
                        return jsonify({"success": False, "message": "Refresh token expired"}), 401

                cursor.execute(
                    "UPDATE refresh_tokens SET revoked=TRUE WHERE token_id=%s",
                    (stored["token_id"],),
                )
                new_refresh_token = issue_and_store_refresh_token(cursor, user_stub)
                new_access_token = create_access_token(user_stub)
            conn.commit()

        return jsonify({
            "success": True,
            "access_token": new_access_token,
            "refresh_token": new_refresh_token,
            "token_type": "Bearer",
        }), 200
    except Exception:
        logger.exception("REFRESH TOKEN ERROR")
        return jsonify({"success": False, "message": "Token refresh failed"}), 500


@app.route("/api/v1/auth/logout", methods=["POST"])
def logout_endpoint():
    """Revoke the provided refresh token (safe/idempotent on repeated calls)."""
    data = request.get_json(silent=True) or {}
    token = str(data.get("refresh_token", "")).strip()
    if token:
        try:
            token_hash = hash_refresh_token(token)
            with get_connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "UPDATE refresh_tokens SET revoked=TRUE WHERE token_hash=%s AND revoked=FALSE",
                        (token_hash,),
                    )
                conn.commit()
        except Exception:
            logger.exception("LOGOUT ERROR")
            return jsonify({"success": False, "message": "Logout failed"}), 500

    return jsonify({"success": True, "message": "Logged out successfully"}), 200


@app.route("/api/v1/auth/logout-all", methods=["POST"])
@require_auth
def logout_all_endpoint():
    """Revoke all active refresh tokens for the authenticated user."""
    user_id = int(g.current_user["sub"])
    try:
        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    "UPDATE refresh_tokens SET revoked=TRUE WHERE user_id=%s AND revoked=FALSE",
                    (user_id,),
                )
            conn.commit()
        return jsonify({"success": True, "message": "Logged out from all devices"}), 200
    except Exception:
        logger.exception("LOGOUT ALL ERROR")
        return jsonify({"success": False, "message": "Logout from all devices failed"}), 500


@app.route("/api/v1/auth/me", methods=["GET"])
@require_auth
def current_user_profile():
    return jsonify({"success": True, "user": g.current_user}), 200


@app.route("/api/v1/auth/firebase", methods=["POST"])
def firebase_auth_exchange():
    """Verify a genuine Firebase ID token (Email/Phone OTP) and issue app JWTs."""
    data = request.get_json(silent=True) or {}
    id_token = str(data.get("id_token", "")).strip()
    if not id_token:
        return jsonify({"success": False, "message": "Firebase id_token is required"}), 400

    try:
        import firebase_admin
        from firebase_admin import auth as fb_auth
    except ImportError:
        return jsonify({
            "success": False,
            "message": "Firebase Admin SDK is not installed on the server",
        }), 503

    if not firebase_admin._apps:
        project_id = os.getenv("FIREBASE_PROJECT_ID", "").strip()
        if not project_id:
            return jsonify({
                "success": False,
                "message": "FIREBASE_PROJECT_ID is not configured on the server",
            }), 503
        firebase_admin.initialize_app(options={"projectId": project_id})

    try:
        decoded = fb_auth.verify_id_token(id_token)
    except Exception:
        logger.warning("Invalid Firebase ID token presented")
        return jsonify({"success": False, "message": "Invalid or expired Firebase token"}), 401

    phone = str(decoded.get("phone_number", "")).strip() or None
    email = str(decoded.get("email", "")).strip() or None
    uid = str(decoded.get("uid", "")).strip()

    try:
        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT * FROM users
                    WHERE (CAST(%s AS VARCHAR) IS NOT NULL AND phone=%s)
                       OR (CAST(%s AS VARCHAR) IS NOT NULL AND email=%s)
                    LIMIT 1
                    """,
                    (phone, phone, email, email),
                )
                user = cursor.fetchone()
                if not user:
                    return jsonify({
                        "success": False,
                        "message": "No matching user account found; please complete registration first.",
                        "firebase_uid": uid,
                        "phone": phone,
                        "email": email,
                    }), 404

                cursor.execute(
                    "UPDATE users SET verified=TRUE WHERE user_id=%s",
                    (user["user_id"],),
                )
                access_token = create_access_token(user)
                refresh_token = issue_and_store_refresh_token(cursor, user)
            conn.commit()

        return jsonify({
            "success": True,
            "message": "Firebase verification successful",
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "user_id": user["user_id"],
            "username": user["username"],
            "name": user["name"],
            "role": user["role"],
        }), 200
    except Exception:
        logger.exception("FIREBASE AUTH ERROR")
        return jsonify({"success": False, "message": "Firebase authentication failed"}), 500


# ============================================================
# DONORS ENDPOINTS
# ============================================================


@app.route("/donors", methods=["GET"])
@app.route("/api/v1/donors", methods=["GET"])
def donors():
    try:
        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT
                        donor_id,
                        name,
                        age,
                        gender,
                        blood_group,
                        phone,
                        address,
                        last_donation_date
                    FROM donors
                    ORDER BY donor_id DESC
                    """
                )
                data = cursor.fetchall()

        current_user = _get_optional_access_user()
        include_contact = bool(
            current_user and str(current_user.get("role", "")).lower() in STAFF_ROLES
        )
        data = [_sanitize_donor_record(donor, include_contact) for donor in data]

        return jsonify(data), 200

    except Exception:
        logger.exception("DONORS ERROR")
        return jsonify({"success": False, "message": "Failed to load donors"}), 500


@app.route("/add_donor", methods=["POST"])
@app.route("/api/v1/donors", methods=["POST"])
@require_auth
def add_donor():
    try:
        data = request.get_json(silent=True)
        if not data:
            return jsonify({"success": False, "message": "No data received"}), 400

        name = str(data.get("name", "")).strip()
        age = data.get("age")
        gender = str(data.get("gender", "")).strip()
        blood_group = str(data.get("blood_group", "")).strip().upper()
        phone = str(data.get("phone", "")).strip()
        address = str(data.get("address", "")).strip()
        last_donation_date = data.get("last_donation_date") or None

        if not name or not blood_group:
            return jsonify({
                "success": False,
                "message": "Name and blood group are required",
            }), 400

        if len(phone) > 15:
            return jsonify({
                "success": False,
                "message": "Phone number must be 15 characters or fewer",
            }), 400

        if blood_group not in VALID_BLOOD_GROUPS:
            return jsonify({
                "success": False,
                "message": "Invalid blood group",
            }), 400

        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO donors
                    (name, age, gender, blood_group, phone, address, last_donation_date)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)
                    RETURNING donor_id
                    """,
                    (name, age, gender, blood_group, phone, address, last_donation_date),
                )
                donor_id = cursor.fetchone()["donor_id"]
            conn.commit()

        return jsonify({
            "success": True,
            "message": "Donor Added Successfully",
            "donor_id": donor_id,
        }), 201

    except Exception:
        logger.exception("ADD DONOR ERROR")
        return jsonify({"success": False, "message": "Failed to add donor"}), 500


@app.route("/donor/<int:donor_id>", methods=["DELETE"])
@app.route("/api/v1/donors/<int:donor_id>", methods=["DELETE"])
@require_roles("admin", "blood_bank", "hospital")
def delete_donor(donor_id: int):
    try:
        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("DELETE FROM donors WHERE donor_id=%s", (donor_id,))
                if cursor.rowcount == 0:
                    return jsonify({"success": False, "message": "Donor not found"}), 404
            conn.commit()

        return jsonify({"success": True, "message": "Donor deleted successfully"}), 200

    except Exception:
        logger.exception("DELETE DONOR ERROR")
        return jsonify({"success": False, "message": "Failed to delete donor"}), 500


@app.route("/search_donor/<blood_group>", methods=["GET"])
@app.route("/api/v1/donors/search/<blood_group>", methods=["GET"])
def search_donor(blood_group: str):
    try:
        normalized_group = blood_group.strip().upper()
        if normalized_group not in VALID_BLOOD_GROUPS:
            return jsonify({
                "success": False,
                "message": "Invalid blood group",
            }), 400

        city_query = re.sub(r"\s+", " ", request.args.get("city", "")).strip()

        with get_connection() as conn:
            with conn.cursor() as cursor:
                if city_query:
                    cursor.execute(
                        """
                        SELECT
                            donor_id,
                            name,
                            age,
                            gender,
                            blood_group,
                            phone,
                            address,
                            last_donation_date
                        FROM donors
                        WHERE UPPER(blood_group)=%s
                          AND LOWER(COALESCE(address, '')) LIKE %s
                        ORDER BY donor_id DESC
                        """,
                        (normalized_group, f"%{city_query.lower()}%"),
                    )
                else:
                    cursor.execute(
                        """
                        SELECT
                            donor_id,
                            name,
                            age,
                            gender,
                            blood_group,
                            phone,
                            address,
                            last_donation_date
                        FROM donors
                        WHERE UPPER(blood_group)=%s
                        ORDER BY donor_id DESC
                        """,
                        (normalized_group,),
                    )
                data = cursor.fetchall()

        current_user = _get_optional_access_user()
        include_contact = bool(
            current_user and str(current_user.get("role", "")).lower() in STAFF_ROLES
        )
        data = [_sanitize_donor_record(donor, include_contact) for donor in data]

        return jsonify(data), 200

    except Exception:
        logger.exception("SEARCH DONOR ERROR")
        return jsonify({"success": False, "message": "Search failed"}), 500


# ============================================================
# INVENTORY ENDPOINT
# ============================================================


@app.route("/inventory", methods=["GET"])
@app.route("/api/v1/inventory", methods=["GET"])
def inventory():
    try:
        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT
                        inventory_id,
                        blood_group,
                        COALESCE(units_available, 0) AS units_available,
                        expiry_date,
                        CASE
                            WHEN expiry_date IS NULL THEN 'Unknown expiry'
                            WHEN expiry_date < CURRENT_DATE THEN 'Expired'
                            ELSE 'Valid'
                        END AS stock_status
                    FROM blood_inventory
                    ORDER BY inventory_id ASC
                    """
                )
                data = cursor.fetchall() or []

        for item in data:
            if item.get("expiry_date"):
                item["expiry_date"] = str(item["expiry_date"])

        return jsonify(data), 200

    except Exception:
        logger.exception("INVENTORY ERROR")
        return jsonify({
            "success": False,
            "message": "Failed to load inventory",
        }), 500


# BLOOD REQUESTS ENDPOINTS
# ============================================================


@app.route("/request_blood", methods=["POST"])
@app.route("/api/v1/requests", methods=["POST"])
@require_auth
def request_blood():
    try:
        data = request.get_json(silent=True)
        if not data:
            return jsonify({"success": False, "message": "No data received"}), 400

        blood_group = str(data.get("blood_group") or "").strip().upper()
        units_required = data.get("units_required")
        raw_recipient_id = data.get("recipient_id")
        hospital_name = str(data.get("hospital_name") or "").strip() or None
        city = str(data.get("city") or "").strip() or None
        urgency = str(data.get("urgency") or "Normal").strip().capitalize()
        current_user_id = int(g.current_user["sub"])

        if not blood_group or blood_group not in VALID_BLOOD_GROUPS:
            return jsonify({
                "success": False,
                "message": "Valid blood group is required",
            }), 400

        if urgency not in VALID_URGENCY_LEVELS:
            return jsonify({
                "success": False,
                "message": "Urgency must be Normal, Urgent or Emergency",
            }), 400

        if hospital_name and len(hospital_name) > 150:
            return jsonify({
                "success": False,
                "message": "Hospital name must be 150 characters or fewer",
            }), 400

        if city and len(city) > 100:
            return jsonify({
                "success": False,
                "message": "City must be 100 characters or fewer",
            }), 400

        if units_required is None:
            return jsonify({
                "success": False,
                "message": "Units required is missing",
            }), 400

        try:
            units_required = int(units_required)
        except (TypeError, ValueError):
            return jsonify({
                "success": False,
                "message": "Units must be a number",
            }), 400

        if units_required <= 0:
            return jsonify({
                "success": False,
                "message": "Units must be greater than 0",
            }), 400

        with get_connection() as conn:
            with conn.cursor() as cursor:
                # Resolve recipient_id FK safely so unmapped user_id does not cause ForeignKeyViolation
                safe_recipient_id = None
                if raw_recipient_id is not None:
                    cursor.execute(
                        "SELECT recipient_id FROM recipients WHERE recipient_id=%s",
                        (int(raw_recipient_id),),
                    )
                    if cursor.fetchone():
                        safe_recipient_id = int(raw_recipient_id)

                cursor.execute(
                    """
                    INSERT INTO blood_requests
                    (recipient_id, user_id, blood_group, units_required, hospital_name, city, urgency, request_date, status, inventory_deducted)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,CURRENT_DATE,%s,%s)
                    RETURNING request_id
                    """,
                    (
                        safe_recipient_id,
                        current_user_id,
                        blood_group,
                        units_required,
                        hospital_name,
                        city,
                        urgency,
                        "Pending",
                        False,
                    ),
                )
                request_id = cursor.fetchone()["request_id"]
            conn.commit()

        return jsonify({
            "success": True,
            "message": "Blood request submitted successfully",
            "request_id": request_id,
        }), 201

    except Exception:
        logger.exception("REQUEST BLOOD ERROR")
        return jsonify({
            "success": False,
            "message": "Failed to submit blood request",
        }), 500


@app.route("/requests", methods=["GET"])
@app.route("/api/v1/requests", methods=["GET"])
@require_auth
def requests_list():
    current_user_id = int(g.current_user["sub"])
    role = str(g.current_user.get("role", "")).lower()
    is_staff = role in STAFF_ROLES

    try:
        with get_connection() as conn:
            with conn.cursor() as cursor:
                if is_staff:
                    cursor.execute(
                        """
                        SELECT *
                        FROM blood_requests
                        ORDER BY
                            CASE urgency
                                WHEN 'Emergency' THEN 0
                                WHEN 'Urgent' THEN 1
                                ELSE 2
                            END,
                            request_id DESC
                        """
                    )
                else:
                    cursor.execute(
                        """
                        SELECT *
                        FROM blood_requests
                        WHERE user_id=%s
                        ORDER BY request_id DESC
                        """,
                        (current_user_id,),
                    )
                data = cursor.fetchall()

        for item in data:
            for dt_field in ("request_date", "reviewed_at", "updated_at"):
                if item.get(dt_field):
                    item[dt_field] = str(item[dt_field])

        return jsonify(data), 200

    except Exception:
        logger.exception("REQUESTS ERROR")
        return jsonify({"success": False, "message": "Failed to load requests"}), 500


@app.route("/request/<int:request_id>/status", methods=["PUT"])
@app.route("/api/v1/requests/<int:request_id>/status", methods=["PUT"])
@require_auth
def update_request_status(request_id: int):
    current_user_id = int(g.current_user["sub"])
    role = str(g.current_user.get("role", "")).lower()
    is_staff = role in STAFF_ROLES

    try:
        data = request.get_json(silent=True) or {}
        new_status = str(data.get("status") or "").strip().capitalize()

        if new_status not in ALLOWED_REQUEST_STATUSES:
            return jsonify({
                "success": False,
                "message": "Invalid status value",
            }), 400

        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT * FROM blood_requests WHERE request_id=%s FOR UPDATE",
                    (request_id,),
                )
                req = cursor.fetchone()
                if not req:
                    return jsonify({"success": False, "message": "Request not found"}), 404

                if new_status == "Cancelled":
                    if not is_staff and req.get("user_id") != current_user_id:
                        return jsonify({"success": False, "message": "Insufficient permissions"}), 403
                elif not is_staff:
                    return jsonify({"success": False, "message": "Insufficient permissions"}), 403

                current_status = str(req.get("status") or "Pending")
                allowed_next = VALID_STATUS_TRANSITIONS.get(current_status, set())
                if new_status not in allowed_next:
                    return jsonify({
                        "success": False,
                        "message": f"Invalid status transition from {current_status} to {new_status}",
                    }), 400

                if new_status == "Approved":
                    if req.get("inventory_deducted"):
                        return jsonify({
                            "success": False,
                            "message": "Inventory already deducted for this request",
                        }), 409

                    units_needed = int(req.get("units_required") or 0)
                    blood_group = str(req.get("blood_group") or "").strip().upper()
                    cursor.execute(
                        """
                        SELECT inventory_id, COALESCE(units_available, 0) AS units_available, expiry_date
                        FROM blood_inventory
                        WHERE UPPER(blood_group)=%s
                          AND COALESCE(units_available, 0) > 0
                          AND (expiry_date IS NULL OR expiry_date >= CURRENT_DATE)
                        ORDER BY expiry_date ASC NULLS LAST, inventory_id ASC
                        FOR UPDATE
                        """,
                        (blood_group,),
                    )
                    stock_rows = cursor.fetchall() or []
                    total_available = sum(int(r.get("units_available") or 0) for r in stock_rows)
                    if total_available < units_needed:
                        conn.rollback()
                        return jsonify({
                            "success": False,
                            "message": f"Insufficient non-expired {blood_group} inventory ({total_available} available, {units_needed} required)",
                        }), 409

                    remaining = units_needed
                    for stock in stock_rows:
                        if remaining <= 0:
                            break
                        avail = int(stock.get("units_available") or 0)
                        deduct = min(avail, remaining)
                        cursor.execute(
                            "UPDATE blood_inventory SET units_available=%s WHERE inventory_id=%s",
                            (avail - deduct, stock["inventory_id"]),
                        )
                        remaining -= deduct

                    cursor.execute(
                        """
                        UPDATE blood_requests
                        SET status='Approved',
                            inventory_deducted=TRUE,
                            reviewed_by=%s,
                            reviewed_at=NOW(),
                            updated_at=NOW()
                        WHERE request_id=%s
                        """,
                        (current_user_id, request_id),
                    )
                elif new_status in ("Rejected", "Fulfilled"):
                    cursor.execute(
                        """
                        UPDATE blood_requests
                        SET status=%s,
                            reviewed_by=%s,
                            reviewed_at=NOW(),
                            updated_at=NOW()
                        WHERE request_id=%s
                        """,
                        (new_status, current_user_id, request_id),
                    )
                else:
                    # Cancelled by requester or staff (only valid from Pending)
                    cursor.execute(
                        """
                        UPDATE blood_requests
                        SET status='Cancelled',
                            updated_at=NOW()
                        WHERE request_id=%s
                        """,
                        (request_id,),
                    )
            conn.commit()

        return jsonify({
            "success": True,
            "message": f"Request status updated to {new_status}",
            "status": new_status,
        }), 200

    except Exception:
        logger.exception("UPDATE REQUEST ERROR")
        return jsonify({"success": False, "message": "Failed to update request"}), 500


# ============================================================
# REPORTS ENDPOINT
# ============================================================


@app.route("/reports", methods=["GET"])
@app.route("/api/v1/reports", methods=["GET"])
def reports():
    try:
        with get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) AS total_donors FROM donors")
                donors_row = cursor.fetchone() or {"total_donors": 0}

                cursor.execute("SELECT COUNT(*) AS total_requests FROM blood_requests")
                requests_row = cursor.fetchone() or {"total_requests": 0}

                cursor.execute(
                    "SELECT COUNT(*) AS pending_requests FROM blood_requests WHERE status='Pending'"
                )
                pending_row = cursor.fetchone() or {"pending_requests": 0}

                cursor.execute(
                    "SELECT COUNT(*) AS approved_requests FROM blood_requests WHERE status='Approved'"
                )
                approved_row = cursor.fetchone() or {"approved_requests": 0}

                cursor.execute(
                    """
                    SELECT
                        blood_group,
                        COALESCE(SUM(units_available), 0) AS units_available
                    FROM blood_inventory
                    WHERE expiry_date >= CURRENT_DATE
                      AND blood_group IS NOT NULL
                      AND blood_group != ''
                    GROUP BY blood_group
                    ORDER BY blood_group
                    """
                )
                blood_groups = cursor.fetchall() or []

        total_units = sum(
            int(bg.get("units_available") or 0)
            for bg in blood_groups
        )

        return jsonify({
            "success": True,
            "total_donors": donors_row["total_donors"],
            "total_requests": requests_row["total_requests"],
            "pending_requests": pending_row["pending_requests"],
            "approved_requests": approved_row["approved_requests"],
            "total_units": total_units,
            "blood_groups": blood_groups,
        }), 200

    except Exception:
        logger.exception("REPORTS ERROR")
        return jsonify({
            "success": False,
            "message": "Failed to load reports",
        }), 500


# ENTRYPOINT (LOCAL DEV ONLY; PROD USES GUNICORN)
# ============================================================

if __name__ == "__main__":
    port = int(os.getenv("PORT", "8080"))
    app.run(host="0.0.0.0", port=port, debug=not IS_PRODUCTION)
