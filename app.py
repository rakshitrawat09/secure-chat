from flask import Flask, render_template, request, redirect, session, jsonify, send_from_directory
from flask_socketio import SocketIO, join_room
import sqlite3
import os
import secrets
import time
import hashlib
import base64

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from werkzeug.security import generate_password_hash, check_password_hash

from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo

IST = timezone(timedelta(hours=5, minutes=30))


# ---------- DATABASE ----------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "database.db")


# ---------- APP ----------
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-me")


socketio = SocketIO(
    app,
    cors_allowed_origins="*",
    async_mode="eventlet"
)


# ---------- FOLDERS ----------
IMAGE_FOLDER = "static/chat_images"
VOICE_FOLDER = "static/voice_notes"
PROFILE_FOLDER = "static/profile_pics"


os.makedirs(IMAGE_FOLDER, exist_ok=True)
os.makedirs(VOICE_FOLDER, exist_ok=True)
os.makedirs(PROFILE_FOLDER, exist_ok=True)


# ---------- ONLINE ----------
online_users = set()
last_seen = {}


def password_strength_error(password):
    """Return a user-facing error for a weak new account password, or an empty string."""
    password = str(password or "")
    if len(password) < 8:
        return (
            "Password must be at least 8 characters and include an uppercase letter, "
            "a lowercase letter, a number, and a special character such as !, @, or #."
        )
    if not any(ch.isupper() for ch in password):
        return "Password must include at least one uppercase letter (A-Z)."
    if not any(ch.islower() for ch in password):
        return "Password must include at least one lowercase letter (a-z)."
    if not any(ch.isdigit() for ch in password):
        return "Password must include at least one number (0-9)."
    if not any(ch in "!@#$%^&*()-_=+[]{};:,.?/\\|`~<>" + chr(39) + chr(34) for ch in password):
        return "Password must include at least one special character, such as !, @, or #."
    return ""


# ---------- API AUTHENTICATION / SESSION TOKENS ----------
# Mobile API calls use bearer tokens issued after a successful login.
# Only the token hash is persisted in SQLite.
API_SESSION_SECONDS = 7 * 24 * 60 * 60
RECOVERY_PBKDF2_ITERATIONS = 300000
API_PUBLIC_ENDPOINTS = {
    "api_register",
    "api_login",
    "api_recovery_reset",
    "api_device_access_verify_key",
    "api_device_access_status",
    "api_device_access_cancel",
}

def _hash_api_token(token):
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()

def _extract_bearer_token():
    header = (request.headers.get("Authorization") or "").strip()
    return header[7:].strip() if header.startswith("Bearer ") else ""

def issue_api_token(conn, username, device_id):
    token = secrets.token_urlsafe(48)
    now = time.time()
    expires_at = now + API_SESSION_SECONDS
    conn.execute("DELETE FROM api_sessions WHERE username=? AND device_id=?", (username, device_id))
    conn.execute(
        """
        INSERT INTO api_sessions(token_hash, username, device_id, created_at, last_seen, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (_hash_api_token(token), username, device_id, now, now, expires_at)
    )
    return token, int(API_SESSION_SECONDS)

def revoke_api_token(token):
    token = str(token or "").strip()
    if not token:
        return
    conn = get_db()
    conn.execute("DELETE FROM api_sessions WHERE token_hash=?", (_hash_api_token(token),))
    conn.commit()
    conn.close()

def _api_claimed_username_for_endpoint():
    endpoint = request.endpoint or ""
    view_args = request.view_args or {}
    data = request.get_json(silent=True) or {}
    path_user = {
        "api_users", "api_delete_contact", "api_block_user", "api_unblock_user",
        "api_check_blocked", "api_restore_contact", "api_search_users",
        "api_upload_profile_pic", "api_remove_profile_pic",
        "api_device_access_owner_requests",
        "api_recovery_generate", "api_recovery_view",
    }
    if endpoint in path_user:
        return str(view_args.get("username") or "").strip()
    if endpoint in {"api_get_messages", "api_mark_messages_seen"}:
        return str(view_args.get("current_user") or "").strip()
    if endpoint == "api_call_start":
        return str(data.get("caller") or "").strip()
    if endpoint in {
        "api_change_password", "api_register_public_key", "api_send_message",
        "api_delete_chat", "delete_message", "edit_message", "api_call_respond",
        "api_call_end", "api_call_log", "api_device_security_setup",
        "api_device_security_status", "api_device_security_access_key",
        "api_device_security_change_password", "api_device_security_trusted_devices",
        "api_device_security_revoke_device",
        "api_register_e2ee_device_key",
    }:
        return str(data.get("username") or data.get("sender") or "").strip()
    return None

@app.before_request
def require_mobile_api_authentication():
    if not request.path.startswith("/api/") or request.endpoint in API_PUBLIC_ENDPOINTS:
        return None
    token = _extract_bearer_token()
    if not token:
        return jsonify({"success": False, "message": "Authentication required. Please log in again.", "authentication_required": True}), 401
    token_hash = _hash_api_token(token)
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT username, device_id, expires_at FROM api_sessions WHERE token_hash=? LIMIT 1",
        (token_hash,)
    )
    row = cur.fetchone()
    if row is None or float(row["expires_at"] or 0) <= time.time():
        conn.execute("DELETE FROM api_sessions WHERE token_hash=?", (token_hash,))
        conn.commit()
        conn.close()
        return jsonify({"success": False, "message": "Your login session has expired. Please log in again.", "authentication_required": True}), 401
    conn.execute("UPDATE api_sessions SET last_seen=? WHERE token_hash=?", (time.time(), token_hash))
    conn.commit()
    conn.close()
    request.api_username = row["username"]
    request.api_device_id = row["device_id"]
    claimed = _api_claimed_username_for_endpoint()
    if claimed and claimed != row["username"]:
        return jsonify({"success": False, "message": "You are not authorized to act as this user.", "authorization_error": True}), 403
    return None

# Socket.IO sid -> username for mobile live-audio connections.
# Mobile API login intentionally does not use the browser session cookie,
# so live-audio events authenticate through the call participant check.
audio_socket_users = {}

# ---------- LOGIN RATE LIMITING ----------
# Failed-login protection:
#   * 10 failed attempts for the same username in the 10-minute window
#     -> 20-minute lock.
#   * 10 failed attempts from the same IP in the same window
#     -> 20-minute lock.
#   * Repeated lockouts for the same username/IP are escalated to 60 minutes.
#
# This state is intentionally in memory for the current deployment. If Render
# is later scaled to multiple instances, move this state to Redis/database.
LOGIN_WINDOW_SECONDS = 10 * 60
LOGIN_LOCK_SECONDS = 20 * 60
EXTENDED_LOGIN_LOCK_SECONDS = 60 * 60
MAX_FAILED_USERNAME_ATTEMPTS = 10
MAX_FAILED_IP_ATTEMPTS = 10

_login_attempts = {}

# ---------- ACCOUNT RECOVERY RATE LIMITING ----------
# Recovery codes are high-value credentials, so failed recovery attempts are
# rate-limited independently from normal password login attempts.
RECOVERY_WINDOW_SECONDS = 15 * 60
RECOVERY_LOCK_SECONDS = 30 * 60
MAX_RECOVERY_ATTEMPTS = 5

_recovery_attempts = {}


def _cleanup_recovery_attempts(now=None):
    now = time.time() if now is None else now
    stale = []
    for key, state in _recovery_attempts.items():
        last_failure = state.get("last_failure", 0)
        locked_until = state.get("locked_until", 0)
        if locked_until > now:
            continue
        if now - last_failure > RECOVERY_WINDOW_SECONDS:
            stale.append(key)
    for key in stale:
        _recovery_attempts.pop(key, None)


def _recovery_lock_info(username, ip_address):
    now = time.time()
    _cleanup_recovery_attempts(now)
    keys = [f"user:{username.lower()}", f"ip:{ip_address}"]
    locked_until = max(
        [
            _recovery_attempts.get(key, {}).get("locked_until", 0)
            for key in keys
        ] or [0]
    )
    if locked_until > now:
        return True, int(locked_until - now) + 1
    return False, 0


def _record_recovery_failure(username, ip_address):
    now = time.time()
    for key in (f"user:{username.lower()}", f"ip:{ip_address}"):
        state = _recovery_attempts.setdefault(
            key,
            {"failures": 0, "last_failure": now, "locked_until": 0}
        )
        if now - state.get("last_failure", 0) > RECOVERY_WINDOW_SECONDS:
            state["failures"] = 0
            state["locked_until"] = 0
        state["failures"] += 1
        state["last_failure"] = now
        if state["failures"] >= MAX_RECOVERY_ATTEMPTS:
            state["locked_until"] = now + RECOVERY_LOCK_SECONDS


def _clear_recovery_failures(username, ip_address):
    _recovery_attempts.pop(f"user:{username.lower()}", None)
    _recovery_attempts.pop(f"ip:{ip_address}", None)


# ==================================================
# DEVICE AUTHORIZATION / TRUSTED DEVICE SECURITY
# ==================================================
DEVICE_ACCESS_KEY_LENGTH = 32
DEVICE_LOGIN_CHALLENGE_SECONDS = 5 * 60
DEVICE_LOGIN_REQUEST_SECONDS = 5 * 60
DEVICE_KEY_PASSWORD_MIN_LENGTH = 8
DEVICE_KEY_PBKDF2_ITERATIONS = 390000
DEVICE_KEY_HASH_SCHEME = "pbkdf2:sha256:600000"


def _device_request_ip():
    # Do not trust arbitrary forwarded headers. Render/proxy deployments can
    # later be configured explicitly if trusted proxy handling is added.
    return request.remote_addr or "unknown"


def _device_platform_label(value):
    value = str(value or "").strip()
    return value[:80] if value else "Unknown device"


def _device_name_label(value):
    value = str(value or "").strip()
    return value[:120] if value else "Unknown device"


def _device_password_fernet(password, salt):
    password_bytes = str(password or "").encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=DEVICE_KEY_PBKDF2_ITERATIONS,
    )
    derived = kdf.derive(password_bytes)
    return Fernet(base64.urlsafe_b64encode(derived))


def _encrypt_device_access_key(access_key, password):
    salt = os.urandom(16)
    fernet = _device_password_fernet(password, salt)
    encrypted = fernet.encrypt(access_key.encode("utf-8"))
    return (
        base64.b64encode(salt).decode("ascii"),
        encrypted.decode("ascii")
    )


def _decrypt_device_access_key(salt_b64, encrypted_value, password):
    salt = base64.b64decode(salt_b64.encode("ascii"))
    fernet = _device_password_fernet(password, salt)
    plaintext = fernet.decrypt(encrypted_value.encode("ascii"))
    return plaintext.decode("utf-8")


def _format_device_access_key(raw_hex=None):
    raw = raw_hex or secrets.token_hex(16)
    raw = raw.upper()
    chunks = [raw[i:i + 4] for i in range(0, len(raw), 4)]
    return "SC-" + "-".join(chunks)


def _get_security_row(conn, username):
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM account_security WHERE username=?",
        (username,)
    )
    return cur.fetchone()


def _get_owner_device(conn, username, device_id):
    cur = conn.cursor()
    cur.execute(
        """
        SELECT *
        FROM trusted_devices
        WHERE username=? AND device_id=? AND is_owner=1
        LIMIT 1
        """,
        (username, device_id)
    )
    return cur.fetchone()


def _get_any_trusted_device(conn, username, device_id):
    cur = conn.cursor()
    cur.execute(
        """
        SELECT *
        FROM trusted_devices
        WHERE username=? AND device_id=?
        LIMIT 1
        """,
        (username, device_id)
    )
    return cur.fetchone()


def _cleanup_device_security_state():
    now = time.time()
    conn = get_db()
    cur = conn.cursor()

    # Remove stale password-verified challenges.
    cutoff = now - DEVICE_LOGIN_CHALLENGE_SECONDS
    cur.execute(
        """
        UPDATE device_login_challenges
        SET status='expired'
        WHERE status='key_required' AND created_at < ?
        """,
        (cutoff,)
    )

    # Expire approval requests that have waited too long.
    # Also expire their linked challenge so a new device cannot remain
    # stuck in the approval-pending state after the owner request times out.
    request_cutoff = now - DEVICE_LOGIN_REQUEST_SECONDS
    cur.execute(
        """
        SELECT challenge_id
        FROM device_login_requests
        WHERE status='pending' AND created_at < ?
        """,
        (request_cutoff,)
    )
    expired_challenges = [row["challenge_id"] for row in cur.fetchall()]

    cur.execute(
        """
        UPDATE device_login_requests
        SET status='expired', decided_at=?
        WHERE status='pending' AND created_at < ?
        """,
        (now, request_cutoff)
    )

    if expired_challenges:
        cur.executemany(
            """
            UPDATE device_login_challenges
            SET status='expired'
            WHERE challenge_id=? AND status='approval_pending'
            """,
            [(challenge_id,) for challenge_id in expired_challenges]
        )

    conn.commit()
    conn.close()


def _create_owner_device_if_needed(conn, username, device_id, device_name, platform_name, ip_address):
    cur = conn.cursor()
    cur.execute(
        "SELECT COUNT(*) AS count FROM trusted_devices WHERE username=?",
        (username,)
    )
    count = cur.fetchone()["count"]

    if count == 0:
        now = time.time()
        cur.execute(
            """
            INSERT INTO trusted_devices
            (username, device_id, device_name, platform, is_owner, created_at, last_seen)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (username, device_id, device_name, platform_name, now, now)
        )
        return True

    cur.execute(
        """
        UPDATE trusted_devices
        SET last_seen=?, device_name=?, platform=?
        WHERE username=? AND device_id=?
        """,
        (time.time(), device_name, platform_name, username, device_id)
    )
    return False


def _login_client_ip():
    # Do not trust an arbitrary X-Forwarded-For value from the client.
    # request.remote_addr is the address Flask receives for this request.
    return request.remote_addr or "unknown"


def _login_rate_key(username, ip_address):
    return f"{username.lower()}|{ip_address}"


def _cleanup_login_attempts(now=None):
    now = time.time() if now is None else now
    stale_keys = []

    for key, state in _login_attempts.items():
        last_failure = state.get("last_failure", 0)
        locked_until = state.get("locked_until", 0)

        if locked_until > now:
            continue

        if now - last_failure > LOGIN_WINDOW_SECONDS:
            stale_keys.append(key)

    for key in stale_keys:
        _login_attempts.pop(key, None)


def _login_lock_info(username, ip_address):
    now = time.time()
    _cleanup_login_attempts(now)

    username_key = f"user:{username.lower()}"
    ip_key = f"ip:{ip_address}"

    states = [
        _login_attempts.get(username_key),
        _login_attempts.get(ip_key),
    ]

    locked_until = max(
        [
            state.get("locked_until", 0)
            for state in states
            if state
        ] or [0]
    )

    if locked_until > now:
        return True, int(locked_until - now) + 1

    return False, 0


def _record_login_failure(username, ip_address):
    now = time.time()

    username_key = f"user:{username.lower()}"
    ip_key = f"ip:{ip_address}"

    for key, max_attempts in (
        (username_key, MAX_FAILED_USERNAME_ATTEMPTS),
        (ip_key, MAX_FAILED_IP_ATTEMPTS),
    ):
        state = _login_attempts.setdefault(
            key,
            {
                "failures": 0,
                "last_failure": now,
                "locked_until": 0,
                "lock_count": 0,
            },
        )

        # Start a fresh counting window after an old one expires.
        if now - state.get("last_failure", 0) > LOGIN_WINDOW_SECONDS:
            state["failures"] = 0

        state["failures"] += 1
        state["last_failure"] = now

        if state["failures"] >= max_attempts:
            # First lock = 20 minutes. Any subsequent lockout for this
            # username/IP = 60 minutes.
            if state.get("lock_count", 0) == 0:
                lock_seconds = LOGIN_LOCK_SECONDS
            else:
                lock_seconds = EXTENDED_LOGIN_LOCK_SECONDS

            state["lock_count"] = state.get("lock_count", 0) + 1
            state["locked_until"] = now + lock_seconds
            state["failures"] = 0


def _clear_login_failures(username, ip_address):
    # A successful login clears the current failed-attempt counters and
    # lockout history for this username/IP.
    _login_attempts.pop(f"user:{username.lower()}", None)
    _login_attempts.pop(f"ip:{ip_address}", None)

# ---------- VOICE CALL SIGNALING ----------
# This is intentionally kept in memory because this first stage only
# handles call setup/accept/reject/end signaling. Actual live audio is
# added in the next stage.
active_calls = {}
CALL_RING_SECONDS = 30
CALL_TERMINAL_SECONDS = 60


# ---------- DATABASE ----------
def get_db():

    conn = sqlite3.connect(
        "database.db",
        check_same_thread=False
    )

    conn.row_factory = sqlite3.Row

    return conn


# ---------- INIT DB ----------
def init_db():

    conn = get_db()
    c = conn.cursor()

    # USERS
    c.execute("""
    CREATE TABLE IF NOT EXISTS users(
        username TEXT UNIQUE,
        password TEXT,
        profile_pic TEXT
    )
    """)

    # MESSAGES
    c.execute("""
    CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender TEXT,
        receiver TEXT,
        message TEXT,
        status TEXT,
        time TEXT,
        type TEXT,
        reply_text TEXT
    )
    """)

    # Older databases do not have reply_to_id because the column was
    # introduced after the original messages table was created.
    c.execute("PRAGMA table_info(messages)")
    message_columns = [row[1] for row in c.fetchall()]

    if "reply_to_id" not in message_columns:
        c.execute("ALTER TABLE messages ADD COLUMN reply_to_id INTEGER")

    # This table makes Delete Chat user-specific. It does NOT delete the
    # actual messages from the database, so the other participant keeps
    # their history. New messages after the deletion remain visible.
    c.execute("""
    CREATE TABLE IF NOT EXISTS deleted_chats(
        username TEXT NOT NULL,
        other_user TEXT NOT NULL,
        deleted_before_id INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(username, other_user)
    )
    """)

    # KEYS
    c.execute("""
    CREATE TABLE IF NOT EXISTS chat_keys(
        user1 TEXT,
        user2 TEXT,
        chat_key TEXT
    )
""")

    c.execute("""
    CREATE TABLE IF NOT EXISTS deleted_contacts (
        username TEXT NOT NULL,
        contact TEXT NOT NULL,
        PRIMARY KEY (username, contact)
    )
""")
    c.execute("""
    CREATE TABLE IF NOT EXISTS blocked_users (
        username TEXT NOT NULL,
        blocked_user TEXT NOT NULL,
        PRIMARY KEY (username, blocked_user)
    )
""")

    # E2EE public keys. The server stores public keys only; private keys
    # remain on the user's device. One active key is kept per username in
    # this prototype. Multi-device keys can be added in a later stage.
    c.execute("""
    CREATE TABLE IF NOT EXISTS user_keys (
        username TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """)

    # Per-device E2EE public keys. One account may have many active
    # encryption identities, one for each trusted device/key generation.
    # Old rows are retained so historical encrypted messages can still be
    # decrypted on a device that kept its previous private key locally.
    c.execute("""
    CREATE TABLE IF NOT EXISTS e2ee_device_keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        device_id TEXT NOT NULL,
        public_key TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        revoked_at REAL,
        UNIQUE(username, device_id, fingerprint)
    )
    """)


    # Account recovery codes are one-time credentials. The server stores
    # a password hash for verification AND an encrypted copy of each code
    # so the account owner can view the codes again after re-entering the
    # account password. The plaintext code is never stored directly.
    c.execute("""
    CREATE TABLE IF NOT EXISTS account_recovery_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        code_hash TEXT NOT NULL,
        code_salt TEXT,
        code_ciphertext TEXT,
        created_at REAL NOT NULL,
        used_at REAL
    )
    """)

    c.execute("PRAGMA table_info(account_recovery_codes)")
    recovery_columns = {row[1] for row in c.fetchall()}
    if "code_salt" not in recovery_columns:
        c.execute("ALTER TABLE account_recovery_codes ADD COLUMN code_salt TEXT")
    if "code_ciphertext" not in recovery_columns:
        c.execute("ALTER TABLE account_recovery_codes ADD COLUMN code_ciphertext TEXT")

    # Account-level device security. The password hash protects access to
    # the hidden Secret Device Key. The active key itself is encrypted with
    # the same password-derived key and is never stored in plaintext.
    c.execute("""
    CREATE TABLE IF NOT EXISTS account_security (
        username TEXT PRIMARY KEY,
        enabled INTEGER NOT NULL DEFAULT 0,
        key_password_hash TEXT,
        active_key_hash TEXT,
        active_key_salt TEXT,
        active_key_ciphertext TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """)

    # Add columns if an older prototype of account_security exists.
    c.execute("PRAGMA table_info(account_security)")
    security_columns = {row[1] for row in c.fetchall()}
    for column, definition in {
        "enabled": "INTEGER NOT NULL DEFAULT 0",
        "key_password_hash": "TEXT",
        "active_key_hash": "TEXT",
        "active_key_salt": "TEXT",
        "active_key_ciphertext": "TEXT",
        "created_at": "TEXT",
        "updated_at": "TEXT"
    }.items():
        if column not in security_columns:
            c.execute(
                f"ALTER TABLE account_security ADD COLUMN {column} {definition}"
            )

    c.execute("""
    CREATE TABLE IF NOT EXISTS trusted_devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_name TEXT NOT NULL,
        platform TEXT NOT NULL,
        is_owner INTEGER NOT NULL DEFAULT 0,
        created_at REAL NOT NULL,
        last_seen REAL NOT NULL,
        UNIQUE(username, device_id)
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS api_sessions (
        token_hash TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        device_id TEXT NOT NULL,
        created_at REAL NOT NULL,
        last_seen REAL NOT NULL,
        expires_at REAL NOT NULL
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS device_login_challenges (
        challenge_id TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_name TEXT NOT NULL,
        platform TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        created_at REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'key_required',
        failed_attempts INTEGER NOT NULL DEFAULT 0
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS device_login_requests (
        request_id TEXT PRIMARY KEY,
        challenge_id TEXT NOT NULL,
        username TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_name TEXT NOT NULL,
        platform TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        created_at REAL NOT NULL,
        decided_at REAL,
        status TEXT NOT NULL DEFAULT 'pending'
    )
    """)


    conn.commit()
    conn.close()


init_db()


# ==================================================
#                    WEBSITE
# ==================================================


# ---------- HOME ----------
@app.route('/')
def home():

    return render_template("login.html")


# ---------- REGISTER ----------
@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        user = (request.form.get('username') or '').strip()
        raw_password = request.form.get('password') or ''
        password_error = password_strength_error(raw_password)
        if password_error:
            return password_error, 400

        pwd = generate_password_hash(raw_password)

        pic = request.files.get('profile_pic')

        filename = ""

        if pic and pic.filename != "":

            filename = (
                secrets.token_hex(8)
                + "_"
                + os.path.basename(pic.filename)
            )

            pic.save(
                os.path.join(PROFILE_FOLDER, filename)
            )

        conn = get_db()
        c = conn.cursor()

        try:

            c.execute(
                "INSERT INTO users VALUES (?,?,?)",
                (user, pwd, filename)
            )

            conn.commit()

        except:

            conn.close()

            return "User already exists"

        conn.close()

        return redirect('/')

    return render_template("register.html")


# ==================================================
#                 MOBILE APP API
# ==================================================


# ---------- MOBILE API REGISTER ----------
# ==========================================
# MOBILE API REGISTER
# ==========================================

def _normalize_recovery_code(value):
    """Normalize a recovery code for comparison without storing plaintext."""
    return "".join(
        ch for ch in str(value or "").upper()
        if ch.isalnum()
    )


def _format_recovery_code(raw=None):
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    if raw is None:
        raw = "".join(secrets.choice(alphabet) for _ in range(16))
    return "SC-" + "-".join(raw[i:i + 4] for i in range(0, 16, 4))


def _recovery_password_fernet(password, salt):
    password_bytes = str(password or "").encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=RECOVERY_PBKDF2_ITERATIONS,
    )
    derived = kdf.derive(password_bytes)
    return Fernet(base64.urlsafe_b64encode(derived))


def _encrypt_recovery_code(code, password):
    salt = os.urandom(16)
    fernet = _recovery_password_fernet(password, salt)
    ciphertext = fernet.encrypt(str(code).encode("utf-8"))
    return (
        base64.b64encode(salt).decode("ascii"),
        ciphertext.decode("ascii")
    )


def _decrypt_recovery_code(salt_b64, ciphertext, password):
    salt = base64.b64decode(str(salt_b64).encode("ascii"))
    fernet = _recovery_password_fernet(password, salt)
    plaintext = fernet.decrypt(str(ciphertext).encode("ascii"))
    return plaintext.decode("utf-8")


def _create_recovery_codes(conn, username, password, count=10):
    """Invalidate old codes and create a fresh encrypted one-time set."""
    if not str(password or ""):
        raise ValueError("Account password is required to protect recovery codes")

    conn.execute(
        "DELETE FROM account_recovery_codes WHERE username=?",
        (username,)
    )

    codes = []
    used_normalized = set()
    now = time.time()

    while len(codes) < count:
        code = _format_recovery_code()
        normalized = _normalize_recovery_code(code)
        if normalized in used_normalized:
            continue
        used_normalized.add(normalized)

        code_salt, code_ciphertext = _encrypt_recovery_code(code, password)
        conn.execute(
            """
            INSERT INTO account_recovery_codes
            (username, code_hash, code_salt, code_ciphertext, created_at, used_at)
            VALUES (?, ?, ?, ?, ?, NULL)
            """,
            (
                username,
                generate_password_hash(normalized),
                code_salt,
                code_ciphertext,
                now
            )
        )
        codes.append(code)

    return codes


def _get_recovery_codes_for_view(conn, username, password):
    """Decrypt the current recovery-code set after password verification."""
    cur = conn.cursor()
    cur.execute(
        """
        SELECT id, code_salt, code_ciphertext, used_at
        FROM account_recovery_codes
        WHERE username=?
        ORDER BY id ASC
        """,
        (username,)
    )
    rows = cur.fetchall()

    if not rows:
        return []

    result = []
    for row in rows:
        if not row["code_salt"] or not row["code_ciphertext"]:
            raise ValueError("Recovery codes need to be regenerated")
        code = _decrypt_recovery_code(
            row["code_salt"],
            row["code_ciphertext"],
            password
        )
        result.append({
            "code": code,
            "used": row["used_at"] is not None
        })
    return result


def _find_valid_recovery_code(conn, username, supplied_code):
    normalized = _normalize_recovery_code(supplied_code)
    if not normalized:
        return None

    cur = conn.cursor()
    cur.execute(
        """
        SELECT id, code_hash
        FROM account_recovery_codes
        WHERE username=? AND used_at IS NULL
        ORDER BY id ASC
        """,
        (username,)
    )
    for row in cur.fetchall():
        try:
            if check_password_hash(row["code_hash"], normalized):
                return row["id"]
        except Exception:
            continue
    return None


def _revoke_account_security_after_recovery(conn, username):
    """Force a fresh trust setup after an account recovery event."""
    now = time.time()

    # Old sessions and in-progress device authorizations must not survive
    # a recovery event.
    conn.execute("DELETE FROM api_sessions WHERE username=?", (username,))
    conn.execute(
        """
        UPDATE device_login_challenges
        SET status='expired'
        WHERE username=? AND status IN ('key_required', 'approval_pending')
        """,
        (username,)
    )
    conn.execute(
        """
        UPDATE device_login_requests
        SET status='expired', decided_at=?
        WHERE username=? AND status='pending'
        """,
        (now, username)
    )

    # Existing trusted devices are deliberately revoked. The device that
    # performs recovery becomes the new owner device below. This prevents an
    # old/stolen trusted device from silently retaining account access.
    conn.execute(
        "DELETE FROM trusted_devices WHERE username=?",
        (username,)
    )

    # Revoke active E2EE device identities. Historical rows remain for audit;
    # the recovered device will register a fresh active encryption identity
    # after its next normal login.
    conn.execute(
        """
        UPDATE e2ee_device_keys
        SET is_active=0, revoked_at=?, updated_at=?
        WHERE username=? AND is_active=1
        """,
        (now, now, username)
    )

    # Device authorization is reset after account recovery. The user can
    # configure a new Secret Device Key from the new owner device.
    conn.execute(
        """
        UPDATE account_security
        SET enabled=0,
            key_password_hash=NULL,
            active_key_hash=NULL,
            active_key_salt=NULL,
            active_key_ciphertext=NULL,
            updated_at=?
        WHERE username=?
        """,
        (datetime.now(IST).isoformat(), username)
    )


def _trust_recovery_device(conn, username, device_id, device_name, platform_name):
    now = time.time()
    conn.execute(
        """
        INSERT INTO trusted_devices
        (username, device_id, device_name, platform, is_owner, created_at, last_seen)
        VALUES (?, ?, ?, ?, 1, ?, ?)
        """,
        (username, device_id, device_name, platform_name, now, now)
    )


@app.route('/api/register', methods=['POST'])
def api_register():

    data = request.get_json()

    if not data:

        return jsonify({
            "success": False,
            "message": "No data received"
        })

    username = data.get(
        'username',
        ''
    ).strip()

    password = data.get(
        'password',
        ''
    ).strip()

    if not username or not password:
        return jsonify({
            "success": False,
            "message": "Username and password are required"
        }), 400

    password_error = password_strength_error(password)
    if password_error:
        return jsonify({
            "success": False,
            "message": password_error
        }), 400

    hashed_password = generate_password_hash(password)

    conn = get_db()
    c = conn.cursor()

    try:

        c.execute(
            """
            INSERT INTO users
            (username, password, profile_pic)
            VALUES (?, ?, ?)
            """,
            (
                username,
                hashed_password,
                ""
            )
        )

        recovery_codes = _create_recovery_codes(conn, username, password)
        conn.commit()

        return jsonify({
            "success": True,
            "message": "Account created successfully",
            "recovery_codes": recovery_codes
        })

    except sqlite3.IntegrityError:
        # Roll back the whole registration transaction before deciding which
        # constraint failed. Do not label every integrity error as a duplicate
        # username: check the users table specifically.
        conn.rollback()
        existing_user = conn.execute(
            "SELECT 1 FROM users WHERE username=? LIMIT 1",
            (username,)
        ).fetchone()

        if existing_user:
            return jsonify({
                "success": False,
                "message": "Username already exists",
                "error_code": "USERNAME_EXISTS"
            }), 409

        app.logger.exception("Registration failed due to a database integrity error")
        return jsonify({
            "success": False,
            "message": "Account could not be created because of a database constraint. Please try again."
        }), 500

    except Exception:
        conn.rollback()
        app.logger.exception("Unexpected error during mobile account registration")
        return jsonify({
            "success": False,
            "message": "Account creation could not be completed. Please try logging in before registering again."
        }), 500

    finally:
        conn.close()


# ==========================================
# MOBILE API LOGIN
# ==========================================


# ==========================================
# ACCOUNT RECOVERY / ONE-TIME RECOVERY CODES
# ==========================================

@app.route('/api/recovery/generate', methods=['POST'])
def api_recovery_generate():
    """Generate a fresh recovery-code set for an authenticated account."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip()
    current_password = str(data.get("current_password") or "")

    if not username or not current_password:
        return jsonify({
            "success": False,
            "message": "Username and current password are required"
        }), 400

    if len(current_password) < 6:
        return jsonify({
            "success": False,
            "message": "Current password is required"
        }), 400

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT password FROM users WHERE username=?",
            (username,)
        )
        user = cur.fetchone()
        if not user or not check_password_hash(user["password"], current_password):
            return jsonify({
                "success": False,
                "message": "Current password is incorrect"
            }), 401

        codes = _create_recovery_codes(conn, username, current_password)
        conn.commit()
        return jsonify({
            "success": True,
            "message": "New recovery codes generated",
            "recovery_codes": codes,
            "count": len(codes)
        })
    except Exception as e:
        conn.rollback()
        return jsonify({
            "success": False,
            "message": str(e)
        }), 500
    finally:
        conn.close()


@app.route('/api/recovery/view', methods=['POST'])
def api_recovery_view():
    """View encrypted recovery codes after verifying the current password."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip()
    current_password = str(data.get("current_password") or "")

    if not username or not current_password:
        return jsonify({
            "success": False,
            "message": "Username and current password are required"
        }), 400

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT password FROM users WHERE username=?",
            (username,)
        )
        user = cur.fetchone()
        if not user or not check_password_hash(user["password"], current_password):
            return jsonify({
                "success": False,
                "message": "Current password is incorrect"
            }), 401

        try:
            codes = _get_recovery_codes_for_view(
                conn, username, current_password
            )
        except Exception:
            # Older recovery-code rows created before encrypted viewing was
            # introduced only contain hashes. Regenerate a fresh set after
            # successful password verification so the owner can continue
            # using the feature without exposing old secrets.
            codes = [
                {"code": code, "used": False}
                for code in _create_recovery_codes(
                    conn, username, current_password
                )
            ]
            conn.commit()
            return jsonify({
                "success": True,
                "message": "Recovery codes were upgraded and regenerated",
                "recovery_codes": codes,
                "count": len(codes),
                "regenerated": True
            })

        return jsonify({
            "success": True,
            "message": "Recovery codes loaded",
            "recovery_codes": codes,
            "count": len(codes),
            "regenerated": False
        })
    except Exception as e:
        conn.rollback()
        return jsonify({
            "success": False,
            "message": str(e)
        }), 500
    finally:
        conn.close()


@app.route('/api/recovery/reset', methods=['POST'])
def api_recovery_reset():
    """Reset an account password using one unused recovery code."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip()
    recovery_code = str(data.get("recovery_code") or "").strip()
    new_password = str(data.get("new_password") or "")
    device_id = str(data.get("device_id") or "").strip()
    device_name = _device_name_label(data.get("device_name"))
    platform_name = _device_platform_label(data.get("platform"))
    client_ip = _login_client_ip()

    if not username or not recovery_code or not new_password:
        return jsonify({
            "success": False,
            "message": "Username, recovery code and new password are required"
        }), 400

    password_error = password_strength_error(new_password)
    if password_error:
        return jsonify({
            "success": False,
            "message": password_error
        }), 400

    if not device_id:
        return jsonify({
            "success": False,
            "message": "This app version requires a device ID"
        }), 400

    locked, retry_after = _recovery_lock_info(username, client_ip)
    if locked:
        return jsonify({
            "success": False,
            "message": (
                "Too many failed recovery attempts. "
                f"Try again in {max(1, retry_after // 60)} minute(s)."
            ),
            "locked": True,
            "retry_after": retry_after
        }), 429

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT username, password FROM users WHERE username=?",
            (username,)
        )
        user = cur.fetchone()

        code_id = _find_valid_recovery_code(conn, username, recovery_code) if user else None
        if not user or code_id is None:
            conn.close()
            _record_recovery_failure(username, client_ip)
            locked_after, retry_after_after = _recovery_lock_info(username, client_ip)
            if locked_after:
                return jsonify({
                    "success": False,
                    "message": (
                        "Too many failed recovery attempts. "
                        f"Try again in {max(1, retry_after_after // 60)} minute(s)."
                    ),
                    "locked": True,
                    "retry_after": retry_after_after
                }), 429
            return jsonify({
                "success": False,
                "message": "Invalid recovery code"
            }), 401

        new_hash = generate_password_hash(new_password)
        cur.execute(
            "UPDATE users SET password=? WHERE username=?",
            (new_hash, username)
        )

        # Consume the exact recovery code. A fresh set is generated below,
        # so every old code becomes invalid after a successful recovery.
        now = time.time()
        cur.execute(
            "UPDATE account_recovery_codes SET used_at=? WHERE id=? AND used_at IS NULL",
            (now, code_id)
        )
        if cur.rowcount != 1:
            conn.rollback()
            _record_recovery_failure(username, client_ip)
            return jsonify({
                "success": False,
                "message": "Recovery code is no longer valid"
            }), 409

        _revoke_account_security_after_recovery(conn, username)
        _trust_recovery_device(
            conn,
            username,
            device_id,
            device_name,
            platform_name
        )

        # Give the user a brand-new one-time recovery set immediately after
        # recovery. It must be saved because the old set is now invalid.
        new_recovery_codes = _create_recovery_codes(conn, username, new_password)
        conn.commit()
        _clear_recovery_failures(username, client_ip)

        return jsonify({
            "success": True,
            "message": "Password reset successfully. This device is now the owner device.",
            "recovery_codes": new_recovery_codes,
            "trusted_device": True,
            "owner_device": True,
            "security_reset": True
        })
    except Exception as e:
        conn.rollback()
        return jsonify({
            "success": False,
            "message": str(e)
        }), 500
    finally:
        try:
            conn.close()
        except Exception:
            pass


# ==========================================
# MOBILE API CHANGE PASSWORD
# ==========================================

@app.route('/api/change_password', methods=['POST'])
def api_change_password():

    data = request.get_json(silent=True) or {}

    username = (data.get("username") or "").strip()
    current_password = data.get("current_password") or ""
    new_password = data.get("new_password") or ""

    if not username or not current_password or not new_password:
        return jsonify({
            "success": False,
            "message": "All password fields are required"
        }), 400

    password_error = password_strength_error(new_password)
    if password_error:
        return jsonify({
            "success": False,
            "message": password_error
        }), 400

    if current_password == new_password:
        return jsonify({
            "success": False,
            "message": "New password must be different from current password"
        }), 400

    conn = get_db()
    c = conn.cursor()

    try:
        c.execute(
            "SELECT password FROM users WHERE username=?",
            (username,)
        )
        user = c.fetchone()

        if not user:
            return jsonify({
                "success": False,
                "message": "User not found"
            }), 404

        if not check_password_hash(user["password"], current_password):
            return jsonify({
                "success": False,
                "message": "Current password is incorrect"
            }), 401

        # Recovery codes are encrypted using a key derived from the account
        # password, so password changes must re-wrap the same codes. If this
        # is an older database with hash-only codes, replace them with a fresh
        # encrypted set rather than leaving them unreadable.
        try:
            recovery_rows = c.execute(
                """
                SELECT id, code_salt, code_ciphertext
                FROM account_recovery_codes
                WHERE username=?
                ORDER BY id ASC
                """,
                (username,)
            ).fetchall()

            if recovery_rows:
                recovered_plaintext = []
                for row in recovery_rows:
                    if not row["code_salt"] or not row["code_ciphertext"]:
                        raise ValueError("Legacy recovery codes")
                    recovered_plaintext.append(
                        _decrypt_recovery_code(
                            row["code_salt"],
                            row["code_ciphertext"],
                            current_password
                        )
                    )

                for row, code in zip(recovery_rows, recovered_plaintext):
                    new_salt, new_ciphertext = _encrypt_recovery_code(
                        code, new_password
                    )
                    c.execute(
                        """
                        UPDATE account_recovery_codes
                        SET code_salt=?, code_ciphertext=?
                        WHERE id=?
                        """,
                        (new_salt, new_ciphertext, row["id"])
                    )
            else:
                _create_recovery_codes(conn, username, new_password)
        except Exception:
            _create_recovery_codes(conn, username, new_password)

        new_hash = generate_password_hash(new_password)

        c.execute(
            "UPDATE users SET password=? WHERE username=?",
            (new_hash, username)
        )
        c.execute("DELETE FROM api_sessions WHERE username=?", (username,))
        conn.commit()

        return jsonify({
            "success": True,
            "message": "Password changed successfully"
        })

    except Exception as e:
        conn.rollback()
        return jsonify({
            "success": False,
            "message": str(e)
        }), 500

    finally:
        conn.close()


# ==========================================
# MOBILE API USERS
# ==========================================

# ==========================================
# MOBILE API GET USERS
# ==========================================

@app.route('/api/users/<username>', methods=['GET'])
def api_users(username):

    conn = get_db()
    c = conn.cursor()

    c.execute("""
        SELECT username, profile_pic
        FROM users
        WHERE username != ?
        AND username NOT IN (
            SELECT contact
            FROM deleted_contacts
            WHERE username = ?
        )
        ORDER BY username ASC
    """, (username, username))

    users = c.fetchall()

    conn.close()

    user_list = []

    for user in users:

        user_list.append({
            "username": user["username"],
            "profile_pic": user["profile_pic"]
        })

    return jsonify({
        "success": True,
        "users": user_list
    })


# ==========================================
# MOBILE API DELETE CONTACT
# ==========================================

@app.route(
    "/api/delete_contact/<username>/<contact>",
    methods=["POST"]
)
def api_delete_contact(username, contact):

    conn = get_db()
    c = conn.cursor()

    try:

        c.execute("""
            INSERT OR IGNORE INTO deleted_contacts
            (username, contact)
            VALUES (?, ?)
        """, (username, contact))

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Contact deleted"
        })

    except Exception as e:

        conn.rollback()

        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

    finally:

        conn.close()

@app.route("/api/block_user/<username>/<blocked_user>", methods=["POST"])
def api_block_user(username, blocked_user):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()

    try:
        c.execute("""
            INSERT OR IGNORE INTO blocked_users
            (username, blocked_user)
            VALUES (?, ?)
        """, (username, blocked_user))

        conn.commit()

        return jsonify({
            "success": True,
            "message": "User blocked"
        })

    except Exception as e:
        conn.rollback()

        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

    finally:
        conn.close()


@app.route("/api/unblock_user/<username>/<blocked_user>", methods=["POST"])
def api_unblock_user(username, blocked_user):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()

    try:
        c.execute("""
            DELETE FROM blocked_users
            WHERE username = ?
            AND blocked_user = ?
        """, (username, blocked_user))

        conn.commit()

        return jsonify({
            "success": True,
            "message": "User unblocked"
        })

    except Exception as e:
        conn.rollback()

        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

    finally:
        conn.close()

@app.route("/api/check_blocked/<username>/<blocked_user>", methods=["GET"])
def api_check_blocked(username, blocked_user):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()

    try:
        c.execute("""
            SELECT 1
            FROM blocked_users
            WHERE username = ?
            AND blocked_user = ?
            LIMIT 1
        """, (username, blocked_user))

        row = c.fetchone()

        return jsonify({
            "success": True,
            "blocked": row is not None
        })

    except Exception as e:
        return jsonify({
            "success": False,
            "blocked": False,
            "error": str(e)
        }), 500

    finally:
        conn.close()        

# ==========================================
# MOBILE API RESTORE CONTACT
# ==========================================

@app.route(
    "/api/restore_contact/<username>/<contact>",
    methods=["POST"]
)
def api_restore_contact(username, contact):

    conn = get_db()
    c = conn.cursor()

    try:

        c.execute("""
            DELETE FROM deleted_contacts
            WHERE username = ?
            AND contact = ?
        """, (username, contact))

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Contact restored"
        })

    except Exception as e:

        conn.rollback()

        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

    finally:

        conn.close()


# ==========================================
# MOBILE API - E2EE PUBLIC KEYS
# ==========================================

@app.route("/api/keys/public", methods=["POST"])
def api_register_public_key():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    public_key = (data.get("public_key") or "").strip()

    if not username or not public_key:
        return jsonify({
            "success": False,
            "message": "Username and public key are required"
        }), 400

    conn = get_db()
    c = conn.cursor()
    try:
        c.execute("SELECT username FROM users WHERE username=?", (username,))
        if c.fetchone() is None:
            return jsonify({"success": False, "message": "User not found"}), 404

        now = datetime.now(IST).strftime("%d %b %Y %I:%M:%S %p")
        c.execute("""
            INSERT INTO user_keys(username, public_key, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                public_key=excluded.public_key,
                updated_at=excluded.updated_at
        """, (username, public_key, now))
        conn.commit()
        return jsonify({"success": True, "message": "Public key registered"})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


@app.route("/api/keys/public/<username>", methods=["GET"])
def api_get_public_key(username):
    username = (username or "").strip()
    conn = get_db()
    c = conn.cursor()
    try:
        c.execute("SELECT public_key, updated_at FROM user_keys WHERE username=?", (username,))
        row = c.fetchone()
        if row is None:
            return jsonify({
                "success": False,
                "message": "Public key not registered",
                "public_key": ""
            }), 404
        return jsonify({
            "success": True,
            "public_key": row["public_key"],
            "updated_at": row["updated_at"]
        })
    finally:
        conn.close()


# ==================================================
# MOBILE API - MULTI-DEVICE E2EE KEYS
# ==================================================

def _e2ee_public_key_fingerprint(public_key):
    try:
        raw = base64.urlsafe_b64decode(public_key.encode("ascii"))
        X25519PublicKey.from_public_bytes(raw)
    except Exception:
        raise ValueError("Invalid X25519 public key")
    if len(raw) != 32:
        raise ValueError("Invalid X25519 public key length")
    return hashlib.sha256(raw).hexdigest()


@app.route("/api/e2ee/device-key", methods=["POST"])
def api_register_e2ee_device_key():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    device_id = (data.get("device_id") or "").strip()
    public_key = (data.get("public_key") or "").strip()

    if not username or not device_id or not public_key:
        return jsonify({"success": False, "message": "Username, device ID and public key are required"}), 400

    try:
        fingerprint = _e2ee_public_key_fingerprint(public_key)
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400

    conn = get_db()
    cur = conn.cursor()
    try:
        trusted = _get_any_trusted_device(conn, username, device_id)
        if trusted is None:
            return jsonify({"success": False, "message": "This device is not trusted for the account"}), 403

        now = time.time()
        cur.execute(
            "UPDATE e2ee_device_keys SET is_active=0, updated_at=? WHERE username=? AND device_id=? AND is_active=1",
            (now, username, device_id)
        )
        cur.execute(
            """
            INSERT INTO e2ee_device_keys
            (username, device_id, public_key, fingerprint, created_at, updated_at, is_active, revoked_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, NULL)
            ON CONFLICT(username, device_id, fingerprint)
            DO UPDATE SET public_key=excluded.public_key,
                          updated_at=excluded.updated_at,
                          is_active=1,
                          revoked_at=NULL
            """,
            (username, device_id, public_key, fingerprint, now, now)
        )
        conn.commit()
        return jsonify({
            "success": True,
            "message": "Device encryption key registered",
            "device_id": device_id,
            "fingerprint": fingerprint
        })
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


@app.route("/api/e2ee/device-keys/<username>", methods=["GET"])
def api_get_e2ee_device_keys(username):
    username = (username or "").strip()
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT e.device_id, e.public_key, e.fingerprint, e.created_at, e.updated_at,
                   t.device_name, t.platform, t.is_owner
            FROM e2ee_device_keys e
            LEFT JOIN trusted_devices t
              ON t.username=e.username AND t.device_id=e.device_id
            WHERE e.username=? AND e.is_active=1 AND e.revoked_at IS NULL
            ORDER BY COALESCE(t.is_owner, 0) DESC, e.updated_at DESC
            """,
            (username,)
        )
        rows = cur.fetchall()
        devices = []
        for row in rows:
            devices.append({
                "device_id": row["device_id"],
                "public_key": row["public_key"],
                "fingerprint": row["fingerprint"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "device_name": row["device_name"] or "Unknown device",
                "platform": row["platform"] or "Unknown",
                "is_owner": bool(row["is_owner"] or 0)
            })
        return jsonify({"success": True, "devices": devices})
    finally:
        conn.close()


# ==========================================
# MOBILE API GET MESSAGES
# ==========================================

@app.route(
    '/api/messages/<current_user>/<other_user>',
    methods=['GET']
)
def api_get_messages(current_user, other_user):

    conn = get_db()
    c = conn.cursor()

    # Only hide messages that were already present when THIS user
    # selected Delete Chat. The other user has a separate cutoff.
    c.execute(
        """
        SELECT deleted_before_id
        FROM deleted_chats
        WHERE username=? AND other_user=?
        """,
        (current_user, other_user)
    )
    deleted_row = c.fetchone()
    deleted_before_id = (
        deleted_row["deleted_before_id"]
        if deleted_row
        else 0
    )

    # Mark messages from the other user as seen.
    c.execute(
        """
        UPDATE messages
        SET status='seen'
        WHERE receiver=?
        AND sender=?
        AND id>?
        """,
        (
            current_user,
            other_user,
            deleted_before_id
        )
    )
    conn.commit()

    c.execute(
        """
        SELECT
            id,
            sender,
            receiver,
            message,
            status,
            time,
            type,
            reply_text,
            reply_to_id
        FROM messages
        WHERE
            id > ?
            AND (
                (sender = ? AND receiver = ?)
                OR
                (sender = ? AND receiver = ?)
            )
        ORDER BY id ASC
        """,
        (
            deleted_before_id,
            current_user,
            other_user,
            other_user,
            current_user
        )
    )

    rows = c.fetchall()
    conn.close()

    messages = []

    for row in rows:
        messages.append({
            "id": row["id"],
            "sender": row["sender"],
            "receiver": row["receiver"],
            "message": row["message"],
            "status": row["status"],
            "time": row["time"],
            "type": row["type"],
            "reply_text": row["reply_text"] or "",
            "reply_to_id": row["reply_to_id"]
        })

    return jsonify({
        "success": True,
        "messages": messages
    })

# ==========================================
# MOBILE API SEND MESSAGE
# ==========================================

@app.route('/api/send_message', methods=['POST'])
def api_send_message():

    data = request.get_json(silent=True) or {}

    sender = (data.get("sender") or "").strip()
    receiver = (data.get("receiver") or "").strip()
    message = (data.get("message") or "").strip()
    message_type = (data.get("type") or "text").strip().lower()
    reply_to_id = data.get("reply_to_id")
    fallback_reply_text = (data.get("reply_text") or "").strip()

    if message_type not in ("text", "voice", "image"):
        return jsonify({"success": False, "message": "Unsupported message type"}), 400

    if not sender or not receiver or not message:
        return jsonify({
            "success": False,
            "message": "Sender, receiver and message are required"
        }), 400

    # Blocked users cannot send messages to each other. Blocking is
    # relationship-specific, so it does not remove or disable either
    # account for anyone else.
    conn = get_db()
    c = conn.cursor()
    c.execute(
        """
        SELECT 1
        FROM blocked_users
        WHERE (username=? AND blocked_user=?)
           OR (username=? AND blocked_user=?)
        LIMIT 1
        """,
        (sender, receiver, receiver, sender)
    )
    blocked_row = c.fetchone()
    conn.close()

    if blocked_row:
        return jsonify({
            "success": False,
            "message": "Messaging is blocked between these users"
        }), 403

    # Resolve the reply from the exact database ID. This is the important
    # part that prevents a reply from silently becoming a reply to the
    # newest message.
    resolved_reply_text = ""
    resolved_reply_to_id = None

    if reply_to_id not in (None, "", 0, "0"):
        try:
            resolved_reply_to_id = int(reply_to_id)
        except (TypeError, ValueError):
            return jsonify({
                "success": False,
                "message": "Invalid reply message ID"
            }), 400

        conn = get_db()
        c = conn.cursor()

        c.execute(
            """
            SELECT id, sender, receiver, message
            FROM messages
            WHERE id=?
            AND (
                (sender=? AND receiver=?)
                OR
                (sender=? AND receiver=?)
            )
            """,
            (
                resolved_reply_to_id,
                sender,
                receiver,
                receiver,
                sender
            )
        )
        reply_row = c.fetchone()
        conn.close()

        if not reply_row:
            return jsonify({
                "success": False,
                "message": "The message you are replying to was not found"
            }), 404

        resolved_reply_text = reply_row["message"] or ""

    elif fallback_reply_text:
        # Compatibility with messages sent by an older version of the app.
        resolved_reply_text = fallback_reply_text

    message_time = datetime.now(IST).strftime(
        "%d %b %I:%M %p"
    )

    conn = get_db()
    c = conn.cursor()

    try:
        c.execute(
            """
            INSERT INTO messages (
                sender,
                receiver,
                message,
                status,
                time,
                type,
                reply_text,
                reply_to_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sender,
                receiver,
                message,
                "sent",
                message_time,
                message_type,
                resolved_reply_text,
                resolved_reply_to_id
            )
        )

        conn.commit()
        message_id = c.lastrowid

        return jsonify({
            "success": True,
            "message": "Message sent successfully",
            "id": message_id,
            "reply_to_id": resolved_reply_to_id
        })

    except Exception as e:
        conn.rollback()
        return jsonify({
            "success": False,
            "message": str(e)
        }), 500

    finally:
        conn.close()

# ---------- WEBSITE LOGIN ----------
@app.route('/login', methods=['POST'])
def login():

    user = request.form['username'].strip()
    pwd = request.form['password']
    client_ip = _login_client_ip()

    is_locked, retry_after = _login_lock_info(user, client_ip)

    if is_locked:
        return (
            f"Too many failed login attempts. Try again in "
            f"{max(1, retry_after // 60)} minute(s).",
            429,
            {"Retry-After": str(retry_after)}
        )

    conn = get_db()
    c = conn.cursor()

    c.execute(
        "SELECT * FROM users WHERE username=?",
        (user,)
    )

    data = c.fetchone()

    conn.close()

    if data and check_password_hash(
        data['password'],
        pwd
    ):

        _clear_login_failures(user, client_ip)

        session['user'] = user

        return redirect('/chat')

    _record_login_failure(user, client_ip)

    return "Wrong credentials", 401


# ---------- MOBILE API LOGIN ----------
@app.route('/api/login', methods=['POST'])
def api_login():

    data = request.get_json(silent=True)

    if not data:
        return jsonify({
            "success": False,
            "message": "No data received"
        }), 400

    username = str(data.get('username', '') or '').strip()
    password = str(data.get('password', '') or '').strip()
    device_id = str(data.get('device_id', '') or '').strip()
    device_name = _device_name_label(data.get('device_name'))
    platform_name = _device_platform_label(data.get('platform'))

    if not username or not password:
        return jsonify({
            "success": False,
            "message": "Username and password are required"
        }), 400

    if not device_id:
        return jsonify({
            "success": False,
            "message": "This app version requires a device ID",
            "requires_device_id": True
        }), 400

    client_ip = _login_client_ip()

    is_locked, retry_after = _login_lock_info(username, client_ip)
    if is_locked:
        return jsonify({
            "success": False,
            "message": (
                "Too many failed login attempts. "
                f"Try again in {max(1, retry_after // 60)} minute(s)."
            ),
            "locked": True,
            "retry_after": retry_after
        }), 429

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username=?", (username,))
    user = cur.fetchone()

    if not (user and check_password_hash(user['password'], password)):
        conn.close()
        _record_login_failure(username, client_ip)
        locked_after, retry_after_after = _login_lock_info(username, client_ip)
        if locked_after:
            return jsonify({
                "success": False,
                "message": (
                    "Too many failed login attempts. "
                    f"Try again in {max(1, retry_after_after // 60)} minute(s)."
                ),
                "locked": True,
                "retry_after": retry_after_after
            }), 429
        return jsonify({
            "success": False,
            "message": "Invalid username or password"
        }), 401

    _clear_login_failures(username, client_ip)
    _cleanup_device_security_state()

    security = _get_security_row(conn, username)
    if security is None:
        now = time.time()
        cur.execute(
            """
            INSERT INTO account_security
            (username, enabled, key_password_hash, active_key_hash,
             active_key_salt, active_key_ciphertext, created_at, updated_at)
            VALUES (?, 0, NULL, NULL, NULL, NULL, ?, ?)
            """,
            (username, now, now)
        )
        conn.commit()
        security = _get_security_row(conn, username)

    owner_created = _create_owner_device_if_needed(
        conn,
        username,
        device_id,
        device_name,
        platform_name,
        client_ip
    )
    conn.commit()

    # Existing trusted device: normal login.
    if not security["enabled"] or _get_any_trusted_device(conn, username, device_id):
        access_token, expires_in = issue_api_token(conn, username, device_id)
        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "username": username,
            "message": "Login successful",
            "trusted_device": True,
            "owner_device": bool(owner_created),
            "access_token": access_token,
            "expires_in": expires_in
        })

    # New device: issue a short-lived password-verified challenge.
    challenge_id = secrets.token_urlsafe(32)
    now = time.time()
    cur.execute(
        """
        INSERT INTO device_login_challenges
        (challenge_id, username, device_id, device_name, platform, ip_address,
         created_at, status, failed_attempts)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'key_required', 0)
        """,
        (
            challenge_id,
            username,
            device_id,
            device_name,
            platform_name,
            client_ip,
            now
        )
    )
    conn.commit()
    conn.close()

    return jsonify({
        "success": False,
        "username": username,
        "message": "New device detected. Enter the Secret Device Key.",
        "requires_device_key": True,
        "challenge_id": challenge_id,
        "challenge_expires_in": DEVICE_LOGIN_CHALLENGE_SECONDS
    }), 200


# ==================================================
# DEVICE SECURITY / NEW DEVICE AUTHORIZATION
# ==================================================

@app.route('/api/device-security/setup', methods=['POST'])
def api_device_security_setup():
    _cleanup_device_security_state()
    data = request.get_json(silent=True) or {}
    username = str(data.get('username') or '').strip()
    device_id = str(data.get('device_id') or '').strip()
    key_password = str(data.get('key_password') or '')
    confirm_password = str(data.get('confirm_password') or '')

    if not username or not device_id:
        return jsonify({"success": False, "message": "Username and device ID are required"}), 400
    if len(key_password) < DEVICE_KEY_PASSWORD_MIN_LENGTH:
        return jsonify({
            "success": False,
            "message": f"Device key password must be at least {DEVICE_KEY_PASSWORD_MIN_LENGTH} characters"
        }), 400
    if key_password != confirm_password:
        return jsonify({"success": False, "message": "Passwords do not match"}), 400

    conn = get_db()
    owner = _get_owner_device(conn, username, device_id)
    if owner is None:
        conn.close()
        return jsonify({"success": False, "message": "Only the account owner device can configure device security"}), 403

    security = _get_security_row(conn, username)
    if security is not None and security["enabled"]:
        conn.close()
        return jsonify({
            "success": False,
            "message": "Device security is already enabled. Use Change Key Password to change it."
        }), 409

    now = time.time()
    password_hash = generate_password_hash(key_password, method=DEVICE_KEY_HASH_SCHEME)

    # Create the first one-time Secret Device Key at setup time.
    # This prevents Device Security from being enabled with no active key.
    access_key = _format_device_access_key()
    active_key_hash = generate_password_hash(
        access_key,
        method=DEVICE_KEY_HASH_SCHEME
    )
    active_key_salt, active_key_ciphertext = _encrypt_device_access_key(
        access_key,
        key_password
    )

    if security is None:
        conn.execute(
            """
            INSERT INTO account_security
            (username, enabled, key_password_hash, active_key_hash,
             active_key_salt, active_key_ciphertext, created_at, updated_at)
            VALUES (?, 1, ?, ?, ?, ?, ?, ?)
            """,
            (
                username,
                password_hash,
                active_key_hash,
                active_key_salt,
                active_key_ciphertext,
                now,
                now
            )
        )
    else:
        conn.execute(
            """
            UPDATE account_security
            SET enabled=1,
                key_password_hash=?,
                active_key_hash=?,
                active_key_salt=?,
                active_key_ciphertext=?,
                updated_at=?
            WHERE username=?
            """,
            (
                password_hash,
                active_key_hash,
                active_key_salt,
                active_key_ciphertext,
                now,
                username
            )
        )

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "key": access_key,
        "message": "Device security enabled and the first Secret Device Key was generated"
    })


@app.route('/api/device-security/status', methods=['POST'])
def api_device_security_status():
    data = request.get_json(silent=True) or {}
    username = str(data.get('username') or '').strip()
    device_id = str(data.get('device_id') or '').strip()

    conn = get_db()
    owner = _get_owner_device(conn, username, device_id)
    if owner is None:
        conn.close()
        return jsonify({"success": False, "message": "Only the owner device can view device security"}), 403

    security = _get_security_row(conn, username)
    cur = conn.cursor()
    cur.execute(
        "SELECT COUNT(*) AS count FROM trusted_devices WHERE username=? AND is_owner=0",
        (username,)
    )
    trusted_count = cur.fetchone()["count"]
    conn.close()

    enabled = bool(security and security["enabled"])
    has_active_key = bool(security and security["active_key_hash"])
    return jsonify({
        "success": True,
        "enabled": enabled,
        "has_active_key": has_active_key,
        "trusted_device_count": trusted_count
    })


@app.route('/api/device-security/access-key', methods=['POST'])
def api_device_security_access_key():
    _cleanup_device_security_state()
    data = request.get_json(silent=True) or {}
    username = str(data.get('username') or '').strip()
    device_id = str(data.get('device_id') or '').strip()
    key_password = str(data.get('key_password') or '')
    action = str(data.get('action') or 'view').strip().lower()

    if action not in ('view', 'generate'):
        return jsonify({"success": False, "message": "Invalid action"}), 400

    conn = get_db()
    owner = _get_owner_device(conn, username, device_id)
    if owner is None:
        conn.close()
        return jsonify({"success": False, "message": "Only the owner device can access the secret key"}), 403

    security = _get_security_row(conn, username)
    if security is None or not security["enabled"] or not security["key_password_hash"]:
        conn.close()
        return jsonify({"success": False, "message": "Device security is not enabled"}), 400

    if not check_password_hash(security["key_password_hash"], key_password):
        conn.close()
        return jsonify({"success": False, "message": "Incorrect device key password"}), 401

    active_key = None
    if action == 'view' and security["active_key_hash"]:
        try:
            active_key = _decrypt_device_access_key(
                security["active_key_salt"],
                security["active_key_ciphertext"],
                key_password
            )
        except Exception:
            conn.close()
            return jsonify({"success": False, "message": "Unable to unlock the active device key"}), 500

    if not active_key:
        active_key = _format_device_access_key()
        key_hash = generate_password_hash(active_key, method=DEVICE_KEY_HASH_SCHEME)
        salt_b64, encrypted_value = _encrypt_device_access_key(active_key, key_password)
        now = time.time()

        # A new key replaces every previous unused key. The active key is
        # intentionally single-use across the account.
        conn.execute(
            """
            UPDATE account_security
            SET active_key_hash=?, active_key_salt=?, active_key_ciphertext=?, updated_at=?
            WHERE username=?
            """,
            (key_hash, salt_b64, encrypted_value, now, username)
        )
        conn.commit()

    conn.close()
    return jsonify({
        "success": True,
        "key": active_key,
        "message": "Secret device key ready"
    })


@app.route('/api/device-security/change-password', methods=['POST'])
def api_device_security_change_password():
    data = request.get_json(silent=True) or {}
    username = str(data.get('username') or '').strip()
    device_id = str(data.get('device_id') or '').strip()
    current_password = str(data.get('current_password') or '')
    new_password = str(data.get('new_password') or '')
    confirm_password = str(data.get('confirm_password') or '')

    if len(new_password) < DEVICE_KEY_PASSWORD_MIN_LENGTH:
        return jsonify({
            "success": False,
            "message": f"New device key password must be at least {DEVICE_KEY_PASSWORD_MIN_LENGTH} characters"
        }), 400
    if new_password != confirm_password:
        return jsonify({"success": False, "message": "New passwords do not match"}), 400

    conn = get_db()
    owner = _get_owner_device(conn, username, device_id)
    if owner is None:
        conn.close()
        return jsonify({"success": False, "message": "Only the owner device can change the key password"}), 403

    security = _get_security_row(conn, username)
    if security is None or not security["enabled"] or not security["key_password_hash"]:
        conn.close()
        return jsonify({"success": False, "message": "Device security is not enabled"}), 400

    if not check_password_hash(security["key_password_hash"], current_password):
        conn.close()
        return jsonify({"success": False, "message": "Incorrect current key password"}), 401

    new_hash = generate_password_hash(new_password, method=DEVICE_KEY_HASH_SCHEME)
    new_salt_b64 = None
    new_ciphertext = None

    if security["active_key_hash"] and security["active_key_salt"] and security["active_key_ciphertext"]:
        try:
            active_key = _decrypt_device_access_key(
                security["active_key_salt"],
                security["active_key_ciphertext"],
                current_password
            )
            new_salt_b64, new_ciphertext = _encrypt_device_access_key(
                active_key,
                new_password
            )
        except Exception:
            conn.close()
            return jsonify({"success": False, "message": "Unable to preserve the active device key"}), 500

    conn.execute(
        """
        UPDATE account_security
        SET key_password_hash=?, active_key_salt=?, active_key_ciphertext=?, updated_at=?
        WHERE username=?
        """,
        (new_hash, new_salt_b64, new_ciphertext, time.time(), username)
    )
    conn.commit()
    conn.close()

    return jsonify({"success": True, "message": "Device key password changed"})


@app.route('/api/device-access/verify-key', methods=['POST'])
def api_device_access_verify_key():
    _cleanup_device_security_state()
    data = request.get_json(silent=True) or {}
    challenge_id = str(data.get('challenge_id') or '').strip()
    username = str(data.get('username') or '').strip()
    device_id = str(data.get('device_id') or '').strip()
    secret_key = str(data.get('secret_key') or '').strip().upper()

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM device_login_challenges WHERE challenge_id=?",
        (challenge_id,)
    )
    challenge = cur.fetchone()

    if not challenge or challenge["username"] != username or challenge["device_id"] != device_id:
        conn.close()
        return jsonify({"success": False, "message": "Invalid login challenge"}), 400

    # If the same device retries after the server accepted its key but the
    # response was interrupted, return the existing approval request. Do not
    # consume the one-time key twice or incorrectly report that no key exists.
    if challenge["status"] == "approval_pending":
        cur.execute(
            """
            SELECT request_id
            FROM device_login_requests
            WHERE challenge_id=? AND username=? AND device_id=? AND status='pending'
            LIMIT 1
            """,
            (challenge_id, username, device_id)
        )
        pending_request = cur.fetchone()
        if pending_request:
            conn.close()
            return jsonify({
                "success": True,
                "approval_pending": True,
                "request_id": pending_request["request_id"],
                "message": "Secret key was already accepted. Waiting for account owner approval."
            })

    if challenge["status"] != "key_required" or time.time() - challenge["created_at"] > DEVICE_LOGIN_CHALLENGE_SECONDS:
        conn.close()
        return jsonify({"success": False, "message": "This login request has expired"}), 410

    if challenge["failed_attempts"] >= 5:
        conn.execute(
            "UPDATE device_login_challenges SET status='expired' WHERE challenge_id=?",
            (challenge_id,)
        )
        conn.commit()
        conn.close()
        return jsonify({"success": False, "message": "Too many incorrect device key attempts"}), 429

    security = _get_security_row(conn, username)
    active_hash = security["active_key_hash"] if security else None
    if not security or not security["enabled"] or not active_hash:
        conn.close()
        return jsonify({
            "success": False,
            "message": (
                "There is no unused Secret Device Key available. "
                "Ask the account owner to generate a new key, then enter that new key."
            ),
            "requires_new_key": True
        }), 403

    valid = check_password_hash(active_hash, secret_key)
    if not valid:
        new_attempts = challenge["failed_attempts"] + 1
        status = 'expired' if new_attempts >= 5 else 'key_required'
        conn.execute(
            "UPDATE device_login_challenges SET failed_attempts=?, status=? WHERE challenge_id=?",
            (new_attempts, status, challenge_id)
        )
        conn.commit()
        conn.close()
        return jsonify({
            "success": False,
            "message": "Invalid Secret Device Key",
            "attempts_remaining": max(0, 5 - new_attempts)
        }), 401

    now = time.time()
    # Consume the active account key immediately. It cannot be reused even
    # when the owner later declines the device request.
    conn.execute(
        """
        UPDATE account_security
        SET active_key_hash=NULL, active_key_salt=NULL, active_key_ciphertext=NULL, updated_at=?
        WHERE username=?
        """,
        (now, username)
    )
    conn.execute(
        "UPDATE device_login_challenges SET status='approval_pending' WHERE challenge_id=?",
        (challenge_id,)
    )

    request_id = secrets.token_urlsafe(32)
    conn.execute(
        """
        INSERT INTO device_login_requests
        (request_id, challenge_id, username, device_id, device_name, platform,
         ip_address, created_at, decided_at, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 'pending')
        """,
        (
            request_id,
            challenge_id,
            username,
            challenge["device_id"],
            challenge["device_name"],
            challenge["platform"],
            challenge["ip_address"],
            now
        )
    )
    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "approval_pending": True,
        "request_id": request_id,
        "message": "Secret key accepted. Waiting for account owner approval."
    })


@app.route('/api/device-access/cancel', methods=['POST'])
def api_device_access_cancel():
    data = request.get_json(silent=True) or {}
    username = str(data.get('username') or '').strip()
    device_id = str(data.get('device_id') or '').strip()
    request_id = str(data.get('request_id') or '').strip()

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM device_login_requests WHERE request_id=?",
        (request_id,)
    )
    row = cur.fetchone()
    if row is None or row["username"] != username or row["device_id"] != device_id:
        conn.close()
        return jsonify({"success": False, "message": "Login request not found"}), 404

    if row["status"] != 'pending':
        conn.close()
        return jsonify({"success": False, "message": "This login request is no longer pending"}), 409

    now = time.time()
    conn.execute(
        "UPDATE device_login_requests SET status='cancelled', decided_at=? WHERE request_id=?",
        (now, request_id)
    )
    conn.execute(
        "UPDATE device_login_challenges SET status='cancelled' WHERE challenge_id=?",
        (row["challenge_id"],)
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Login request cancelled"})


@app.route('/api/device-access/owner-requests/<username>', methods=['POST'])
def api_device_access_owner_requests(username):
    data = request.get_json(silent=True) or {}
    device_id = str(data.get('device_id') or '').strip()
    username = str(username or '').strip()
    _cleanup_device_security_state()

    conn = get_db()
    owner = _get_owner_device(conn, username, device_id)
    if owner is None:
        conn.close()
        return jsonify({"success": False, "message": "Only the owner device can view approval requests"}), 403

    cur = conn.cursor()
    cur.execute(
        """
        SELECT request_id, username, device_id, device_name, platform,
               ip_address, created_at, status
        FROM device_login_requests
        WHERE username=? AND status='pending'
        ORDER BY created_at DESC
        LIMIT 10
        """,
        (username,)
    )
    rows = cur.fetchall()
    conn.close()

    requests_list = []
    for row in rows:
        requests_list.append({
            "request_id": row["request_id"],
            "username": row["username"],
            "device_id": row["device_id"],
            "device_name": row["device_name"],
            "platform": row["platform"],
            "ip_address": row["ip_address"],
            "created_at": row["created_at"],
            "status": row["status"]
        })

    return jsonify({"success": True, "requests": requests_list})


@app.route('/api/device-access/respond', methods=['POST'])
def api_device_access_respond():
    data = request.get_json(silent=True) or {}
    username = str(data.get('username') or '').strip()
    owner_device_id = str(data.get('owner_device_id') or '').strip()
    request_id = str(data.get('request_id') or '').strip()
    action = str(data.get('action') or '').strip().lower()

    if action not in ('accept', 'decline'):
        return jsonify({"success": False, "message": "Invalid response"}), 400

    conn = get_db()
    owner = _get_owner_device(conn, username, owner_device_id)
    if owner is None:
        conn.close()
        return jsonify({"success": False, "message": "Only the account owner can approve a device"}), 403

    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM device_login_requests WHERE request_id=?",
        (request_id,)
    )
    row = cur.fetchone()
    if row is None or row["username"] != username:
        conn.close()
        return jsonify({"success": False, "message": "Login request not found"}), 404

    if row["status"] != 'pending':
        conn.close()
        return jsonify({"success": False, "message": "This login request is no longer pending"}), 409

    now = time.time()
    if now - row["created_at"] > DEVICE_LOGIN_REQUEST_SECONDS:
        conn.execute(
            "UPDATE device_login_requests SET status='expired', decided_at=? WHERE request_id=?",
            (now, request_id)
        )
        conn.execute(
            "UPDATE device_login_challenges SET status='expired' WHERE challenge_id=?",
            (row["challenge_id"],)
        )
        conn.commit()
        conn.close()
        return jsonify({"success": False, "message": "This login request has expired"}), 410

    new_status = 'approved' if action == 'accept' else 'declined'
    conn.execute(
        "UPDATE device_login_requests SET status=?, decided_at=? WHERE request_id=?",
        (new_status, now, request_id)
    )
    conn.execute(
        "UPDATE device_login_challenges SET status=? WHERE challenge_id=?",
        (new_status, row["challenge_id"])
    )

    if action == 'accept':
        conn.execute(
            """
            INSERT INTO trusted_devices
            (username, device_id, device_name, platform, is_owner, created_at, last_seen)
            VALUES (?, ?, ?, ?, 0, ?, ?)
            ON CONFLICT(username, device_id)
            DO UPDATE SET device_name=excluded.device_name,
                          platform=excluded.platform,
                          last_seen=excluded.last_seen
            """,
            (
                username,
                row["device_id"],
                row["device_name"],
                row["platform"],
                now,
                now
            )
        )

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "status": new_status,
        "message": "Device approved" if action == 'accept' else "Device declined"
    })


@app.route('/api/device-access/status/<challenge_id>', methods=['POST'])
def api_device_access_status(challenge_id):
    data = request.get_json(silent=True) or {}
    device_id = str(data.get('device_id') or '').strip()

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT status, username, device_id
        FROM device_login_challenges
        WHERE challenge_id=?
        LIMIT 1
        """,
        (challenge_id,)
    )
    row = cur.fetchone()
    if row is None or row["device_id"] != device_id:
        conn.close()
        return jsonify({"success": False, "message": "Invalid login request"}), 404

    status = row["status"]
    access_token = ""
    expires_in = 0
    if status == 'approved':
        cur.execute(
            "UPDATE trusted_devices SET last_seen=? WHERE username=? AND device_id=?",
            (time.time(), row["username"], device_id)
        )
        access_token, expires_in = issue_api_token(conn, row["username"], device_id)
        conn.commit()

    conn.close()

    if status == 'approved':
        return jsonify({
            "success": True,
            "approved": True,
            "username": row["username"],
            "access_token": access_token,
            "expires_in": expires_in,
            "message": "Owner approved this device"
        })

    if status == 'declined':
        return jsonify({
            "success": True,
            "approved": False,
            "declined": True,
            "message": "The account owner declined this device"
        })

    if status == 'expired':
        return jsonify({
            "success": True,
            "approved": False,
            "expired": True,
            "message": "The login request expired"
        })

    return jsonify({
        "success": True,
        "approved": False,
        "pending": True,
        "message": "Waiting for account owner approval"
    })


@app.route('/api/device-security/trusted-devices', methods=['POST'])
def api_device_security_trusted_devices():
    data = request.get_json(silent=True) or {}
    username = str(data.get('username') or '').strip()
    device_id = str(data.get('device_id') or '').strip()

    conn = get_db()
    owner = _get_owner_device(conn, username, device_id)
    if owner is None:
        conn.close()
        return jsonify({"success": False, "message": "Only the owner device can manage trusted devices"}), 403

    cur = conn.cursor()
    cur.execute(
        """
        SELECT id, device_id, device_name, platform, is_owner, created_at, last_seen
        FROM trusted_devices
        WHERE username=?
        ORDER BY is_owner DESC, last_seen DESC
        """,
        (username,)
    )
    rows = cur.fetchall()
    conn.close()

    devices = []
    for row in rows:
        devices.append({
            "id": row["id"],
            "device_id": row["device_id"],
            "device_name": row["device_name"],
            "platform": row["platform"],
            "is_owner": bool(row["is_owner"]),
            "created_at": row["created_at"],
            "last_seen": row["last_seen"]
        })

    return jsonify({"success": True, "devices": devices})


@app.route('/api/device-security/revoke-device', methods=['POST'])
def api_device_security_revoke_device():
    data = request.get_json(silent=True) or {}
    username = str(data.get('username') or '').strip()
    owner_device_id = str(data.get('owner_device_id') or '').strip()
    target_device_id = str(data.get('target_device_id') or '').strip()

    conn = get_db()
    owner = _get_owner_device(conn, username, owner_device_id)
    if owner is None:
        conn.close()
        return jsonify({"success": False, "message": "Only the owner device can revoke a device"}), 403

    cur = conn.cursor()
    cur.execute(
        "SELECT is_owner FROM trusted_devices WHERE username=? AND device_id=?",
        (username, target_device_id)
    )
    row = cur.fetchone()
    if row is None:
        conn.close()
        return jsonify({"success": False, "message": "Trusted device not found"}), 404
    if row["is_owner"]:
        conn.close()
        return jsonify({"success": False, "message": "The owner device cannot be revoked from this menu"}), 400

    now = time.time()
    conn.execute(
        "UPDATE e2ee_device_keys SET is_active=0, revoked_at=?, updated_at=? WHERE username=? AND device_id=?",
        (now, now, username, target_device_id)
    )
    conn.execute(
        "DELETE FROM trusted_devices WHERE username=? AND device_id=?",
        (username, target_device_id)
    )
    conn.execute(
        "DELETE FROM api_sessions WHERE username=? AND device_id=?",
        (username, target_device_id)
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Trusted device removed"})


# ==================================================
#                     CHAT
# ==================================================


# ---------- CHAT ----------
@app.route('/api/logout', methods=['POST'])
def api_logout():
    revoke_api_token(_extract_bearer_token())
    return jsonify({"success": True, "message": "Logged out successfully"})


@app.route('/chat')
def chat():

    if 'user' not in session:

        return redirect('/')

    conn = get_db()
    c = conn.cursor()

    c.execute("""
    SELECT username, profile_pic
    FROM users
    """)

    users = c.fetchall()

    c.execute("""
    SELECT profile_pic
    FROM users
    WHERE username=?
    """, (
        session['user'],
    ))

    mypic_data = c.fetchone()

    mypic = ""

    if mypic_data:

        mypic = mypic_data['profile_pic']

    conn.close()

    return render_template(
        "chat.html",
        user=session['user'],
        users=users,
        mypic=mypic
    )


# ---------- LOGOUT ----------
@app.route('/logout')
def logout():

    user = session.get('user')

    if user:

        if user in online_users:

            online_users.remove(user)

        last_seen[user] = datetime.now(
            IST
        ).strftime(
            "%d %b %I:%M %p"
        )

    session.clear()

    socketio.emit(
        "status",
        {
            "online": list(online_users),
            "last_seen": last_seen
        }
    )

    return redirect('/')


# ---------- GET KEY ----------
@app.route('/get_key/<user>')
def get_key(user):

    current = session['user']

    conn = get_db()
    c = conn.cursor()

    c.execute("""
    SELECT chat_key
    FROM chat_keys
    WHERE (user1=? AND user2=?)
    OR (user1=? AND user2=?)
    """, (
        current,
        user,
        user,
        current
    ))

    row = c.fetchone()

    if row:

        key = row['chat_key']

    else:

        key = secrets.token_hex(16)

        c.execute("""
        INSERT INTO chat_keys
        VALUES (?,?,?)
        """, (
            current,
            user,
            key
        ))

        conn.commit()

    conn.close()

    return {
        "key": key
    }


# ---------- GET MESSAGES ----------
@app.route('/get_messages/<user>')
def get_messages(user):

    current = session['user']

    conn = get_db()
    c = conn.cursor()

    # AUTO SEEN
    c.execute("""
    UPDATE messages
    SET status='seen'
    WHERE receiver=?
    AND sender=?
    """, (
        current,
        user
    ))

    conn.commit()

    c.execute("""
    SELECT
        id,
        sender,
        message,
        status,
        time,
        type,
        reply_text
    FROM messages
    WHERE (sender=? AND receiver=?)
    OR (sender=? AND receiver=?)
    ORDER BY id ASC
    """, (
        current,
        user,
        user,
        current
    ))

    data = c.fetchall()

    conn.close()

    return {
        "messages": [

            [
                row["id"],
                row["sender"],
                row["message"],
                row["status"],
                row["time"],
                row["type"],
                row["reply_text"]
            ]

            for row in data

        ]
    }


# ---------- UPLOAD IMAGE ----------
@app.route('/upload_image', methods=['POST'])
def upload_image():

    file = request.files['file']

    filename = (
        secrets.token_hex(8)
        + "_"
        + os.path.basename(file.filename)
    )

    file.save(
        os.path.join(
            IMAGE_FOLDER,
            filename
        )
    )

    return {
        "filename": filename
    }


# ---------- UPLOAD VOICE ----------
@app.route('/upload_voice', methods=['POST'])
def upload_voice():

    file = request.files.get('audio')

    if file is None or file.filename == "":
        return jsonify({"success": False, "message": "No audio file received"}), 400

    original_name = os.path.basename(file.filename)
    extension = original_name.rsplit(".", 1)[1].lower() if "." in original_name else "wav"
    allowed_extensions = {"wav", "webm", "ogg", "mp3", "m4a"}

    if extension not in allowed_extensions:
        return jsonify({"success": False, "message": "Unsupported audio format"}), 400

    filename = secrets.token_hex(8) + "." + extension
    file.save(os.path.join(VOICE_FOLDER, filename))

    return jsonify({"success": True, "filename": filename})


# ---------- DELETE MESSAGE ----------
@app.route(
    '/delete_message/<int:msg_id>',
    methods=['POST']
)
@app.route(
    '/api/delete_message/<int:msg_id>',
    methods=['POST']
)
def delete_message(msg_id):

    data = request.get_json(silent=True) or {}
    username = data.get("username") or session.get("user")

    conn = get_db()
    c = conn.cursor()

    c.execute(
        "SELECT sender FROM messages WHERE id=?",
        (msg_id,)
    )
    row = c.fetchone()

    if not row:
        conn.close()
        return jsonify({
            "success": False,
            "message": "Message not found"
        }), 404

    # A user can delete only their own message.
    if username != row["sender"]:
        conn.close()
        return jsonify({
            "success": False,
            "message": "You can only delete your own message"
        }), 403

    c.execute(
        "DELETE FROM messages WHERE id=?",
        (msg_id,)
    )

    conn.commit()
    conn.close()

    socketio.emit("message")

    return jsonify({
        "success": True,
        "message": "Message deleted"
    })


# ---------- EDIT MESSAGE ----------
@app.route(
    '/edit_message/<int:msg_id>',
    methods=['POST']
)
@app.route(
    '/api/edit_message/<int:msg_id>',
    methods=['POST']
)
def edit_message(msg_id):

    data = request.get_json(silent=True) or {}
    new_text = (data.get("message") or "").strip()
    username = data.get("username") or session.get("user")

    if not new_text:
        return jsonify({
            "success": False,
            "message": "Message cannot be empty"
        }), 400

    conn = get_db()
    c = conn.cursor()

    c.execute(
        "SELECT sender FROM messages WHERE id=?",
        (msg_id,)
    )
    row = c.fetchone()

    if not row:
        conn.close()
        return jsonify({
            "success": False,
            "message": "Message not found"
        }), 404

    # A user can edit only their own message.
    if username != row["sender"]:
        conn.close()
        return jsonify({
            "success": False,
            "message": "You can only edit your own message"
        }), 403

    c.execute(
        "UPDATE messages SET message=? WHERE id=?",
        (new_text, msg_id)
    )

    conn.commit()
    conn.close()

    socketio.emit("message")

    return jsonify({
        "success": True,
        "message": "Message edited"
    })


# ==========================================
# MOBILE API DELETE WHOLE CHAT
# ==========================================

@app.route('/api/delete_chat', methods=['POST'])
def api_delete_chat():

    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    other_user = (data.get("other_user") or "").strip()

    if not username or not other_user:
        return jsonify({
            "success": False,
            "message": "Username and other user are required"
        }), 400

    conn = get_db()
    c = conn.cursor()

    try:
        # The cutoff is the newest message currently in this conversation.
        # Future messages will have a larger ID and will remain visible.
        c.execute(
            """
            SELECT COALESCE(MAX(id), 0) AS max_id
            FROM messages
            WHERE
                (sender=? AND receiver=?)
                OR
                (sender=? AND receiver=?)
            """,
            (
                username,
                other_user,
                other_user,
                username
            )
        )
        row = c.fetchone()
        cutoff = int(row["max_id"] or 0)

        c.execute(
            """
            INSERT INTO deleted_chats(
                username,
                other_user,
                deleted_before_id
            )
            VALUES (?, ?, ?)
            ON CONFLICT(username, other_user)
            DO UPDATE SET deleted_before_id=excluded.deleted_before_id
            """,
            (
                username,
                other_user,
                cutoff
            )
        )

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Chat deleted for this user"
        })

    except Exception as e:
        conn.rollback()
        return jsonify({
            "success": False,
            "message": str(e)
        }), 500

    finally:
        conn.close()


# ==================================================
#                  SOCKET.IO
# ==================================================


# ---------- JOIN ----------
@socketio.on('join')
def join(data):

    user = data['username']

    online_users.add(
        user
    )

    join_room(
        user
    )

    socketio.emit(
        "status",
        {
            "online": list(online_users),
            "last_seen": last_seen
        }
    )


# ---------- DISCONNECT ----------
@socketio.on('disconnect')
def disconnect_user():

    audio_socket_users.pop(request.sid, None)

    user = session.get('user')

    if user:

        if user in online_users:

            online_users.remove(
                user
            )

        last_seen[user] = datetime.now(
            IST
        ).strftime(
            "%d %b %I:%M %p"
        )

    socketio.emit(
        "status",
        {
            "online": list(online_users),
            "last_seen": last_seen
        }
    )


# ---------- LIVE VOICE AUDIO RELAY ----------
# The signaling endpoints above decide who is in a call. These Socket.IO
# events only relay short PCM packets between the two authenticated call
# participants. Audio is not stored in the database.

@socketio.on("call_audio_join")
def call_audio_join(data):
    username = (data.get("username") or "").strip()
    call_id = (data.get("call_id") or "").strip()

    call = active_calls.get(call_id)
    if not call:
        return {"success": False, "message": "Call not found"}

    if username not in (call.get("caller"), call.get("receiver")):
        return {"success": False, "message": "Not a participant"}

    audio_socket_users[request.sid] = username

    if call.get("status") != "accepted":
        return {"success": False, "message": "Call is not connected"}

    join_room("voice_" + call_id)
    return {"success": True}


@socketio.on("call_audio")
def call_audio(data):
    call_id = (data.get("call_id") or "").strip()
    audio = data.get("audio")

    call = active_calls.get(call_id)
    if not call or call.get("status") != "accepted":
        return

    username = audio_socket_users.get(request.sid)
    if username not in (call.get("caller"), call.get("receiver")):
        return

    if not audio:
        return

    # Send only to the other participant.
    socketio.emit(
        "call_audio",
        {"audio": audio},
        room="voice_" + call_id,
        include_self=False
    )


@socketio.on("call_audio_leave")
def call_audio_leave(data):
    # The client disconnects immediately after this event. Keeping the sid
    # mapping until disconnect also avoids touching the active call state.
    return {"success": True}


# ---------- PRIVATE MESSAGE ----------
@socketio.on('private_message')
def private_message(data):

    sender = session['user']

    receiver = data['to']

    msg = data['msg']

    msg_type = data.get(
        'type',
        'text'
    )

    reply_text = data.get(
        'reply',
        ''
    )

    time = datetime.now(
        IST
    ).strftime(
        "%d %b %I:%M %p"
    )

    conn = get_db()
    c = conn.cursor()

    c.execute("""
    INSERT INTO messages(
        sender,
        receiver,
        message,
        status,
        time,
        type,
        reply_text
    )
    VALUES (?,?,?,?,?,?,?)
    """, (
        sender,
        receiver,
        msg,
        'sent',
        time,
        msg_type,
        reply_text
    ))

    conn.commit()
    conn.close()

    socketio.emit(
        'message',
        room=receiver
    )

    socketio.emit(
        'message',
        room=sender
    )


# ---------- SEEN ----------
@socketio.on('seen')
def seen(data):

    conn = get_db()
    c = conn.cursor()

    c.execute("""
    UPDATE messages
    SET status='seen'
    WHERE id=?
    """, (
        data['id'],
    ))

    conn.commit()
    conn.close()

    socketio.emit(
        'message'
    )


# ==================================================
#                     RUN
# ==================================================

# ==================================================
# MOBILE API - PROFILE PICTURE
# ==================================================

ALLOWED_PROFILE_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif"}


def allowed_profile_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_PROFILE_EXTENSIONS
    )


@app.route(
    "/api/upload_profile_pic/<username>",
    methods=["POST"]
)
def api_upload_profile_pic(username):
    profile_pic = request.files.get("profile_pic")

    if profile_pic is None or profile_pic.filename == "":
        return jsonify({
            "success": False,
            "message": "No profile picture selected"
        }), 400

    if not allowed_profile_file(profile_pic.filename):
        return jsonify({
            "success": False,
            "message": "Only image files are allowed"
        }), 400

    conn = get_db()
    c = conn.cursor()

    c.execute(
        "SELECT profile_pic FROM users WHERE username=?",
        (username,)
    )
    user = c.fetchone()

    if user is None:
        conn.close()
        return jsonify({
            "success": False,
            "message": "User not found"
        }), 404

    old_filename = user["profile_pic"] or ""

    original_name = os.path.basename(profile_pic.filename)
    extension = (
        original_name.rsplit(".", 1)[1].lower()
        if "." in original_name
        else "jpg"
    )

    filename = secrets.token_hex(12) + "." + extension
    save_path = os.path.join(PROFILE_FOLDER, filename)
    profile_pic.save(save_path)

    c.execute(
        "UPDATE users SET profile_pic=? WHERE username=?",
        (filename, username)
    )
    conn.commit()
    conn.close()

    if old_filename:
        old_path = os.path.join(
            PROFILE_FOLDER,
            os.path.basename(old_filename)
        )
        if os.path.isfile(old_path):
            try:
                os.remove(old_path)
            except OSError:
                pass

    return jsonify({
        "success": True,
        "message": "Profile picture updated",
        "profile_pic": filename
    })


@app.route(
    "/api/remove_profile_pic/<username>",
    methods=["POST"]
)
def api_remove_profile_pic(username):
    conn = get_db()
    c = conn.cursor()

    c.execute(
        "SELECT profile_pic FROM users WHERE username=?",
        (username,)
    )
    user = c.fetchone()

    if user is None:
        conn.close()
        return jsonify({
            "success": False,
            "message": "User not found"
        }), 404

    old_filename = user["profile_pic"] or ""

    c.execute(
        "UPDATE users SET profile_pic='' WHERE username=?",
        (username,)
    )
    conn.commit()
    conn.close()

    if old_filename:
        old_path = os.path.join(
            PROFILE_FOLDER,
            os.path.basename(old_filename)
        )
        if os.path.isfile(old_path):
            try:
                os.remove(old_path)
            except OSError:
                pass

    return jsonify({
        "success": True,
        "message": "Profile picture removed"
    })


@app.route(
    "/api/profile_pic/<username>",
    methods=["GET"]
)
def api_profile_pic(username):
    conn = get_db()
    c = conn.cursor()

    c.execute(
        "SELECT profile_pic FROM users WHERE username=?",
        (username,)
    )
    user = c.fetchone()
    conn.close()

    if user is None or not user["profile_pic"]:
        return jsonify({
            "success": False,
            "message": "Profile picture not found"
        }), 404

    filename = os.path.basename(user["profile_pic"])
    file_path = os.path.join(PROFILE_FOLDER, filename)

    if not os.path.isfile(file_path):
        return jsonify({
            "success": False,
            "message": "Profile picture file not found"
        }), 404

    return send_from_directory(PROFILE_FOLDER, filename)


# ==================================================
# MOBILE API - USER STATUS
# ==================================================

@app.route(
    "/api/status/<username>",
    methods=["GET"]
)
def api_user_status(username):
    return jsonify({
        "success": True,
        "online": username in online_users,
        "last_seen": last_seen.get(username, "")
    })


# ==================================================
# MOBILE API - SEARCH USERS
# ==================================================

@app.route(
    '/api/search_users/<username>/<query>',
    methods=['GET']
)
def api_search_users(username, query):

    conn = get_db()
    c = conn.cursor()

    search_text = "%" + query.strip() + "%"

    c.execute("""
        SELECT
            u.username,
            u.profile_pic,
            CASE
                WHEN d.contact IS NOT NULL
                THEN 1
                ELSE 0
            END AS is_deleted
        FROM users u
        LEFT JOIN deleted_contacts d
            ON d.username = ?
            AND d.contact = u.username
        WHERE u.username != ?
        AND u.username LIKE ?
        ORDER BY u.username ASC
    """, (
        username,
        username,
        search_text
    ))

    users = c.fetchall()

    conn.close()

    user_list = []

    for user in users:

        user_list.append({
            "username": user["username"],
            "profile_pic": user["profile_pic"],
            "is_deleted": bool(
                user["is_deleted"]
            )
        })

    return jsonify({
        "success": True,
        "users": user_list
    })
# ==================================================
# MOBILE API - MARK MESSAGES AS SEEN
# ==================================================

@app.route(
    '/api/messages/seen/<current_user>/<other_user>',
    methods=['POST']
)
def api_mark_messages_seen(
    current_user,
    other_user
):

    conn = get_db()
    c = conn.cursor()

    c.execute("""
        UPDATE messages
        SET status = 'seen'
        WHERE sender = ?
        AND receiver = ?
        AND status != 'seen'
    """, (
        other_user,
        current_user
    ))

    conn.commit()

    updated = c.rowcount

    conn.close()

    return jsonify({
        "success": True,
        "updated": updated
    })


# ==================================================
# MOBILE API - VOICE CALL SIGNALING
# ==================================================

def cleanup_old_calls():
    now = time.time()
    expired = []
    for call_id, call in list(active_calls.items()):
        if call.get("status") in ("rejected", "ended", "cancelled", "busy"):
            finished_at = call.get("finished_at", call.get("created_at", now))
            if now - finished_at > CALL_TERMINAL_SECONDS:
                expired.append(call_id)
    for call_id in expired:
        active_calls.pop(call_id, None)


@app.route("/api/call/start", methods=["POST"])
def api_call_start():
    cleanup_old_calls()
    data = request.get_json(silent=True) or {}
    caller = (data.get("caller") or "").strip()
    receiver = (data.get("receiver") or "").strip()

    if not caller or not receiver:
        return jsonify({"success": False, "message": "Caller and receiver are required"}), 400
    if caller == receiver:
        return jsonify({"success": False, "message": "You cannot call yourself"}), 400

    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT username FROM users WHERE username IN (?, ?)", (caller, receiver))
    found = {row["username"] for row in c.fetchall()}

    if caller not in found or receiver not in found:
        conn.close()
        return jsonify({"success": False, "message": "User not found"}), 404

    c.execute("""
        SELECT 1 FROM blocked_users
        WHERE (username=? AND blocked_user=?)
           OR (username=? AND blocked_user=?)
        LIMIT 1
    """, (caller, receiver, receiver, caller))
    blocked = c.fetchone() is not None
    conn.close()

    if blocked:
        return jsonify({"success": False, "message": "Calling is blocked between these users"}), 403

    for call in active_calls.values():
        if call.get("status") in ("ringing", "accepted") and (
            call.get("caller") in (caller, receiver)
            or call.get("receiver") in (caller, receiver)
        ):
            return jsonify({"success": False, "message": "User is busy"}), 409

    call_id = secrets.token_hex(12)
    active_calls[call_id] = {
        "call_id": call_id,
        "caller": caller,
        "receiver": receiver,
        "status": "ringing",
        "created_at": time.time(),
        "finished_at": None
    }

    return jsonify({
        "success": True,
        "call": active_calls[call_id]
    })


@app.route("/api/call/status/<username>", methods=["GET"])
def api_call_status(username):
    cleanup_old_calls()

    # A ringing call becomes a missed call automatically after 30 seconds.
    # This lets the caller and receiver see a persistent missed-call entry
    # instead of leaving the call stuck on "Calling..." forever.
    now = time.time()
    for call in active_calls.values():
        if call.get("status") == "ringing":
            created_at = call.get("created_at", now)
            if now - created_at >= CALL_RING_SECONDS:
                call["status"] = "missed"
                call["finished_at"] = now

    candidates = []
    for call in active_calls.values():
        if username not in (call.get("caller"), call.get("receiver")):
            continue
        if call.get("status") not in ("ringing", "accepted", "rejected", "ended", "cancelled", "busy", "missed"):
            continue
        candidates.append(call)

    if not candidates:
        return jsonify({"success": True, "call": None})

    candidates.sort(key=lambda item: item.get("created_at", 0), reverse=True)
    return jsonify({"success": True, "call": candidates[0]})


@app.route("/api/call/respond", methods=["POST"])
def api_call_respond():
    cleanup_old_calls()
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    call_id = (data.get("call_id") or "").strip()
    action = (data.get("action") or "").strip().lower()

    if action not in ("accept", "reject"):
        return jsonify({"success": False, "message": "Invalid call response"}), 400

    call = active_calls.get(call_id)
    if not call:
        return jsonify({"success": False, "message": "Call not found"}), 404

    if call.get("receiver") != username:
        return jsonify({"success": False, "message": "Only the receiver can respond"}), 403

    if call.get("status") != "ringing":
        return jsonify({"success": False, "message": "Call is no longer ringing"}), 409

    if action == "accept":
        call["status"] = "accepted"
    else:
        call["status"] = "rejected"
        call["finished_at"] = time.time()

    return jsonify({"success": True, "call": call})


@app.route("/api/call/end", methods=["POST"])
def api_call_end():
    cleanup_old_calls()
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    call_id = (data.get("call_id") or "").strip()

    call = active_calls.get(call_id)
    if not call:
        return jsonify({"success": False, "message": "Call not found"}), 404

    if username not in (call.get("caller"), call.get("receiver")):
        return jsonify({"success": False, "message": "You are not part of this call"}), 403

    if call.get("status") not in ("ringing", "accepted"):
        return jsonify({"success": True, "call": call})

    call["status"] = "ended"
    call["finished_at"] = time.time()
    return jsonify({"success": True, "call": call})


# ==================================================
# MOBILE API - SAVE VOICE CALL EVENT IN CHAT HISTORY
# ==================================================

@app.route("/api/call/log", methods=["POST"])
def api_call_log():
    cleanup_old_calls()
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    call_id = (data.get("call_id") or "").strip()
    event = (data.get("event") or "").strip().lower()

    try:
        duration = max(0, int(data.get("duration") or 0))
    except (TypeError, ValueError):
        duration = 0

    allowed_events = {"connected", "missed", "rejected", "ended", "cancelled"}
    if event not in allowed_events:
        return jsonify({"success": False, "message": "Invalid call event"}), 400

    call = active_calls.get(call_id)
    if not call:
        return jsonify({"success": False, "message": "Call not found"}), 404

    caller = call.get("caller")
    receiver = call.get("receiver")
    if username not in (caller, receiver):
        return jsonify({"success": False, "message": "You are not part of this call"}), 403

    # Only the caller creates the connected/missed/rejected history item.
    # For an ended call either participant may create it; the unique call-id
    # check below prevents duplicates if both devices report the same event.
    if event in ("connected", "missed", "rejected") and username != caller:
        return jsonify({"success": True, "already_logged": False})

    conn = get_db()
    c = conn.cursor()

    try:
        c.execute(
            "SELECT id FROM messages WHERE type='call' AND message LIKE ? LIMIT 1",
            (f"CALL_EVENT|{call_id}|%",)
        )
        existing = c.fetchone()
        if existing:
            return jsonify({"success": True, "already_logged": True, "id": existing["id"]})

        message_time = datetime.now(IST).strftime("%d %b %I:%M %p")
        encoded = f"CALL_EVENT|{call_id}|{event}|{duration}"

        c.execute(
            """
            INSERT INTO messages (
                sender, receiver, message, status, time, type, reply_text, reply_to_id
            )
            VALUES (?, ?, ?, 'seen', ?, 'call', '', NULL)
            """,
            (caller, receiver, encoded, message_time)
        )
        conn.commit()
        message_id = c.lastrowid

        return jsonify({"success": True, "already_logged": False, "id": message_id})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


if __name__ == "__main__":

    port = int(
        os.environ.get(
            "PORT",
            5000
        )
    )


    socketio.run(
        app,
        host="0.0.0.0",
        port=port,
        debug=False
    )
    

