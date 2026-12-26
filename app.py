import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import timedelta
from functools import wraps
from urllib.parse import urlparse
from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from dotenv import load_dotenv
from werkzeug.middleware.proxy_fix import ProxyFix

# Загрузка переменных окружения из .env
load_dotenv()

# Попытка импорта ldap3
try:
    import ldap3
    from ldap3 import Server, Connection, ALL, SUBTREE
    from ldap3.utils.conv import escape_filter_chars
    LDAP_AVAILABLE = True
except ImportError:
    LDAP_AVAILABLE = False

    def escape_filter_chars(val):
        val = str(val)
        return (
            val.replace("\\", r"\5c")
            .replace("*", r"\2a")
            .replace("(", r"\28")
            .replace(")", r"\29")
            .replace("\x00", r"\00")
        )

# Загрузка конфигурации
CONFIG_PATH = os.getenv("OPENVPN_WEB_CONFIG", "/opt/centralized-auth/config.json")
config = {
    "mode": "auth",
    "secret_key": "default-secret-key-32-chars-long-please-change",
    "node_api_token": "default-token",
    "bind_host": "0.0.0.0",
    "bind_port": 5001,
    # LDAP настройки
    "ldap_enabled": False,
    "ldap_server": "ldap://127.0.0.1:389",
    "ldap_domain": "",
    "ldap_base_dn": "",
    "ldap_bind_user": "",
    "ldap_bind_password": "",
    "ldap_required_group": "",
    "ldap_admin_group": "",
    "ldap_admin_users": [],
    "ldap_nested_groups": True,
}

if os.path.exists(CONFIG_PATH):
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            file_config = json.load(f)
            if isinstance(file_config, dict):
                if "bind_port" in file_config:
                    file_config["bind_port"] = int(file_config["bind_port"])
                config.update(file_config)
    except Exception as e:
        print(f"Error loading config: {e}")

# Поддержка переменных окружения (.env / Docker)
if os.getenv("SECRET_KEY"):
    config["secret_key"] = os.getenv("SECRET_KEY")
if os.getenv("NODE_API_TOKEN"):
    config["node_api_token"] = os.getenv("NODE_API_TOKEN")
if os.getenv("BIND_HOST"):
    config["bind_host"] = os.getenv("BIND_HOST")
if os.getenv("BIND_PORT"):
    config["bind_port"] = int(os.getenv("BIND_PORT"))
elif os.getenv("PORT"):
    config["bind_port"] = int(os.getenv("PORT"))

# LDAP переменные
if os.getenv("LDAP_ENABLED"):
    config["ldap_enabled"] = os.getenv("LDAP_ENABLED", "").lower() in ["true", "1", "yes"]
if os.getenv("LDAP_SERVER"):
    config["ldap_server"] = os.getenv("LDAP_SERVER")
if os.getenv("LDAP_DOMAIN"):
    config["ldap_domain"] = os.getenv("LDAP_DOMAIN")
if os.getenv("LDAP_BASE_DN"):
    config["ldap_base_dn"] = os.getenv("LDAP_BASE_DN")
if os.getenv("LDAP_BIND_USER"):
    config["ldap_bind_user"] = os.getenv("LDAP_BIND_USER")
if os.getenv("LDAP_BIND_PASSWORD"):
    config["ldap_bind_password"] = os.getenv("LDAP_BIND_PASSWORD")
if os.getenv("LDAP_REQUIRED_GROUP"):
    config["ldap_required_group"] = os.getenv("LDAP_REQUIRED_GROUP").strip()
if os.getenv("LDAP_ADMIN_GROUP"):
    config["ldap_admin_group"] = os.getenv("LDAP_ADMIN_GROUP").strip()
if os.getenv("LDAP_NESTED_GROUPS"):
    config["ldap_nested_groups"] = os.getenv("LDAP_NESTED_GROUPS", "true").lower() in ["true", "1", "yes"]

# Список администраторов из .env (по логинам через запятую)
ldap_admins_raw = os.getenv("LDAP_ADMIN_USERS") or os.getenv("AD_ADMIN_USERS") or ""
if ldap_admins_raw:
    config["ldap_admin_users"] = [u.strip().lower() for u in ldap_admins_raw.split(",") if u.strip()]
elif isinstance(config.get("ldap_admin_users"), str):
    config["ldap_admin_users"] = [u.strip().lower() for u in config["ldap_admin_users"].split(",") if u.strip()]
elif isinstance(config.get("ldap_admin_users"), list):
    config["ldap_admin_users"] = [str(u).strip().lower() for u in config["ldap_admin_users"] if str(u).strip()]

# Автогенерация secret_key и node_api_token при первом старте
config_changed = False

if config.get("secret_key") == "default-secret-key-32-chars-long-please-change" or not config.get("secret_key"):
    config["secret_key"] = secrets.token_hex(32)
    config_changed = True
    print("AUTO-CONFIG: Generated secure random secret_key")

if config.get("node_api_token") == "default-token" or not config.get("node_api_token"):
    config["node_api_token"] = secrets.token_hex(32)
    config_changed = True
    print("AUTO-CONFIG: Generated secure random node_api_token")

if config_changed:
    try:
        cfg_dir = os.path.dirname(CONFIG_PATH)
        if cfg_dir:
            os.makedirs(cfg_dir, exist_ok=True)
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        try:
            os.chmod(CONFIG_PATH, 0o600)
        except OSError:
            pass
        print(f"AUTO-CONFIG: Config saved to {CONFIG_PATH}")
    except Exception as e:
        print(f"Error saving auto-generated config parameters: {e}")

MIN_PASSWORD_LENGTH = max(4, int(os.getenv("MIN_PASSWORD_LENGTH", "8")))
SESSION_LIFETIME_HOURS = max(1, int(os.getenv("SESSION_LIFETIME_HOURS", "12")))
TRUST_PROXY = str(os.getenv("TRUST_PROXY", "true")).lower() in ["true", "1", "yes"]

app = Flask(__name__)
app.secret_key = config["secret_key"]
app.config["PREFERRED_URL_SCHEME"] = os.getenv("PREFERRED_URL_SCHEME", "https")
if TRUST_PROXY:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)

app.config.update(
    SESSION_COOKIE_NAME=os.getenv("SESSION_COOKIE_NAME", "session"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=str(os.getenv("SESSION_COOKIE_SECURE", "false")).lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_LIFETIME_HOURS),
    MAX_CONTENT_LENGTH=int(os.getenv("MAX_CONTENT_LENGTH", 2 * 1024 * 1024)),
)


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inject_security_context():
    return {"csrf_token": get_csrf_token()}


def get_json_dict():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


def get_str_field(data, key, max_len=256):
    val = data.get(key)
    if not isinstance(val, str):
        return None
    if len(val) > max_len:
        return None
    return val


@app.before_request
def enforce_csrf_and_origin():
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None
    # Межсервисный API защищен X-Node-Token
    if request.path == "/api/auth/verify":
        return None

    # Проверка Origin / Referer при наличии
    origin = request.headers.get("Origin")
    if origin:
        parsed = urlparse(origin)
        if parsed.netloc and parsed.netloc.lower() != request.host.lower():
            return jsonify({"error": "Forbidden: invalid request origin"}), 403
    else:
        referer = request.headers.get("Referer")
        if referer:
            parsed = urlparse(referer)
            if parsed.netloc and parsed.netloc.lower() != request.host.lower():
                return jsonify({"error": "Forbidden: invalid request referer"}), 403

    # Проверка CSRF-токена
    expected_token = session.get("csrf_token")
    provided_token = request.headers.get("X-CSRF-Token", "")
    if not expected_token or not isinstance(provided_token, str) or not hmac.compare_digest(provided_token, expected_token):
        return jsonify({"error": "Forbidden: invalid or missing CSRF token"}), 403
    return None


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )
    return response


# Универсальный middleware для поддержки подпутей (subpath)
class SubpathMiddleware(object):
    def __init__(self, app, prefix=""):
        self.app = app
        self.prefix = prefix

    def __call__(self, environ, start_response):
        raw_script_name = environ.get("HTTP_X_SCRIPT_NAME", self.prefix) if TRUST_PROXY else self.prefix
        if raw_script_name and re.match(r"^/[a-zA-Z0-9/_-]{1,64}$", raw_script_name):
            script_name = raw_script_name.rstrip("/")
            environ["SCRIPT_NAME"] = script_name
            path_info = environ.get("PATH_INFO", "")
            if path_info.startswith(script_name):
                environ["PATH_INFO"] = path_info[len(script_name):]
        return self.app(environ, start_response)


app.wsgi_app = SubpathMiddleware(app.wsgi_app, prefix="")

USERS_DB = os.getenv("DATABASE_PATH", "/opt/centralized-auth/users.db")


def get_db_connection():
    conn = sqlite3.connect(USERS_DB, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.row_factory = sqlite3.Row
    return conn


# Инициализация базы данных
def init_db():
    from werkzeug.security import generate_password_hash

    db_dir = os.path.dirname(USERS_DB)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'employee',
            auth_source TEXT NOT NULL DEFAULT 'local',
            display_name TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS rate_limits (
            rate_key TEXT NOT NULL,
            attempt_time REAL NOT NULL
        )
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_rate_limits ON rate_limits (rate_key, attempt_time)")
    conn.commit()

    # Автоматическая миграция схемы
    try:
        cursor.execute("PRAGMA table_info(users)")
        existing_cols = {col[1] for col in cursor.fetchall()}
        if "auth_source" not in existing_cols:
            cursor.execute("ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local'")
            print("DB MIGRATION: Added 'auth_source' column to 'users' table")
        if "display_name" not in existing_cols:
            cursor.execute("ALTER TABLE users ADD COLUMN display_name TEXT")
            print("DB MIGRATION: Added 'display_name' column to 'users' table")
        conn.commit()
    except Exception as e:
        print(f"DB MIGRATION WARNING: {e}")

    # Если пользователей нет, создаем администратора по умолчанию
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        default_pass = os.getenv("ADMIN_PASSWORD") or "admin123"
        pw_hash = generate_password_hash(default_pass)
        cursor.execute(
            "INSERT INTO users (username, password_hash, role, auth_source, display_name) VALUES (?, ?, ?, 'local', ?)",
            ("admin", pw_hash, "admin", "Локальный Администратор"),
        )
        conn.commit()
        print("*" * 50)
        print("INITIALIZATION: Created default local admin account 'admin'.")
        if not os.getenv("ADMIN_PASSWORD"):
            print("WARNING: ADMIN_PASSWORD is not set; default password was applied. Change it immediately!")
        print("*" * 50)
    conn.close()


init_db()

# SQLite-based rate limiter (безопасен при gunicorn multi-workers)
LOGIN_MAX_ATTEMPTS = 10
LOGIN_WINDOW_SECONDS = 300


def login_rate_limited(keys):
    if isinstance(keys, str):
        keys = [keys]
    now = time.time()
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM rate_limits WHERE attempt_time < ?", (now - LOGIN_WINDOW_SECONDS,))
        limited = False
        for key in keys:
            if not key:
                continue
            cursor.execute(
                "SELECT COUNT(*) FROM rate_limits WHERE rate_key = ? AND attempt_time >= ?",
                (key, now - LOGIN_WINDOW_SECONDS),
            )
            if cursor.fetchone()[0] >= LOGIN_MAX_ATTEMPTS:
                limited = True
                break
        conn.commit()
        conn.close()
        return limited
    except Exception as e:
        print(f"Rate limit check error: {e}")
        return False


def register_failed_login(keys):
    if isinstance(keys, str):
        keys = [keys]
    now = time.time()
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        for key in keys:
            if key:
                cursor.execute("INSERT INTO rate_limits (rate_key, attempt_time) VALUES (?, ?)", (key, now))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Register failed login error: {e}")


def clear_rate_limit(keys):
    if isinstance(keys, str):
        keys = [keys]
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        for key in keys:
            if key:
                cursor.execute("DELETE FROM rate_limits WHERE rate_key = ?", (key,))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Clear rate limit error: {e}")


# Санитизация имен пользователей
def sanitize_username(username):
    if not isinstance(username, str) or not username:
        return None
    username = username.strip()
    if not re.match(r"^[a-zA-Z0-9_.@-]{2,64}$", username):
        return None
    return username


def _get_admin_users_set():
    admin_users_all = set()
    for u in config.get("ldap_admin_users", []):
        u_clean = str(u).strip().lower()
        if u_clean:
            admin_users_all.add(u_clean)
            if "@" in u_clean:
                admin_users_all.add(u_clean.split("@")[0])
            elif "\\" in u_clean:
                admin_users_all.add(u_clean.split("\\")[-1])
    return admin_users_all


# Аутентификация через Active Directory / LDAP с проверкой групп
def authenticate_ldap(username, password):
    """
    Проверяет учетные данные пользователя в домене Active Directory / LDAP.
    Проверяет членство в группе LDAP_REQUIRED_GROUP (если задана).
    Назначает роль 'admin' ТОЛЬКО при явном совпадении LDAP_ADMIN_GROUP или LDAP_ADMIN_USERS,
    иначе 'employee' (fail-closed).
    Возвращает: (success: bool, role: str, full_name: str, error_code: str)
    """
    if not config["ldap_enabled"]:
        return False, None, None, "ldap_disabled"

    if not LDAP_AVAILABLE:
        print("WARNING: LDAP_ENABLED is true, but 'ldap3' module is not installed.")
        return False, None, None, "ldap_unavailable"

    if not isinstance(password, str) or not password or not password.strip():
        return False, None, None, "invalid_credentials"

    ldap_server = config.get("ldap_server")
    ldap_domain = config.get("ldap_domain") or ""
    base_dn = config.get("ldap_base_dn")
    bind_user = config.get("ldap_bind_user")
    bind_password = config.get("ldap_bind_password")
    req_group = config.get("ldap_required_group")
    admin_group = config.get("ldap_admin_group")

    if not ldap_server or not base_dn:
        return False, None, None, "ldap_misconfigured"

    clean_user = username
    if "@" in clean_user:
        clean_user = clean_user.split("@")[0]
    elif "\\" in clean_user:
        clean_user = clean_user.split("\\")[-1]

    esc_user = escape_filter_chars(username)
    esc_clean = escape_filter_chars(clean_user)
    esc_domain = escape_filter_chars(ldap_domain)

    try:
        print(f"[LDAP] Auth attempt for '{username}' on {ldap_server}")
        server = Server(ldap_server, get_info=ALL, connect_timeout=5)

        if bind_user and bind_password:
            service_conn = Connection(server, user=bind_user, password=bind_password, auto_bind=True)
        else:
            service_conn = Connection(server, auto_bind=True)

        search_filter = (
            "(&(objectCategory=person)(objectClass=user)"
            f"(|(sAMAccountName={esc_clean})(sAMAccountName={esc_user})"
            f"(userPrincipalName={esc_user})(userPrincipalName={esc_clean}@{esc_domain})"
            f"(mail={esc_user})(mail={esc_clean})))"
        )
        attributes = ["distinguishedName", "sAMAccountName", "userPrincipalName", "displayName", "mail", "memberOf"]

        service_conn.search(search_base=base_dn, search_filter=search_filter, search_scope=SUBTREE, attributes=attributes)

        if not service_conn.entries:
            service_conn.unbind()
            print(f"[LDAP] User '{username}' not found in AD.")
            return False, None, None, "invalid_credentials"

        user_entry = service_conn.entries[0]
        user_dn = str(user_entry.distinguishedName)
        display_name = str(user_entry.displayName) if hasattr(user_entry, "displayName") and user_entry.displayName else clean_user

        user_groups = []
        if hasattr(user_entry, "memberOf") and user_entry.memberOf:
            user_groups = [str(g).lower() for g in user_entry.memberOf]

        service_conn.unbind()

        # Проверка пароля пользователя через Simple Bind
        user_conn = Connection(server, user=user_dn, password=password)
        if not user_conn.bind():
            print(f"[LDAP] Invalid password for DN: {user_dn}")
            return False, None, None, "invalid_credentials"
        user_conn.unbind()

        # Проверка членства в группе (прямая + вложенная)
        def is_member_of_group(target_group):
            if not target_group:
                return False
            target_lower = target_group.lower()
            for g in user_groups:
                if target_lower == g or g.startswith(f"cn={target_lower},"):
                    return True

            if config.get("ldap_nested_groups") and bind_user and bind_password:
                try:
                    s_conn = Connection(server, user=bind_user, password=bind_password, auto_bind=True)
                    esc_grp = escape_filter_chars(target_group)
                    grp_filter = f"(&(objectCategory=group)(|(cn={esc_grp})(distinguishedName={esc_grp})))"
                    s_conn.search(search_base=base_dn, search_filter=grp_filter, search_scope=SUBTREE, attributes=["distinguishedName"])
                    if s_conn.entries:
                        group_dn = str(s_conn.entries[0].distinguishedName)
                        esc_user_dn = escape_filter_chars(user_dn)
                        esc_group_dn = escape_filter_chars(group_dn)
                        nested_filter = (
                            f"(&(objectCategory=person)(objectClass=user)"
                            f"(distinguishedName={esc_user_dn})"
                            f"(memberOf:1.2.840.113556.1.4.1941:={esc_group_dn}))"
                        )
                        s_conn.search(search_base=base_dn, search_filter=nested_filter, search_scope=SUBTREE, attributes=["distinguishedName"])
                        is_member = len(s_conn.entries) > 0
                        s_conn.unbind()
                        return is_member
                    s_conn.unbind()
                except Exception as e:
                    print(f"[LDAP] Nested group check error: {e}")
            return False

        if req_group and not is_member_of_group(req_group):
            print(f"[LDAP] Access denied: '{username}' is not in required group '{req_group}'")
            return False, None, None, "group_forbidden"

        # Определение роли (fail-closed: по умолчанию 'employee')
        role = "employee"
        admin_users_all = _get_admin_users_set()

        user_cands = {clean_user.lower(), username.lower()}
        if "@" in clean_user:
            user_cands.add(clean_user.split("@")[0].lower())
        if "@" in username:
            user_cands.add(username.split("@")[0].lower())
        if ldap_domain:
            user_cands.add(f"{clean_user.lower()}@{ldap_domain.lower()}")
        if hasattr(user_entry, "mail") and user_entry.mail:
            mail_val = str(user_entry.mail).strip().lower()
            user_cands.add(mail_val)
            if "@" in mail_val:
                user_cands.add(mail_val.split("@")[0].strip())
        if hasattr(user_entry, "userPrincipalName") and user_entry.userPrincipalName:
            upn_val = str(user_entry.userPrincipalName).strip().lower()
            user_cands.add(upn_val)
            if "@" in upn_val:
                user_cands.add(upn_val.split("@")[0].strip())
        if hasattr(user_entry, "sAMAccountName") and user_entry.sAMAccountName:
            user_cands.add(str(user_entry.sAMAccountName).strip().lower())

        is_explicit_admin = bool(user_cands & admin_users_all)
        if is_explicit_admin or (admin_group and is_member_of_group(admin_group)):
            role = "admin"

        print(f"[LDAP] Auth OK for '{username}', role={role}")
        return True, role, display_name, None

    except Exception as e:
        print(f"[LDAP ERROR] Connection error: {e}")
        return False, None, None, "ldap_error"


def sync_ldap_user(username, ad_role, display_name):
    """
    Кеширует пользователя Active Directory в локальную БД SQLite (users.db)
    строго среди записей auth_source='ldap', не затрагивая локальные break-glass аккаунты.
    Возвращает кортеж (effective_role, stored_username).
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        clean_user = username.strip()
        short_login = clean_user.split("@")[0].split("\\")[-1].strip().lower()

        admin_users_all = _get_admin_users_set()
        if clean_user.lower() in admin_users_all or short_login in admin_users_all:
            ad_role = "admin"

        # Ищем ТОЛЬКО среди LDAP-аккаунтов, чтобы никогда не перезаписать локального admin
        cursor.execute(
            "SELECT id, username, role, auth_source, display_name FROM users WHERE auth_source = 'ldap' AND LOWER(username) IN (?, ?)",
            (clean_user.lower(), short_login),
        )
        existing = cursor.fetchone()
        disp_name = display_name or clean_user

        if not existing:
            # Проверяем коллизию имени с локальным аккаунтом
            cursor.execute("SELECT id, auth_source FROM users WHERE LOWER(username) = ?", (clean_user.lower(),))
            local_collision = cursor.fetchone()
            target_username = clean_user
            if local_collision and local_collision["auth_source"] != "ldap":
                ldap_dom = (config.get("ldap_domain") or "ad").strip().lower()
                target_username = f"{short_login}@{ldap_dom}"
                cursor.execute(
                    "SELECT id, username, role FROM users WHERE auth_source = 'ldap' AND LOWER(username) = ?",
                    (target_username.lower(),),
                )
                existing_alt = cursor.fetchone()
                if existing_alt:
                    effective_role = "admin" if ad_role == "admin" else existing_alt["role"]
                    cursor.execute(
                        "UPDATE users SET role = ?, display_name = ? WHERE id = ?",
                        (effective_role, disp_name, existing_alt["id"]),
                    )
                    conn.commit()
                    return effective_role, existing_alt["username"]

            initial_role = "admin" if ad_role == "admin" else "employee"
            cursor.execute(
                "INSERT INTO users (username, password_hash, role, auth_source, display_name) VALUES (?, ?, ?, 'ldap', ?)",
                (target_username, "!ldap_account", initial_role, disp_name),
            )
            conn.commit()
            return initial_role, target_username
        else:
            effective_role = existing["role"]
            if ad_role == "admin":
                effective_role = "admin"
            cursor.execute(
                "UPDATE users SET role = ?, display_name = ? WHERE id = ?",
                (effective_role, disp_name, existing["id"]),
            )
            conn.commit()
            return effective_role, existing["username"]
    except Exception as e:
        print(f"Error syncing LDAP user to DB: {e}")
        return ("admin" if ad_role == "admin" else "employee"), username.strip()
    finally:
        conn.close()


def _refresh_session_from_db():
    """
    Перепроверяет существование и актуальную роль текущего пользователя в БД.
    Предотвращает использование устаревшей сессии после удаления или понижения роли.
    """
    if not session.get("auth_logged_in"):
        return False
    username = session.get("username")
    auth_source = session.get("auth_source", "local")
    if not username:
        session.clear()
        return False

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, username, role, auth_source, display_name FROM users WHERE LOWER(username) = LOWER(?) AND auth_source = ?",
            (username, auth_source),
        )
        user = cursor.fetchone()
        conn.close()
        if not user:
            session.clear()
            return False
        session["role"] = user["role"]
        session["display_name"] = user["display_name"] or user["username"]
        return True
    except Exception as e:
        print(f"Session refresh error: {e}")
        return False


# Декоратор авторизации
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not _refresh_session_from_db():
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


# Декоратор прав администратора (проверяет актуальную роль из БД)
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not _refresh_session_from_db():
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            return jsonify({"error": "Forbidden: Only admins can perform this action"}), 403
        return f(*args, **kwargs)
    return decorated_function


# Главный маршрут
@app.route("/")
@login_required
def index():
    return render_template(
        "auth_admin.html",
        ldap_enabled=config.get("ldap_enabled", False),
        ldap_domain=config.get("ldap_domain", ""),
        ldap_group=config.get("ldap_required_group", ""),
    )


# Вход в систему
@app.route("/login", methods=["GET", "POST"])
def login():
    from werkzeug.security import check_password_hash

    if request.method == "POST":
        data = get_json_dict()
        if data is None:
            return jsonify({"error": "Некорректный формат запроса"}), 400

        raw_user = get_str_field(data, "username", max_len=128)
        password = get_str_field(data, "password", max_len=256)

        username = sanitize_username(raw_user)
        if not username or not password:
            return jsonify({"error": "Заполните все поля корректными данными"}), 400

        rate_keys = [f"ip:{request.remote_addr}", f"user:{username.lower()}"]
        if login_rate_limited(rate_keys):
            return jsonify({"error": "Слишком много неудачных попыток входа. Попробуйте через 5 минут."}), 429

        # 1. Локальная БД (break-glass и локальные аккаунты)
        user = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE LOWER(username) = LOWER(?) AND auth_source = 'local'", (username,))
            user = cursor.fetchone()
            conn.close()
        except Exception as e:
            print(f"DB error during login: {e}")

        if user and check_password_hash(user["password_hash"], password):
            clear_rate_limit(rate_keys)
            session.clear()
            session.permanent = True
            session["csrf_token"] = secrets.token_hex(32)
            session["auth_logged_in"] = True
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["display_name"] = user["display_name"] or user["username"]
            session["auth_source"] = "local"
            return jsonify({"success": True, "role": user["role"]})

        # 2. Active Directory / LDAP
        if config["ldap_enabled"]:
            ldap_ok, ldap_role, full_name, ldap_code = authenticate_ldap(username, password)
            if ldap_ok:
                effective_role, stored_username = sync_ldap_user(username, ldap_role, full_name)
                clear_rate_limit(rate_keys)
                session.clear()
                session.permanent = True
                session["csrf_token"] = secrets.token_hex(32)
                session["auth_logged_in"] = True
                session["username"] = stored_username
                session["role"] = effective_role
                session["full_name"] = full_name
                session["display_name"] = full_name or stored_username
                session["auth_source"] = "ldap"
                return jsonify({"success": True, "role": effective_role})
            else:
                register_failed_login(rate_keys)
                if ldap_code == "group_forbidden":
                    return jsonify({"error": "Доступ запрещен политикой групп безопасности"}), 403
                if ldap_code in ("ldap_error", "ldap_unavailable", "ldap_misconfigured"):
                    return jsonify({"error": "Сервер каталогов временно недоступен"}), 503
                return jsonify({"error": "Неверный логин или пароль"}), 401

        register_failed_login(rate_keys)
        return jsonify({"error": "Неверный логин или пароль"}), 401

    return render_template("login.html")


# Выход из системы
@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"success": True})


# Эндпоинт верификации для нод (OpenVPN, Samba)
@app.route("/api/auth/verify", methods=["POST"])
def api_auth_verify():
    from werkzeug.security import check_password_hash

    token = request.headers.get("X-Node-Token", "")
    if not isinstance(token, str) or not hmac.compare_digest(token, config["node_api_token"]):
        return jsonify({"error": "Unauthorized Node"}), 403

    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Invalid JSON body"}), 400

    raw_user = get_str_field(data, "username", max_len=128)
    password = get_str_field(data, "password", max_len=256)

    username = sanitize_username(raw_user)
    if not username or not password:
        return jsonify({"error": "Missing or invalid credentials"}), 400

    rate_keys = [f"node:{request.remote_addr}:{username.lower()}", f"user:{username.lower()}"]
    if login_rate_limited(rate_keys):
        return jsonify({"success": False, "error": "Слишком много неудачных попыток входа. Попробуйте позже."}), 429

    # 1. Проверяем локальную БД
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE LOWER(username) = LOWER(?) AND auth_source = 'local'", (username,))
        user = cursor.fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            clear_rate_limit(rate_keys)
            return jsonify({
                "success": True,
                "username": user["username"],
                "role": user["role"],
                "display_name": user["display_name"] or user["username"],
                "source": "local",
            })
    except Exception as e:
        print(f"Error checking local user in verify: {e}")

    # 2. Проверяем Active Directory / LDAP
    if config["ldap_enabled"]:
        ldap_ok, ldap_role, full_name, ldap_code = authenticate_ldap(username, password)
        if ldap_ok:
            effective_role, stored_username = sync_ldap_user(username, ldap_role, full_name)
            clear_rate_limit(rate_keys)
            return jsonify({
                "success": True,
                "username": stored_username,
                "role": effective_role,
                "full_name": full_name,
                "display_name": full_name or stored_username,
                "source": "ldap",
            })
        elif ldap_code == "group_forbidden":
            register_failed_login(rate_keys)
            return jsonify({"success": False, "error": "Доступ запрещен политикой групп безопасности"}), 403

    register_failed_login(rate_keys)
    return jsonify({"success": False, "error": "Неверный логин или пароль"}), 401


# API Управления пользователями панели
@app.route("/api/users", methods=["GET"])
@admin_required
def api_get_users():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, role, auth_source, display_name, created_at FROM users ORDER BY id ASC")
        users = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return jsonify(users)
    except Exception as e:
        print(f"Error listing users: {e}")
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500


@app.route("/api/users", methods=["POST"])
@admin_required
def api_create_user():
    from werkzeug.security import generate_password_hash

    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    raw_user = get_str_field(data, "username", max_len=128)
    password = get_str_field(data, "password", max_len=256)
    role_raw = get_str_field(data, "role", max_len=32)
    role = (role_raw or "employee").strip()

    username = sanitize_username(raw_user)
    if not username:
        return jsonify({"error": "Недопустимый формат логина"}), 400
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        return jsonify({"error": f"Пароль должен содержать минимум {MIN_PASSWORD_LENGTH} символов"}), 400
    if role not in ("admin", "employee"):
        return jsonify({"error": "Неверная роль"}), 400

    pw_hash = generate_password_hash(password)
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password_hash, role, auth_source, display_name) VALUES (?, ?, ?, 'local', ?)",
            (username, pw_hash, role, username),
        )
        conn.commit()
        conn.close()
        return jsonify({"success": True})
    except sqlite3.IntegrityError:
        return jsonify({"error": "Пользователь с таким логином уже существует"}), 400
    except Exception as e:
        print(f"Error creating user: {e}")
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500


@app.route("/api/users/delete/<int:user_id>", methods=["POST"])
@admin_required
def api_delete_user(user_id):
    current_user = session.get("username", "")
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT username FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        if not user:
            conn.close()
            return jsonify({"error": "Пользователь не найден"}), 404
        if user["username"].lower() == current_user.lower():
            conn.close()
            return jsonify({"error": "Нельзя удалить текущего авторизованного администратора"}), 400

        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        conn.close()
        return jsonify({"success": True})
    except Exception as e:
        print(f"Error deleting user: {e}")
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500


# API Смены пароля
@app.route("/api/users/change-password", methods=["POST"])
@login_required
def api_change_password():
    from werkzeug.security import generate_password_hash, check_password_hash

    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    old_password = get_str_field(data, "old_password", max_len=256)
    new_password = get_str_field(data, "new_password", max_len=256)

    if not old_password or not new_password:
        return jsonify({"error": "Старый и новый пароли обязательны"}), 400
    if len(new_password) < MIN_PASSWORD_LENGTH:
        return jsonify({"error": f"Новый пароль должен содержать минимум {MIN_PASSWORD_LENGTH} символов"}), 400

    username = session.get("username", "")
    if session.get("auth_source") == "ldap":
        return jsonify({"error": "Пароли доменных учетных записей Active Directory изменяются через контроллер домена"}), 400

    rate_key = f"chgpw:{username.lower()}"
    if login_rate_limited(rate_key):
        return jsonify({"error": "Слишком много неудачных попыток смены пароля. Попробуйте позже."}), 429

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE LOWER(username) = LOWER(?) AND auth_source = 'local'", (username,))
        user = cursor.fetchone()

        if not user or not check_password_hash(user["password_hash"], old_password):
            conn.close()
            register_failed_login(rate_key)
            return jsonify({"error": "Неверный старый пароль"}), 400

        clear_rate_limit(rate_key)
        new_hash = generate_password_hash(new_password)
        cursor.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user["id"]))
        conn.commit()
        conn.close()
        return jsonify({"success": True})
    except Exception as e:
        print(f"Error changing password: {e}")
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500


# API Изменения роли пользователя
@app.route("/api/users/update-role/<int:user_id>", methods=["POST"])
@admin_required
def api_update_user_role(user_id):
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    new_role_raw = get_str_field(data, "role", max_len=32)
    new_role = (new_role_raw or "").strip()
    if new_role not in ("admin", "employee"):
        return jsonify({"error": "Неверная роль"}), 400

    current_username = session.get("username", "")
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        if not user:
            conn.close()
            return jsonify({"error": "Пользователь не найден"}), 404

        if user["username"].lower() == current_username.lower():
            conn.close()
            return jsonify({"error": "Вы не можете изменить роль самому себе"}), 400

        cursor.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
        conn.commit()
        conn.close()
        return jsonify({"success": True})
    except Exception as e:
        print(f"Error updating role: {e}")
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500


# API Сброса пароля пользователя администратором
@app.route("/api/users/reset-password/<int:user_id>", methods=["POST"])
@admin_required
def api_admin_reset_password(user_id):
    from werkzeug.security import generate_password_hash

    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    new_password_raw = get_str_field(data, "new_password", max_len=256)
    new_password = (new_password_raw or "").strip()
    if not new_password or len(new_password) < MIN_PASSWORD_LENGTH:
        return jsonify({"error": f"Пароль должен содержать минимум {MIN_PASSWORD_LENGTH} символов"}), 400

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        if not user:
            conn.close()
            return jsonify({"error": "Пользователь не найден"}), 404

        if user["auth_source"] == "ldap":
            conn.close()
            return jsonify({"error": "Нельзя сбросить пароль доменного пользователя Active Directory"}), 400

        new_hash = generate_password_hash(new_password)
        cursor.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))
        conn.commit()
        conn.close()
        return jsonify({"success": True, "message": f"Пароль для {user['username']} успешно обновлен"})
    except Exception as e:
        print(f"Error resetting password: {e}")
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500


if __name__ == "__main__":
    init_db()
    try:
        from waitress import serve
        print(f"[WSGI] Starting production multi-threaded Waitress server on {config['bind_host']}:{config['bind_port']}...")
        serve(app, host=config["bind_host"], port=config["bind_port"], threads=8)
    except ImportError:
        app.run(host=config["bind_host"], port=config["bind_port"], debug=False)
