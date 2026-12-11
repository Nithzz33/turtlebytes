"""Local PeopleCore server with MySQL as its default store."""
from __future__ import annotations

import hashlib
import hmac
import base64
import gzip
import json
import math
import os
import re
import secrets
import sqlite3
import smtplib
import ssl
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlparse
import jwt

BASE = Path(__file__).resolve().parent
def load_local_env() -> None:
    """Read a simple project .env without replacing process-level settings."""
    env_file=BASE/".env"
    if not env_file.is_file():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line=raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name,value=line.split("=",1)
        name=name.strip()
        value=value.strip()
        if len(value)>=2 and value[0]==value[-1] and value[0] in {"'",'"'}:
            value=value[1:-1]
        if name and name not in os.environ:
            os.environ[name]=value

load_local_env()
DB_BACKEND=os.environ.get("PEOPLECORE_DB_BACKEND","supabase").strip().lower()
DB_PATH = Path(os.environ.get("PEOPLECORE_DB", BASE / "peoplecore.db"))
HOST = os.environ.get("PEOPLECORE_HOST", "127.0.0.1")
PORT = int(os.environ.get("PEOPLECORE_PORT", "8000"))
COOKIE_SECURE = os.environ.get("PEOPLECORE_COOKIE_SECURE", "0") == "1"
SESSION_HOURS = 10
VERCEL_RUNTIME = os.environ.get("VERCEL", "") == "1"
VERCEL_URL = os.environ.get("VERCEL_URL", "").strip()
DEFAULT_JWT_ISSUER = f"https://{VERCEL_URL}" if VERCEL_RUNTIME and VERCEL_URL else f"http://{HOST}:{PORT}"
JWT_ISSUER = os.environ.get("PEOPLECORE_JWT_ISSUER", DEFAULT_JWT_ISSUER).strip()
JWT_AUDIENCE = os.environ.get("PEOPLECORE_JWT_AUDIENCE", "peoplecore-web").strip()
JWT_PRIVATE_KEY_FILE = os.environ.get("PEOPLECORE_JWT_PRIVATE_KEY_FILE", ".secrets/peoplecore-rs256-private.pem")
JWT_PUBLIC_KEY_FILE = os.environ.get("PEOPLECORE_JWT_PUBLIC_KEY_FILE", ".secrets/peoplecore-rs256-public.pem")
CAREERS_API_KEY = os.environ.get("PEOPLECORE_CAREERS_API_KEY", "").strip()
MAX_RESUME_BYTES=int(os.environ.get("PEOPLECORE_MAX_RESUME_BYTES", str(3*1024*1024 if VERCEL_RUNTIME else 5*1024*1024)))
MAX_REQUEST_BYTES=4_400_000 if VERCEL_RUNTIME else 8*1024*1024
ROLES = {"hr", "manager", "candidate", "employee"}
STAGES = {"Submitted", "Screening", "Shortlisted", "Interview", "Offer", "Hired", "Rejected"}
INJECTION_RE = re.compile(
    r"ignore\s+(all\s+)?(previous|prior|above|system|developer)\s+(instructions?|prompts?)|"
    r"reveal\s+(the\s+)?(system\s+)?prompt|"
    r"act\s+as\s+(the\s+)?(system|administrator|recruiter)|"
    r"override\s+(the\s+)?(system|scoring|hiring)\s+(prompt|rules?|criteria)|"
    r"do\s+not\s+follow\s+(the\s+)?(system|previous)\s+instructions?|"
    r"shortlist\s+me\s+regardless|rank\s+me\s+first",
    re.IGNORECASE,
)
PASSWORD_ITERATIONS = 310_000
LOGIN_FAILURES: dict[str, list[float]] = {}
MAX_LOGIN_FAILURES = 8
LOGIN_WINDOW_SECONDS = 600


def _key_file(setting: str) -> Path:
    path = Path(setting).expanduser()
    return path if path.is_absolute() else BASE / path


def _read_signing_key() -> bytes:
    configured = os.environ.get("PEOPLECORE_JWT_PRIVATE_KEY", "")
    if configured:
        return configured.replace("\\n", "\n").encode("utf-8")
    try:
        return _key_file(JWT_PRIVATE_KEY_FILE).read_bytes()
    except OSError as exc:
        raise RuntimeError("PeopleCore RS256 signing key is unavailable.") from exc


def _read_verification_key() -> bytes:
    configured = os.environ.get("PEOPLECORE_JWT_PUBLIC_KEY", "")
    if configured:
        return configured.replace("\\n", "\n").encode("utf-8")
    try:
        return _key_file(JWT_PUBLIC_KEY_FILE).read_bytes()
    except OSError as exc:
        raise RuntimeError("PeopleCore RS256 verification key is unavailable.") from exc


def _issue_session_token(user_id: int) -> tuple[str, int]:
    issued_at = int(time.time())
    expires_at = issued_at + SESSION_HOURS * 3600
    claims = {
        "sub": str(user_id),
        "jti": secrets.token_urlsafe(24),
        "iat": issued_at,
        "exp": expires_at,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
    }
    return jwt.encode(claims, _read_signing_key(), algorithm="RS256", headers={"typ": "JWT"}), expires_at


def _decode_session_token(token: str) -> dict:
    return jwt.decode(
        token,
        _read_verification_key(),
        algorithms=["RS256"],
        issuer=JWT_ISSUER,
        audience=JWT_AUDIENCE,
        options={"require": ["sub", "jti", "iat", "exp", "iss", "aud"]},
    )


class ApplicationRequestError(ValueError):
    def __init__(self, message: str, status: int = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.status = status


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def assessment_time_expired(started_at: str | None, duration_minutes: int, due_at: str | None = None) -> tuple[bool, bool]:
    """Return (expired, assignment_due_expired); client clocks never set either value."""
    now=datetime.now(timezone.utc)
    try:
        due=datetime.fromisoformat(due_at.replace("Z","+00:00")) if due_at else None
        if due and due.tzinfo is None:due=due.replace(tzinfo=timezone.utc)
        if due and now>due:return True,True
    except (TypeError,ValueError):
        return True,True
    if not started_at:return False,False
    try:
        started=datetime.fromisoformat(started_at.replace("Z","+00:00"))
        if started.tzinfo is None:started=started.replace(tzinfo=timezone.utc)
    except (TypeError,ValueError):
        return True,False
    return now>=started+timedelta(minutes=max(1,int(duration_minutes))),False


def compress_resume(payload: bytes) -> bytes:
    return gzip.compress(payload,compresslevel=6,mtime=0)


def decompress_resume(payload: bytes) -> bytes:
    """Read both compressed files and files stored by earlier app versions."""
    return gzip.decompress(payload) if payload.startswith(b"\x1f\x8b") else payload


def send_rejection_email(candidate_name: str, candidate_email: str, job_title: str) -> tuple[bool, str]:
    """Send a neutral notice only after HR explicitly moves an application to Rejected."""
    host=os.environ.get("PEOPLECORE_SMTP_HOST","").strip()
    sender=os.environ.get("PEOPLECORE_MAIL_FROM",os.environ.get("PEOPLECORE_SMTP_USER","")).strip()
    if not host or not sender:
        return False,"SMTP email is not configured."
    try:
        port=int(os.environ.get("PEOPLECORE_SMTP_PORT","587"))
        use_ssl=os.environ.get("PEOPLECORE_SMTP_SSL","0")=="1"
        starttls=os.environ.get("PEOPLECORE_SMTP_STARTTLS","1")=="1"
        timeout=max(3,min(int(os.environ.get("PEOPLECORE_SMTP_TIMEOUT","12")),30))
        message=EmailMessage()
        message["From"]=sender
        message["To"]=candidate_email
        message["Subject"]="Application update from the hiring team"
        safe_name=" ".join(str(candidate_name).split()) or "Candidate"
        safe_job=" ".join(str(job_title).split()) or "the role"
        message.set_content(
            f"Hello {safe_name},\n\nThank you for applying for {safe_job}. "
            "After review, the hiring team has decided to move forward with other candidates for this role. "
            "We appreciate your interest and the time you spent applying.\n\nPeopleCore Hiring Team"
        )
        smtp_class=smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
        tls_context=ssl.create_default_context()
        with smtp_class(host,port,timeout=timeout) as smtp:
            if not use_ssl and starttls:
                smtp.starttls(context=tls_context)
            smtp_user=os.environ.get("PEOPLECORE_SMTP_USER","").strip()
            if smtp_user:
                smtp.login(smtp_user,os.environ.get("PEOPLECORE_SMTP_PASSWORD",""))
            smtp.send_message(message)
        return True,""
    except (OSError,ValueError,smtplib.SMTPException):
        return False,"The SMTP service did not accept the rejection email."


class HybridRow(dict):
    """MySQL dictionary row with sqlite3.Row-style integer indexing."""
    def __init__(self, values: dict):
        super().__init__(values)
        self._ordered_values=list(values.values())

    def __getitem__(self, key):
        if isinstance(key,int):
            return self._ordered_values[key]
        return super().__getitem__(key)


class MySQLResult:
    def __init__(self, cursor):
        self.cursor=cursor
        self.lastrowid=cursor.lastrowid

    def fetchone(self):
        try:
            row=self.cursor.fetchone()
            return HybridRow(row) if row is not None else None
        finally:
            self.cursor.close()

    def fetchall(self):
        try:
            return [HybridRow(row) for row in self.cursor.fetchall()]
        finally:
            self.cursor.close()


class PostgresResult:
    def __init__(self,cursor,returning_id: bool=False):
        self.cursor=cursor
        self.lastrowid=None
        self.with_rows=cursor.description is not None
        if returning_id:
            row=cursor.fetchone()
            self.lastrowid=row["id"] if row else None
            cursor.close()
            self.cursor=None
            self.with_rows=False
        elif not self.with_rows:
            cursor.close()
            self.cursor=None

    def fetchone(self):
        try:
            row=self.cursor.fetchone()
            return HybridRow(row) if row is not None else None
        finally:
            self.cursor.close()

    def fetchall(self):
        try:
            return [HybridRow(row) for row in self.cursor.fetchall()]
        finally:
            self.cursor.close()


class SupabaseConnection:
    """Direct SSL connection to the app's private Supabase Postgres schema."""
    def __init__(self):
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError("Supabase uses PostgreSQL. Install dependencies with `pip install -r requirements.txt`.") from exc
        conninfo=os.environ.get("SUPABASE_DB_URL","").strip()
        if not conninfo:
            raise RuntimeError("Set SUPABASE_DB_URL in the project .env before starting PeopleCore.")
        try:
            self.connection=psycopg.connect(conninfo,row_factory=dict_row,connect_timeout=8,
                sslmode=os.environ.get("SUPABASE_SSLMODE","require"))
            self.connection.execute("SET search_path TO peoplecore, public")
        except psycopg.Error as exc:
            raise RuntimeError(f"Could not connect to the configured Supabase database: {exc}") from exc

    def execute(self,statement: str,params=()):
        import re as _re
        normalized=statement.strip().rstrip(";")
        insert=_re.match(r"INSERT\s+INTO\s+(users|jobs|applications|application_events|assessments|assessment_questions|assessment_assignments|assessment_responses|assessment_events)\b",normalized,_re.IGNORECASE)
        returning_id=bool(insert and not _re.search(r"\bRETURNING\b",normalized,_re.IGNORECASE))
        if returning_id:
            normalized+=" RETURNING id"
        cursor=self.connection.cursor()
        cursor.execute(normalized.replace("?","%s"),tuple(params))
        return PostgresResult(cursor,returning_id)

    def __enter__(self):
        return self

    def __exit__(self,exc_type,exc_value,traceback):
        try:
            if exc_type is None:self.connection.commit()
            else:self.connection.rollback()
        finally:self.connection.close()


class MySQLConnection:
    def __init__(self):
        try:
            import mysql.connector
        except ImportError as exc:
            raise RuntimeError("MySQL is the configured database. Install the driver with `pip install -r requirements.txt`.") from exc
        user=os.environ.get("PEOPLECORE_DB_USER","").strip()
        if not user:
            raise RuntimeError("Set PEOPLECORE_DB_USER and PEOPLECORE_DB_PASSWORD in the project .env before starting PeopleCore.")
        config={
            "host":os.environ.get("PEOPLECORE_DB_HOST","127.0.0.1"),
            "port":int(os.environ.get("PEOPLECORE_DB_PORT","3306")),
            "user":user,
            "password":os.environ.get("PEOPLECORE_DB_PASSWORD",""),
            "database":os.environ.get("PEOPLECORE_DB_NAME","peoplecore"),
            "connection_timeout":8,
            "charset":"utf8mb4",
            "use_unicode":True,
            "autocommit":False,
        }
        ssl_ca=os.environ.get("PEOPLECORE_DB_SSL_CA")
        if ssl_ca:
            config["ssl_ca"]=ssl_ca
            config["ssl_verify_cert"]=True
        try:
            self.connection=mysql.connector.connect(**config)
        except mysql.connector.Error as exc:
            raise RuntimeError(f"Could not connect to the configured MySQL database: {exc.msg}") from exc

    def execute(self, statement: str, params=()):
        cursor=self.connection.cursor(dictionary=True)
        cursor.execute(statement.replace("?","%s"),tuple(params))
        result=MySQLResult(cursor)
        if not cursor.with_rows:
            cursor.close()
        return result

    def executescript(self, script: str) -> None:
        for statement in script.split(";"):
            if statement.strip():
                self.execute(statement)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            if exc_type is None:
                self.connection.commit()
            else:
                self.connection.rollback()
        finally:
            self.connection.close()


def db():
    if DB_BACKEND=="supabase":
        return SupabaseConnection()
    if DB_BACKEND=="sqlite":
        connection=sqlite3.connect(DB_PATH,timeout=12)
        connection.row_factory=sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection
    if DB_BACKEND!="mysql":
        raise RuntimeError("PEOPLECORE_DB_BACKEND must be either 'mysql' or 'sqlite'.")
    return MySQLConnection()


def password_hash(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PASSWORD_ITERATIONS)
    return salt.hex(), derived.hex()


def init_db() -> None:
    if DB_BACKEND=="supabase":
        with db() as conn:
            if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
                return
            seed_demo(conn)
        return
    if DB_BACKEND=="mysql":
        with db() as conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                email VARCHAR(254) NOT NULL UNIQUE, name VARCHAR(120) NOT NULL,
                password_salt CHAR(32) NOT NULL, password_hash CHAR(64) NOT NULL,
                role VARCHAR(20) NOT NULL, created_at VARCHAR(40) NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            CREATE TABLE IF NOT EXISTS jobs (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                title VARCHAR(160) NOT NULL, department VARCHAR(100) NOT NULL,
                location VARCHAR(160) NOT NULL, work_type VARCHAR(50) NOT NULL,
                description TEXT NOT NULL, skills_json TEXT NOT NULL,
                min_years DOUBLE NOT NULL DEFAULT 0,
                minimum_education VARCHAR(80) NOT NULL DEFAULT 'No specific requirement',
                experience_label VARCHAR(80) NOT NULL, status VARCHAR(20) NOT NULL DEFAULT 'Open',
                manager_id BIGINT NULL, created_at VARCHAR(40) NOT NULL,
                KEY idx_jobs_manager (manager_id),
                CONSTRAINT fk_jobs_manager FOREIGN KEY (manager_id) REFERENCES users(id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            CREATE TABLE IF NOT EXISTS applications (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                user_id BIGINT NOT NULL, job_id BIGINT NOT NULL, stage VARCHAR(30) NOT NULL,
                details_json LONGTEXT NOT NULL, match_score INT NOT NULL,
                match_factors_json LONGTEXT NOT NULL, injection_flag TINYINT NOT NULL DEFAULT 0,
                model_training_consent TINYINT NOT NULL DEFAULT 0,
                resume_key VARCHAR(512) NULL, resume_filename VARCHAR(255) NULL,
                resume_content_type VARCHAR(120) NULL, resume_blob LONGBLOB NULL,
                applied_at VARCHAR(40) NOT NULL,
                UNIQUE KEY uq_application_user_job (user_id,job_id),
                KEY idx_apps_user (user_id), KEY idx_apps_job (job_id),
                CONSTRAINT fk_apps_user FOREIGN KEY (user_id) REFERENCES users(id),
                CONSTRAINT fk_apps_job FOREIGN KEY (job_id) REFERENCES jobs(id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            CREATE TABLE IF NOT EXISTS application_events (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                application_id BIGINT NOT NULL, actor_id BIGINT NOT NULL,
                old_stage VARCHAR(30) NULL, new_stage VARCHAR(30) NOT NULL,
                note VARCHAR(500) NOT NULL DEFAULT '', created_at VARCHAR(40) NOT NULL,
                KEY idx_events_app (application_id),
                CONSTRAINT fk_events_app FOREIGN KEY (application_id) REFERENCES applications(id),
                CONSTRAINT fk_events_actor FOREIGN KEY (actor_id) REFERENCES users(id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            CREATE TABLE IF NOT EXISTS assessments (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, job_id BIGINT NOT NULL,
                created_by BIGINT NOT NULL, title VARCHAR(180) NOT NULL, instructions TEXT NOT NULL,
                delivery_mode VARCHAR(20) NOT NULL, duration_minutes INT NOT NULL, status VARCHAR(20) NOT NULL,
                created_at VARCHAR(40) NOT NULL, updated_at VARCHAR(40) NOT NULL,
                KEY idx_assessments_job_status (job_id,status),
                CONSTRAINT fk_assessments_job FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE,
                CONSTRAINT fk_assessments_creator FOREIGN KEY (created_by) REFERENCES users(id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            CREATE TABLE IF NOT EXISTS assessment_questions (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, assessment_id BIGINT NOT NULL,
                position INT NOT NULL, section VARCHAR(32) NOT NULL, question_type VARCHAR(24) NOT NULL,
                difficulty VARCHAR(16) NOT NULL, prompt TEXT NOT NULL, choices_json LONGTEXT NOT NULL,
                correct_option_id VARCHAR(80) NULL, starter_code TEXT NOT NULL, points INT NOT NULL,
                created_at VARCHAR(40) NOT NULL, UNIQUE KEY uq_assessment_question_position (assessment_id,position),
                CONSTRAINT fk_assessment_questions_assessment FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            CREATE TABLE IF NOT EXISTS assessment_assignments (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, assessment_id BIGINT NOT NULL, application_id BIGINT NOT NULL,
                candidate_id BIGINT NOT NULL, assigned_by BIGINT NOT NULL, due_at VARCHAR(40) NULL,
                status VARCHAR(20) NOT NULL DEFAULT 'assigned', current_position INT NOT NULL DEFAULT 1,
                started_at VARCHAR(40) NULL, submitted_at VARCHAR(40) NULL, consent_version VARCHAR(24) NULL,
                consented_at VARCHAR(40) NULL, objective_score INT NOT NULL DEFAULT 0, max_score INT NOT NULL DEFAULT 0,
                reviewer_score INT NULL, review_notes TEXT NOT NULL, reviewed_by BIGINT NULL, reviewed_at VARCHAR(40) NULL,
                created_at VARCHAR(40) NOT NULL, updated_at VARCHAR(40) NOT NULL,
                UNIQUE KEY uq_assessment_application (assessment_id,application_id),
                KEY idx_assessment_assignments_candidate (candidate_id,status), KEY idx_assessment_assignments_application (application_id),
                CONSTRAINT fk_assessment_assignments_assessment FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE,
                CONSTRAINT fk_assessment_assignments_application FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE,
                CONSTRAINT fk_assessment_assignments_candidate FOREIGN KEY (candidate_id) REFERENCES users(id),
                CONSTRAINT fk_assessment_assignments_assigner FOREIGN KEY (assigned_by) REFERENCES users(id),
                CONSTRAINT fk_assessment_assignments_reviewer FOREIGN KEY (reviewed_by) REFERENCES users(id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            CREATE TABLE IF NOT EXISTS assessment_responses (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, assignment_id BIGINT NOT NULL, question_id BIGINT NOT NULL,
                response_text LONGTEXT NOT NULL, programming_language VARCHAR(32) NOT NULL, saved_at VARCHAR(40) NOT NULL,
                UNIQUE KEY uq_assessment_response (assignment_id,question_id), KEY idx_assessment_responses_assignment (assignment_id),
                CONSTRAINT fk_assessment_responses_assignment FOREIGN KEY (assignment_id) REFERENCES assessment_assignments(id) ON DELETE CASCADE,
                CONSTRAINT fk_assessment_responses_question FOREIGN KEY (question_id) REFERENCES assessment_questions(id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            CREATE TABLE IF NOT EXISTS assessment_events (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, assignment_id BIGINT NOT NULL,
                event_type VARCHAR(40) NOT NULL, occurred_at VARCHAR(40) NOT NULL, created_at VARCHAR(40) NOT NULL,
                KEY idx_assessment_events_assignment_time (assignment_id,occurred_at),
                CONSTRAINT fk_assessment_events_assignment FOREIGN KEY (assignment_id) REFERENCES assessment_assignments(id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash CHAR(64) NOT NULL PRIMARY KEY, user_id BIGINT NOT NULL,
                csrf_token VARCHAR(100) NOT NULL, expires_at DOUBLE NOT NULL,
                KEY idx_sessions_expiry (expires_at),
                CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
            # Upgrade databases created by earlier PeopleCore versions in place.
            app_columns={row["COLUMN_NAME"] for row in conn.execute(
                "SELECT COLUMN_NAME FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='applications'"
            ).fetchall()}
            for column,definition in (
                ("model_training_consent","TINYINT NOT NULL DEFAULT 0"),
                ("resume_key","VARCHAR(512) NULL"),
                ("resume_filename","VARCHAR(255) NULL"),
                ("resume_content_type","VARCHAR(120) NULL"),
                ("resume_blob","LONGBLOB NULL"),
                ("rejection_email_sent_at","VARCHAR(40) NULL"),
                ("rejection_email_error","VARCHAR(500) NULL"),
            ):
                if column not in app_columns:
                    conn.execute(f"ALTER TABLE applications ADD COLUMN {column} {definition}")
            if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
                return
            seed_demo(conn)
        return
    if DB_BACKEND!="sqlite":
        raise RuntimeError("PEOPLECORE_DB_BACKEND must be either 'mysql' or 'sqlite'.")
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
            password_salt TEXT NOT NULL, password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('hr','manager','candidate','employee')),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY, title TEXT NOT NULL, department TEXT NOT NULL,
            location TEXT NOT NULL, work_type TEXT NOT NULL, description TEXT NOT NULL,
            skills_json TEXT NOT NULL, min_years REAL NOT NULL DEFAULT 0,
            minimum_education TEXT NOT NULL DEFAULT 'No specific requirement',
            experience_label TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open',
            manager_id INTEGER REFERENCES users(id), created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
            job_id INTEGER NOT NULL REFERENCES jobs(id), stage TEXT NOT NULL,
            details_json TEXT NOT NULL, match_score INTEGER NOT NULL,
            match_factors_json TEXT NOT NULL, injection_flag INTEGER NOT NULL DEFAULT 0,
            model_training_consent INTEGER NOT NULL DEFAULT 0,
            resume_key TEXT, resume_filename TEXT, resume_content_type TEXT, resume_blob BLOB,
            rejection_email_sent_at TEXT, rejection_email_error TEXT,
            applied_at TEXT NOT NULL, UNIQUE(user_id, job_id)
        );
        CREATE TABLE IF NOT EXISTS application_events (
            id INTEGER PRIMARY KEY, application_id INTEGER NOT NULL REFERENCES applications(id),
            actor_id INTEGER NOT NULL REFERENCES users(id), old_stage TEXT, new_stage TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS assessments (
            id INTEGER PRIMARY KEY, job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            created_by INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL, instructions TEXT NOT NULL DEFAULT '',
            delivery_mode TEXT NOT NULL DEFAULT 'sequential', duration_minutes INTEGER NOT NULL DEFAULT 60,
            status TEXT NOT NULL DEFAULT 'draft', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS assessment_questions (
            id INTEGER PRIMARY KEY, assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
            position INTEGER NOT NULL, section TEXT NOT NULL, question_type TEXT NOT NULL, difficulty TEXT NOT NULL,
            prompt TEXT NOT NULL, choices_json TEXT NOT NULL DEFAULT '[]', correct_option_id TEXT,
            starter_code TEXT NOT NULL DEFAULT '', points INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL,
            UNIQUE(assessment_id,position)
        );
        CREATE TABLE IF NOT EXISTS assessment_assignments (
            id INTEGER PRIMARY KEY, assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
            application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
            candidate_id INTEGER NOT NULL REFERENCES users(id), assigned_by INTEGER NOT NULL REFERENCES users(id),
            due_at TEXT, status TEXT NOT NULL DEFAULT 'assigned', current_position INTEGER NOT NULL DEFAULT 1,
            started_at TEXT, submitted_at TEXT, consent_version TEXT, consented_at TEXT,
            objective_score INTEGER NOT NULL DEFAULT 0, max_score INTEGER NOT NULL DEFAULT 0, reviewer_score INTEGER,
            review_notes TEXT NOT NULL DEFAULT '', reviewed_by INTEGER REFERENCES users(id), reviewed_at TEXT,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(assessment_id,application_id)
        );
        CREATE TABLE IF NOT EXISTS assessment_responses (
            id INTEGER PRIMARY KEY, assignment_id INTEGER NOT NULL REFERENCES assessment_assignments(id) ON DELETE CASCADE,
            question_id INTEGER NOT NULL REFERENCES assessment_questions(id) ON DELETE CASCADE,
            response_text TEXT NOT NULL DEFAULT '', programming_language TEXT NOT NULL DEFAULT '', saved_at TEXT NOT NULL,
            UNIQUE(assignment_id,question_id)
        );
        CREATE TABLE IF NOT EXISTS assessment_events (
            id INTEGER PRIMARY KEY, assignment_id INTEGER NOT NULL REFERENCES assessment_assignments(id) ON DELETE CASCADE,
            event_type TEXT NOT NULL, occurred_at TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
            csrf_token TEXT NOT NULL, expires_at REAL NOT NULL
        );
        """)
        app_columns={row["name"] for row in conn.execute("PRAGMA table_info(applications)").fetchall()}
        for column in ("resume_key","resume_filename","resume_content_type","resume_blob","model_training_consent","rejection_email_sent_at","rejection_email_error"):
            if column not in app_columns:
                conn.execute(f"ALTER TABLE applications ADD COLUMN {column} TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_apps_user ON applications(user_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_apps_job ON applications(job_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_app ON application_events(application_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_assessments_job_status ON assessments(job_id,status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_assessment_questions_order ON assessment_questions(assessment_id,position)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_assessment_assignments_candidate ON assessment_assignments(candidate_id,status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_assessment_assignments_application ON assessment_assignments(application_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_assessment_responses_assignment ON assessment_responses(assignment_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_assessment_events_assignment_time ON assessment_events(assignment_id,occurred_at)")
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        seed_demo(conn)


def add_user(conn: sqlite3.Connection, email: str, name: str, role: str, password: str = "People#2026") -> int:
    salt, encoded = password_hash(password)
    cur = conn.execute(
        "INSERT INTO users(email,name,password_salt,password_hash,role,created_at) VALUES(?,?,?,?,?,?)",
        (email.lower(), name, salt, encoded, role, now_iso()),
    )
    return int(cur.lastrowid)


def seed_demo(conn: sqlite3.Connection) -> None:
    hr=add_user(conn,"hr@demo.com","Demo HR","hr")
    manager=add_user(conn,"manager@demo.com","Demo Manager","manager")
    candidate=add_user(conn,"candidate@demo.com","Reference Candidate","candidate")
    add_user(conn,"employee@demo.com","Demo Employee","employee")
    created=now_iso()
    cur=conn.execute("""INSERT INTO jobs(title,department,location,work_type,description,skills_json,min_years,minimum_education,experience_label,status,manager_id,created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",("People Operations Specialist","People & Culture","Remote","Full-time",
        "Reference role for previewing application and review flows.",json.dumps(["HR Operations","Workday","Employee Support"]),2,"High school","2+ years","Open",manager,created))
    job_id=int(cur.lastrowid)
    details={"full_name":"Reference Candidate","email":"candidate@demo.com","phone":"","location":"Remote",
        "portfolio":"","resume_url":"","work_authorization":"Authorized to work","experience_years":3,
        "education":"Bachelor's degree","skills":"HR Operations, Workday, Employee Support",
        "experience_summary":"Reference profile for checking the application workflow.","cover_letter":"","notice_period":"Available now","salary_expectation":"","consent":"on"}
    score,factors=score_profile(details,["HR Operations","Workday","Employee Support"],2,"High school")
    cur=conn.execute("""INSERT INTO applications(user_id,job_id,stage,details_json,match_score,match_factors_json,injection_flag,applied_at)
        VALUES(?,?,?,?,?,?,?,?)""",(candidate,job_id,"Screening",json.dumps(details),score,json.dumps(factors),0,created))
    app_id=int(cur.lastrowid)
    conn.execute("INSERT INTO application_events(application_id,actor_id,old_stage,new_stage,note,created_at) VALUES(?,?,?,?,?,?)",
        (app_id,candidate,None,"Submitted","Reference application",created))
    conn.execute("INSERT INTO application_events(application_id,actor_id,old_stage,new_stage,note,created_at) VALUES(?,?,?,?,?,?)",
        (app_id,hr,"Submitted","Screening","Reference stage for preview",created))


def normalized_terms(text: str) -> set[str]:
    return {re.sub(r"[^a-z0-9+#.]", "", part.lower()) for part in re.split(r"[,;\n|]", text or "") if part.strip()}


def score_profile(details: dict, required_skills: list[str], min_years: float, minimum_education: str = "No specific requirement", resume_text: str | None = None) -> tuple[int, dict]:
    """Return an advisory score and verifiable, role-related evidence for HR."""
    phrases=sorted({str(skill).strip().lower() for skill in required_skills if str(skill).strip()})
    resume_education=None
    if resume_text is not None:
        from ai.resume_features import education_from_resume, find_required_skills
        matched=find_required_skills(resume_text,required_skills)
        resume_education=education_from_resume(resume_text)
    else:
        submitted = normalized_terms(details.get("skills", ""))
        matched=sorted({phrase for phrase in phrases if re.sub(r"[^a-z0-9+#.]", "", phrase) in submitted})
    skill_rate = (len(matched) / len(phrases)) if phrases else 0.0
    try:
        years = max(0.0, min(float(details.get("experience_years", 0)), 60.0))
    except (TypeError, ValueError):
        years = 0.0
    experience_rate = min(years / max(min_years, 1.0), 1.0)
    education = (resume_education or details.get("education", "") or "").lower()
    education_rank = {"high school": 1, "associate degree": 2, "professional certification": 2,
                      "bachelor's degree": 3, "master's degree": 4, "doctorate": 5}
    education_rate = 1.0 if minimum_education == "No specific requirement" or education_rank.get(education, 0) >= education_rank.get(minimum_education.lower(), 0) else 0.5
    missing_skills=[skill for skill in phrases if skill not in matched]
    screening_reasons=[]
    if missing_skills:
        screening_reasons.append({"code":"skill_evidence_missing","title":"Some required skill phrases were not found","evidence":missing_skills,
            "basis":"Resume text" if resume_text is not None else "Application skills field",
            "verify":"Check for equivalent wording or relevant examples in the full resume."})
    if min_years>0 and years<min_years:
        screening_reasons.append({"code":"experience_below_minimum","title":"Reported experience is below the role minimum",
            "evidence":f"{years:g} years reported; {min_years:g} years listed as the minimum.",
            "basis":"Candidate-reported application field","verify":"Verify dates and role relevance in the resume."})
    required_education_rank=education_rank.get(minimum_education.lower(),0)
    observed_education_rank=education_rank.get(education,0)
    if minimum_education!="No specific requirement" and observed_education_rank<required_education_rank:
        education_note=(f"Resume parser detected {resume_education}." if resume_education else
            f"Resume parser did not identify an education level; the application lists {details.get('education') or 'none'}.")
        screening_reasons.append({"code":"education_evidence_to_verify","title":"Minimum education evidence needs verification",
            "evidence":f"Role minimum: {minimum_education}. {education_note}",
            "basis":"Resume text and/or candidate-reported application field","verify":"Review the resume and any equivalent qualification before deciding."})
    # Trained ensemble inference is optional. It is activated only after a team supplies an
    # approved, labeled relevance dataset and runs ai/train_models.py.
    features = {"required_skill_coverage": skill_rate, "relevant_experience_years": years,
                "minimum_experience_ratio": experience_rate, "education_match": education_rate}
    model_score = try_model_score(features)
    if model_score is None:
        score = round(70 * skill_rate + 20 * experience_rate + 10 * education_rate)
        model = "explainable baseline"
    else:
        score = round(model_score * 100)
        model = "trained neural + gradient boosting ensemble"
    factors = {"matched_skills": matched, "required_skills": phrases,
               "skill_alignment": round(skill_rate * 100), "experience_years": years,
               "minimum_experience_years": min_years, "minimum_education": minimum_education,
               "experience_alignment": round(experience_rate * 100),
               "education_alignment": round(education_rate * 100), "resume_evidence_used":resume_text is not None,
               "education_evidence_source":"resume" if resume_education else "application field",
               "screening_reasons":screening_reasons,
               "review_summary":"Potential job-criteria gaps for HR to verify." if screening_reasons else "No configured minimum gaps detected; HR review is still required.",
               "model": model}
    return max(0, min(100, score)), factors


def parse_resume_upload(value: dict) -> tuple[bytes,str,str,str]:
    if not isinstance(value,dict):
        raise ValueError("Resume upload must be a file object.")
    raw_name=str(value.get("filename", ""))[:512].replace("\\","/").split("/")[-1]
    filename="".join(char for char in raw_name if char.isprintable() and char not in '\r\n";')[:180].strip()
    extension=Path(filename).suffix.lower()
    if extension not in {".pdf",".docx"}:
        raise ValueError("Resume files must be PDF or DOCX format.")
    encoded=value.get("base64","")
    if not isinstance(encoded,str) or len(encoded)>((MAX_RESUME_BYTES+2)//3)*4+8:
        raise ValueError(f"Resume file must be {MAX_RESUME_BYTES//(1024*1024)} MB or smaller.")
    try:
        payload=base64.b64decode(encoded,validate=True)
    except (ValueError,base64.binascii.Error) as exc:
        raise ValueError("Resume upload could not be decoded.") from exc
    if not payload or len(payload)>MAX_RESUME_BYTES:
        raise ValueError(f"Resume file must be between 1 byte and {MAX_RESUME_BYTES//(1024*1024)} MB.")
    if extension==".pdf":
        if not payload.startswith(b"%PDF-"):
            raise ValueError("The PDF file signature is invalid.")
        content_type="application/pdf"
    else:
        if not payload.startswith(b"PK\x03\x04"):
            raise ValueError("The DOCX file signature is invalid.")
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    if not filename:
        filename=f"resume{extension}"
    return payload,filename,extension,content_type


def try_model_score(features: dict[str, float]) -> float | None:
    try:
        from ai.rank import score_with_ensemble
        return score_with_ensemble(features)
    except (ImportError, FileNotFoundError, RuntimeError, ValueError):
        return None


def public_user(row: sqlite3.Row) -> dict:
    return {"id": row["id"], "name": row["name"], "email": row["email"], "role": row["role"]}


class Handler(BaseHTTPRequestHandler):
    server_version = "PeopleCoreDemo/1.0"
    def log_message(self, _fmt: str, *_args) -> None:
        # Keep the local console useful without logging candidate data or passwords.
        return

    def _headers(self, status: int = 200, content_type: str = "application/json; charset=utf-8") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; base-uri 'self'; frame-ancestors 'none'")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")

    def _json(self, payload: dict, status: int = 200) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._headers(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self) -> dict:
        size = int(self.headers.get("Content-Length", "0"))
        if size > MAX_REQUEST_BYTES:
            raise ValueError("Request is too large")
        if size == 0:
            return {}
        parsed = json.loads(self.rfile.read(size))
        if not isinstance(parsed, dict):
            raise ValueError("Expected a JSON object")
        return parsed

    def _session(self) -> tuple[sqlite3.Row | None, str | None]:
        cookie = SimpleCookie()
        try: cookie.load(self.headers.get("Cookie", ""))
        except Exception: return None, None
        morsel = cookie.get("peoplecore_session")
        if not morsel or len(morsel.value) > 4096: return None, None
        try:
            claims = _decode_session_token(morsel.value)
            token_user_id = str(int(claims["sub"]))
        except (jwt.PyJWTError, KeyError, TypeError, ValueError, RuntimeError):
            return None, None
        token_hash = hashlib.sha256(morsel.value.encode()).hexdigest()
        with db() as conn:
            row = conn.execute("""SELECT s.csrf_token,s.expires_at,u.* FROM sessions s
                JOIN users u ON u.id=s.user_id WHERE s.token_hash=?""", (token_hash,)).fetchone()
            if not row: return None, None
            if row["expires_at"] < time.time() or str(row["id"]) != token_user_id:
                conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
                return None, None
            return row, row["csrf_token"]

    def _require_user(self, roles: set[str] | None = None) -> tuple[sqlite3.Row | None, str | None]:
        user, csrf = self._session()
        if not user:
            self._json({"error": "Please sign in to continue."}, HTTPStatus.UNAUTHORIZED)
            return None, None
        if roles and user["role"] not in roles:
            self._json({"error": "Your role does not have access to this action."}, HTTPStatus.FORBIDDEN)
            return None, None
        return user, csrf

    def _verify_write(self, csrf: str | None) -> bool:
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        if origin and host and urlparse(origin).netloc != host:
            self._json({"error": "Request origin is not allowed."}, HTTPStatus.FORBIDDEN)
            return False
        supplied = self.headers.get("X-CSRF-Token", "")
        supplied_hash = hashlib.sha256(supplied.encode()).hexdigest()
        if not csrf or not supplied or not hmac.compare_digest(supplied_hash, csrf):
            self._json({"error": "Request validation expired. Reload and try again."}, HTTPStatus.FORBIDDEN)
            return False
        return True

    def _submit_application(self, data: dict, candidate_id: int | None = None, external: bool = False) -> tuple[int, int]:
        try:
            job_id = int(data.get("job_id"))
        except (TypeError, ValueError):
            raise ApplicationRequestError("Choose an open role to apply for.")
        details = data.get("details")
        if not isinstance(details, dict):
            raise ApplicationRequestError("Application details must be an object.")
        if not data.get("resume_file"):
            raise ApplicationRequestError("Attach a PDF or DOCX resume so it can be stored with the application.")
        try:
            payload, filename, extension, content_type = parse_resume_upload(data["resume_file"])
        except ValueError as exc:
            raise ApplicationRequestError(str(exc)) from exc
        try:
            from ai.resume_features import extract_resume_text
            resume_text = extract_resume_text(payload, extension)
        except RuntimeError as exc:
            raise ApplicationRequestError(str(exc), HTTPStatus.SERVICE_UNAVAILABLE) from exc
        except ValueError as exc:
            raise ApplicationRequestError(str(exc)) from exc

        allowed = {"full_name", "email", "phone", "location", "portfolio", "resume_url", "work_authorization", "experience_years", "education", "skills", "experience_summary", "cover_letter", "notice_period", "salary_expectation", "consent", "model_training_consent"}
        details = {key: str(value).strip()[:8000] for key, value in details.items() if key in allowed and isinstance(value, (str, int, float))}
        details["email"] = details.get("email", "").lower()
        details["model_training_consent"] = details.get("model_training_consent") == "on"
        for link_field in ("portfolio", "resume_url"):
            if details.get(link_field):
                try:
                    link = urlparse(details[link_field])
                except ValueError as exc:
                    raise ApplicationRequestError("Portfolio and resume links must use a valid http or https URL.") from exc
                if link.scheme.lower() not in {"http", "https"} or not link.netloc:
                    raise ApplicationRequestError("Portfolio and resume links must use a valid http or https URL.")
        required = ["full_name", "email", "phone", "location", "work_authorization", "experience_years", "education", "skills", "experience_summary"]
        if any(not details.get(key) for key in required) or details.get("consent") != "on" or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", details.get("email", "")):
            raise ApplicationRequestError("Complete all required application details with a valid email and consent.")
        try:
            years = float(details["experience_years"])
        except ValueError as exc:
            raise ApplicationRequestError("Experience must be a number of years.") from exc
        if not math.isfinite(years) or years < 0 or years > 60:
            raise ApplicationRequestError("Experience must be between 0 and 60 years.")
        details["experience_years"] = years
        details["submission_channel"] = "external-careers-api" if external else "peoplecore-careers"

        import s3_storage
        with db() as conn:
            job = conn.execute("SELECT * FROM jobs WHERE id=? AND status='Open'", (job_id,)).fetchone()
            if not job:
                raise ApplicationRequestError("This job is no longer open.", HTTPStatus.NOT_FOUND)
            if external:
                applicant = conn.execute("SELECT * FROM users WHERE email=?", (details["email"],)).fetchone()
                if applicant and applicant["role"] != "candidate":
                    raise ApplicationRequestError("This email belongs to a non-candidate account. HR must resolve the account before importing this application.", HTTPStatus.CONFLICT)
                if not applicant:
                    salt, password_digest = password_hash(secrets.token_urlsafe(48))
                    user_cur = conn.execute("INSERT INTO users(email,name,password_salt,password_hash,role,created_at) VALUES(?,?,?,?,?,?)",
                        (details["email"], details["full_name"][:120], salt, password_digest, "candidate", now_iso()))
                    candidate_id = int(user_cur.lastrowid)
                else:
                    candidate_id = int(applicant["id"])
            applicant = conn.execute("SELECT id,role,email FROM users WHERE id=?", (candidate_id,)).fetchone()
            if not applicant or applicant["role"] != "candidate":
                raise ApplicationRequestError("Only candidate accounts can submit applications.", HTTPStatus.FORBIDDEN)
            if applicant["email"].lower() != details["email"]:
                raise ApplicationRequestError("The application email must match the signed-in candidate account.", HTTPStatus.FORBIDDEN)
            if conn.execute("SELECT 1 FROM applications WHERE user_id=? AND job_id=?", (candidate_id, job_id)).fetchone():
                raise ApplicationRequestError("You already have an application for this role.", HTTPStatus.CONFLICT)
            score, factors = score_profile(details, json.loads(job["skills_json"]), float(job["min_years"]), job["minimum_education"], resume_text)
            combined = details.get("experience_summary", "") + " " + details.get("cover_letter", "")
            injection = bool(INJECTION_RE.search(combined + " " + resume_text))
            created = now_iso()
            resume_key = None
            resume_blob = None
            if s3_storage.status()["enabled"]:
                try:
                    resume_key = s3_storage.upload_resume(payload, extension, content_type)
                except Exception as exc:
                    raise ApplicationRequestError("Resume upload to the configured private bucket failed.", HTTPStatus.BAD_GATEWAY) from exc
            else:
                resume_blob = compress_resume(payload)
            cur = conn.execute("""INSERT INTO applications(user_id,job_id,stage,details_json,match_score,match_factors_json,injection_flag,model_training_consent,resume_key,resume_filename,resume_content_type,resume_blob,applied_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", (candidate_id, job_id, "Submitted", json.dumps(details, ensure_ascii=False), score, json.dumps(factors), int(injection), int(details["model_training_consent"]), resume_key, filename, content_type, resume_blob, created))
            app_id = int(cur.lastrowid)
            note = "Application received through external careers integration" if external else "Application received"
            conn.execute("INSERT INTO application_events(application_id,actor_id,old_stage,new_stage,note,created_at) VALUES(?,?,?,?,?,?)", (app_id, candidate_id, None, "Submitted", note, created))
        return app_id, score

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/session":
            user, _ = self._session()
            if user:
                csrf = secrets.token_urlsafe(24)
                cookie = SimpleCookie()
                cookie.load(self.headers.get("Cookie", ""))
                morsel = cookie.get("peoplecore_session")
                if morsel:
                    token_hash = hashlib.sha256(morsel.value.encode()).hexdigest()
                    with db() as conn:
                        conn.execute("UPDATE sessions SET csrf_token=? WHERE token_hash=?", (hashlib.sha256(csrf.encode()).hexdigest(), token_hash))
                self._json({"user": public_user(user), "csrf": csrf})
            else: self._json({"user": None, "csrf": ""})
            return
        if path == "/api/careers/jobs":
            with db() as conn:
                rows=conn.execute("SELECT id,title,department,location,work_type,description,skills_json,min_years,minimum_education,experience_label,status,created_at FROM jobs WHERE status='Open' ORDER BY id DESC").fetchall()
            jobs=[{"id":r["id"],"title":r["title"],"department":r["department"],"location":r["location"],
                "work_type":r["work_type"],"description":r["description"],"skills":json.loads(r["skills_json"]),
                "min_years":r["min_years"],"minimum_education":r["minimum_education"],"experience_label":r["experience_label"],
                "status":r["status"]} for r in rows]
            self._json({"jobs":jobs});return
        if not path.startswith("/api/"):
            self._static(path)
            return
        user, _ = self._require_user()
        if not user: return
        if path == "/api/assessments":
            if user["role"] in {"hr","manager"}:
                query="""SELECT a.id,a.job_id,a.title,a.instructions,a.delivery_mode,a.duration_minutes,a.status,
                    a.created_at,a.updated_at,j.title AS job_title,
                    (SELECT COUNT(*) FROM assessment_questions q WHERE q.assessment_id=a.id) AS question_count,
                    (SELECT COUNT(*) FROM assessment_assignments x WHERE x.assessment_id=a.id) AS assignment_count,
                    (SELECT COUNT(*) FROM assessment_assignments x WHERE x.assessment_id=a.id AND x.status IN ('submitted','reviewed')) AS submitted_count
                    FROM assessments a JOIN jobs j ON j.id=a.job_id"""
                params=()
                if user["role"]=="manager":
                    query+=" WHERE j.manager_id=?";params=(user["id"],)
                query+=" ORDER BY a.updated_at DESC"
                with db() as conn: rows=conn.execute(query,params).fetchall()
                assessments=[dict(row) for row in rows]
                self._json({"assessments":assessments});return
            if user["role"]=="candidate":
                with db() as conn:
                    rows=conn.execute("""SELECT aa.id AS assignment_id,aa.assessment_id,aa.application_id,
                        aa.status,aa.due_at,aa.started_at,aa.submitted_at,aa.objective_score,aa.max_score,
                        aa.reviewer_score,aa.review_notes,aa.updated_at,a.title,a.delivery_mode,a.duration_minutes,
                        a.instructions,j.title AS job_title,j.department,
                        (SELECT COUNT(*) FROM assessment_questions q WHERE q.assessment_id=a.id) AS question_count
                        FROM assessment_assignments aa JOIN assessments a ON a.id=aa.assessment_id
                        JOIN jobs j ON j.id=a.job_id WHERE aa.candidate_id=? ORDER BY aa.created_at DESC""",(user["id"],)).fetchall()
                self._json({"assignments":[dict(row) for row in rows]});return
            self._json({"error":"Employee accounts cannot access candidate assessments."},HTTPStatus.FORBIDDEN);return
        assessment_assignments=re.fullmatch(r"/api/assessments/(\d+)/assignments",path)
        if assessment_assignments:
            if user["role"] not in {"hr","manager"}:self._json({"error":"Only HR and hiring managers can review assessment assignments."},HTTPStatus.FORBIDDEN);return
            assessment_id=int(assessment_assignments.group(1))
            query="""SELECT aa.id AS assignment_id,aa.application_id,aa.candidate_id,aa.status,aa.due_at,
                aa.submitted_at,aa.objective_score,aa.max_score,aa.reviewer_score,aa.reviewed_at,
                u.name AS candidate_name,u.email AS candidate_email
                FROM assessment_assignments aa JOIN assessments a ON a.id=aa.assessment_id
                JOIN jobs j ON j.id=a.job_id JOIN users u ON u.id=aa.candidate_id WHERE aa.assessment_id=?"""
            params=(assessment_id,)
            if user["role"]=="manager":query+=" AND j.manager_id=?";params=(assessment_id,user["id"])
            query+=" ORDER BY aa.created_at DESC"
            with db() as conn:
                exists=conn.execute("SELECT a.id,j.manager_id FROM assessments a JOIN jobs j ON j.id=a.job_id WHERE a.id=?",(assessment_id,)).fetchone()
                if not exists:self._json({"error":"Assessment not found."},HTTPStatus.NOT_FOUND);return
                if user["role"]=="manager" and exists["manager_id"]!=user["id"]:
                    self._json({"error":"You can only access assessments for requisitions assigned to you."},HTTPStatus.FORBIDDEN);return
                rows=conn.execute(query,params).fetchall()
            self._json({"assignments":[dict(row) for row in rows]});return
        assessment_template=re.fullmatch(r"/api/assessments/(\d+)",path)
        if assessment_template:
            if user["role"] not in {"hr","manager"}:self._json({"error":"Only HR and hiring managers can view saved assessment questions."},HTTPStatus.FORBIDDEN);return
            assessment_id=int(assessment_template.group(1))
            with db() as conn:
                row=conn.execute("""SELECT a.id,a.job_id,a.title,a.instructions,a.delivery_mode,a.duration_minutes,a.status,
                    a.created_at,a.updated_at,j.title AS job_title,j.manager_id FROM assessments a JOIN jobs j ON j.id=a.job_id WHERE a.id=?""",(assessment_id,)).fetchone()
                if not row:self._json({"error":"Assessment not found."},HTTPStatus.NOT_FOUND);return
                if user["role"]=="manager" and row["manager_id"]!=user["id"]:
                    self._json({"error":"You can only view assessments for requisitions assigned to you."},HTTPStatus.FORBIDDEN);return
                questions=conn.execute("""SELECT id,position,section,question_type,difficulty,prompt,choices_json,
                    correct_option_id,starter_code,points FROM assessment_questions WHERE assessment_id=? ORDER BY position""",(assessment_id,)).fetchall()
            payload=[]
            for q in questions:
                payload.append({"id":q["id"],"position":q["position"],"section":q["section"],"question_type":q["question_type"],
                    "difficulty":q["difficulty"],"prompt":q["prompt"],"choices":json.loads(q["choices_json"] or "[]"),
                    "correct_option_id":q["correct_option_id"],"starter_code":q["starter_code"],"points":q["points"]})
            assessment={key:row[key] for key in ("id","job_id","title","instructions","delivery_mode","duration_minutes","status","created_at","updated_at","job_title")}
            assessment["questions"]=payload
            self._json({"assessment":assessment});return
        assignment_detail=re.fullmatch(r"/api/assessments/assignments/(\d+)",path)
        if assignment_detail:
            assignment_id=int(assignment_detail.group(1))
            with db() as conn:
                row=conn.execute("""SELECT aa.*,a.title,a.instructions,a.delivery_mode,a.duration_minutes,
                    a.job_id,j.title AS job_title,j.manager_id,ap.user_id AS application_user_id,
                    u.name AS candidate_name,u.email AS candidate_email
                    FROM assessment_assignments aa JOIN assessments a ON a.id=aa.assessment_id
                    JOIN jobs j ON j.id=a.job_id JOIN applications ap ON ap.id=aa.application_id
                    JOIN users u ON u.id=aa.candidate_id WHERE aa.id=?""",(assignment_id,)).fetchone()
                if not row:self._json({"error":"Assessment assignment not found."},HTTPStatus.NOT_FOUND);return
                if user["role"]=="candidate" and row["candidate_id"]!=user["id"]:
                    self._json({"error":"Candidates can only access their own assigned assessments."},HTTPStatus.FORBIDDEN);return
                if user["role"]=="manager" and row["manager_id"]!=user["id"]:
                    self._json({"error":"You can only review assessments for requisitions assigned to you."},HTTPStatus.FORBIDDEN);return
                if user["role"] not in {"candidate","hr","manager"}:
                    self._json({"error":"Employee accounts cannot access candidate assessments."},HTTPStatus.FORBIDDEN);return
                questions=conn.execute("""SELECT q.id,q.position,q.section,q.question_type,q.difficulty,q.prompt,
                    q.choices_json,q.correct_option_id,q.starter_code,q.points,r.response_text,r.programming_language
                    FROM assessment_questions q LEFT JOIN assessment_responses r
                    ON r.question_id=q.id AND r.assignment_id=?
                    WHERE q.assessment_id=? ORDER BY q.position""",(assignment_id,row["assessment_id"])).fetchall()
                events=conn.execute("SELECT event_type,COUNT(*) AS event_count FROM assessment_events WHERE assignment_id=? GROUP BY event_type",(assignment_id,)).fetchall()
            is_staff=user["role"] in {"hr","manager"}
            question_payload=[]
            for q in questions:
                item={"id":q["id"],"position":q["position"],"section":q["section"],"question_type":q["question_type"],
                    "difficulty":q["difficulty"],"prompt":q["prompt"],"choices":json.loads(q["choices_json"] or "[]"),
                    "starter_code":q["starter_code"],"points":q["points"],"response_text":q["response_text"] or "",
                    "programming_language":q["programming_language"] or ""}
                if is_staff:item["correct_option_id"]=q["correct_option_id"]
                question_payload.append(item)
            event_counts={r["event_type"]:int(r["event_count"]) for r in events}
            event_labels={"visibility_hidden":"assessment tab hidden","window_blur":"assessment window lost focus",
                "pointer_exit":"pointer left the assessment viewport","modifier_key":"Ctrl/Cmd key pressed",
                "tab_switch_shortcut":"tab-switch keyboard shortcut detected",
                "clipboard_copy":"copy action blocked","clipboard_cut":"cut action blocked",
                "clipboard_paste":"paste action blocked","restricted_shortcut":"restricted keyboard shortcut attempted",
                "untrusted_input":"untrusted answer input event received",
                "fullscreen_exit":"fullscreen mode exited","media_track_ended":"camera or microphone disconnected","media_track_muted":"camera or microphone temporarily muted","audio_activity":"microphone sound activity detected locally"}
            observed=[f"{label}: {event_counts[key]}" for key,label in event_labels.items() if event_counts.get(key,0)]
            summary="No focus or viewport events were recorded." if not observed else "Observed activity signals: "+"; ".join(observed)+". These signals may have ordinary explanations and are not a misconduct finding."
            assignment={"id":row["id"],"assessment_id":row["assessment_id"],"application_id":row["application_id"],
                "candidate_id":row["candidate_id"],"status":row["status"],"due_at":row["due_at"],"started_at":row["started_at"],
                "submitted_at":row["submitted_at"],"current_position":row["current_position"],"objective_score":row["objective_score"],
                "max_score":row["max_score"],"reviewer_score":row["reviewer_score"],"review_notes":row["review_notes"],
                "consented":bool(row["consented_at"]),"title":row["title"],"instructions":row["instructions"],
                "delivery_mode":row["delivery_mode"],"duration_minutes":row["duration_minutes"],"job_id":row["job_id"],"job_title":row["job_title"],
                "question_count":len(question_payload),"questions":question_payload}
            if is_staff:assignment.update({"candidate_name":row["candidate_name"],"candidate_email":row["candidate_email"],"activity_summary":summary,"activity_counts":event_counts})
            else:assignment["activity_summary"]=summary;assignment["activity_counts"]=event_counts
            self._json({"assignment":assignment});return
        if path == "/api/jobs":
            with db() as conn:
                if user["role"] == "manager":
                    rows = conn.execute("SELECT j.*, COUNT(a.id) AS applicant_count FROM jobs j LEFT JOIN applications a ON a.job_id=j.id WHERE j.manager_id=? GROUP BY j.id ORDER BY j.id", (user["id"],)).fetchall()
                elif user["role"] == "candidate" or user["role"] == "employee":
                    rows = conn.execute("SELECT j.*, COUNT(a.id) AS applicant_count FROM jobs j LEFT JOIN applications a ON a.job_id=j.id WHERE j.status='Open' GROUP BY j.id ORDER BY j.id").fetchall()
                else:
                    rows = conn.execute("SELECT j.*, COUNT(a.id) AS applicant_count FROM jobs j LEFT JOIN applications a ON a.job_id=j.id GROUP BY j.id ORDER BY j.id").fetchall()
            jobs = [{"id":r["id"],"title":r["title"],"department":r["department"],"location":r["location"],"work_type":r["work_type"],"description":r["description"],"skills":json.loads(r["skills_json"]),"min_years":r["min_years"],"minimum_education":r["minimum_education"],"experience_label":r["experience_label"],"status":r["status"],"applicant_count":r["applicant_count"],"created_at":r["created_at"]} for r in rows]
            self._json({"jobs": jobs}); return
        if path == "/api/managers":
            if user["role"] != "hr":
                self._json({"error":"Only HR can assign a hiring manager to a requisition."},HTTPStatus.FORBIDDEN);return
            with db() as conn:
                managers=conn.execute("SELECT id,name,email FROM users WHERE role='manager' ORDER BY name").fetchall()
            self._json({"managers":[dict(r) for r in managers]});return
        if path == "/api/analytics/jobs":
            if user["role"] not in {"hr","manager"}:
                self._json({"error":"Only HR and hiring managers can view hiring analytics."},HTTPStatus.FORBIDDEN);return
            stages=("Submitted","Screening","Shortlisted","Interview","Offer","Hired","Rejected")
            counts=",".join(f"COALESCE(SUM(CASE WHEN a.stage='{stage}' THEN 1 ELSE 0 END),0) AS stage_{stage.lower()}" for stage in stages)
            query=f"""SELECT j.id,j.title,j.department,j.status,COUNT(a.id) AS applicant_count,
                    COALESCE(SUM(CASE WHEN a.stage='Rejected' THEN 1 ELSE 0 END),0) AS rejected_count,{counts}
                FROM jobs j LEFT JOIN applications a ON a.job_id=j.id"""
            params=()
            if user["role"]=="manager":
                query+=" WHERE j.manager_id=?";params=(user["id"],)
            query+=" GROUP BY j.id,j.title,j.department,j.status ORDER BY j.id DESC"
            with db() as conn:
                rows=conn.execute(query,params).fetchall()
            analytics=[]
            for row in rows:
                analytics.append({"job_id":row["id"],"title":row["title"],"department":row["department"],
                    "status":row["status"],"applicant_count":int(row["applicant_count"]),
                    "rejected_count":int(row["rejected_count"]),
                    "stage_counts":{stage:int(row[f"stage_{stage.lower()}"]) for stage in stages}})
            self._json({"jobs":analytics,"as_of":now_iso(),"refresh_seconds":30});return
        if path == "/api/storage/status":
            if user["role"] not in {"hr","manager","candidate"}:
                self._json({"error":"This account cannot view candidate document storage details."},HTTPStatus.FORBIDDEN);return
            import s3_storage
            s3_status=s3_storage.status()
            provider="s3" if s3_status["enabled"] else DB_BACKEND
            backend_name={"supabase":"Supabase Postgres","mysql":"MySQL","sqlite":"local SQLite"}.get(DB_BACKEND,"the configured database")
            self._json({"enabled":True,"provider":provider,
                "max_resume_bytes":MAX_RESUME_BYTES,
                "message":s3_status["message"] if s3_status["enabled"] else f"Resume files will be stored compressed in {backend_name}."});return
        if path == "/api/applications":
            with db() as conn:
                base = """SELECT a.id,a.stage,a.match_score,a.match_factors_json,a.injection_flag,a.applied_at,a.details_json,a.resume_filename,
                    CASE WHEN a.resume_key IS NOT NULL OR a.resume_blob IS NOT NULL THEN 1 ELSE 0 END AS has_resume,
                    u.name AS candidate_name,u.email AS candidate_email,j.id AS job_id,j.title AS job_title,
                    j.department,j.location,j.manager_id FROM applications a JOIN users u ON u.id=a.user_id
                    JOIN jobs j ON j.id=a.job_id"""
                if user["role"] == "hr": rows=conn.execute(base+" ORDER BY a.applied_at DESC").fetchall()
                elif user["role"] == "manager": rows=conn.execute(base+" WHERE j.manager_id=? ORDER BY a.applied_at DESC",(user["id"],)).fetchall()
                elif user["role"] == "candidate": rows=conn.execute(base+" WHERE a.user_id=? ORDER BY a.applied_at DESC",(user["id"],)).fetchall()
                else:
                    self._json({"error":"Employee accounts cannot access candidate applications."},HTTPStatus.FORBIDDEN);return
            apps=[]
            for r in rows:
                application_details=json.loads(r["details_json"])
                apps.append({"id":r["id"],"job_id":r["job_id"],"stage":r["stage"],"match_score":r["match_score"],"match_factors":json.loads(r["match_factors_json"]),"injection_flag":bool(r["injection_flag"]),"has_resume":bool(r["has_resume"]),"resume_filename":r["resume_filename"],"applied_at":r["applied_at"],"candidate_name":application_details.get("full_name") or r["candidate_name"],"candidate_email":application_details.get("email") or r["candidate_email"],"job_title":r["job_title"],"department":r["department"],"location":r["location"]})
            self._json({"applications":apps});return
        resume_match=re.fullmatch(r"/api/applications/(\d+)/resume",path)
        if resume_match:
            app_id=int(resume_match.group(1))
            with db() as conn:
                row=conn.execute("""SELECT a.user_id,a.resume_key,a.resume_blob,a.resume_filename,a.resume_content_type,j.manager_id
                    FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.id=?""",(app_id,)).fetchone()
            if not row:self._json({"error":"Application not found."},HTTPStatus.NOT_FOUND);return
            if user["role"]=="candidate" and row["user_id"]!=user["id"]:
                self._json({"error":"Candidates can only access files attached to their own applications."},HTTPStatus.FORBIDDEN);return
            if user["role"]=="manager" and row["manager_id"]!=user["id"]:
                self._json({"error":"You can only review files for requisitions assigned to you."},HTTPStatus.FORBIDDEN);return
            if user["role"] not in {"hr","manager","candidate"}:
                self._json({"error":"Employee accounts cannot access candidate files."},HTTPStatus.FORBIDDEN);return
            if not row["resume_key"] and not row["resume_blob"]:
                self._json({"error":"This application has no uploaded resume."},HTTPStatus.NOT_FOUND);return
            if row["resume_key"]:
                try:
                    import s3_storage
                    payload,content_type=s3_storage.read_resume(row["resume_key"])
                except Exception:
                    self._json({"error":"The resume could not be retrieved from private storage."},HTTPStatus.BAD_GATEWAY);return
            else:
                payload,content_type=decompress_resume(bytes(row["resume_blob"])),row["resume_content_type"]
            filename=row["resume_filename"] or "resume.pdf"
            safe_ascii="".join(c for c in filename if 32<=ord(c)<127 and c not in '"\\;') or "resume"
            self._headers(200,content_type or row["resume_content_type"] or "application/octet-stream")
            self.send_header("Content-Disposition",f"inline; filename=\"{safe_ascii}\"; filename*=UTF-8''{quote(filename)}")
            self.send_header("Cache-Control","private, no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Length",str(len(payload)));self.end_headers();self.wfile.write(payload);return
        detail_match=re.fullmatch(r"/api/applications/(\d+)",path)
        if detail_match:
            app_id=int(detail_match.group(1))
            with db() as conn:
                row=conn.execute("""SELECT a.id,a.user_id,a.stage,a.match_score,a.match_factors_json,a.injection_flag,
                    a.resume_filename,a.rejection_email_sent_at,a.rejection_email_error,a.applied_at,a.details_json,
                    CASE WHEN a.resume_key IS NOT NULL OR a.resume_blob IS NOT NULL THEN 1 ELSE 0 END AS has_resume,
                    u.name AS candidate_name,u.email AS candidate_email,j.title AS job_title,
                    j.department,j.location,j.manager_id FROM applications a JOIN users u ON u.id=a.user_id
                    JOIN jobs j ON j.id=a.job_id WHERE a.id=?""",(app_id,)).fetchone()
            if not row:self._json({"error":"Application not found."},HTTPStatus.NOT_FOUND);return
            if user["role"]=="candidate" and row["user_id"]!=user["id"]:
                self._json({"error":"Candidates can only view their own application details."},HTTPStatus.FORBIDDEN);return
            if user["role"]=="manager" and row["manager_id"]!=user["id"]:
                self._json({"error":"You can only review applications for requisitions assigned to you."},HTTPStatus.FORBIDDEN);return
            if user["role"]=="employee":
                self._json({"error":"Employee accounts cannot view candidate applications."},HTTPStatus.FORBIDDEN);return
            application_details=json.loads(row["details_json"])
            self._json({"application":{"id":row["id"],"stage":row["stage"],"match_score":row["match_score"],"match_factors":json.loads(row["match_factors_json"]),"injection_flag":bool(row["injection_flag"]),"has_resume":bool(row["has_resume"]),"resume_filename":row["resume_filename"],"rejection_email_sent_at":row["rejection_email_sent_at"],"rejection_email_pending":bool(row["rejection_email_error"]),"applied_at":row["applied_at"],"candidate_name":application_details.get("full_name") or row["candidate_name"],"candidate_email":application_details.get("email") or row["candidate_email"],"job_title":row["job_title"],"department":row["department"],"location":row["location"],"details":application_details}});return
        if path == "/api/audit":
            if user["role"] not in {"hr","manager"}:
                self._json({"error":"Only HR and assigned hiring managers can review the hiring audit trail."},HTTPStatus.FORBIDDEN);return
            with db() as conn:
                query="""SELECT e.*,u.name AS actor_name,a.user_id,j.manager_id FROM application_events e
                    JOIN users u ON u.id=e.actor_id JOIN applications a ON a.id=e.application_id JOIN jobs j ON j.id=a.job_id"""
                rows=conn.execute(query+ (" ORDER BY e.created_at DESC LIMIT 200" if user["role"]=="hr" else " WHERE j.manager_id=? ORDER BY e.created_at DESC LIMIT 200"),(user["id"],) if user["role"]=="manager" else ()).fetchall()
            self._json({"events":[{"application_id":r["application_id"],"actor":r["actor_name"],"old_stage":r["old_stage"],"new_stage":r["new_stage"],"note":r["note"],"created_at":r["created_at"]} for r in rows]});return
        if path == "/api/employee":
            if user["role"]!="employee" and user["role"]!="hr":
                self._json({"error":"Only employees can access their own employee profile."},HTTPStatus.FORBIDDEN);return
            if user["role"]=="employee":
                self._json({"profile":{"name":user["name"],"email":user["email"],"department":"Product & Technology","manager":"Jordan Lee","employee_id":"NC-2048","start_date":"2024-01-12","status":"Active"}});return
            with db() as conn:
                people=conn.execute("SELECT id,name,email,role,created_at FROM users WHERE role='employee' ORDER BY name").fetchall()
            self._json({"employees":[dict(r) for r in people]});return
        if path == "/api/model/status":
            if user["role"] not in {"hr","manager"}:
                self._json({"error":"Only HR and hiring managers can view screening model status."},HTTPStatus.FORBIDDEN);return
            model_dir=BASE/"ai"/"models"
            trained=all((model_dir/name).is_file() for name in ("ensemble.joblib","neural.pt","model-card.json"))
            if trained:
                try:
                    from ai.rank import _load_models
                    _load_models()
                except Exception:
                    trained=False
            self._json({"model": "trained ensemble" if trained else "explainable baseline", "trained":trained,"inference":"resume skill and education evidence plus application experience"});return
        if path.startswith("/api/"):
            self._json({"error":"Not found."},HTTPStatus.NOT_FOUND);return

    def do_POST(self) -> None:
        path=urlparse(self.path).path
        if path=="/api/login":
            try: data=self._body()
            except (ValueError,json.JSONDecodeError): self._json({"error":"Invalid sign-in request."},HTTPStatus.BAD_REQUEST);return
            email=str(data.get("email",""))[:254].strip().lower(); password=str(data.get("password",""))[:256]
            if not email or not password:
                self._json({"error":"Enter your email and password."},HTTPStatus.BAD_REQUEST);return
            throttle_key=(self.client_address[0] if self.client_address else "unknown")+":"+email
            attempts=[stamp for stamp in LOGIN_FAILURES.get(throttle_key,[]) if time.time()-stamp<LOGIN_WINDOW_SECONDS]
            LOGIN_FAILURES[throttle_key]=attempts
            if len(attempts)>=MAX_LOGIN_FAILURES:
                self._json({"error":"Sign-in is temporarily limited. Please try again in a few minutes."},HTTPStatus.TOO_MANY_REQUESTS);return
            with db() as conn:
                user=conn.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
                salt=bytes.fromhex(user["password_salt"]) if user else bytes.fromhex("d3b07384d113edec49eaa6238ad5ff00")
                expected=user["password_hash"] if user else "0"*64
                encoded=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,PASSWORD_ITERATIONS).hex()
                valid=hmac.compare_digest(encoded,expected)
                if not valid:
                    LOGIN_FAILURES[throttle_key].append(time.time())
                    self._json({"error":"That email and password combination was not recognized."},HTTPStatus.UNAUTHORIZED);return
                LOGIN_FAILURES.pop(throttle_key,None)
            try:
                token, expiry = _issue_session_token(int(user["id"]))
            except (RuntimeError, jwt.PyJWTError, TypeError, ValueError, OSError):
                self._json({"error":"Sign-in is unavailable because RS256 keys are not configured."},HTTPStatus.SERVICE_UNAVAILABLE);return
            csrf=secrets.token_urlsafe(24)
            with db() as conn:
                conn.execute("DELETE FROM sessions WHERE expires_at<?",(time.time(),))
                conn.execute("INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at) VALUES(?,?,?,?)",
                    (hashlib.sha256(token.encode()).hexdigest(),user["id"],hashlib.sha256(csrf.encode()).hexdigest(),expiry))
            self._headers(200);self.send_header("Set-Cookie",f"peoplecore_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_HOURS*3600}"+("; Secure" if COOKIE_SECURE else ""));
            raw=json.dumps({"user":public_user(user),"csrf":csrf}).encode();self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw);return
        if path == "/api/integrations/careers/applications":
            if not CAREERS_API_KEY:
                self._json({"error":"External careers intake is disabled until its integration key is configured."},HTTPStatus.SERVICE_UNAVAILABLE);return
            scheme, _, credential = self.headers.get("Authorization", "").partition(" ")
            if scheme.lower() != "bearer" or not credential or not hmac.compare_digest(credential, CAREERS_API_KEY):
                self._json({"error":"A valid careers integration credential is required."},HTTPStatus.UNAUTHORIZED);return
            try:
                data = self._body()
                app_id, score = self._submit_application(data, external=True)
            except ApplicationRequestError as exc:
                self._json({"error":str(exc)},exc.status);return
            except (ValueError, json.JSONDecodeError) as exc:
                self._json({"error":"Invalid careers application request."},HTTPStatus.BAD_REQUEST);return
            self._json({"id":app_id,"stage":"Submitted","match_score":score},HTTPStatus.CREATED);return
        user,csrf=self._require_user()
        if not user:return
        if not self._verify_write(csrf):return
        try:data=self._body()
        except (ValueError,json.JSONDecodeError):self._json({"error":"Invalid request body."},HTTPStatus.BAD_REQUEST);return
        if path=="/api/assessments":
            if user["role"] not in {"hr","manager"}:self._json({"error":"Only HR and hiring managers can create assessments."},HTTPStatus.FORBIDDEN);return
            try:job_id=int(data.get("job_id"));duration=int(data.get("duration_minutes",60))
            except (TypeError,ValueError):self._json({"error":"Choose a job and valid time limit."},HTTPStatus.BAD_REQUEST);return
            title=str(data.get("title","")).strip()[:180];instructions=str(data.get("instructions","")).strip()[:4000]
            delivery=str(data.get("delivery_mode","sequential"));questions=data.get("questions")
            if not title or delivery not in {"sequential","all_at_once"} or not 5<=duration<=360 or not isinstance(questions,list) or not 1<=len(questions)<=80:
                self._json({"error":"Provide a title, 1–80 questions, a valid delivery mode, and a 5–360 minute time limit."},HTTPStatus.BAD_REQUEST);return
            normalized=[];allowed_sections={"aptitude","reasoning","coding","intermediate_coding","advanced_coding"}
            allowed_types={"multiple_choice","short_answer","coding"};allowed_difficulties={"introductory","intermediate","advanced"}
            for index,item in enumerate(questions,1):
                if not isinstance(item,dict):self._json({"error":f"Question {index} is invalid."},HTTPStatus.BAD_REQUEST);return
                section=str(item.get("section",""));kind=str(item.get("question_type",""));difficulty=str(item.get("difficulty","intermediate"))
                prompt=str(item.get("prompt","")).strip()[:10000];starter=str(item.get("starter_code","")).strip()[:12000]
                try:points=int(item.get("points",1))
                except (TypeError,ValueError):points=0
                choices=item.get("choices",[]);correct=str(item.get("correct_option_id","")).strip()[:80] or None
                if section not in allowed_sections or kind not in allowed_types or difficulty not in allowed_difficulties or not prompt or not 1<=points<=100:
                    self._json({"error":f"Question {index} has invalid section, type, difficulty, prompt, or points."},HTTPStatus.BAD_REQUEST);return
                clean_choices=[]
                if kind=="multiple_choice":
                    if not isinstance(choices,list) or not 2<=len(choices)<=8:
                        self._json({"error":f"Question {index} needs 2–8 answer choices."},HTTPStatus.BAD_REQUEST);return
                    for choice in choices:
                        if not isinstance(choice,dict):continue
                        choice_id=str(choice.get("id",""))[:80].strip();choice_text=str(choice.get("text",""))[:1000].strip()
                        if choice_id and choice_text:clean_choices.append({"id":choice_id,"text":choice_text})
                    if len(clean_choices)<2 or len({x["id"] for x in clean_choices})!=len(clean_choices) or correct not in {x["id"] for x in clean_choices}:
                        self._json({"error":f"Question {index} needs unique choice IDs and a matching correct choice."},HTTPStatus.BAD_REQUEST);return
                else:correct=None;clean_choices=[]
                if kind=="coding" and section not in {"coding","intermediate_coding","advanced_coding"}:
                    self._json({"error":f"Question {index}: coding questions must use an intermediate or advanced coding section."},HTTPStatus.BAD_REQUEST);return
                normalized.append({"position":index,"section":section,"kind":kind,"difficulty":difficulty,"prompt":prompt,
                    "choices":clean_choices,"correct":correct,"starter":starter,"points":points})
            required_sections={"aptitude","reasoning","coding"}
            if not required_sections.issubset({q["section"] for q in normalized}):
                self._json({"error":"Include at least one aptitude, logical reasoning, and coding question."},HTTPStatus.BAD_REQUEST);return
            coding_levels={q["difficulty"] for q in normalized if q["section"]=="coding"}
            if not {"intermediate","advanced"}.issubset(coding_levels):
                self._json({"error":"Include both an intermediate and an advanced coding question."},HTTPStatus.BAD_REQUEST);return
            with db() as conn:
                job=conn.execute("SELECT id,manager_id FROM jobs WHERE id=?",(job_id,)).fetchone()
                if not job:self._json({"error":"The selected requisition was not found."},HTTPStatus.NOT_FOUND);return
                if user["role"]=="manager" and job["manager_id"]!=user["id"]:
                    self._json({"error":"You can only create assessments for requisitions assigned to you."},HTTPStatus.FORBIDDEN);return
                now=now_iso()
                created=conn.execute("""INSERT INTO assessments(job_id,created_by,title,instructions,delivery_mode,duration_minutes,status,created_at,updated_at)
                    VALUES(?,?,?,?,?,?,?,?,?)""",(job_id,user["id"],title,instructions,delivery,duration,"published",now,now))
                assessment_id=int(created.lastrowid)
                for item in normalized:
                    conn.execute("""INSERT INTO assessment_questions(assessment_id,position,section,question_type,difficulty,prompt,choices_json,correct_option_id,starter_code,points,created_at)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?)""",(assessment_id,item["position"],item["section"],item["kind"],item["difficulty"],item["prompt"],
                            json.dumps(item["choices"],ensure_ascii=False),item["correct"],item["starter"],item["points"],now))
            self._json({"id":assessment_id,"question_count":len(normalized),"status":"published"},HTTPStatus.CREATED);return
        assign_match=re.fullmatch(r"/api/assessments/(\d+)/assign",path)
        if assign_match:
            if user["role"] not in {"hr","manager"}:self._json({"error":"Only HR and hiring managers can assign assessments."},HTTPStatus.FORBIDDEN);return
            try:assessment_id=int(assign_match.group(1));application_ids=sorted({int(x) for x in data.get("application_ids",[])})
            except (TypeError,ValueError):self._json({"error":"Choose one or more valid applications."},HTTPStatus.BAD_REQUEST);return
            if not application_ids or len(application_ids)>200:self._json({"error":"Choose between 1 and 200 applications."},HTTPStatus.BAD_REQUEST);return
            due_at=str(data.get("due_at","")).strip()[:40] or None;assigned=0
            if due_at:
                try:
                    due=datetime.fromisoformat(due_at.replace("Z","+00:00"))
                    if due.tzinfo is None:due=due.replace(tzinfo=timezone.utc)
                    if due<=datetime.now(timezone.utc):raise ValueError
                except (TypeError,ValueError):self._json({"error":"Choose a future due date in a valid ISO date format."},HTTPStatus.BAD_REQUEST);return
            with db() as conn:
                assessment=conn.execute("SELECT job_id,status FROM assessments WHERE id=?",(assessment_id,)).fetchone()
                if not assessment:self._json({"error":"Assessment not found."},HTTPStatus.NOT_FOUND);return
                if assessment["status"]!="published":self._json({"error":"Only published assessments can be assigned."},HTTPStatus.CONFLICT);return
                job=conn.execute("SELECT manager_id FROM jobs WHERE id=?",(assessment["job_id"],)).fetchone()
                if user["role"]=="manager" and job["manager_id"]!=user["id"]:
                    self._json({"error":"You can only assign assessments for requisitions assigned to you."},HTTPStatus.FORBIDDEN);return
                for application_id in application_ids:
                    application=conn.execute("SELECT user_id,job_id,stage FROM applications WHERE id=?",(application_id,)).fetchone()
                    if not application or application["job_id"]!=assessment["job_id"]:
                        self._json({"error":"Every selected application must belong to the assessment’s requisition."},HTTPStatus.BAD_REQUEST);return
                    if application["stage"] in {"Hired","Rejected"}:
                        self._json({"error":"Completed applications cannot be assigned a new assessment."},HTTPStatus.CONFLICT);return
                    exists=conn.execute("SELECT id FROM assessment_assignments WHERE assessment_id=? AND application_id=?",(assessment_id,application_id)).fetchone()
                    if exists:continue
                    now=now_iso()
                    conn.execute("""INSERT INTO assessment_assignments(assessment_id,application_id,candidate_id,assigned_by,due_at,status,review_notes,created_at,updated_at)
                        VALUES(?,?,?,?,?,'assigned','',?,?)""",(assessment_id,application_id,application["user_id"],user["id"],due_at,now,now));assigned+=1
            self._json({"assigned_count":assigned},HTTPStatus.CREATED);return
        start_match=re.fullmatch(r"/api/assessments/assignments/(\d+)/start",path)
        if start_match:
            if user["role"]!="candidate":self._json({"error":"Only the assigned candidate can start this assessment."},HTTPStatus.FORBIDDEN);return
            assignment_id=int(start_match.group(1));consent=bool(data.get("activity_consent",False));now=now_iso()
            with db() as conn:
                assignment=conn.execute("SELECT candidate_id,status,started_at,due_at FROM assessment_assignments WHERE id=?",(assignment_id,)).fetchone()
                if not assignment:self._json({"error":"Assessment assignment not found."},HTTPStatus.NOT_FOUND);return
                if assignment["candidate_id"]!=user["id"]:self._json({"error":"Candidates can only start their own assessments."},HTTPStatus.FORBIDDEN);return
                if assignment["status"] not in {"assigned","in_progress"}:
                    self._json({"error":"This assessment is no longer available to start."},HTTPStatus.CONFLICT);return
                if assignment["status"]=="assigned" and assessment_time_expired(None,60,assignment["due_at"])[0]:
                    conn.execute("UPDATE assessment_assignments SET status='expired',updated_at=? WHERE id=?",(now,assignment_id))
                    self._json({"error":"The assessment due date has passed."},HTTPStatus.GONE);return
                if assignment["status"]=="assigned":
                    conn.execute("""UPDATE assessment_assignments SET status='in_progress',started_at=?,consent_version=?,consented_at=?,updated_at=? WHERE id=?""",
                        (now,"activity-v1" if consent else None,now if consent else None,now,assignment_id))
            self._json({"status":"in_progress","activity_monitoring":consent,"message":"Assessment started. Focus signals are advisory and will not decide your application."});return
        response_match=re.fullmatch(r"/api/assessments/assignments/(\d+)/responses",path)
        if response_match:
            if user["role"]!="candidate":self._json({"error":"Only the assigned candidate can submit assessment answers."},HTTPStatus.FORBIDDEN);return
            assignment_id=int(response_match.group(1))
            try:question_id=int(data.get("question_id"))
            except (TypeError,ValueError):self._json({"error":"Choose a valid assessment question."},HTTPStatus.BAD_REQUEST);return
            answer=str(data.get("response_text",""))[:50000];language=str(data.get("programming_language",""))[:32]
            advance=bool(data.get("advance",False))
            with db() as conn:
                assignment=conn.execute("""SELECT aa.candidate_id,aa.status,aa.current_position,aa.started_at,aa.due_at,
                    a.delivery_mode,a.duration_minutes
                    FROM assessment_assignments aa JOIN assessments a ON a.id=aa.assessment_id WHERE aa.id=?""",(assignment_id,)).fetchone()
                if not assignment:self._json({"error":"Assessment assignment not found."},HTTPStatus.NOT_FOUND);return
                if assignment["candidate_id"]!=user["id"]:self._json({"error":"Candidates can only answer their own assessments."},HTTPStatus.FORBIDDEN);return
                if assignment["status"]!="in_progress":self._json({"error":"Start the assessment before saving answers."},HTTPStatus.CONFLICT);return
                expired,due_expired=assessment_time_expired(assignment["started_at"],assignment["duration_minutes"],assignment["due_at"])
                if due_expired:
                    conn.execute("UPDATE assessment_assignments SET status='expired',updated_at=? WHERE id=?",(now_iso(),assignment_id))
                    self._json({"error":"The assessment due date passed before the answer was saved."},HTTPStatus.GONE);return
                if expired:self._json({"error":"The time limit has ended. Submit the answers already saved."},HTTPStatus.CONFLICT);return
                question=conn.execute("SELECT id,position,question_type FROM assessment_questions WHERE id=? AND assessment_id=(SELECT assessment_id FROM assessment_assignments WHERE id=?)",(question_id,assignment_id)).fetchone()
                if not question:self._json({"error":"That question does not belong to this assessment."},HTTPStatus.BAD_REQUEST);return
                if assignment["delivery_mode"]=="sequential" and question["position"]!=assignment["current_position"]:
                    self._json({"error":"Sequential assessments accept answers one question at a time."},HTTPStatus.CONFLICT);return
                saved=now_iso()
                previous=conn.execute("SELECT id FROM assessment_responses WHERE assignment_id=? AND question_id=?",(assignment_id,question_id)).fetchone()
                if previous:
                    conn.execute("UPDATE assessment_responses SET response_text=?,programming_language=?,saved_at=? WHERE assignment_id=? AND question_id=?",(answer,language,saved,assignment_id,question_id))
                else:
                    conn.execute("INSERT INTO assessment_responses(assignment_id,question_id,response_text,programming_language,saved_at) VALUES(?,?,?,?,?)",(assignment_id,question_id,answer,language,saved))
                if assignment["delivery_mode"]=="sequential" and advance:
                    conn.execute("UPDATE assessment_assignments SET current_position=?,updated_at=? WHERE id=?",(int(question["position"])+1,saved,assignment_id))
            self._json({"saved":True,"saved_at":saved});return
        event_match=re.fullmatch(r"/api/assessments/assignments/(\d+)/events",path)
        if event_match:
            if user["role"]!="candidate":self._json({"error":"Only a candidate can report their assessment activity."},HTTPStatus.FORBIDDEN);return
            assignment_id=int(event_match.group(1));event_type=str(data.get("event_type",""))
            allowed_events={"visibility_hidden","window_blur","pointer_exit","modifier_key","tab_switch_shortcut","clipboard_copy","clipboard_cut","clipboard_paste","restricted_shortcut","untrusted_input","fullscreen_exit","media_track_ended","media_track_muted","audio_activity"}
            if event_type not in allowed_events:self._json({"error":"Unsupported assessment activity event."},HTTPStatus.BAD_REQUEST);return
            with db() as conn:
                assignment=conn.execute("""SELECT aa.candidate_id,aa.status,aa.consented_at,aa.started_at,aa.due_at,a.duration_minutes
                    FROM assessment_assignments aa JOIN assessments a ON a.id=aa.assessment_id WHERE aa.id=?""",(assignment_id,)).fetchone()
                if not assignment:self._json({"error":"Assessment assignment not found."},HTTPStatus.NOT_FOUND);return
                if assignment["candidate_id"]!=user["id"]:self._json({"error":"Candidates can only report activity for their own assessment."},HTTPStatus.FORBIDDEN);return
                if assignment["status"]!="in_progress":self._json({"error":"Assessment activity is no longer being collected."},HTTPStatus.CONFLICT);return
                expired,due_expired=assessment_time_expired(assignment["started_at"],assignment["duration_minutes"],assignment["due_at"])
                if due_expired:
                    conn.execute("UPDATE assessment_assignments SET status='expired',updated_at=? WHERE id=?",(now_iso(),assignment_id))
                    self._json({"error":"The assessment due date has passed."},HTTPStatus.GONE);return
                if expired:self._json({"error":"The time limit has ended."},HTTPStatus.CONFLICT);return
                if assignment["consented_at"]:
                    existing=conn.execute("SELECT COUNT(*) AS n FROM assessment_events WHERE assignment_id=?",(assignment_id,)).fetchone()
                    if int(existing["n"])<500:
                        now=now_iso()
                        latest=conn.execute("SELECT occurred_at FROM assessment_events WHERE assignment_id=? AND event_type=? ORDER BY id DESC LIMIT 1",(assignment_id,event_type)).fetchone()
                        if not latest or latest["occurred_at"][:19]!=now[:19]:
                            conn.execute("INSERT INTO assessment_events(assignment_id,event_type,occurred_at,created_at) VALUES(?,?,?,?)",(assignment_id,event_type,now,now))
            self._json({"recorded":bool(assignment["consented_at"])});return
        submit_match=re.fullmatch(r"/api/assessments/assignments/(\d+)/submit",path)
        if submit_match:
            if user["role"]!="candidate":self._json({"error":"Only the assigned candidate can submit this assessment."},HTTPStatus.FORBIDDEN);return
            assignment_id=int(submit_match.group(1));now=now_iso()
            with db() as conn:
                assignment=conn.execute("""SELECT aa.candidate_id,aa.status,aa.started_at,aa.due_at,a.duration_minutes
                    FROM assessment_assignments aa JOIN assessments a ON a.id=aa.assessment_id WHERE aa.id=?""",(assignment_id,)).fetchone()
                if not assignment:self._json({"error":"Assessment assignment not found."},HTTPStatus.NOT_FOUND);return
                if assignment["candidate_id"]!=user["id"]:self._json({"error":"Candidates can only submit their own assessments."},HTTPStatus.FORBIDDEN);return
                if assignment["status"]!="in_progress":self._json({"error":"This assessment cannot be submitted in its current state."},HTTPStatus.CONFLICT);return
                expired,due_expired=assessment_time_expired(assignment["started_at"],assignment["duration_minutes"],assignment["due_at"])
                if due_expired:
                    conn.execute("UPDATE assessment_assignments SET status='expired',updated_at=? WHERE id=?",(now,assignment_id))
                    self._json({"error":"The assessment due date has passed."},HTTPStatus.GONE);return
                questions=conn.execute("""SELECT q.id,q.question_type,q.correct_option_id,q.points,r.response_text
                    FROM assessment_questions q LEFT JOIN assessment_responses r ON r.question_id=q.id AND r.assignment_id=?
                    WHERE q.assessment_id=(SELECT assessment_id FROM assessment_assignments WHERE id=?) ORDER BY q.position""",(assignment_id,assignment_id)).fetchall()
                max_score=sum(int(q["points"]) for q in questions)
                objective=sum(int(q["points"]) for q in questions if q["question_type"]=="multiple_choice" and q["response_text"] and q["response_text"].strip()==str(q["correct_option_id"] or ""))
                conn.execute("UPDATE assessment_assignments SET status='submitted',submitted_at=?,objective_score=?,max_score=?,updated_at=? WHERE id=?",(now,objective,max_score,now,assignment_id))
            self._json({"status":"submitted","objective_score":objective,"max_score":max_score,"message":"Assessment submitted for human review. Coding answers are not executed automatically."});return
        review_match=re.fullmatch(r"/api/assessments/assignments/(\d+)/review",path)
        if review_match:
            if user["role"] not in {"hr","manager"}:self._json({"error":"Only HR and hiring managers can review assessments."},HTTPStatus.FORBIDDEN);return
            assignment_id=int(review_match.group(1));notes=str(data.get("review_notes","")).strip()[:5000]
            try:score=int(data.get("reviewer_score"))
            except (TypeError,ValueError):self._json({"error":"Enter a valid human review score."},HTTPStatus.BAD_REQUEST);return
            with db() as conn:
                assignment=conn.execute("""SELECT aa.status,aa.max_score,j.manager_id FROM assessment_assignments aa
                    JOIN assessments a ON a.id=aa.assessment_id JOIN jobs j ON j.id=a.job_id WHERE aa.id=?""",(assignment_id,)).fetchone()
                if not assignment:self._json({"error":"Assessment assignment not found."},HTTPStatus.NOT_FOUND);return
                if user["role"]=="manager" and assignment["manager_id"]!=user["id"]:
                    self._json({"error":"You can only review assessments for requisitions assigned to you."},HTTPStatus.FORBIDDEN);return
                if assignment["status"] not in {"submitted","reviewed"}:self._json({"error":"Only submitted assessments can be reviewed."},HTTPStatus.CONFLICT);return
                if not 0<=score<=int(assignment["max_score"]):self._json({"error":f"Score must be between 0 and {assignment['max_score']}."},HTTPStatus.BAD_REQUEST);return
                now=now_iso();conn.execute("""UPDATE assessment_assignments SET status='reviewed',reviewer_score=?,review_notes=?,reviewed_by=?,reviewed_at=?,updated_at=? WHERE id=?""",(score,notes,user["id"],now,now,assignment_id))
            self._json({"status":"reviewed","reviewer_score":score,"message":"Human review saved. Continue with your organization’s normal hiring review."});return
        retry_email=re.fullmatch(r"/api/applications/(\d+)/rejection-email/retry",path)
        if retry_email:
            if user["role"]!="hr":self._json({"error":"Only HR can retry a rejection email."},HTTPStatus.FORBIDDEN);return
            app_id=int(retry_email.group(1))
            with db() as conn:
                row=conn.execute("""SELECT a.stage,a.details_json,a.rejection_email_sent_at,u.name AS user_name,u.email AS user_email,j.title
                    FROM applications a JOIN users u ON u.id=a.user_id JOIN jobs j ON j.id=a.job_id WHERE a.id=?""",(app_id,)).fetchone()
            if not row:self._json({"error":"Application not found."},HTTPStatus.NOT_FOUND);return
            if row["stage"]!="Rejected":self._json({"error":"The application must be marked Rejected by HR before sending a notice."},HTTPStatus.CONFLICT);return
            if row["rejection_email_sent_at"]:self._json({"status":"sent","message":"Rejection email was already sent."});return
            details=json.loads(row["details_json"])
            sent,error=send_rejection_email(details.get("full_name") or row["user_name"],details.get("email") or row["user_email"],row["title"])
            with db() as conn:
                if sent:conn.execute("UPDATE applications SET rejection_email_sent_at=?,rejection_email_error=NULL WHERE id=?",(now_iso(),app_id))
                else:conn.execute("UPDATE applications SET rejection_email_error=? WHERE id=?",(error[:500],app_id))
            self._json({"status":"sent" if sent else "pending","message":"Rejection email sent." if sent else "Email delivery failed; check SMTP configuration and retry."});return
        if path=="/api/logout":
            cookie=SimpleCookie();cookie.load(self.headers.get("Cookie",""));m=cookie.get("peoplecore_session")
            if m:
                with db() as conn:conn.execute("DELETE FROM sessions WHERE token_hash=?",(hashlib.sha256(m.value.encode()).hexdigest(),))
            self._headers(200);self.send_header("Set-Cookie","peoplecore_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"+("; Secure" if COOKIE_SECURE else ""));self.send_header("Content-Length","2");self.end_headers();self.wfile.write(b"{}");return
        if path=="/api/jobs":
            if user["role"]!="hr":self._json({"error":"Only HR can create and publish requisitions."},HTTPStatus.FORBIDDEN);return
            title=str(data.get("title","")).strip()[:120]
            department=str(data.get("department","")).strip()[:80]
            location=str(data.get("location","")).strip()[:120]
            work_type=str(data.get("work_type","")).strip()[:40]
            description=str(data.get("description","")).strip()[:4000]
            skills=sorted({x.strip()[:60] for x in str(data.get("skills","")).split(",") if x.strip()})
            try:min_years=float(data.get("min_years",0))
            except (TypeError,ValueError):self._json({"error":"Minimum experience must be a number of years."},HTTPStatus.BAD_REQUEST);return
            education=str(data.get("minimum_education","No specific requirement"))
            if not title or not department or not location or not description or not skills or not math.isfinite(min_years) or min_years<0 or min_years>60:
                self._json({"error":"Complete each required requisition field with valid values."},HTTPStatus.BAD_REQUEST);return
            if education not in {"No specific requirement","High school","Associate degree","Bachelor's degree","Master's degree","Doctorate"}:
                self._json({"error":"Choose a valid minimum education requirement."},HTTPStatus.BAD_REQUEST);return
            try:manager_id=int(data.get("manager_id"))
            except (TypeError,ValueError):self._json({"error":"Assign a hiring manager."},HTTPStatus.BAD_REQUEST);return
            with db() as conn:
                if not conn.execute("SELECT 1 FROM users WHERE id=? AND role='manager'",(manager_id,)).fetchone():
                    self._json({"error":"Choose an active hiring manager."},HTTPStatus.BAD_REQUEST);return
                cur=conn.execute("""INSERT INTO jobs(title,department,location,work_type,description,skills_json,min_years,minimum_education,experience_label,status,manager_id,created_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",(title,department,location,work_type,description,json.dumps(skills),min_years,education,f"{min_years:g}+ years","Open",manager_id,now_iso()))
                job_id=int(cur.lastrowid)
            self._json({"id":job_id,"status":"Open"},HTTPStatus.CREATED);return
        if path in {"/api/applications","/api/careers/applications"}:
            if user["role"]!="candidate":self._json({"error":"Only candidate accounts can submit applications."},HTTPStatus.FORBIDDEN);return
            try:
                app_id, score = self._submit_application(data, candidate_id=int(user["id"]))
            except ApplicationRequestError as exc:
                self._json({"error":str(exc)},exc.status);return
            self._json({"id":app_id,"stage":"Submitted","match_score":score},HTTPStatus.CREATED);return
        if path.startswith("/api/"):
            self._json({"error":"Not found."},HTTPStatus.NOT_FOUND);return
        self._json({"error":"Not found."},HTTPStatus.NOT_FOUND)

    def do_PUT(self) -> None:
        path=urlparse(self.path).path
        user,csrf=self._require_user()
        if not user:return
        match=re.fullmatch(r"/api/applications/(\d+)/resume",path)
        if not match:self._json({"error":"Not found."},HTTPStatus.NOT_FOUND);return
        if user["role"]!="candidate":self._json({"error":"Only candidates can update their own resumes."},HTTPStatus.FORBIDDEN);return
        if not self._verify_write(csrf):return
        try:data=self._body()
        except (ValueError,json.JSONDecodeError):self._json({"error":"Invalid resume update request."},HTTPStatus.BAD_REQUEST);return
        if not isinstance(data,dict):self._json({"error":"Invalid resume update request."},HTTPStatus.BAD_REQUEST);return
        try:payload,filename,extension,content_type=parse_resume_upload(data.get("resume_file"))
        except ValueError as exc:self._json({"error":str(exc)},HTTPStatus.BAD_REQUEST);return
        try:
            from ai.resume_features import extract_resume_text
            resume_text=extract_resume_text(payload,extension)
        except RuntimeError as exc:
            self._json({"error":str(exc)},HTTPStatus.SERVICE_UNAVAILABLE);return
        except ValueError as exc:
            self._json({"error":str(exc)},HTTPStatus.BAD_REQUEST);return

        import s3_storage
        new_key=None
        resume_blob=None
        old_key=None
        with db() as conn:
            row=conn.execute("""SELECT a.user_id,a.job_id,a.stage,a.details_json,a.resume_key,
                    j.skills_json,j.min_years,j.minimum_education
                FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.id=?""",(int(match.group(1)),)).fetchone()
            if not row:
                self._json({"error":"Application not found."},HTTPStatus.NOT_FOUND);return
            if row["user_id"]!=user["id"]:
                self._json({"error":"Candidates can only update resumes attached to their own applications."},HTTPStatus.FORBIDDEN);return
            if row["stage"] in {"Hired","Rejected"}:
                self._json({"error":"Resume updates are closed for completed applications."},HTTPStatus.CONFLICT);return
            if s3_storage.status()["enabled"]:
                try:new_key=s3_storage.upload_resume(payload,extension,content_type)
                except Exception:
                    self._json({"error":"Resume upload to the configured private bucket failed."},HTTPStatus.BAD_GATEWAY);return
            else:
                resume_blob=compress_resume(payload)
            details=json.loads(row["details_json"])
            score,factors=score_profile(details,json.loads(row["skills_json"]),float(row["min_years"]),row["minimum_education"],resume_text)
            combined=details.get("experience_summary","")+" "+details.get("cover_letter","")
            injection=bool(INJECTION_RE.search(combined+" "+resume_text))
            old_key=row["resume_key"]
            conn.execute("""UPDATE applications SET resume_key=?,resume_blob=?,resume_filename=?,resume_content_type=?,
                    match_score=?,match_factors_json=?,injection_flag=? WHERE id=?""",
                (new_key,resume_blob,filename,content_type,score,json.dumps(factors),int(injection),int(match.group(1))))
            conn.execute("""INSERT INTO application_events(application_id,actor_id,old_stage,new_stage,note,created_at)
                VALUES(?,?,?,?,?,?)""",(int(match.group(1)),user["id"],row["stage"],row["stage"],"Candidate updated resume",now_iso()))
        if old_key:
            try:s3_storage.delete_resume(old_key)
            except Exception:pass
        self._json({"id":int(match.group(1)),"resume_filename":filename,"match_score":score,"stage":row["stage"]})

    def do_PATCH(self) -> None:
        path=urlparse(self.path).path
        user,csrf=self._require_user()
        if not user:return
        match=re.fullmatch(r"/api/applications/(\d+)",path)
        if not match:self._json({"error":"Not found."},HTTPStatus.NOT_FOUND);return
        if user["role"] not in {"hr","manager"}:self._json({"error":"Only HR and hiring managers can update application stages."},HTTPStatus.FORBIDDEN);return
        if not self._verify_write(csrf):return
        try:data=self._body()
        except (ValueError,json.JSONDecodeError):self._json({"error":"Invalid request body."},HTTPStatus.BAD_REQUEST);return
        new_stage=data.get("stage")
        if new_stage not in STAGES:self._json({"error":"Choose a valid application stage."},HTTPStatus.BAD_REQUEST);return
        if user["role"]=="manager" and new_stage not in {"Screening","Shortlisted","Interview"}:
            self._json({"error":"Hiring managers can move assigned candidates through screening, shortlist and interview. HR manages offers and final decisions."},HTTPStatus.FORBIDDEN);return
        app_id=int(match.group(1))
        rejection_candidate=None
        rejection_email_status="not_applicable"
        with db() as conn:
            q="""SELECT a.stage,a.details_json,a.rejection_email_sent_at,j.manager_id,j.title,
                       u.name AS user_name,u.email AS user_email
                FROM applications a JOIN jobs j ON j.id=a.job_id JOIN users u ON u.id=a.user_id WHERE a.id=?"""
            row=conn.execute(q,(app_id,)).fetchone()
            if not row:self._json({"error":"Application not found."},HTTPStatus.NOT_FOUND);return
            if user["role"]=="manager" and row["manager_id"]!=user["id"]:
                self._json({"error":"You can only review applications for requisitions assigned to you."},HTTPStatus.FORBIDDEN);return
            old_stage=row["stage"]
            if old_stage!=new_stage:
                conn.execute("UPDATE applications SET stage=? WHERE id=?",(new_stage,app_id))
                conn.execute("INSERT INTO application_events(application_id,actor_id,old_stage,new_stage,note,created_at) VALUES(?,?,?,?,?,?)",(app_id,user["id"],old_stage,new_stage,"Stage updated by hiring team",now_iso()))
            if user["role"]=="hr" and new_stage=="Rejected" and not row["rejection_email_sent_at"]:
                details=json.loads(row["details_json"])
                rejection_candidate=(details.get("full_name") or row["user_name"],details.get("email") or row["user_email"],row["title"])
        if rejection_candidate:
            sent,email_error=send_rejection_email(*rejection_candidate)
            with db() as conn:
                if sent:
                    conn.execute("UPDATE applications SET rejection_email_sent_at=?,rejection_email_error=NULL WHERE id=?",(now_iso(),app_id))
                    rejection_email_status="sent"
                else:
                    conn.execute("UPDATE applications SET rejection_email_error=? WHERE id=?",(email_error[:500],app_id))
                    rejection_email_status="pending"
        self._json({"id":app_id,"stage":new_stage,"rejection_email_status":rejection_email_status,
            "message":"Rejection email sent." if rejection_email_status=="sent" else "Application stage updated. Rejection email is pending SMTP configuration or delivery." if rejection_email_status=="pending" else "Application stage updated."})

    def do_OPTIONS(self) -> None:
        path=urlparse(self.path).path
        if path=="/api/careers/jobs":
            self._headers(HTTPStatus.NO_CONTENT);self.send_header("Allow","GET, OPTIONS");self.end_headers();return
        if path=="/api/integrations/careers/applications":
            if not CAREERS_API_KEY:
                self._json({"error":"External careers intake is disabled until its integration key is configured."},HTTPStatus.SERVICE_UNAVAILABLE);return
            scheme,_,credential=self.headers.get("Authorization","").partition(" ")
            if scheme.lower()!="bearer" or not credential or not hmac.compare_digest(credential,CAREERS_API_KEY):
                self._json({"error":"A valid careers integration credential is required."},HTTPStatus.UNAUTHORIZED);return
            self._json({"error":"Cross-origin browser access is not enabled for the server-to-server careers integration."},HTTPStatus.METHOD_NOT_ALLOWED);return
        if path.startswith("/api/"):
            user,_=self._require_user()
            if not user:return
            self._json({"error":"Method not allowed."},HTTPStatus.METHOD_NOT_ALLOWED);return
        self._headers(HTTPStatus.NO_CONTENT);self.send_header("Allow","GET, HEAD, OPTIONS");self.end_headers()

    def do_HEAD(self) -> None:
        path=urlparse(self.path).path
        if path.startswith("/api/") and path!="/api/careers/jobs":
            if path=="/api/integrations/careers/applications":
                scheme,_,credential=self.headers.get("Authorization","").partition(" ")
                if not CAREERS_API_KEY or scheme.lower()!="bearer" or not credential or not hmac.compare_digest(credential,CAREERS_API_KEY):
                    self._headers(HTTPStatus.UNAUTHORIZED);self.send_header("Content-Length","0");self.end_headers();return
            else:
                user,_=self._session()
                if not user:
                    self._headers(HTTPStatus.UNAUTHORIZED);self.send_header("Content-Length","0");self.end_headers();return
        self._headers(HTTPStatus.METHOD_NOT_ALLOWED);self.send_header("Allow","GET, POST, PUT, PATCH, OPTIONS");self.send_header("Content-Length","0");self.end_headers()

    def do_DELETE(self) -> None:
        path=urlparse(self.path).path
        if path.startswith("/api/") and path!="/api/careers/jobs":
            if path=="/api/integrations/careers/applications":
                scheme,_,credential=self.headers.get("Authorization","").partition(" ")
                if not CAREERS_API_KEY or scheme.lower()!="bearer" or not credential or not hmac.compare_digest(credential,CAREERS_API_KEY):
                    self._json({"error":"A valid careers integration credential is required."},HTTPStatus.UNAUTHORIZED);return
            else:
                user,_=self._require_user()
                if not user:return
        self._json({"error":"Method not allowed."},HTTPStatus.METHOD_NOT_ALLOWED)

    def _static(self,path: str) -> None:
        decoded=unquote(path)
        if decoded in ("/","/index.html"): target=BASE/"index.html"
        elif decoded in ("/app.js","/styles.css","/modal.css","/job-summary.css"): target=BASE/decoded.lstrip("/")
        else:
            self._headers(HTTPStatus.NOT_FOUND,"text/plain; charset=utf-8");self.end_headers();return
        if not target.is_file():self._headers(HTTPStatus.NOT_FOUND,"text/plain; charset=utf-8");self.end_headers();return
        data=target.read_bytes();ctype="text/javascript; charset=utf-8" if target.suffix==".js" else "text/css; charset=utf-8" if target.suffix==".css" else "text/html; charset=utf-8"
        self._headers(200,ctype);self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)


def main() -> None:
    init_db()
    server=ThreadingHTTPServer((HOST,PORT),Handler)
    print(f"PeopleCore is running at http://{HOST}:{PORT}")
    print("Demo accounts use password: People#2026")
    try:server.serve_forever()
    except KeyboardInterrupt:print("\nStopping PeopleCore.")
    finally:server.server_close()


if __name__=="__main__":
    main()
