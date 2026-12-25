import os
import re
import ssl
import pymysql
from pymysql.cursors import DictCursor


def _env(key: str, default: str = "") -> str:
    return os.environ.get(key, default).strip()


def get_tidb_config() -> dict:
    return {
        "host": _env("TIDB_HOST"),
        "port": int(_env("TIDB_PORT", "4000")),
        "user": _env("TIDB_USER"),
        "password": _env("TIDB_PASSWORD"),
        "database": _env("TIDB_DB", "techwings_erp"),
        "ca_path": _env("TIDB_CA_PATH"),
    }


def _ssl_context(ca_path: str) -> ssl.SSLContext:
    if ca_path and os.path.exists(ca_path):
        ctx = ssl.create_default_context(cafile=ca_path)
    else:
        ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def get_connection():
    cfg = get_tidb_config()
    if not cfg["host"] or not cfg["user"]:
        raise RuntimeError(
            "Missing TiDB environment variables. Set TIDB_HOST, TIDB_PORT, "
            "TIDB_USER, TIDB_PASSWORD, and TIDB_DB."
        )

    return pymysql.connect(
        host=cfg["host"],
        port=cfg["port"],
        user=cfg["user"],
        password=cfg["password"],
        database=cfg["database"],
        charset="utf8mb4",
        cursorclass=DictCursor,
        autocommit=False,
        ssl=_ssl_context(cfg["ca_path"]),
        connect_timeout=15,
        read_timeout=30,
        write_timeout=30,
    )


def adapt_sql(sql: str) -> str:
    """Convert SQLite-style placeholders/idioms for TiDB (MySQL-compatible)."""
    converted = re.sub(r"\bINSERT\s+OR\s+IGNORE\s+INTO\b", "INSERT IGNORE INTO", sql, flags=re.IGNORECASE)
    converted = re.sub(r"\bINSERT\s+OR\s+REPLACE\s+INTO\b", "REPLACE INTO", sql, flags=re.IGNORECASE)
    converted = converted.replace("?", "%s")
    return converted


class DBResult:
    def __init__(self, cursor):
        self._cursor = cursor
        self.lastrowid = cursor.lastrowid
        self.rowcount = cursor.rowcount

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()


class TiDBSession:
    def __init__(self):
        self.conn = get_connection()

    def execute(self, sql: str, params=None) -> DBResult:
        query = adapt_sql(sql)
        cursor = self.conn.cursor()
        cursor.execute(query, params or ())
        return DBResult(cursor)

    def executemany(self, sql: str, seq_of_params) -> DBResult:
        query = adapt_sql(sql)
        cursor = self.conn.cursor()
        cursor.executemany(query, seq_of_params)
        return DBResult(cursor)

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass
