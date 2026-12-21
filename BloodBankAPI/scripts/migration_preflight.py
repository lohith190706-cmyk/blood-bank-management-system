"""Strictly read-only preflight check before MySQL-to-Supabase data migration.

Verifies:
- .env presence (without printing credentials or secrets)
- Local MySQL bloodbank_db read-only access and row counts for all 7 tables
- Supabase PostgreSQL SSL read-only access, all 9 tables, and 0-row state
- Foreign-key relationships in both source and destination

Usage:
  python scripts/migration_preflight.py
"""
import os
import sys

import psycopg
import pymysql
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ENV_PATH = os.path.join(BASE_DIR, ".env")
load_dotenv(ENV_PATH)

APP_TABLES = [
    "users",
    "donors",
    "blood_inventory",
    "blood_requests",
    "hospitals",
    "recipients",
    "donations",
]
ALL_PG_TABLES = APP_TABLES + ["refresh_tokens", "audit_logs"]


def main() -> int:
    blockers = []

    print("=== 1. ENVIRONMENT CHECK (NO SECRETS PRINTED) ===")
    db_url = os.getenv("DATABASE_URL", "").strip()
    jwt_secret = os.getenv("JWT_SECRET_KEY", "").strip()
    print(f"  .env exists: {os.path.exists(ENV_PATH)}")
    print(f"  DATABASE_URL set: {bool(db_url)}")
    print(f"  DATABASE_URL has sslmode: {'sslmode=' in db_url}")
    print(f"  JWT_SECRET_KEY set: {bool(jwt_secret)}")
    if not db_url:
        blockers.append("DATABASE_URL is missing in .env")

    print("\n=== 2. MYSQL SOURCE READ-ONLY CHECK ===")
    mysql_counts = {}
    try:
        mconn = pymysql.connect(
            host=os.getenv("SOURCE_MYSQL_HOST", "localhost"),
            port=int(os.getenv("SOURCE_MYSQL_PORT", "3306")),
            user=os.getenv("SOURCE_MYSQL_USER", "root"),
            password=os.getenv("SOURCE_MYSQL_PASSWORD", ""),
            database=os.getenv("SOURCE_MYSQL_DB", "bloodbank_db"),
            cursorclass=pymysql.cursors.DictCursor,
            connect_timeout=10,
        )
        with mconn.cursor() as mcur:
            mcur.execute("SET SESSION TRANSACTION READ ONLY")
            for table in APP_TABLES:
                mcur.execute(f"SELECT COUNT(*) AS cnt FROM `{table}`")
                cnt = mcur.fetchone()["cnt"]
                mysql_counts[table] = cnt
                print(f"  MySQL {table}: {cnt}")

            mcur.execute(
                """
                SELECT TABLE_NAME, COLUMN_NAME, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME
                FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE
                WHERE TABLE_SCHEMA = %s AND REFERENCED_TABLE_NAME IS NOT NULL
                ORDER BY TABLE_NAME, COLUMN_NAME
                """,
                (os.getenv("SOURCE_MYSQL_DB", "bloodbank_db"),),
            )
            mysql_fks = mcur.fetchall()
            print(f"  MySQL foreign keys ({len(mysql_fks)}):")
            for fk in mysql_fks:
                print(
                    f"    - {fk['TABLE_NAME']}.{fk['COLUMN_NAME']} -> "
                    f"{fk['REFERENCED_TABLE_NAME']}.{fk['REFERENCED_COLUMN_NAME']}"
                )

            # Check for unmapped blood_requests.recipient_id values
            mcur.execute(
                """
                SELECT COUNT(*) AS orphan_count
                FROM blood_requests br
                LEFT JOIN recipients r ON br.recipient_id = r.recipient_id
                WHERE br.recipient_id IS NOT NULL AND r.recipient_id IS NULL
                """
            )
            orphan_cnt = mcur.fetchone()["orphan_count"]
            print(f"  Orphan blood_requests.recipient_id rows: {orphan_cnt}")
        mconn.close()
    except Exception as exc:
        msg = f"MySQL connection failed: {type(exc).__name__}"
        print(f"  ERROR: {msg}")
        blockers.append(msg)

    print("\n=== 3. SUPABASE POSTGRESQL READ-ONLY CHECK ===")
    if db_url:
        try:
            conninfo = db_url
            if "sslmode=" not in conninfo:
                sep = "&" if "?" in conninfo else "?"
                conninfo = f"{conninfo}{sep}sslmode=require"

            with psycopg.connect(conninfo, connect_timeout=15) as pconn:
                with pconn.cursor() as pcur:
                    pcur.execute("SET TRANSACTION READ ONLY")
                    pcur.execute(
                        """
                        SELECT table_name
                        FROM information_schema.tables
                        WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
                        ORDER BY table_name
                        """
                    )
                    pg_tables = [row[0] for row in pcur.fetchall()]
                    missing = [t for t in ALL_PG_TABLES if t not in pg_tables]
                    print(f"  Supabase public tables ({len(pg_tables)}): {pg_tables}")
                    print(f"  Missing required tables: {missing}")
                    if missing:
                        blockers.append(f"Missing Supabase tables: {missing}")

                    for table in APP_TABLES:
                        if table in pg_tables:
                            pcur.execute(f"SELECT COUNT(*) FROM public.{table}")
                            cnt = pcur.fetchone()[0]
                            print(f"  Supabase {table}: {cnt}")
                            if cnt != 0:
                                blockers.append(
                                    f"Supabase table '{table}' is not empty ({cnt} rows)"
                                )

                    pcur.execute(
                        """
                        SELECT
                            tc.table_name,
                            kcu.column_name,
                            ccu.table_name AS foreign_table_name,
                            ccu.column_name AS foreign_column_name
                        FROM information_schema.table_constraints AS tc
                        JOIN information_schema.key_column_usage AS kcu
                          ON tc.constraint_name = kcu.constraint_name
                         AND tc.table_schema = kcu.table_schema
                        JOIN information_schema.constraint_column_usage AS ccu
                          ON ccu.constraint_name = tc.constraint_name
                         AND ccu.table_schema = tc.table_schema
                        WHERE tc.constraint_type = 'FOREIGN KEY'
                          AND tc.table_schema = 'public'
                        ORDER BY tc.table_name, kcu.column_name
                        """
                    )
                    pg_fks = pcur.fetchall()
                    print(f"  Supabase foreign keys ({len(pg_fks)}):")
                    for tbl, col, ftbl, fcol in pg_fks:
                        print(f"    - {tbl}.{col} -> {ftbl}.{fcol}")
        except Exception as exc:
            msg = f"Supabase connection failed: {type(exc).__name__}"
            print(f"  ERROR: {msg}")
            blockers.append(msg)

    print("\n=== 4. PREFLIGHT SUMMARY ===")
    if blockers:
        print("  BLOCKERS FOUND:")
        for b in blockers:
            print(f"    - {b}")
        return 1

    print("  STATUS: READY FOR MIGRATION (0 blockers)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
