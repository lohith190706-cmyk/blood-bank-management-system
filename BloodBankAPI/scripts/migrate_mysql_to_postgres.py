"""Hardened MySQL-to-PostgreSQL (Supabase) data migration script.

Features:
- Strictly read-only on source MySQL (SET SESSION TRANSACTION READ ONLY).
- Explicit conflict detection (no silent ON CONFLICT DO NOTHING).
- Single PostgreSQL transaction with pre-commit row-count & FK validation and full rollback on failure.
- Consistent NULL/empty-string normalization respecting PostgreSQL NOT NULL constraints.
- Identity sequence synchronization for both empty and populated tables.
- --dry-run mode to validate source data and destination readiness without writing.

Usage:
  Dry-run:  python scripts/migrate_mysql_to_postgres.py --dry-run
  Migrate:  python scripts/migrate_mysql_to_postgres.py
"""
import argparse
import os
import sys

import psycopg
import pymysql
from dotenv import load_dotenv

load_dotenv()

TABLES_IN_ORDER = [
    ("users", "user_id"),
    ("hospitals", "hospital_id"),
    ("recipients", "recipient_id"),
    ("donors", "donor_id"),
    ("blood_inventory", "inventory_id"),
    ("donations", "donation_id"),
    ("blood_requests", "request_id"),
]


def _empty_to_none(val):
    """Convert empty/whitespace-only strings to None for nullable PostgreSQL columns."""
    if isinstance(val, str) and val.strip() == "":
        return None
    return val


def sync_identity_sequence(pcur, table: str, pk: str) -> None:
    """Synchronize PostgreSQL identity sequence for empty or populated tables.

    - Empty tables (MAX is None): setval(..., 1, false) so the next ID is 1.
    - Populated tables: setval(..., max_id, true) so the next ID is max_id + 1.
    """
    pcur.execute(f"SELECT MAX({pk}) FROM {table}")
    max_id = pcur.fetchone()[0]
    if max_id is None:
        pcur.execute(f"SELECT setval(pg_get_serial_sequence('{table}', '{pk}'), 1, false)")
    else:
        pcur.execute(
            f"SELECT setval(pg_get_serial_sequence('{table}', '{pk}'), %s, true)",
            (max_id,),
        )


def validate_source_data(source_rows: dict[str, list[dict]]) -> None:
    """Validate PK uniqueness, FK integrity, and NOT NULL requirements on source data."""
    for table, pk in TABLES_IN_ORDER:
        rows = source_rows[table]
        seen_ids = set()
        for row in rows:
            pk_val = row.get(pk)
            if pk_val is None:
                raise ValueError(f"Source validation failed: NULL primary key in {table}.{pk}")
            if pk_val in seen_ids:
                raise ValueError(f"Source validation failed: duplicate {table}.{pk}={pk_val}")
            seen_ids.add(pk_val)

    valid_users = {r["user_id"] for r in source_rows["users"]}
    valid_hospitals = {r["hospital_id"] for r in source_rows["hospitals"]}
    valid_donors = {r["donor_id"] for r in source_rows["donors"]}
    valid_recipients = {r["recipient_id"] for r in source_rows["recipients"]}

    for row in source_rows["users"]:
        if row.get("created_at") is None:
            raise ValueError(f"Source validation failed: NULL users.created_at for user_id={row['user_id']}")

    for row in source_rows["recipients"]:
        hid = row.get("hospital_id")
        if hid is not None and hid not in valid_hospitals:
            raise ValueError(
                f"FK violation in source: recipients.recipient_id={row['recipient_id']} "
                f"references missing hospital_id={hid}"
            )

    for row in source_rows["donations"]:
        did = row.get("donor_id")
        if did is not None and did not in valid_donors:
            raise ValueError(
                f"FK violation in source: donations.donation_id={row['donation_id']} "
                f"references missing donor_id={did}"
            )

    for row in source_rows["blood_requests"]:
        if row.get("request_date") is None:
            raise ValueError(
                f"Source validation failed: NULL blood_requests.request_date for request_id={row['request_id']}"
            )
        rid = row.get("recipient_id")
        if rid is not None and rid not in valid_recipients:
            raise ValueError(
                f"FK violation in source: blood_requests.request_id={row['request_id']} "
                f"references missing recipient_id={rid}"
            )
        if "user_id" in row and row["user_id"] is not None and row["user_id"] not in valid_users:
            raise ValueError(
                f"FK violation in source: blood_requests.request_id={row['request_id']} "
                f"references missing user_id={row['user_id']}"
            )


def load_mysql_source(mcur) -> dict[str, list[dict]]:
    """Read all 7 tables from MySQL inside a strictly read-only transaction."""
    mcur.execute("SET SESSION TRANSACTION READ ONLY")
    source_rows: dict[str, list[dict]] = {}
    for table, pk in TABLES_IN_ORDER:
        mcur.execute(f"SELECT * FROM `{table}` ORDER BY `{pk}` ASC")
        source_rows[table] = mcur.fetchall()
    return source_rows


def migrate(dry_run: bool = False) -> None:
    pg_url = os.getenv("TARGET_POSTGRES_URL") or os.getenv("DATABASE_URL")
    if not pg_url:
        print("ERROR: Set TARGET_POSTGRES_URL or DATABASE_URL before running migration.")
        sys.exit(1)

    mysql_conn = pymysql.connect(
        host=os.getenv("SOURCE_MYSQL_HOST", "localhost"),
        port=int(os.getenv("SOURCE_MYSQL_PORT", "3306")),
        user=os.getenv("SOURCE_MYSQL_USER", "root"),
        password=os.getenv("SOURCE_MYSQL_PASSWORD", ""),
        database=os.getenv("SOURCE_MYSQL_DB", "bloodbank_db"),
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=10,
    )

    pg_conn = psycopg.connect(
        pg_url,
        sslmode=os.getenv("DB_SSLMODE", "require"),
        connect_timeout=15,
    )

    try:
        with mysql_conn.cursor() as mcur:
            source_rows = load_mysql_source(mcur)

        validate_source_data(source_rows)

        with pg_conn.cursor() as pcur:
            if dry_run:
                pcur.execute("SET TRANSACTION READ ONLY")

            # Verify destination tables exist and are empty before inserting
            for table, _ in TABLES_IN_ORDER:
                pcur.execute(f"SELECT COUNT(*) FROM public.{table}")
                existing_count = pcur.fetchone()[0]
                if existing_count != 0:
                    raise RuntimeError(
                        f"Destination table '{table}' is not empty ({existing_count} rows); "
                        "aborting to avoid silent conflicts."
                    )

            if dry_run:
                print("=== DRY-RUN VALIDATION PASSED (NO RECORDS INSERTED) ===")
                total = 0
                for table, _ in TABLES_IN_ORDER:
                    cnt = len(source_rows[table])
                    total += cnt
                    print(f"  {table}: source={cnt}, destination=0 [READY]")
                print(f"Total validated records: {total}")
                return

            # 1. users (preserve legacy password hashes verbatim; never print or alter)
            for row in source_rows["users"]:
                pcur.execute(
                    """
                    INSERT INTO users
                    (user_id, username, password, role, name, email, phone, blood_group, city, verified, created_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    """,
                    (
                        row["user_id"],
                        _empty_to_none(row.get("username")),
                        row["password"],
                        _empty_to_none(row.get("role")) or "donor",
                        _empty_to_none(row.get("name")),
                        _empty_to_none(row.get("email")),
                        _empty_to_none(row.get("phone")),
                        _empty_to_none(row.get("blood_group")),
                        _empty_to_none(row.get("city")),
                        bool(row.get("verified")),
                        row["created_at"],
                    ),
                )

            # 2. hospitals
            for row in source_rows["hospitals"]:
                pcur.execute(
                    """
                    INSERT INTO hospitals (hospital_id, hospital_name, address, phone)
                    VALUES (%s,%s,%s,%s)
                    """,
                    (
                        row["hospital_id"],
                        _empty_to_none(row.get("hospital_name")),
                        _empty_to_none(row.get("address")),
                        _empty_to_none(row.get("phone")),
                    ),
                )

            # 3. recipients
            for row in source_rows["recipients"]:
                pcur.execute(
                    """
                    INSERT INTO recipients (recipient_id, name, blood_group, phone, hospital_id)
                    VALUES (%s,%s,%s,%s,%s)
                    """,
                    (
                        row["recipient_id"],
                        _empty_to_none(row.get("name")),
                        _empty_to_none(row.get("blood_group")),
                        _empty_to_none(row.get("phone")),
                        row.get("hospital_id"),
                    ),
                )

            # 4. donors
            for row in source_rows["donors"]:
                pcur.execute(
                    """
                    INSERT INTO donors (donor_id, name, age, gender, blood_group, phone, address, last_donation_date)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                    """,
                    (
                        row["donor_id"],
                        _empty_to_none(row.get("name")),
                        row.get("age"),
                        _empty_to_none(row.get("gender")),
                        _empty_to_none(row.get("blood_group")),
                        _empty_to_none(row.get("phone")),
                        _empty_to_none(row.get("address")),
                        row.get("last_donation_date"),
                    ),
                )

            # 5. blood_inventory
            for row in source_rows["blood_inventory"]:
                pcur.execute(
                    """
                    INSERT INTO blood_inventory (inventory_id, blood_group, units_available, expiry_date)
                    VALUES (%s,%s,%s,%s)
                    """,
                    (
                        row["inventory_id"],
                        _empty_to_none(row.get("blood_group")),
                        row.get("units_available"),
                        row.get("expiry_date"),
                    ),
                )

            # 6. donations
            for row in source_rows["donations"]:
                pcur.execute(
                    """
                    INSERT INTO donations (donation_id, donor_id, donation_date, units_donated)
                    VALUES (%s,%s,%s,%s)
                    """,
                    (
                        row["donation_id"],
                        row.get("donor_id"),
                        row.get("donation_date"),
                        row.get("units_donated"),
                    ),
                )

            # 7. blood_requests (preserve user_id only if column exists in source schema)
            for row in source_rows["blood_requests"]:
                src_user_id = row["user_id"] if "user_id" in row else None
                pcur.execute(
                    """
                    INSERT INTO blood_requests
                    (request_id, recipient_id, user_id, blood_group, units_required, request_date, status)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)
                    """,
                    (
                        row["request_id"],
                        row.get("recipient_id"),
                        src_user_id,
                        _empty_to_none(row.get("blood_group")),
                        row.get("units_required"),
                        row["request_date"],
                        _empty_to_none(row.get("status")) or "Pending",
                    ),
                )

            # Synchronize PostgreSQL identity sequences for all 7 tables
            for table, pk in TABLES_IN_ORDER:
                sync_identity_sequence(pcur, table, pk)

            # Verify row counts inside the transaction BEFORE commit
            summary = []
            for table, _ in TABLES_IN_ORDER:
                expected_cnt = len(source_rows[table])
                pcur.execute(f"SELECT COUNT(*) FROM public.{table}")
                actual_cnt = pcur.fetchone()[0]
                if actual_cnt != expected_cnt:
                    raise RuntimeError(
                        f"Row-count mismatch on '{table}': expected={expected_cnt}, actual={actual_cnt}"
                    )
                summary.append((table, expected_cnt, actual_cnt))

        pg_conn.commit()

        print("=== MIGRATION SUMMARY (COMMITTED) ===")
        total_migrated = 0
        for table, expected_cnt, actual_cnt in summary:
            total_migrated += actual_cnt
            print(f"  {table}: MySQL={expected_cnt}, Postgres={actual_cnt} [OK]")
        print(f"Total migrated records: {total_migrated}")

    except Exception:
        pg_conn.rollback()
        raise
    finally:
        mysql_conn.close()
        pg_conn.close()


def main():
    parser = argparse.ArgumentParser(description="Migrate bloodbank_db from MySQL to Supabase PostgreSQL.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate source data and destination readiness without inserting any records.",
    )
    args = parser.parse_args()
    migrate(dry_run=args.dry_run)


if __name__ == "__main__":
    main()
