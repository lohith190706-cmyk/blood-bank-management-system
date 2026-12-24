import os
import sys
from contextlib import contextmanager
from datetime import date
from unittest.mock import MagicMock, patch

import bcrypt
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import app as api_module  # noqa: E402


@pytest.fixture()
def client():
    api_module.app.config["TESTING"] = True
    api_module._rate_limit_store.clear()
    api_module._login_attempts.clear()
    with api_module.app.test_client() as test_client:
        yield test_client


def _mock_pg_context(fetchone_vals=None, fetchall_vals=None, rowcount=1):
    cursor = MagicMock()
    if fetchone_vals is not None:
        if isinstance(fetchone_vals, list):
            cursor.fetchone.side_effect = fetchone_vals
        else:
            cursor.fetchone.return_value = fetchone_vals
    if fetchall_vals is not None:
        if isinstance(fetchall_vals, list) and all(isinstance(i, list) for i in fetchall_vals):
            cursor.fetchall.side_effect = fetchall_vals
        else:
            cursor.fetchall.return_value = fetchall_vals
    cursor.rowcount = rowcount

    conn = MagicMock()
    conn.cursor.return_value.__enter__ = lambda s: cursor
    conn.cursor.return_value.__exit__ = lambda s, *args: None

    @contextmanager
    def _ctx():
        yield conn

    return _ctx, conn, cursor


def test_build_conninfo_enforces_ssl_for_supabase(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@aws-0-ap-south-1.pooler.supabase.com:6543/postgres")
    monkeypatch.setenv("DB_SSLMODE", "require")
    conninfo = api_module._build_conninfo()
    assert "sslmode=require" in conninfo


def test_home_and_health(client):
    res = client.get("/")
    assert res.status_code == 200
    assert res.get_json()["success"] is True

    ctx, _, _ = _mock_pg_context(fetchone_vals={"ok": 1})
    with patch("app.get_connection", ctx):
        health = client.get("/health")
        assert health.status_code == 200
        assert health.get_json()["database"] == "connected"
        assert client.get("/api/v1/health").status_code == 200


def test_health_returns_503_when_db_down(client):
    @contextmanager
    def _failing_ctx():
        raise RuntimeError("Supabase unreachable")
        yield  # pragma: no cover

    with patch("app.get_connection", _failing_ctx):
        res = client.get("/health")
        assert res.status_code == 503
        assert res.get_json()["status"] == "unhealthy"


def test_register_uses_returning_boolean_and_null_empty_fields(client):
    ctx, conn, cursor = _mock_pg_context(fetchone_vals=[None, {"user_id": 15}])
    with patch("app.get_connection", ctx):
        res = client.post(
            "/register",
            json={
                "username": "newdonor",
                "password": "StrongPassword123",
                "name": "New Donor",
                "email": "",
                "phone": "",
                "blood_group": "O+",
                "city": "Mumbai",
            },
        )
        assert res.status_code == 201
        body = res.get_json()
        assert body["success"] is True
        assert body["user_id"] == 15

        # Verify INSERT used RETURNING user_id, None for empty email/phone, and False for verified
        insert_sql, insert_params = cursor.execute.call_args_list[1][0]
        assert "RETURNING user_id" in insert_sql
        assert insert_params[4] is None  # email
        assert insert_params[5] is None  # phone
        assert insert_params[8] is False  # verified
        conn.commit.assert_called_once()


def test_login_rejects_plaintext_and_issues_jwt_for_bcrypt(client):
    # Plaintext password rejected
    legacy_user = {
        "user_id": 1,
        "username": "admin",
        "password": "plaintext_password",
        "role": "admin",
        "name": "Admin",
        "email": None,
        "phone": None,
        "blood_group": "O+",
        "city": "Mumbai",
    }
    ctx1, _, _ = _mock_pg_context(fetchone_vals=legacy_user)
    with patch("app.get_connection", ctx1):
        assert client.post("/login", json={"username": "admin", "password": "plaintext_password"}).status_code == 401

    # Bcrypt password succeeds and persists SHA-256 refresh-token hash (not raw token)
    hashed = bcrypt.hashpw(b"StrongPass123!", bcrypt.gensalt()).decode("utf-8")
    valid_user = {**legacy_user, "user_id": 10, "username": "alice", "password": hashed, "role": "donor"}
    ctx2, conn2, cursor2 = _mock_pg_context(fetchone_vals=valid_user)
    with patch("app.get_connection", ctx2):
        res = client.post("/api/v1/auth/login", json={"username": "alice", "password": "StrongPass123!"})
        assert res.status_code == 200
        body = res.get_json()
        assert "access_token" in body
        assert "refresh_token" in body
        raw_refresh = body["refresh_token"]

        insert_sql, insert_params = cursor2.execute.call_args_list[1][0]
        assert "INSERT INTO refresh_tokens" in insert_sql
        assert insert_params[0] == 10
        assert insert_params[1] == api_module.hash_refresh_token(raw_refresh)
        assert insert_params[1] != raw_refresh
        conn2.commit.assert_called_once()


def test_donors_create_search_and_rbac_delete(client):
    # Unauthenticated add_donor blocked
    assert client.post("/add_donor", json={"name": "X", "blood_group": "O+"}).status_code == 401

    donor_token = api_module.create_access_token({"user_id": 2, "username": "bob", "role": "donor"})
    ctx_add, conn_add, cursor_add = _mock_pg_context(fetchone_vals={"donor_id": 25})
    with patch("app.get_connection", ctx_add):
        res = client.post(
            "/add_donor",
            headers={"Authorization": f"Bearer {donor_token}"},
            json={"name": "Bob", "age": 26, "gender": "Male", "blood_group": "O+", "phone": "9999999999", "address": "Pune"},
        )
        assert res.status_code == 201
        assert res.get_json()["donor_id"] == 25
        assert "RETURNING donor_id" in cursor_add.execute.call_args[0][0]
        conn_add.commit.assert_called_once()

    # Donor search
    ctx_search, _, _ = _mock_pg_context(fetchall_vals=[{
        "donor_id": 25,
        "name": "Bob",
        "age": 26,
        "gender": "Male",
        "blood_group": "O+",
        "phone": "9999999999",
        "address": "Pune",
        "last_donation_date": date(2026, 1, 10),
    }])
    with patch("app.get_connection", ctx_search):
        s_res = client.get("/search_donor/O+")
        assert s_res.status_code == 200
        assert s_res.get_json()[0]["last_donation_date"] == "2026-01-10"

    # RBAC delete_donor
    assert client.delete("/donor/25").status_code == 401
    assert client.delete("/donor/25", headers={"Authorization": f"Bearer {donor_token}"}).status_code == 403

    admin_token = api_module.create_access_token({"user_id": 1, "username": "admin", "role": "admin"})
    ctx_del, _, _ = _mock_pg_context(rowcount=1)
    with patch("app.get_connection", ctx_del):
        assert client.delete("/donor/25", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 200


def test_blood_request_uses_current_date_returning_and_safe_fk(client):
    token = api_module.create_access_token({"user_id": 5, "username": "u5", "role": "recipient"})
    # First fetchone checks recipients(recipient_id=5) -> None (not in recipients), second is RETURNING request_id
    ctx, conn, cursor = _mock_pg_context(fetchone_vals=[None, {"request_id": 77}])
    with patch("app.get_connection", ctx):
        res = client.post(
            "/request_blood",
            headers={"Authorization": f"Bearer {token}"},
            json={"blood_group": "A+", "units_required": 2, "recipient_id": 5},
        )
        assert res.status_code == 201
        assert res.get_json()["request_id"] == 77
        insert_sql, insert_params = cursor.execute.call_args_list[1][0]
        assert "CURRENT_DATE" in insert_sql
        assert "RETURNING request_id" in insert_sql
        assert insert_params[0] is None  # safe_recipient_id avoids FK crash
        assert insert_params[1] == 5     # user_id recorded
        conn.commit.assert_called_once()


def test_inventory_and_reports(client):
    ctx_inv, _, cursor_inv = _mock_pg_context(fetchall_vals=[
        {
            "inventory_id": 1,
            "blood_group": "A+",
            "units_available": 50,
            "expiry_date": date(2026, 12, 31),
            "stock_status": "Valid",
        },
        {
            "inventory_id": 2,
            "blood_group": "B+",
            "units_available": 2,
            "expiry_date": date(2026, 6, 21),
            "stock_status": "Expired",
        },
        {
            "inventory_id": 3,
            "blood_group": "O+",
            "units_available": 0,
            "expiry_date": None,
            "stock_status": "Unknown expiry",
        },
    ])

    with patch("app.get_connection", ctx_inv):
        inv_res = client.get("/inventory")
        assert inv_res.status_code == 200

        inventory_data = inv_res.get_json()
        assert len(inventory_data) == 3
        assert inventory_data[0]["stock_status"] == "Valid"
        assert inventory_data[0]["expiry_date"] == "2026-12-31"
        assert inventory_data[1]["stock_status"] == "Expired"
        assert inventory_data[2]["stock_status"] == "Unknown expiry"

        sql = cursor_inv.execute.call_args[0][0]
        assert "blood_inventory" in sql
        assert "CURRENT_DATE" in sql

    ctx_rep, _, cursor_rep = _mock_pg_context(
        fetchone_vals=[
            {"total_donors": 8},
            {"total_requests": 3},
            {"pending_requests": 2},
            {"approved_requests": 1},
        ],
        fetchall_vals=[
            {"blood_group": "A+", "units_available": 50},
            {"blood_group": "B+", "units_available": 40},
            {"blood_group": "O+", "units_available": 60},
        ],
    )

    with patch("app.get_connection", ctx_rep):
        rep_res = client.get("/reports")
        assert rep_res.status_code == 200

        data = rep_res.get_json()

        assert data["total_donors"] == 8
        assert data["total_requests"] == 3
        assert data["pending_requests"] == 2
        assert data["approved_requests"] == 1
        assert data["total_units"] == 150

        sql = cursor_rep.execute.call_args_list[4][0][0]
        assert "SUM(units_available)" in sql
        assert "FROM blood_inventory" in sql
        assert "CURRENT_DATE" in sql

def test_firebase_auth_requires_id_token(client):
    assert client.post("/api/v1/auth/firebase", json={}).status_code == 400


def test_register_and_donor_reject_oversized_username_and_phone(client):
    res_user = client.post(
        "/register",
        json={
            "username": "u" * 51,
            "password": "StrongPassword123",
            "name": "Test User",
        },
    )
    assert res_user.status_code == 400
    assert "50" in res_user.get_json()["message"]

    res_phone = client.post(
        "/register",
        json={
            "username": "validuser",
            "password": "StrongPassword123",
            "name": "Test User",
            "phone": "1" * 16,
        },
    )
    assert res_phone.status_code == 400
    assert "15" in res_phone.get_json()["message"]

    token = api_module.create_access_token({"user_id": 2, "username": "bob", "role": "donor"})
    res_donor_phone = client.post(
        "/add_donor",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "Bob", "blood_group": "O+", "phone": "9" * 16},
    )
    assert res_donor_phone.status_code == 400
    assert "15" in res_donor_phone.get_json()["message"]


def test_sync_identity_sequence_empty_and_populated_tables():
    from scripts.migrate_mysql_to_postgres import sync_identity_sequence

    # Empty table (MAX returns None) -> setval(..., 1, false) so next ID is 1
    empty_cur = MagicMock()
    empty_cur.fetchone.return_value = (None,)
    sync_identity_sequence(empty_cur, "donations", "donation_id")
    assert empty_cur.execute.call_count == 2
    assert "setval(pg_get_serial_sequence('donations', 'donation_id'), 1, false)" in empty_cur.execute.call_args_list[1][0][0]

    # Populated table (MAX returns 8) -> setval(..., 8, true) so next ID is 9
    pop_cur = MagicMock()
    pop_cur.fetchone.return_value = (8,)
    sync_identity_sequence(pop_cur, "donors", "donor_id")
    assert pop_cur.execute.call_count == 2
    sql_call, params = pop_cur.execute.call_args_list[1][0]
    assert "setval(pg_get_serial_sequence('donors', 'donor_id'), %s, true)" in sql_call
    assert params == (8,)


def test_no_mysql_specific_sql_remains_in_app():
    app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app.py"))
    with open(app_path, "r", encoding="utf-8") as f:
        src = f.read()
    for forbidden in ("pymysql", "lastrowid", "CURDATE()", "ENGINE=InnoDB", "DictCursor"):
        assert forbidden not in src, f"Found MySQL-specific token: {forbidden}"


def test_migration_validation_and_no_silent_conflict():
    from datetime import datetime
    from scripts.migrate_mysql_to_postgres import TABLES_IN_ORDER, validate_source_data

    mig_path = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "scripts", "migrate_mysql_to_postgres.py")
    )
    with open(mig_path, "r", encoding="utf-8") as f:
        mig_src = f.read()
    code_body = mig_src.split('"""', 2)[2]
    assert "ON CONFLICT" not in code_body
    assert "SET SESSION TRANSACTION READ ONLY" in mig_src

    valid_source = {t: [] for t, _ in TABLES_IN_ORDER}
    valid_source["users"] = [{"user_id": 1, "created_at": datetime(2026, 1, 1)}]
    valid_source["hospitals"] = [{"hospital_id": 1}]
    valid_source["recipients"] = [{"recipient_id": 1, "hospital_id": 1}]
    valid_source["blood_requests"] = [
        {"request_id": 1, "recipient_id": 1, "request_date": date(2026, 1, 1), "status": "Pending"}
    ]
    validate_source_data(valid_source)

    # Duplicate PK must raise ValueError
    dup_source = {**valid_source, "hospitals": [{"hospital_id": 1}, {"hospital_id": 1}]}
    with pytest.raises(ValueError, match="duplicate"):
        validate_source_data(dup_source)

    # Missing FK must raise ValueError
    bad_fk = {
        **valid_source,
        "blood_requests": [
            {"request_id": 1, "recipient_id": 999, "request_date": date(2026, 1, 1)}
        ],
    }
    with pytest.raises(ValueError, match="FK violation"):
        validate_source_data(bad_fk)


def test_migration_dry_run_makes_zero_inserts(monkeypatch):
    from datetime import datetime
    import scripts.migrate_mysql_to_postgres as mig

    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@host:5432/db")

    mock_mcur = MagicMock()
    mock_mcur.fetchall.side_effect = [
        [{"user_id": 1, "created_at": datetime(2026, 1, 1)}],  # users
        [],  # hospitals
        [],  # recipients
        [],  # donors
        [],  # blood_inventory
        [],  # donations
        [],  # blood_requests
    ]
    mock_mconn = MagicMock()
    mock_mconn.cursor.return_value.__enter__ = lambda s: mock_mcur
    mock_mconn.cursor.return_value.__exit__ = lambda s, *a: None

    mock_pcur = MagicMock()
    mock_pcur.fetchone.return_value = (0,)
    mock_pconn = MagicMock()
    mock_pconn.cursor.return_value.__enter__ = lambda s: mock_pcur
    mock_pconn.cursor.return_value.__exit__ = lambda s, *a: None

    with patch("scripts.migrate_mysql_to_postgres.pymysql.connect", return_value=mock_mconn), \
         patch("scripts.migrate_mysql_to_postgres.psycopg.connect", return_value=mock_pconn):
        mig.migrate(dry_run=True)

    executed_pg_sql = " ".join(c[0][0] for c in mock_pcur.execute.call_args_list)
    assert "INSERT INTO" not in executed_pg_sql
    mock_pconn.commit.assert_not_called()


def test_refresh_token_rotation_and_reuse_rejection(client):
    from datetime import datetime, timedelta, timezone

    user = {"user_id": 10, "username": "alice", "role": "donor"}
    old_refresh = api_module.create_refresh_token(user)
    future_exp = datetime.now(timezone.utc) + timedelta(days=5)

    # 1. Valid refresh rotates token atomically
    ctx_ok, conn_ok, cur_ok = _mock_pg_context(fetchone_vals={
        "token_id": 101,
        "user_id": 10,
        "expires_at": future_exp,
        "revoked": False,
    })
    with patch("app.get_connection", ctx_ok):
        res = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
        assert res.status_code == 200
        data = res.get_json()
        assert data["success"] is True
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["refresh_token"] != old_refresh
        assert "UPDATE refresh_tokens SET revoked=TRUE WHERE token_id=%s" in cur_ok.execute.call_args_list[1][0][0]
        assert "INSERT INTO refresh_tokens" in cur_ok.execute.call_args_list[2][0][0]
        conn_ok.commit.assert_called_once()

    # 2. Reused / revoked refresh token is rejected with 401
    ctx_revoked, conn_revoked, _ = _mock_pg_context(fetchone_vals={
        "token_id": 101,
        "user_id": 10,
        "expires_at": future_exp,
        "revoked": True,
    })
    with patch("app.get_connection", ctx_revoked):
        res_reused = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
        assert res_reused.status_code == 401
        conn_revoked.commit.assert_not_called()


def test_expired_and_unknown_refresh_tokens_rejected(client):
    from datetime import datetime, timedelta, timezone
    import jwt as pyjwt

    # Expired JWT refresh token rejected before DB lookup
    expired_payload = {
        "sub": "10",
        "username": "alice",
        "role": "donor",
        "type": "refresh",
        "exp": datetime.now(timezone.utc) - timedelta(minutes=1),
    }
    expired_token = pyjwt.encode(expired_payload, api_module.JWT_SECRET_KEY, algorithm=api_module.JWT_ALGORITHM)
    res_exp = client.post("/api/v1/auth/refresh", json={"refresh_token": expired_token})
    assert res_exp.status_code == 401

    # Valid JWT not present in refresh_tokens table rejected
    unknown_token = api_module.create_refresh_token({"user_id": 10, "username": "alice", "role": "donor"})
    ctx_none, _, _ = _mock_pg_context(fetchone_vals=None)
    with patch("app.get_connection", ctx_none):
        res_unknown = client.post("/api/v1/auth/refresh", json={"refresh_token": unknown_token})
        assert res_unknown.status_code == 401


def test_logout_and_logout_all_devices(client):
    token = api_module.create_refresh_token({"user_id": 10, "username": "alice", "role": "donor"})
    ctx_out, conn_out, cur_out = _mock_pg_context()
    with patch("app.get_connection", ctx_out):
        # First logout revokes token hash
        r1 = client.post("/api/v1/auth/logout", json={"refresh_token": token})
        assert r1.status_code == 200
        assert "UPDATE refresh_tokens SET revoked=TRUE WHERE token_hash=%s" in cur_out.execute.call_args[0][0]
        assert cur_out.execute.call_args[0][1][0] == api_module.hash_refresh_token(token)
        conn_out.commit.assert_called_once()

        # Repeated logout without/with token remains safe (200)
        r2 = client.post("/api/v1/auth/logout", json={})
        assert r2.status_code == 200

    # Logout-all requires auth
    assert client.post("/api/v1/auth/logout-all").status_code == 401

    access = api_module.create_access_token({"user_id": 10, "username": "alice", "role": "donor"})
    ctx_all, conn_all, cur_all = _mock_pg_context()
    with patch("app.get_connection", ctx_all):
        r_all = client.post(
            "/api/v1/auth/logout-all",
            headers={"Authorization": f"Bearer {access}"},
        )
        assert r_all.status_code == 200
        sql, params = cur_all.execute.call_args[0]
        assert "WHERE user_id=%s AND revoked=FALSE" in sql
        assert params == (10,)  # scoped strictly to user 10; other users unaffected
        conn_all.commit.assert_called_once()


def test_firebase_auth_persists_refresh_token_hash(client, monkeypatch):
    monkeypatch.setenv("FIREBASE_PROJECT_ID", "bloodconnect-d0030")
    user = {"user_id": 12, "username": "fbuser", "name": "FB User", "role": "donor"}
    ctx_fb, conn_fb, cur_fb = _mock_pg_context(fetchone_vals=user)

    mock_fb_admin = MagicMock()
    mock_fb_admin._apps = [object()]
    mock_fb_auth = MagicMock()
    mock_fb_auth.verify_id_token.return_value = {"uid": "uid123", "phone_number": "+919876543210"}

    with patch.dict(sys.modules, {"firebase_admin": mock_fb_admin, "firebase_admin.auth": mock_fb_auth}), \
         patch.object(mock_fb_admin, "auth", mock_fb_auth, create=True), \
         patch("app.get_connection", ctx_fb):
        res = client.post("/api/v1/auth/firebase", json={"id_token": "fake-firebase-id-token"})
        assert res.status_code == 200
        body = res.get_json()
        assert "refresh_token" in body
        insert_sql, insert_params = cur_fb.execute.call_args_list[2][0]
        assert "INSERT INTO refresh_tokens" in insert_sql
        assert insert_params[0] == 12
        assert insert_params[1] == api_module.hash_refresh_token(body["refresh_token"])
        conn_fb.commit.assert_called_once()


def test_admin_password_policy_and_bcrypt_migration(monkeypatch, capsys):
    import scripts.hash_legacy_passwords as hlp

    # Strong password policy checks
    assert hlp.validate_strong_password("short")[0] is False
    assert hlp.validate_strong_password("alllowercase1!")[0] is False
    assert hlp.validate_strong_password("NoSpecialChar123")[0] is False
    assert hlp.validate_strong_password("StrongAdmin#2026")[0] is True

    monkeypatch.setenv("DATABASE_URL", "postgresql://u:secret@host:5432/postgres")
    strong_pw = "StrongAdmin#2026"
    expected_hash = bcrypt.hashpw(strong_pw.encode("utf-8"), bcrypt.gensalt(rounds=4)).decode("utf-8")

    mock_cur = MagicMock()
    mock_cur.rowcount = 1
    mock_cur.fetchone.side_effect = [
        (1, "admin", "admin", "legacy_plaintext_value"),
        (expected_hash,),
    ]
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__ = lambda s: mock_cur
    mock_conn.cursor.return_value.__exit__ = lambda s, *a: None

    # Capture hashed password written by UPDATE so post-update SELECT returns the exact generated hash
    captured = {}

    def _side_effect_execute(sql, params=None):
        if sql.startswith("UPDATE users SET password="):
            captured["hash"] = params[0]

    mock_cur.execute.side_effect = _side_effect_execute
    mock_cur.fetchone.side_effect = [
        (1, "admin", "admin", "legacy_plaintext_value"),
        lambda: (captured["hash"],),
    ]
    # Use clean side_effect function for fetchone
    fetch_calls = {"n": 0}

    def _fetchone():
        fetch_calls["n"] += 1
        if fetch_calls["n"] == 1:
            return (1, "admin", "admin", "legacy_plaintext_value")
        return (captured["hash"],)

    mock_cur.fetchone.side_effect = _fetchone

    with patch("scripts.hash_legacy_passwords.psycopg.connect", return_value=mock_conn) as mock_connect, \
         patch("builtins.input", return_value="y"), \
         patch("scripts.hash_legacy_passwords.getpass.getpass", side_effect=[strong_pw, strong_pw]):
        rc = hlp.migrate_admin_password("admin")

    assert rc == 0
    assert "sslmode=require" in mock_connect.call_args[0][0]
    update_sql, update_params = mock_cur.execute.call_args_list[1][0]
    assert "WHERE user_id=%s AND username=%s" in update_sql
    assert update_params[1:] == (1, "admin")
    assert hlp.is_bcrypt_hash(update_params[0]) is True
    mock_conn.commit.assert_called_once()

    out = capsys.readouterr().out
    assert strong_pw not in out
    assert "legacy_plaintext_value" not in out
    assert "secret" not in out


def test_admin_password_migration_rolls_back_on_error(monkeypatch):
    import scripts.hash_legacy_passwords as hlp

    monkeypatch.setenv("DATABASE_URL", "postgresql://u:secret@host:5432/postgres")
    strong_pw = "StrongAdmin#2026"

    mock_cur = MagicMock()
    mock_cur.fetchone.return_value = (1, "admin", "admin", "legacy_plaintext_value")
    mock_cur.rowcount = 0  # triggers RuntimeError -> rollback
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__ = lambda s: mock_cur
    mock_conn.cursor.return_value.__exit__ = lambda s, *a: None

    with patch("scripts.hash_legacy_passwords.psycopg.connect", return_value=mock_conn), \
         patch("builtins.input", return_value="y"), \
         patch("scripts.hash_legacy_passwords.getpass.getpass", side_effect=[strong_pw, strong_pw]):
        rc = hlp.migrate_admin_password("admin")

    assert rc == 1
    mock_conn.commit.assert_not_called()
    mock_conn.rollback.assert_called_once()


def test_donor_contact_masking_public_vs_authorized_roles(client):
    sample_donor = {
        "donor_id": 1,
        "name": "Ravi Kumar",
        "age": 29,
        "gender": "Male",
        "blood_group": "O+",
        "phone": "9876543210",
        "address": "12 MG Road, Mysore",
        "last_donation_date": date(2026, 2, 1),
    }

    # 1. Unauthenticated public listing & search mask phone and full street address
    ctx_pub, _, _ = _mock_pg_context(fetchall_vals=[dict(sample_donor)])
    with patch("app.get_connection", ctx_pub):
        res_pub = client.get("/donors")
        assert res_pub.status_code == 200
        row = res_pub.get_json()[0]
        assert row["phone"] == "******3210"
        assert "12 MG Road" not in row["address"]
        assert row["address"] == "Mysore"

    # 2. Regular donor role also receives masked contact info
    donor_token = api_module.create_access_token({"user_id": 2, "username": "bob", "role": "donor"})
    ctx_donor, _, _ = _mock_pg_context(fetchall_vals=[dict(sample_donor)])
    with patch("app.get_connection", ctx_donor):
        res_d = client.get("/search_donor/O+", headers={"Authorization": f"Bearer {donor_token}"})
        assert res_d.status_code == 200
        assert res_d.get_json()[0]["phone"] == "******3210"

    # 3. Authorized staff roles (hospital, blood_bank, admin) receive full contact info
    for staff_role in ("hospital", "blood_bank", "admin"):
        staff_token = api_module.create_access_token({"user_id": 9, "username": "staff", "role": staff_role})
        ctx_staff, _, _ = _mock_pg_context(fetchall_vals=[dict(sample_donor)])
        with patch("app.get_connection", ctx_staff):
            res_s = client.get("/search_donor/O+", headers={"Authorization": f"Bearer {staff_token}"})
            assert res_s.status_code == 200
            staff_row = res_s.get_json()[0]
            assert staff_row["phone"] == "9876543210"
            assert staff_row["address"] == "12 MG Road, Mysore"


def test_login_brute_force_lockout_generic_errors_and_reset(client):
    hashed = bcrypt.hashpw(b"CorrectPass#123", bcrypt.gensalt()).decode("utf-8")
    user_row = {
        "user_id": 10,
        "username": "alice",
        "password": hashed,
        "role": "donor",
        "name": "Alice",
        "email": "a@example.com",
        "phone": "9999999999",
        "blood_group": "A+",
        "city": "Mumbai",
    }

    # Generic error matches for unknown user vs wrong password (no username enumeration)
    ctx_missing, _, _ = _mock_pg_context(fetchone_vals=None)
    with patch("app.get_connection", ctx_missing):
        r_unknown = client.post("/login", json={"username": "nobody", "password": "wrong"})

    ctx_wrong, _, _ = _mock_pg_context(fetchone_vals=dict(user_row))
    with patch("app.get_connection", ctx_wrong):
        r_wrong = client.post("/login", json={"username": "alice", "password": "wrong"})

    assert r_unknown.status_code == r_wrong.status_code == 401
    assert r_unknown.get_json()["message"] == r_wrong.get_json()["message"]

    # 4 failed attempts + 1 successful login resets counter (does not lock out)
    for _ in range(3):  # +1 above = 4 total failed attempts
        ctx_w, _, _ = _mock_pg_context(fetchone_vals=dict(user_row))
        with patch("app.get_connection", ctx_w):
            assert client.post("/login", json={"username": "alice", "password": "wrong"}).status_code == 401

    ctx_ok, _, _ = _mock_pg_context(fetchone_vals=dict(user_row))
    with patch("app.get_connection", ctx_ok):
        assert client.post("/login", json={"username": "alice", "password": "CorrectPass#123"}).status_code == 200

    # 5 consecutive failed attempts trigger 429 temporary lockout
    for _ in range(5):
        ctx_f, _, _ = _mock_pg_context(fetchone_vals=dict(user_row))
        with patch("app.get_connection", ctx_f):
            assert client.post("/login", json={"username": "alice", "password": "wrong"}).status_code == 401

    r_locked = client.post("/login", json={"username": "alice", "password": "CorrectPass#123"})
    assert r_locked.status_code == 429
    assert "Too many failed login attempts" in r_locked.get_json()["message"]

    # Simulate lockout expiration -> legitimate user can log in again
    api_module._login_attempts["alice"]["locked_until"] = 1.0
    ctx_unlock, _, _ = _mock_pg_context(fetchone_vals=dict(user_row))
    with patch("app.get_connection", ctx_unlock):
        assert client.post("/login", json={"username": "alice", "password": "CorrectPass#123"}).status_code == 200


def test_register_duplicate_check_casts_nullable_params_and_handles_conflicts(client):
    # Verify SQL uses explicit CAST(%s AS VARCHAR) IS NOT NULL (never untyped %s IS NOT NULL)
    ctx_ok, conn_ok, cur_ok = _mock_pg_context(fetchone_vals=[None, {"user_id": 21}])
    with patch("app.get_connection", ctx_ok):
        res = client.post(
            "/register",
            json={
                "username": "nullable_user",
                "password": "StrongPassword123",
                "name": "Nullable User",
                "email": None,
                "phone": None,
            },
        )
        assert res.status_code == 201
        dup_sql, dup_params = cur_ok.execute.call_args_list[0][0]
        assert "CAST(%s AS VARCHAR) IS NOT NULL" in dup_sql
        assert dup_params == ("nullable_user", None, None, None, None)

    # Verify duplicate username/email/phone returns 409
    ctx_dup, conn_dup, _ = _mock_pg_context(fetchone_vals={"user_id": 5})
    with patch("app.get_connection", ctx_dup):
        res_dup = client.post(
            "/register",
            json={
                "username": "existing_user",
                "password": "StrongPassword123",
                "name": "Dup User",
                "email": "dup@example.com",
                "phone": "9876543210",
            },
        )
        assert res_dup.status_code == 409
        assert "already exists" in res_dup.get_json()["message"]
        conn_dup.commit.assert_not_called()


def test_no_untyped_is_not_null_parameters_in_app():
    import re
    app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app.py"))
    with open(app_path, "r", encoding="utf-8") as f:
        src = f.read()
    # Match '%s IS NOT NULL' not preceded by 'CAST(' / 'AS VARCHAR)'
    assert not re.search(r"(?<!AS VARCHAR\))\s*%s\s+IS\s+NOT\s+NULL", src)


def test_search_donor_city_filtering_and_privacy_masking(client):
    mysore_city_donor = {
        "donor_id": 31,
        "name": "Kiran",
        "age": 25,
        "gender": "Male",
        "blood_group": "B+",
        "phone": "9876543210",
        "address": "Mysore",
        "last_donation_date": date(2026, 3, 1),
    }
    mysore_street_donor = {
        "donor_id": 32,
        "name": "Asha",
        "age": 27,
        "gender": "Female",
        "blood_group": "B+",
        "phone": "9123456789",
        "address": "42 Main Street, Mysore",
        "last_donation_date": None,
    }
    private_street_only = {
        "donor_id": 33,
        "name": "Vikram",
        "age": 30,
        "gender": "Male",
        "blood_group": "B+",
        "phone": "9000000001",
        "address": "42 Main Street",
        "last_donation_date": None,
    }

    # 1. Blood-group-only search (empty city) preserves city-only & masks street/phone
    ctx_all, _, cur_all = _mock_pg_context(
        fetchall_vals=[dict(mysore_city_donor), dict(mysore_street_donor), dict(private_street_only)]
    )
    with patch("app.get_connection", ctx_all):
        res = client.get("/search_donor/B+")
        assert res.status_code == 200
        rows = res.get_json()
        assert len(rows) == 3
        assert rows[0]["address"] == "Mysore"
        assert rows[0]["phone"] == "******3210"
        assert rows[1]["address"] == "Mysore"
        assert rows[2]["address"] == "Protected (login as authorized staff)"
        sql_all, params_all = cur_all.execute.call_args[0]
        assert "LIKE" not in sql_all
        assert params_all == ("B+",)

    # 2. Blood-group + case-insensitive & repeated-space city search
    ctx_city, _, cur_city = _mock_pg_context(fetchall_vals=[dict(mysore_city_donor)])
    with patch("app.get_connection", ctx_city):
        res_city = client.get("/search_donor/B+?city=%20%20mYsOrE%20%20")
        assert res_city.status_code == 200
        assert res_city.get_json()[0]["address"] == "Mysore"
        sql_city, params_city = cur_city.execute.call_args[0]
        assert "LOWER(COALESCE(address, '')) LIKE %s" in sql_city
        assert params_city == ("B+", "%mysore%")

    # 3. Partial city search
    ctx_partial, _, cur_partial = _mock_pg_context(fetchall_vals=[dict(mysore_city_donor)])
    with patch("app.get_connection", ctx_partial):
        res_partial = client.get("/search_donor/B+?city=Mys")
        assert res_partial.status_code == 200
        assert cur_partial.execute.call_args[0][1] == ("B+", "%mys%")

    # 4. Whitespace-only city behaves like empty city search
    ctx_ws, _, cur_ws = _mock_pg_context(fetchall_vals=[dict(mysore_city_donor)])
    with patch("app.get_connection", ctx_ws):
        res_ws = client.get("/search_donor/B+?city=%20%20%20")
        assert res_ws.status_code == 200
        assert "LIKE" not in cur_ws.execute.call_args[0][0]

    # 5. City with no matching donors returns empty list
    ctx_none, _, _ = _mock_pg_context(fetchall_vals=[[]])
    with patch("app.get_connection", ctx_none):
        res_none = client.get("/search_donor/B+?city=Atlantis")
        assert res_none.status_code == 200
        assert res_none.get_json() == []


def test_blood_request_create_and_role_scoped_visibility(client):
    # Unauthenticated GET /requests -> 401
    assert client.get("/requests").status_code == 401

    donor_tok = api_module.create_access_token({"user_id": 5, "username": "u5", "role": "donor"})
    ctx_create, conn_c, cur_c = _mock_pg_context(fetchone_vals={"request_id": 88})
    with patch("app.get_connection", ctx_create):
        res = client.post(
            "/request_blood",
            headers={"Authorization": f"Bearer {donor_tok}"},
            json={
                "blood_group": "O+",
                "units_required": 2,
                "hospital_name": "Apollo Hospital",
                "city": "Mysore",
                "urgency": "Emergency",
            },
        )
        assert res.status_code == 201
        assert res.get_json()["request_id"] == 88
        sql, params = cur_c.execute.call_args_list[0][0]
        assert "hospital_name, city, urgency" in sql
        assert params[4:7] == ("Apollo Hospital", "Mysore", "Emergency")
        conn_c.commit.assert_called_once()

    # Non-staff sees only own requests (WHERE user_id=%s)
    ctx_own, _, cur_own = _mock_pg_context(fetchall_vals=[[{"request_id": 88, "user_id": 5}]])
    with patch("app.get_connection", ctx_own):
        res_own = client.get("/requests", headers={"Authorization": f"Bearer {donor_tok}"})
        assert res_own.status_code == 200
        assert "WHERE user_id=%s" in cur_own.execute.call_args[0][0]
        assert cur_own.execute.call_args[0][1] == (5,)

    # Staff sees all requests ordered by urgency
    staff_tok = api_module.create_access_token({"user_id": 1, "username": "admin", "role": "admin"})
    ctx_staff, _, cur_staff = _mock_pg_context(fetchall_vals=[[{"request_id": 88}, {"request_id": 1}]])
    with patch("app.get_connection", ctx_staff):
        res_staff = client.get("/requests", headers={"Authorization": f"Bearer {staff_tok}"})
        assert res_staff.status_code == 200
        assert "CASE urgency" in cur_staff.execute.call_args[0][0]


def test_blood_request_approval_inventory_deduction_and_fulfillment(client):
    staff_tok = api_module.create_access_token({"user_id": 1, "username": "admin", "role": "admin"})
    donor_tok = api_module.create_access_token({"user_id": 5, "username": "u5", "role": "donor"})

    pending_req = {
        "request_id": 10,
        "user_id": 5,
        "blood_group": "O+",
        "units_required": 3,
        "status": "Pending",
        "inventory_deducted": False,
    }

    # Unauthorized non-staff cannot approve
    ctx_unauth, _, _ = _mock_pg_context(fetchone_vals=dict(pending_req))
    with patch("app.get_connection", ctx_unauth):
        assert client.put(
            "/request/10/status",
            headers={"Authorization": f"Bearer {donor_tok}"},
            json={"status": "Approved"},
        ).status_code == 403

    # Approve deducts FEFO non-expired inventory inside transaction and locks rows (FOR UPDATE)
    stock_rows = [
        {"inventory_id": 1, "units_available": 2, "expiry_date": date(2027, 1, 10)},
        {"inventory_id": 2, "units_available": 5, "expiry_date": date(2027, 2, 10)},
    ]
    ctx_app, conn_app, cur_app = _mock_pg_context(
        fetchone_vals=dict(pending_req),
        fetchall_vals=[stock_rows],
    )
    with patch("app.get_connection", ctx_app):
        res_app = client.put(
            "/request/10/status",
            headers={"Authorization": f"Bearer {staff_tok}"},
            json={"status": "Approved"},
        )
        assert res_app.status_code == 200
        # Verify FOR UPDATE used on both blood_requests and blood_inventory + expired filter
        req_lock_sql = cur_app.execute.call_args_list[0][0][0]
        inv_lock_sql = cur_app.execute.call_args_list[1][0][0]
        assert "FOR UPDATE" in req_lock_sql
        assert "FOR UPDATE" in inv_lock_sql
        assert "expiry_date >= CURRENT_DATE" in inv_lock_sql
        # Deducted 2 from id=1 (remaining 0) and 1 from id=2 (remaining 4)
        assert cur_app.execute.call_args_list[2][0][1] == (0, 1)
        assert cur_app.execute.call_args_list[3][0][1] == (4, 2)
        assert "inventory_deducted=TRUE" in cur_app.execute.call_args_list[4][0][0]
        conn_app.commit.assert_called_once()

    # Fulfilling an Approved request does NOT deduct inventory again
    approved_req = {**pending_req, "status": "Approved", "inventory_deducted": True}
    ctx_ful, conn_ful, cur_ful = _mock_pg_context(fetchone_vals=approved_req)
    with patch("app.get_connection", ctx_ful):
        res_ful = client.put(
            "/request/10/status",
            headers={"Authorization": f"Bearer {staff_tok}"},
            json={"status": "Fulfilled"},
        )
        assert res_ful.status_code == 200
        executed = " ".join(c[0][0] for c in cur_ful.execute.call_args_list)
        assert "UPDATE blood_inventory" not in executed
        conn_ful.commit.assert_called_once()

    # Duplicate approval on already Approved request rejected with 400
    ctx_dup, conn_dup, _ = _mock_pg_context(fetchone_vals=approved_req)
    with patch("app.get_connection", ctx_dup):
        res_dup = client.put(
            "/request/10/status",
            headers={"Authorization": f"Bearer {staff_tok}"},
            json={"status": "Approved"},
        )
        assert res_dup.status_code == 400
        conn_dup.commit.assert_not_called()


def test_blood_request_insufficient_inventory_reject_cancel_and_rollback(client):
    staff_tok = api_module.create_access_token({"user_id": 1, "username": "admin", "role": "admin"})
    owner_tok = api_module.create_access_token({"user_id": 5, "username": "u5", "role": "donor"})
    other_tok = api_module.create_access_token({"user_id": 9, "username": "u9", "role": "donor"})

    pending_req = {
        "request_id": 11,
        "user_id": 5,
        "blood_group": "AB-",
        "units_required": 4,
        "status": "Pending",
        "inventory_deducted": False,
    }

    # Insufficient / expired inventory (query returns 1 unit < 4 required) -> 409 & rollback
    ctx_insuff, conn_insuff, _ = _mock_pg_context(
        fetchone_vals=dict(pending_req),
        fetchall_vals=[[{"inventory_id": 7, "units_available": 1, "expiry_date": date(2027, 1, 1)}]],
    )
    with patch("app.get_connection", ctx_insuff):
        res_ins = client.put(
            "/request/11/status",
            headers={"Authorization": f"Bearer {staff_tok}"},
            json={"status": "Approved"},
        )
        assert res_ins.status_code == 409
        assert "Insufficient non-expired" in res_ins.get_json()["message"]
        conn_insuff.rollback.assert_called()
        conn_insuff.commit.assert_not_called()

    # Reject by staff
    ctx_rej, conn_rej, _ = _mock_pg_context(fetchone_vals=dict(pending_req))
    with patch("app.get_connection", ctx_rej):
        assert client.put(
            "/request/11/status",
            headers={"Authorization": f"Bearer {staff_tok}"},
            json={"status": "Rejected"},
        ).status_code == 200
        conn_rej.commit.assert_called_once()

    # Cancel by non-owner forbidden (403); cancel by owner succeeds (200)
    ctx_other, _, _ = _mock_pg_context(fetchone_vals=dict(pending_req))
    with patch("app.get_connection", ctx_other):
        assert client.put(
            "/request/11/status",
            headers={"Authorization": f"Bearer {other_tok}"},
            json={"status": "Cancelled"},
        ).status_code == 403

    ctx_cancel, conn_cancel, _ = _mock_pg_context(fetchone_vals=dict(pending_req))
    with patch("app.get_connection", ctx_cancel):
        assert client.put(
            "/request/11/status",
            headers={"Authorization": f"Bearer {owner_tok}"},
            json={"status": "Cancelled"},
        ).status_code == 200
        conn_cancel.commit.assert_called_once()

    # DB failure during deduction rolls back cleanly and returns 500
    ctx_err, conn_err, cur_err = _mock_pg_context(
        fetchone_vals=dict(pending_req),
        fetchall_vals=[[{"inventory_id": 7, "units_available": 5, "expiry_date": date(2027, 1, 1)}]],
    )
    orig_exec = cur_err.execute
    call_n = {"n": 0}

    def _boom_on_update(sql, params=None):
        call_n["n"] += 1
        if call_n["n"] == 3:
            raise RuntimeError("Simulated DB failure")
        return orig_exec(sql, params)

    cur_err.execute.side_effect = _boom_on_update
    with patch("app.get_connection", ctx_err):
        res_err = client.put(
            "/request/11/status",
            headers={"Authorization": f"Bearer {staff_tok}"},
            json={"status": "Approved"},
        )
        assert res_err.status_code == 500
        conn_err.commit.assert_not_called()
