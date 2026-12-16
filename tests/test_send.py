import re
import sqlite3

from tests.conftest import PHONE


def test_send_returns_request_id_and_expiry(client, sender):
    resp = client.post("/otp/send", json={"phone": PHONE})
    assert resp.status_code == 201
    body = resp.json()
    assert body["request_id"]
    assert body["phone"] == PHONE
    assert body["expires_in"] == 300
    assert sender.sent == [(PHONE, sender.last_code)]


def test_code_is_six_digits(client, sender):
    for _ in range(3):
        client.post("/otp/send", json={"phone": PHONE})
    assert all(re.fullmatch(r"\d{6}", code) for _, code in sender.sent)


def test_code_never_appears_in_response(client, sender):
    resp = client.post("/otp/send", json={"phone": PHONE})
    assert sender.last_code not in resp.text


def test_request_ids_are_unique(send_otp):
    ids = {send_otp(f"+96651234567{i}")[0] for i in range(5)}
    assert len(ids) == 5


def test_only_hash_is_stored(client, sender, settings):
    request_id = client.post("/otp/send", json={"phone": PHONE}).json()["request_id"]
    code = sender.last_code

    conn = sqlite3.connect(settings.db_path)
    row = conn.execute("SELECT * FROM otp_requests WHERE id = ?", (request_id,)).fetchone()
    columns = [d[0] for d in conn.execute("SELECT * FROM otp_requests").description]
    conn.close()

    assert "code" not in columns
    stored = dict(zip(columns, row))
    assert re.fullmatch(r"[0-9a-f]{64}", stored["code_hash"])  # SHA-256 hex
    assert all(code not in str(value) for key, value in stored.items() if key != "id")


def test_hash_is_keyed_with_secret(client, sender, settings):
    """The stored hash must not be a plain SHA-256 of the code."""
    import hashlib

    client.post("/otp/send", json={"phone": PHONE})
    code = sender.last_code
    conn = sqlite3.connect(settings.db_path)
    (stored,) = conn.execute("SELECT code_hash FROM otp_requests").fetchone()
    conn.close()
    assert stored != hashlib.sha256(code.encode()).hexdigest()


def test_new_send_invalidates_previous_pending_code(client, send_otp):
    old_id, old_code = send_otp()
    new_id, new_code = send_otp()

    resp = client.post("/otp/verify", json={"request_id": old_id, "code": old_code})
    assert resp.status_code == 410
    assert resp.json()["error"]["code"] == "OTP_SUPERSEDED"

    resp = client.post("/otp/verify", json={"request_id": new_id, "code": new_code})
    assert resp.status_code == 200


def test_new_send_does_not_affect_other_phones(client, send_otp):
    other_id, other_code = send_otp("+966500000001")
    send_otp(PHONE)
    resp = client.post("/otp/verify", json={"request_id": other_id, "code": other_code})
    assert resp.status_code == 200


def test_mock_sender_logs_code_with_masked_phone(caplog):
    from app.sender import MockSender

    with caplog.at_level("WARNING", logger="otp.sender"):
        MockSender().send(PHONE, "123456")
    assert "123456" in caplog.text
    assert "+9665****5678" in caplog.text
    assert PHONE not in caplog.text
