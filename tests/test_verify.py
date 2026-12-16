import pytest

from tests.conftest import wrong_code


def verify(client, request_id, code):
    return client.post("/otp/verify", json={"request_id": request_id, "code": code})


def test_correct_code_verifies(client, send_otp):
    request_id, code = send_otp()
    resp = verify(client, request_id, code)
    assert resp.status_code == 200
    assert resp.json() == {"verified": True}


def test_wrong_code_fails_with_attempts_remaining(client, send_otp):
    request_id, code = send_otp()
    resp = verify(client, request_id, wrong_code(code))
    assert resp.status_code == 400
    err = resp.json()["error"]
    assert err["code"] == "INVALID_CODE"
    assert err["attempts_remaining"] == 4


def test_code_is_single_use(client, send_otp):
    request_id, code = send_otp()
    assert verify(client, request_id, code).status_code == 200
    resp = verify(client, request_id, code)
    assert resp.status_code == 409
    assert resp.json()["error"]["code"] == "OTP_ALREADY_USED"


def test_unknown_request_id_returns_404(client):
    resp = verify(client, "does-not-exist", "123456")
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "REQUEST_NOT_FOUND"


@pytest.mark.parametrize("bad_code", ["12345", "1234567", "12a456", "", " 123456", "١٢٣٤٥٦"])
def test_malformed_code_rejected_without_using_an_attempt(client, send_otp, bad_code):
    request_id, code = send_otp()
    resp = verify(client, request_id, bad_code)
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "INVALID_CODE_FORMAT"
    # No attempt was used: the next wrong try still has 4 remaining.
    resp = verify(client, request_id, wrong_code(code))
    assert resp.json()["error"]["attempts_remaining"] == 4


def test_numeric_code_rejected(client, send_otp):
    request_id, _ = send_otp()
    resp = client.post("/otp/verify", json={"request_id": request_id, "code": 123456})
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "INVALID_CODE_FORMAT"


def test_missing_fields(client):
    resp = client.post("/otp/verify", json={})
    assert resp.status_code == 422
    err = resp.json()["error"]
    assert err["code"] == "VALIDATION_ERROR"
    assert {d["field"] for d in err["details"]} == {"request_id", "code"}


# --- Expiry (5 minutes) ---


def test_code_valid_just_before_expiry(client, clock, send_otp):
    request_id, code = send_otp()
    clock.advance(299)
    assert verify(client, request_id, code).status_code == 200


def test_code_expires_after_5_minutes(client, clock, send_otp):
    request_id, code = send_otp()
    clock.advance(300)
    resp = verify(client, request_id, code)
    assert resp.status_code == 410
    err = resp.json()["error"]
    assert err["code"] == "OTP_EXPIRED"
    assert "POST /otp/send" in err["message"]


def test_wrong_attempt_on_expired_code_reports_expired(client, clock, send_otp):
    request_id, code = send_otp()
    clock.advance(301)
    resp = verify(client, request_id, wrong_code(code))
    assert resp.json()["error"]["code"] == "OTP_EXPIRED"


# --- Max 5 wrong attempts, then locked ---


def test_attempts_remaining_counts_down(client, send_otp):
    request_id, code = send_otp()
    remaining = [
        verify(client, request_id, wrong_code(code)).json()["error"].get("attempts_remaining")
        for _ in range(4)
    ]
    assert remaining == [4, 3, 2, 1]


def test_fifth_wrong_attempt_locks_code(client, send_otp):
    request_id, code = send_otp()
    for _ in range(4):
        assert verify(client, request_id, wrong_code(code)).status_code == 400
    resp = verify(client, request_id, wrong_code(code))
    assert resp.status_code == 423
    err = resp.json()["error"]
    assert err["code"] == "OTP_LOCKED"
    assert err["attempts_remaining"] == 0


def test_locked_code_rejects_correct_code(client, send_otp):
    request_id, code = send_otp()
    for _ in range(5):
        verify(client, request_id, wrong_code(code))
    resp = verify(client, request_id, code)
    assert resp.status_code == 423
    assert resp.json()["error"]["code"] == "OTP_LOCKED"


def test_correct_code_after_four_wrong_attempts_still_works(client, send_otp):
    request_id, code = send_otp()
    for _ in range(4):
        verify(client, request_id, wrong_code(code))
    assert verify(client, request_id, code).status_code == 200


def test_attempts_are_per_code(client, send_otp):
    first_id, first_code = send_otp("+966500000001")
    for _ in range(5):
        verify(client, first_id, wrong_code(first_code))
    second_id, second_code = send_otp("+966500000002")
    assert verify(client, second_id, second_code).status_code == 200
