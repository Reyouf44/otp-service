from tests.conftest import PHONE


def send(client, phone=PHONE):
    return client.post("/otp/send", json={"phone": phone})


def test_three_sends_allowed(client):
    for _ in range(3):
        assert send(client).status_code == 201


def test_fourth_send_within_10_minutes_is_rate_limited(client, clock, sender):
    for _ in range(3):
        send(client)
        clock.advance(60)
    resp = send(client)
    assert resp.status_code == 429
    err = resp.json()["error"]
    assert err["code"] == "RATE_LIMITED"
    assert err["limit_scope"] == "phone"
    # First send was at t=0, now t=180: the window frees up at t=600.
    assert err["retry_after_seconds"] == 420
    assert resp.headers["Retry-After"] == "420"
    assert "420 seconds" in err["message"]
    assert len(sender.sent) == 3  # nothing sent for the rejected request


def test_rate_limited_request_does_not_invalidate_existing_code(client, send_otp):
    send_otp()
    send_otp()
    request_id, code = send_otp()
    assert send(client).status_code == 429
    resp = client.post("/otp/verify", json={"request_id": request_id, "code": code})
    assert resp.status_code == 200


def test_sending_allowed_again_after_window(client, clock):
    for _ in range(3):
        send(client)
    clock.advance(599)
    assert send(client).status_code == 429
    clock.advance(1)
    assert send(client).status_code == 201


def test_window_is_sliding(client, clock):
    send(client)            # t=0
    clock.advance(300)
    send(client)            # t=300
    send(client)            # t=300
    clock.advance(300)      # t=600: first send leaves the window
    assert send(client).status_code == 201
    assert send(client).status_code == 429  # 3 sends in (0, 600]


def test_rate_limit_is_per_phone(client):
    for _ in range(3):
        send(client, "+966500000001")
    assert send(client, "+966500000001").status_code == 429
    assert send(client, "+966500000002").status_code == 201


def test_verify_is_not_rate_limited_by_sends(client, send_otp):
    send_otp()
    send_otp()
    request_id, code = send_otp()
    assert client.post("/otp/verify", json={"request_id": request_id, "code": code}).status_code == 200
