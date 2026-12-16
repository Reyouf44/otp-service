"""Health endpoint, error shape and OpenAPI spec."""


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "database": "ok"}


def test_unknown_route_uses_error_shape(client):
    resp = client.get("/nope")
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "NOT_FOUND"


def test_wrong_method_uses_error_shape(client):
    resp = client.get("/otp/send")
    assert resp.status_code == 405
    assert resp.json()["error"]["code"] == "METHOD_NOT_ALLOWED"


def test_invalid_json_body(client):
    resp = client.post("/otp/send", content=b"{not json", headers={"Content-Type": "application/json"})
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "VALIDATION_ERROR"


def test_openapi_lists_endpoints_with_operation_ids(client):
    spec = client.get("/openapi.json").json()
    ops = {
        (path, method): op["operationId"]
        for path, methods in spec["paths"].items()
        for method, op in methods.items()
    }
    assert ops == {
        ("/health", "get"): "health",
        ("/otp/send", "post"): "sendOtp",
        ("/otp/verify", "post"): "verifyOtp",
    }


def test_openapi_documents_every_error(client):
    spec = client.get("/openapi.json").json()
    send = spec["paths"]["/otp/send"]["post"]["responses"]
    verify = spec["paths"]["/otp/verify"]["post"]["responses"]
    assert set(send) == {"201", "401", "422", "429"}
    assert set(verify) == {"200", "400", "401", "404", "409", "410", "422", "423"}

    documented_codes = {
        ex["value"]["error"]["code"]
        for responses in (send, verify)
        for status, r in responses.items()
        if status[0] == "4"
        for ex in r["content"]["application/json"]["examples"].values()
    }
    assert documented_codes == {
        "UNAUTHORIZED", "INVALID_PHONE", "RATE_LIMITED", "INVALID_CODE", "REQUEST_NOT_FOUND",
        "OTP_ALREADY_USED", "OTP_EXPIRED", "OTP_SUPERSEDED", "INVALID_CODE_FORMAT", "OTP_LOCKED",
    }


def test_openapi_error_responses_use_error_schema(client):
    spec = client.get("/openapi.json").json()
    r = spec["paths"]["/otp/verify"]["post"]["responses"]["423"]
    assert r["content"]["application/json"]["schema"]["$ref"].endswith("/ErrorResponse")
    assert "HTTPValidationError" not in spec["components"]["schemas"]


def test_openapi_describes_phone_formats(client):
    spec = client.get("/openapi.json").json()
    phone = spec["components"]["schemas"]["SendRequest"]["properties"]["phone"]
    assert "05XXXXXXXX" in phone["description"]
