import pytest

from app.phone import mask_phone, normalize_saudi_phone


@pytest.mark.parametrize(
    "raw",
    ["+966512345678", "966512345678", "0512345678"],
)
def test_accepted_formats_normalize_to_e164(client, raw):
    resp = client.post("/otp/send", json={"phone": raw})
    assert resp.status_code == 201, resp.text
    assert resp.json()["phone"] == "+966512345678"


def test_all_formats_share_one_rate_limit(client):
    for raw in ["+966512345678", "966512345678", "0512345678"]:
        assert client.post("/otp/send", json={"phone": raw}).status_code == 201
    resp = client.post("/otp/send", json={"phone": "0512345678"})
    assert resp.status_code == 429


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "+96651234567",      # too short
        "+9665123456789",    # too long
        "+966412345678",     # landline / not 5
        "+971512345678",     # UAE
        "00966512345678",    # 00 prefix
        "512345678",         # missing leading 0
        "051234567",         # 05 too short
        "05123456789",       # 05 too long
        "+966 51 234 5678",  # spaces
        "+966-512345678",    # dash
        " +966512345678",    # leading whitespace
        "+96651234567a",     # letter
        "٠٥١٢٣٤٥٦٧٨",        # Arabic-Indic digits
        "05١٢٣٤٥٦٧٨",        # mixed ASCII prefix + Arabic-Indic digits
        "+9665١٢٣٤٥٦٧٨",     # E.164 prefix + Arabic-Indic digits
    ],
)
def test_invalid_phone_rejected(client, sender, raw):
    resp = client.post("/otp/send", json={"phone": raw})
    assert resp.status_code == 422
    err = resp.json()["error"]
    assert err["code"] == "INVALID_PHONE"
    assert "+9665XXXXXXXX" in err["message"]
    assert err["details"][0]["field"] == "phone"
    assert sender.sent == []


@pytest.mark.parametrize("raw", [966512345678, None, ["+966512345678"]])
def test_non_string_phone_rejected(client, raw):
    resp = client.post("/otp/send", json={"phone": raw})
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "INVALID_PHONE"


def test_missing_phone(client):
    resp = client.post("/otp/send", json={})
    assert resp.status_code == 422
    err = resp.json()["error"]
    assert err["code"] == "INVALID_PHONE"
    assert err["details"] == [{"field": "phone", "message": "Field required"}]


def test_normalize_function_directly():
    assert normalize_saudi_phone("0598765432") == "+966598765432"
    with pytest.raises(ValueError):
        normalize_saudi_phone("+966412345678")


def test_mask_phone():
    assert mask_phone("+966512345678") == "+9665****5678"
