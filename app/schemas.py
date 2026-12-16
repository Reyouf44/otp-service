"""Request/response models. Descriptions and examples feed the OpenAPI spec."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.phone import PHONE_FORMAT_HELP, normalize_saudi_phone


class SendRequest(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [{"phone": "+966512345678"}]})

    phone: str = Field(
        description=(
            "Saudi mobile number. Accepted formats: +9665XXXXXXXX, 9665XXXXXXXX, 05XXXXXXXX "
            "(digits only, no spaces or dashes). Stored and returned as +9665XXXXXXXX."
        ),
        examples=["+966512345678", "966512345678", "0512345678"],
    )

    @field_validator("phone", mode="before")
    @classmethod
    def _normalize(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError(PHONE_FORMAT_HELP)
        return normalize_saudi_phone(value)


class SendResponse(BaseModel):
    request_id: str = Field(description="Pass this to POST /otp/verify together with the code.")
    phone: str = Field(description="The phone number, normalized to +9665XXXXXXXX.")
    expires_in: int = Field(description="Seconds until the code expires.", examples=[300])


class VerifyRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={"examples": [{"request_id": "Zk3q...from-send", "code": "042917"}]}
    )

    request_id: str = Field(
        min_length=1,
        max_length=128,
        description="The request_id returned by POST /otp/send.",
    )
    code: str = Field(
        pattern=r"^[0-9]{6}$",
        description="The 6-digit code sent to the phone, as a string (keep leading zeros).",
        examples=["042917"],
    )


class VerifyResponse(BaseModel):
    verified: Literal[True] = Field(description="Always true; failures use error responses.")


class HealthResponse(BaseModel):
    status: Literal["ok"]
    database: Literal["ok"]


class ErrorDetail(BaseModel):
    field: str
    message: str


class ErrorBody(BaseModel):
    code: str = Field(
        description=(
            "Machine-readable error code: UNAUTHORIZED, INVALID_PHONE, INVALID_CODE_FORMAT, VALIDATION_ERROR, "
            "RATE_LIMITED, REQUEST_NOT_FOUND, INVALID_CODE, OTP_LOCKED, OTP_EXPIRED, "
            "OTP_SUPERSEDED, OTP_ALREADY_USED, NOT_FOUND, METHOD_NOT_ALLOWED, SERVICE_UNAVAILABLE."
        )
    )
    message: str = Field(description="Human-readable explanation including what to do next.")
    attempts_remaining: int | None = Field(
        default=None, description="Present on INVALID_CODE and OTP_LOCKED."
    )
    retry_after_seconds: int | None = Field(
        default=None, description="Present on RATE_LIMITED; same value as the Retry-After header."
    )
    limit_scope: Literal["phone", "ip", "global"] | None = Field(
        default=None,
        description=(
            "Present on RATE_LIMITED: which limit was hit. `phone` = this phone number, "
            "`ip` = your IP address, `global` = all callers combined."
        ),
    )
    details: list[ErrorDetail] | None = Field(
        default=None, description="Present on validation errors: which field failed and why."
    )


class ErrorResponse(BaseModel):
    error: ErrorBody
