FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OTP_DB_PATH=/data/otp.db

WORKDIR /app

# Runtime dependencies only (no [dev] extras).
COPY pyproject.toml ./
COPY app ./app
RUN pip install --no-cache-dir .

# Run as an unprivileged user; SQLite lives in a writable volume.
RUN useradd --system --uid 10001 --no-create-home otp \
    && mkdir -p /data \
    && chown otp:otp /data
USER otp
VOLUME ["/data"]

# OTP_HMAC_SECRET is intentionally not set here: pass it at runtime.
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"

# --no-proxy-headers: uvicorn otherwise trusts X-Forwarded-For from 127.0.0.1 and
# rewrites the client address. The app handles it itself, only if OTP_TRUST_PROXY=true.
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
