"""Minimal RFC 7519 HS256 JWT implementation using Python stdlib only.

Security properties:
- Strict algorithm allowlist: HS256 ONLY (explicitly rejects 'none', RS256, etc.).
- Constant-time HMAC-SHA256 signature verification (hmac.compare_digest).
- Strict validation of iss, aud, sub, exp, iat, jti, role (and nbf if present).
- Rejects boolean/non-integer timestamps, malformed base64url, and extra dots.
- Production mode (APP_ENV=production) fails closed if JWT_SECRET is missing or <32 chars.

NOTE: HS256 uses a shared symmetric secret suited for an offline-first portfolio
demo. Enterprise deployments should use asymmetric RS256/ES256 tokens issued by
an external IdP (e.g., Microsoft Entra ID / OIDC) with JWKS rotation.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timezone
from uuid import uuid4

from app.auth import AuthenticationError, ConfigurationError

ALLOWED_ALGS = frozenset({"HS256"})
DEFAULT_ISSUER = "procurement-copilot"
DEFAULT_AUDIENCE = "procurement-copilot-api"
DEFAULT_TTL_SECONDS = 900  # 15 minutes
MIN_PRODUCTION_SECRET_LEN = 32

# Ephemeral per-process fallback secret for non-production local offline use only.
_DEV_EPHEMERAL_SECRET = secrets.token_urlsafe(48)


def app_env() -> str:
    return os.getenv("APP_ENV", "development").strip().lower() or "development"


def is_production() -> bool:
    return app_env() == "production"


def jwt_issuer() -> str:
    return os.getenv("JWT_ISSUER", DEFAULT_ISSUER).strip() or DEFAULT_ISSUER


def jwt_audience() -> str:
    return os.getenv("JWT_AUDIENCE", DEFAULT_AUDIENCE).strip() or DEFAULT_AUDIENCE


def jwt_ttl_seconds() -> int:
    raw = os.getenv("JWT_TTL_SECONDS", str(DEFAULT_TTL_SECONDS)).strip()
    try:
        val = int(raw)
    except ValueError as exc:
        raise ConfigurationError("JWT_TTL_SECONDS must be a positive integer") from exc
    if val < 1 or val > 86400:
        raise ConfigurationError("JWT_TTL_SECONDS must be between 1 and 86400")
    return val


def jwt_secret() -> bytes:
    """Resolve JWT signing secret; fail closed in production if weak or missing."""
    configured = os.getenv("JWT_SECRET", "").strip()
    if is_production():
        if not configured:
            raise ConfigurationError("JWT_SECRET must be set when APP_ENV=production")
        if len(configured) < MIN_PRODUCTION_SECRET_LEN:
            raise ConfigurationError(
                f"JWT_SECRET must be at least {MIN_PRODUCTION_SECRET_LEN} characters in production"
            )
        if configured.lower().startswith(("demo", "dev", "changeme", "secret")):
            raise ConfigurationError("JWT_SECRET must not use a placeholder value in production")
        return configured.encode("utf-8")
    if configured:
        return configured.encode("utf-8")
    return _DEV_EPHEMERAL_SECRET.encode("utf-8")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not segment or not isinstance(segment, str):
        raise AuthenticationError("token_malformed: empty JWT segment")
    padding = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except Exception as exc:
        raise AuthenticationError("token_malformed: invalid base64url encoding") from exc


def _json_loads_strict(raw: bytes, label: str) -> dict:
    def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise AuthenticationError(f"token_malformed: duplicate key in {label}")
            out[k] = v
        return out

    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except AuthenticationError:
        raise
    except Exception as exc:
        raise AuthenticationError(f"token_malformed: invalid JSON in {label}") from exc
    if not isinstance(obj, dict):
        raise AuthenticationError(f"token_malformed: {label} must be a JSON object")
    return obj


def _sign_hs256(signing_input: bytes, secret: bytes) -> bytes:
    return hmac.new(secret, signing_input, hashlib.sha256).digest()


def _require_int_timestamp(value: object, claim_name: str) -> int:
    if type(value) is not int:
        raise AuthenticationError(f"token_missing_claims: '{claim_name}' must be an integer")
    return value


def issue_access_token(
    *,
    user_id: str,
    role: str,
    scopes: frozenset[str] | set[str],
    department: str = "",
    ttl_seconds: int | None = None,
    issuer: str | None = None,
    audience: str | None = None,
    now_ts: int | None = None,
    secret_override: bytes | None = None,
) -> tuple[str, str, str]:
    """Mint a signed HS256 JWT access token; returns (token, expires_at_iso, jti)."""
    secret = secret_override if secret_override is not None else jwt_secret()
    iat = int(now_ts if now_ts is not None else time.time())
    ttl = ttl_seconds if ttl_seconds is not None else jwt_ttl_seconds()
    exp = iat + ttl
    jti = str(uuid4())

    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user_id,
        "role": role,
        "department": department,
        "scopes": sorted(scopes),
        "iss": issuer or jwt_issuer(),
        "aud": audience or jwt_audience(),
        "iat": iat,
        "nbf": iat,
        "exp": exp,
        "jti": jti,
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_b64 = _b64url_encode(_sign_hs256(signing_input, secret))
    token = f"{header_b64}.{payload_b64}.{sig_b64}"
    expires_at = datetime.fromtimestamp(exp, tz=timezone.utc).isoformat()
    return token, expires_at, jti


def decode_and_verify_token(
    token: str,
    *,
    issuer: str | None = None,
    audience: str | None = None,
    leeway_seconds: int = 0,
    now_ts: int | None = None,
    secret_override: bytes | None = None,
) -> dict:
    """Strictly verify HS256 JWT signature, algorithm, expiration, issuer, and audience."""
    if not token or not isinstance(token, str):
        raise AuthenticationError("token_malformed: missing token")
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise AuthenticationError("token_malformed: expected 3 JWT segments")
    header_b64, payload_b64, sig_b64 = parts

    header = _json_loads_strict(_b64url_decode(header_b64), "header")
    alg = header.get("alg")
    if alg not in ALLOWED_ALGS:
        raise AuthenticationError(f"token_invalid_alg: algorithm '{alg}' is not permitted")
    typ = header.get("typ")
    if typ is not None and typ != "JWT":
        raise AuthenticationError(f"token_malformed: unexpected typ '{typ}'")

    secret = secret_override if secret_override is not None else jwt_secret()
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = _sign_hs256(signing_input, secret)
    actual_sig = _b64url_decode(sig_b64)
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise AuthenticationError("token_invalid_signature: signature verification failed")

    claims = _json_loads_strict(_b64url_decode(payload_b64), "payload")
    for required in ("sub", "role", "iss", "aud", "exp", "iat", "jti"):
        if required not in claims or claims[required] in (None, ""):
            raise AuthenticationError(f"token_missing_claims: missing '{required}'")

    now = int(now_ts if now_ts is not None else time.time())
    exp = _require_int_timestamp(claims["exp"], "exp")
    iat = _require_int_timestamp(claims["iat"], "iat")

    if exp <= now - leeway_seconds:
        raise AuthenticationError("token_expired: access token has expired")
    if iat > now + leeway_seconds:
        raise AuthenticationError("token_not_yet_valid: token 'iat' is in the future")
    if "nbf" in claims:
        nbf = _require_int_timestamp(claims["nbf"], "nbf")
        if nbf > now + leeway_seconds:
            raise AuthenticationError("token_not_yet_valid: token 'nbf' is in the future")

    expected_iss = issuer or jwt_issuer()
    if not hmac.compare_digest(str(claims["iss"]), expected_iss):
        raise AuthenticationError("token_invalid_issuer: issuer mismatch")

    expected_aud = audience or jwt_audience()
    aud_claim = claims["aud"]
    if isinstance(aud_claim, str):
        aud_ok = hmac.compare_digest(aud_claim, expected_aud)
    elif isinstance(aud_claim, list) and all(isinstance(a, str) for a in aud_claim):
        aud_ok = any(hmac.compare_digest(a, expected_aud) for a in aud_claim)
    else:
        aud_ok = False
    if not aud_ok:
        raise AuthenticationError("token_invalid_audience: audience mismatch")

    return claims
