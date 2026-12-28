import base64
import hashlib
import hmac
import io
import secrets
from typing import Optional

import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import AppSetting, User, UserRole

MFA_ISSUER = "AVMRPS"
ENC_PREFIX = "enc:v1:"
GLOBAL_MFA_POLICY_KEY = "global_mfa_policy"


def get_global_mfa_policy(db: Session) -> dict[str, bool]:
    row = db.scalar(select(AppSetting).where(AppSetting.key == GLOBAL_MFA_POLICY_KEY))
    raw = row.value if (row and isinstance(row.value, dict)) else {}
    return {
        "enforce_mfa_for_admins": bool(raw.get("enforce_mfa_for_admins", False)),
        "enforce_mfa_for_all": bool(raw.get("enforce_mfa_for_all", False)),
    }


def save_global_mfa_policy(
    db: Session,
    *,
    enforce_mfa_for_admins: bool,
    enforce_mfa_for_all: bool,
) -> dict[str, bool]:
    new_val = {
        "enforce_mfa_for_admins": bool(enforce_mfa_for_admins),
        "enforce_mfa_for_all": bool(enforce_mfa_for_all),
    }
    row = db.scalar(select(AppSetting).where(AppSetting.key == GLOBAL_MFA_POLICY_KEY))
    if row is None:
        db.add(AppSetting(key=GLOBAL_MFA_POLICY_KEY, value=new_val))
    else:
        row.value = new_val
    return new_val


def is_mfa_effectively_required(user: User, policy: dict[str, bool]) -> bool:
    if bool(user.mfa_required):
        return True
    if policy.get("enforce_mfa_for_all"):
        return True
    if policy.get("enforce_mfa_for_admins") and user.role == UserRole.ADMIN.value:
        return True
    return False


def _derive_key_bytes() -> bytes:
    settings = get_settings()
    secret = settings.JWT_SECRET_KEY
    if not secret:
        raise RuntimeError(
            "JWT_SECRET_KEY is not configured. Set it in .env or environment variables."
        )
    return hashlib.sha256(f"avmrps-mfa:{secret}".encode("utf-8")).digest()


def _fernet() -> Fernet:
    key = base64.urlsafe_b64encode(_derive_key_bytes())
    return Fernet(key)


def encrypt_mfa_secret(raw_secret: str) -> str:
    token = _fernet().encrypt(raw_secret.encode("utf-8")).decode("ascii")
    return f"{ENC_PREFIX}{token}"


def decrypt_mfa_secret(stored_secret: Optional[str]) -> Optional[str]:
    if not stored_secret:
        return None
    if stored_secret.startswith(ENC_PREFIX):
        token = stored_secret[len(ENC_PREFIX) :].encode("ascii")
        try:
            return _fernet().decrypt(token).decode("utf-8")
        except InvalidToken:
            return None
    return stored_secret


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def build_otpauth_uri(email: str, raw_secret: str) -> str:
    return pyotp.TOTP(raw_secret).provisioning_uri(name=email, issuer_name=MFA_ISSUER)


def generate_qr_data_url(otpauth_uri: str) -> str:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(otpauth_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def normalize_code(code: str) -> str:
    return "".join(ch for ch in (code or "").strip().upper() if ch.isalnum())


def verify_totp_code(raw_secret: str, code: str) -> bool:
    cleaned = normalize_code(code)
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False
    totp = pyotp.TOTP(raw_secret)
    return bool(totp.verify(cleaned, valid_window=1))


def _hash_recovery_code(normalized: str) -> str:
    key = _derive_key_bytes()
    return hmac.new(key, normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """Generate human-readable one-time backup codes and their keyed SHA-256 digests."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    plain_codes: list[str] = []
    hashed_codes: list[str] = []
    for _ in range(count):
        part1 = "".join(secrets.choice(alphabet) for _ in range(4))
        part2 = "".join(secrets.choice(alphabet) for _ in range(4))
        display = f"{part1}-{part2}"
        plain_codes.append(display)
        hashed_codes.append(_hash_recovery_code(normalize_code(display)))
    return plain_codes, hashed_codes


def consume_recovery_code(code: str, stored_hashes: list[str]) -> tuple[bool, list[str]]:
    cleaned = normalize_code(code)
    if not cleaned or not stored_hashes:
        return False, list(stored_hashes or [])
    candidate = _hash_recovery_code(cleaned)
    matched_idx: Optional[int] = None
    for idx, stored in enumerate(stored_hashes):
        if hmac.compare_digest(candidate, str(stored)):
            matched_idx = idx
            break
    if matched_idx is None:
        return False, list(stored_hashes)
    remaining = [h for i, h in enumerate(stored_hashes) if i != matched_idx]
    return True, remaining
