import random
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from sqlalchemy import select, delete
from app.models import OTP

def generate_otp() -> str:
    """Generate a random 6-digit OTP."""
    return f"{random.randint(100000, 999999)}"


def create_or_replace_otp(db: Session, phone: str, ttl_seconds: int = 300) -> str:
    """
    Create or replace OTP for a given phone number.
    Ensures UTC timestamps and proper DB commit.
    """
    # Normalize phone (remove spaces or +91 prefix)
    phone = phone.strip().replace("+91", "").replace(" ", "")

    # Delete existing OTP for this number
    db.execute(delete(OTP).where(OTP.phone_number == phone))

    # Generate new OTP
    code = generate_otp()
    expires = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)

    # Add new entry
    otp_entry = OTP(
        phone_number=phone,
        code=code,
        expires_at=expires,
        attempts=0,
    )
    db.add(otp_entry)
    db.commit()
    db.refresh(otp_entry)

    return code


def verify_otp(db: Session, phone: str, code: str, max_attempts: int = 5) -> bool:
    """
    Verify an OTP for a given phone number.
    Returns True if valid, False otherwise.
    """
    # Normalize phone again
    phone = phone.strip().replace("+91", "").replace(" ", "")

    # Retrieve OTP from DB
    q = db.execute(select(OTP).where(OTP.phone_number == phone)).scalar_one_or_none()
    if not q:
        return False

    # Increment attempt count
    q.attempts += 1
    db.add(q)
    db.commit()

    # Current UTC time
    now = datetime.now(timezone.utc)

    # Normalize timezone of expires_at
    expires_at = q.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    # Check attempts
    if q.attempts > max_attempts:
        db.execute(delete(OTP).where(OTP.phone_number == phone))
        db.commit()
        return False

    # Check expiry
    if now > expires_at:
        db.execute(delete(OTP).where(OTP.phone_number == phone))
        db.commit()
        return False

    # Check OTP match
    if str(q.code) != str(code).strip():
        return False

    # OTP valid — delete after success
    db.execute(delete(OTP).where(OTP.phone_number == phone))
    db.commit()
    return True
