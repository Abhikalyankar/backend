from datetime import datetime, timedelta, timezone
from jose import jwt
from passlib.context import CryptContext
from app.config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

MAX_BCRYPT_LENGTH = 72

def hash_password(password: str) -> str:
    """Hash password safely, truncating to bcrypt limit."""
    if not password:
        raise ValueError("Password cannot be empty.")
    safe_password = password[:MAX_BCRYPT_LENGTH]
    return pwd_context.hash(safe_password)

def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password safely (truncate to bcrypt max length)."""
    if not password:
        return False
    safe_password = password[:MAX_BCRYPT_LENGTH]
    return pwd_context.verify(safe_password, password_hash)

def create_access_token(subject: dict) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode = {"exp": expire, **subject}
    return jwt.encode(to_encode, settings.JWT_SECRET, algorithm=settings.JWT_ALG)
