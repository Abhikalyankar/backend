from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import select
from app.database import Base, engine, get_db
from app.models import User
from app.schemas import (
    SignUpRequest, EmailSignInRequest, PhoneOtpRequest, TokenResponse, UserOut
)
from app.security import hash_password, verify_password, create_access_token
from app.otp import create_or_replace_otp, verify_otp
from app.config import settings
import logging

# ---------- Setup ----------
Base.metadata.create_all(bind=engine)
logger = logging.getLogger("uvicorn")

app = FastAPI(title="Auth API", version="1.3.0")

# ---------- CORS ----------
origins = [o.strip() for o in settings.BACKEND_CORS_ORIGINS.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins if origins != ["*"] else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------- Helper Functions ----------
def user_to_out(u: User) -> UserOut:
    return UserOut(
        id=u.id,
        first_name=u.first_name,
        last_name=u.last_name,
        email=u.email,
        phone_number=u.phone_number,
        city=u.city,
    )


def issue_token_for_user(u: User) -> TokenResponse:
    token = create_access_token({"sub": str(u.id), "email": u.email, "phone": u.phone_number})
    return TokenResponse(access_token=token, user=user_to_out(u))


# ---------- SIGN-UP ----------
@app.post("/signup", response_model=UserOut, status_code=201)
def signup(body: SignUpRequest, db: Session = Depends(get_db)):
    """Registers a new user after OTP verification."""

    # Require either email or phone
    if not body.email and not body.phone_number:
        raise HTTPException(status_code=400, detail="Provide at least email or phone_number.")

    # Check for duplicates
    if body.email:
        exists = db.execute(select(User).where(User.email == body.email)).scalar_one_or_none()
        if exists:
            raise HTTPException(status_code=409, detail="Email already registered.")
    if body.phone_number:
        exists = db.execute(select(User).where(User.phone_number == body.phone_number)).scalar_one_or_none()
        if exists:
            raise HTTPException(status_code=409, detail="Phone number already registered.")

    # Create user record
    u = User(
        first_name=body.first_name,
        last_name=body.last_name,
        email=body.email,
        phone_number=body.phone_number,
        city=body.city,
        password_hash=hash_password(body.password),
    )
    db.add(u)
    db.commit()
    db.refresh(u)

    logger.info(f"[SIGNUP ✅] New user created: {u.first_name} ({u.phone_number or u.email})")
    return user_to_out(u)


# ---------- SIGN-IN (EMAIL OR PHONE + OTP) ----------
@app.post("/signin", response_model=TokenResponse | dict)
async def signin(request: Request, db: Session = Depends(get_db)):
    """
    Handles both login types:
      - Email login: { "email": "...", "password": "..." }
      - Phone OTP verify: { "phone_number": "...", "otp": "123456" }
    Used for both login and signup verification.
    """
    body = await request.json()

    # ---- EMAIL LOGIN ----
    if "email" in body and "password" in body:
        u = db.execute(select(User).where(User.email == body["email"])).scalar_one_or_none()
        if not u or not verify_password(body["password"], u.password_hash):
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        logger.info(f"[LOGIN ✅] User logged in via email: {u.email}")
        return issue_token_for_user(u)

    # ---- PHONE LOGIN / OTP VERIFY ----
    elif "phone_number" in body and "otp" in body:
        phone_number = body["phone_number"]
        otp = body["otp"]

        ok = verify_otp(db, phone_number, otp)
        if not ok:
            raise HTTPException(status_code=401, detail="Invalid or expired OTP.")

        # Existing user = login
        u = db.execute(select(User).where(User.phone_number == phone_number)).scalar_one_or_none()
        if u:
            logger.info(f"[OTP LOGIN ✅] Existing user {phone_number} logged in successfully.")
            return issue_token_for_user(u)
        else:
            # OTP verified for new signup
            logger.info(f"[OTP VERIFIED ✅] New user {phone_number} verified OTP for signup.")
            return {"detail": "OTP verified successfully. Continue signup."}

    raise HTTPException(status_code=400, detail="Invalid request body.")


# ---------- OTP FOR EXISTING USERS ----------
@app.post("/otp/request")
def request_otp(body: PhoneOtpRequest, db: Session = Depends(get_db)):
    """Generate OTP for existing users for sign-in."""
    u = db.execute(select(User).where(User.phone_number == body.phone_number)).scalar_one_or_none()
    if not u:
        raise HTTPException(status_code=404, detail="Phone number is not registered.")

    code = create_or_replace_otp(db, body.phone_number, ttl_seconds=300)
    logger.info(f"[OTP SENT 📩] Phone: {body.phone_number} | Code: {code} (valid 5 min)")
    return {"detail": "OTP sent for sign-in. Check FastAPI logs."}


# ---------- OTP FOR NEW USERS ----------
@app.post("/otp/request_signup")
def request_signup_otp(body: PhoneOtpRequest, db: Session = Depends(get_db)):
    """Generate OTP for new user registration (no user existence check)."""
    code = create_or_replace_otp(db, body.phone_number, ttl_seconds=300)
    logger.info(f"[SIGNUP OTP 📩] Phone: {body.phone_number} | Code: {code} (valid 5 min)")
    return {"detail": "Signup OTP generated successfully. Check terminal/logs."}


# ---------- HEALTH CHECK ----------
@app.get("/health")
def health():
    return {"status": "ok"}
