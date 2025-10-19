from pydantic import BaseModel, EmailStr, Field
from typing import Optional

# ---------- Requests ----------

class SignUpRequest(BaseModel):
    first_name: str = Field(..., alias="firstName")
    last_name: Optional[str] = Field(None, alias="lastName")
    email: Optional[EmailStr] = None
    phone_number: Optional[str] = Field(None, alias="phoneNumber")
    password: str
    city: Optional[str] = None

    class Config:
        populate_by_name = True  # ✅ Allows both camelCase & snake_case input


class EmailSignInRequest(BaseModel):
    email: EmailStr
    password: str


class PhoneOtpRequest(BaseModel):
    phone_number: str = Field(..., min_length=10, max_length=15, alias="phoneNumber")

    class Config:
        populate_by_name = True


class PhoneOtpVerify(BaseModel):
    phone_number: str = Field(..., alias="phoneNumber")
    otp: str = Field(..., min_length=4, max_length=6)

    class Config:
        populate_by_name = True


# ---------- Responses ----------

class UserOut(BaseModel):
    id: int
    first_name: Optional[str]
    last_name: Optional[str]
    email: Optional[EmailStr]
    phone_number: Optional[str]
    city: Optional[str]

    class Config:
        orm_mode = True  # ✅ Enables direct SQLAlchemy -> Pydantic conversion


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut
