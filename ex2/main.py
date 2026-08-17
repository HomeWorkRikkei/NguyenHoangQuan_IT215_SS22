import os
from datetime import datetime, timedelta, timezone
from enum import Enum
import bcrypt
import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

load_dotenv()

MEDCARE_SECRET_KEY = os.getenv("MEDCARE_SECRET_KEY", "fallback_secret_key")
ALGORITHM = "HS256"

app = FastAPI(title="MedCare E-Prescription System")
security = HTTPBearer()

fake_db = {}


class RoleEnum(str, Enum):
    DOCTOR = "doctor"
    PHARAMACIST = "pharmacist"


class RegisterRequest(BaseModel):
    username: str
    password: str
    role: RoleEnum


class LoginRequest(BaseModel):
    username: str
    password: str


class PrescriptionRequest(BaseModel):
    patient_name: str
    medication: str


# Phần 1: Đăng ký tài khoản Nhân viên Y tế
@app.post("/api/v1/medical/register")
def register(data: RegisterRequest):
    if data.username in fake_db:
        raise HTTPException(status_code=400, detail="Username đã tồn tại")

    salt = bcrypt.gensalt()
    hashed_password = bcrypt.hashpw(data.password.encode("utf-8"), salt)

    fake_db[data.username] = {
        "password": hashed_password.decode("utf-8"),
        "role": data.role.value,
    }
    return {"message": "Đăng ký thành công"}


# Phần 2 & 3: Đăng nhập & Tạo JWT
@app.post("/api/v1/medical/login")
def login(data: LoginRequest):
    user = fake_db.get(data.username)

    if not user or not bcrypt.checkpw(
        data.password.encode("utf-8"), user["password"].encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thông tin đăng nhập không chính xác",
        )

    now = datetime.now(timezone.utc)
    payload = {
        "sub": data.username,
        "role": user["role"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=20)).timestamp()),
    }

    token = jwt.encode(payload, MEDCARE_SECRET_KEY, algorithm=ALGORITHM)
    return {"access_token": token, "token_type": "bearer"}


# Helper: Giải mã JWT
def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, MEDCARE_SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token đã hết hạn",
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không hợp lệ",
        )


# Phần 4: Protected Routes
@app.post("/api/v1/prescriptions")
def create_prescription(
    data: PrescriptionRequest, payload: dict = Depends(verify_token)
):
    if payload.get("role") != RoleEnum.DOCTOR.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Không đủ quyền hạn"
        )
    return {
        "message": f"Tạo đơn thuốc thành công cho bệnh nhân {data.patient_name}"
    }


@app.get("/api/v1/prescriptions/view")
def view_prescriptions(payload: dict = Depends(verify_token)):
    return {
        "message": f"Hiển thị danh sách đơn thuốc cho {payload.get('sub')} ({payload.get('role')})"
    }