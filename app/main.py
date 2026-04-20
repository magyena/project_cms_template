from urllib import response
from fastapi import FastAPI, Request, Depends, Form, HTTPException, Header
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse, RedirectResponse

from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy import (
    Column,
    Date,
    Integer,
    String,
    Boolean,
    TIMESTAMP,
    Text,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func

from jose import jwt, JWTError
from passlib.context import CryptContext
from datetime import datetime, timedelta

import uuid
import os
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM")
ACCESS_TOKEN_EXPIRE_MINUTES = float(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 60))


engine = create_async_engine(
    DATABASE_URL,
    echo=True,
    pool_pre_ping=True,
    connect_args={"statement_cache_size": 0},
)

AsyncSessionLocal = sessionmaker(
    bind=engine, class_=AsyncSession, expire_on_commit=False
)


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


Base = declarative_base()


class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = Column(String, unique=True, nullable=False)
    email = Column(String, unique=True, nullable=True)
    password_hash = Column(String, nullable=False)
    role = Column(String, default="admin")
    is_active = Column(Boolean, default=True)
    created_at = Column(TIMESTAMP, server_default=func.now())
    failed_attempts = Column(Integer, default=0)
    is_blocked = Column(Boolean, default=False)


class Warga(Base):
    __tablename__ = "warga"

    id = Column(Integer, primary_key=True, index=True)
    nama = Column(String)
    jenis_kelamin = Column(String)
    status_dalam_keluarga = Column(String)
    nama_keluarga = Column(String)
    no_rumah = Column(String)
    created_at = Column(TIMESTAMP, server_default=text("CURRENT_TIMESTAMP"))


class Iuran(Base):
    __tablename__ = "iuran"

    id = Column(Integer, primary_key=True, index=True)
    tanggal = Column(Date, nullable=False)
    total = Column(Integer, nullable=False)
    keterangan = Column(Text)
    kader = Column(String(100))
    created_at = Column(TIMESTAMP, server_default=func.now())


pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str):
    return pwd_context.hash(password)


def verify_password(plain, hashed):
    return pwd_context.verify(plain, hashed)


# ================= TOKEN =================
def create_access_token(data: dict):
    to_encode = data.copy()

    now = datetime.utcnow()
    expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode.update(
        {
            "exp": expire,
            "iat": now,
        }
    )

    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


# ================= TRY USER =================
async def try_get_user(request: Request, db: AsyncSession):
    token = None

    auth_header = request.headers.get("Authorization")
    if auth_header and "Bearer " in auth_header:
        token = auth_header.split(" ")[1]

    if not token:
        token = request.cookies.get("access_token")

    if not token:
        return None

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
    except:
        return None

    result = await db.execute(select(User).where(User.username == username))
    return result.scalar_one_or_none()


# ================= PROTECTED =================
async def get_current_user(request: Request, db: AsyncSession = Depends(get_db)):
    token = None

    # cek header
    auth_header = request.headers.get("Authorization")
    if auth_header and "Bearer " in auth_header:
        token = auth_header.split(" ")[1]

    # cek cookie
    if not token:
        token = request.cookies.get("access_token")

    if not token:
        raise HTTPException(status_code=401, detail="Unauthorized")

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
    except JWTError:
        raise HTTPException(status_code=401, detail="Token tidak valid")

    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(status_code=401, detail="User tidak ditemukan")

    return user


app = FastAPI()

app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


# ================= ROUTES =================


@app.get("/")
def cms(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/dashboard")
async def dashboard(request: Request, db: AsyncSession = Depends(get_db)):
    user = await try_get_user(request, db)

    if not user:
        return RedirectResponse("/cms")

    return templates.TemplateResponse(
        "dashboard.html", {"request": request, "user": user}
    )


@app.get("/iuran")
async def dashboard(request: Request, db: AsyncSession = Depends(get_db)):
    user = await try_get_user(request, db)

    if not user:
        return RedirectResponse("/cms")

    return templates.TemplateResponse("iuran.html", {"request": request, "user": user})


@app.get("/warga")
async def warga(request: Request, db: AsyncSession = Depends(get_db)):
    user = await try_get_user(request, db)

    if not user:
        return RedirectResponse("/cms")

    return templates.TemplateResponse("warga.html", {"request": request, "user": user})


@app.get("/akun")
async def warga(request: Request, db: AsyncSession = Depends(get_db)):
    user = await try_get_user(request, db)

    if not user:
        return RedirectResponse("/cms")

    return templates.TemplateResponse(
        "register_cms.html", {"request": request, "user": user}
    )


@app.get("/cms")
def cms(request: Request):
    return templates.TemplateResponse("login_cms.html", {"request": request})


# ================= API =================


@app.post("/api/register")
async def register(
    username: str = Form(...),
    password: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(User).where(User.username == username))
    if result.scalar_one_or_none():
        return JSONResponse(
            status_code=400, content={"message": "Username sudah digunakan"}
        )

    # AUTO EMAIL
    email = f"{username}@rt.local"

    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        role="admin",
        is_active=True,
    )

    db.add(user)
    await db.commit()
    await db.refresh(user)

    return {"message": "Register berhasil"}


@app.post("/api/login")
async def login(
    username: str = Form(...),
    password: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()

    if not user:
        return JSONResponse(
            status_code=404,
            content={"message": "User tidak ditemukan"},
        )

    # 🔒 cek apakah sudah diblokir
    if user.is_blocked:
        return JSONResponse(
            status_code=403,
            content={"message": "Akun diblokir karena terlalu banyak percobaan login"},
        )

    # ❌ password salah
    if not verify_password(password, user.password_hash):
        user.failed_attempts += 1

        # 🔥 kalau sudah 3x gagal
        if user.failed_attempts >= 3:
            user.is_blocked = True

        await db.commit()

        return JSONResponse(
            status_code=400,
            content={"message": f"Password salah ({user.failed_attempts}/3)"},
        )

    # ✅ login berhasil → reset counter
    user.failed_attempts = 0
    await db.commit()

    token = create_access_token({"sub": user.username})

    response = JSONResponse(
        {
            "status": "success",
            "access_token": token,
        }
    )

    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        samesite="lax",
        secure=False,
        path="/",
    )

    return response


@app.post("/api/logout")
async def logout():
    response = JSONResponse({"message": "logout"})
    response.delete_cookie("access_token", path="/")
    return response


@app.get("/api/me")
async def me(user: User = Depends(get_current_user)):
    return {"username": user.username, "role": user.role}


@app.get("/api/users")
async def get_users(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User))
    users = result.scalars().all()

    return [
        {
            "username": u.username,
            "email": u.email,
            "role": u.role,
            "is_blocked": u.is_blocked,
        }
        for u in users
    ]


@app.delete("/api/users/{username}")
async def delete_user(username: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()

    if not user:
        return JSONResponse(
            status_code=404, content={"message": "User tidak ditemukan"}
        )

    await db.delete(user)
    await db.commit()

    return {"message": "User berhasil dihapus"}


@app.put("/api/users/{username}/activate")
async def activate_user(username: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()

    if not user:
        return JSONResponse(
            status_code=404,
            content={"message": "User tidak ditemukan"},
        )

    user.is_blocked = False
    user.failed_attempts = 0

    await db.commit()

    return JSONResponse(
        content={"message": f"User {username} berhasil diaktifkan kembali"}
    )


@app.get("/api/warga")
async def get_warga(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Warga))
    data = result.scalars().all()

    return [
        {
            "id": w.id,
            "nama": w.nama,
            "jenis_kelamin": w.jenis_kelamin,
            "status_dalam_keluarga": w.status_dalam_keluarga,
            "nama_keluarga": w.nama_keluarga,
            "no_rumah": w.no_rumah,
        }
        for w in data
    ]


@app.post("/api/warga")
async def create_warga(
    nama: str = Form(...),
    jenis_kelamin: str = Form(...),
    status_dalam_keluarga: str = Form(...),
    nama_keluarga: str = Form(...),
    no_rumah: str = Form(None),
    db: AsyncSession = Depends(get_db),
):
    # normalisasi input (untuk pencarian)
    nama_input = nama_keluarga.strip().lower()

    # 🔥 cari yang sudah ada (case insensitive)
    result = await db.execute(
        select(Warga).where(func.lower(Warga.nama_keluarga) == nama_input)
    )
    existing = result.scalars().first()

    if existing:
        nama_keluarga_fix = existing.nama_keluarga
    else:
        # kalau belum ada → pakai format rapi
        nama_keluarga_fix = nama_keluarga.strip().title()

    warga = Warga(
        nama=nama,
        jenis_kelamin=jenis_kelamin,
        status_dalam_keluarga=status_dalam_keluarga,
        nama_keluarga=nama_keluarga_fix,
        no_rumah=no_rumah,
    )

    db.add(warga)
    await db.commit()

    return {"message": "Berhasil tambah warga"}


@app.delete("/api/warga/{id}")
async def delete_warga(id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Warga).where(Warga.id == id))
    warga = result.scalar_one_or_none()

    if not warga:
        raise HTTPException(status_code=404, detail="Tidak ditemukan")

    await db.delete(warga)
    await db.commit()

    return {"message": "Berhasil hapus"}


@app.put("/api/warga/{id}")
async def update_warga(
    id: int,
    nama: str = Form(...),
    jenis_kelamin: str = Form(...),
    status_dalam_keluarga: str = Form(...),
    nama_keluarga: str = Form(...),
    no_rumah: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Warga).where(Warga.id == id))
    warga = result.scalar_one_or_none()

    if not warga:
        raise HTTPException(status_code=404, detail="Data tidak ditemukan")

    warga.nama = nama
    warga.jenis_kelamin = jenis_kelamin
    warga.status_dalam_keluarga = status_dalam_keluarga
    warga.nama_keluarga = nama_keluarga
    warga.no_rumah = no_rumah

    await db.commit()

    return {"message": "Data berhasil diperbarui"}


@app.get("/api/iuran")
async def get_iuran(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Iuran).order_by(Iuran.tanggal.desc()))
    data = result.scalars().all()

    return [
        {
            "id": i.id,
            "tanggal": i.tanggal.strftime("%Y-%m-%d"),
            "total": i.total,
            "keterangan": i.keterangan,
            "kader": i.kader,
        }
        for i in data
    ]


@app.post("/api/iuran")
async def create_iuran(
    tanggal: str = Form(...),
    total: int = Form(...),
    keterangan: str = Form(None),
    kader: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    new_iuran = Iuran(
        tanggal=datetime.strptime(tanggal, "%Y-%m-%d").date(),
        total=total,
        keterangan=keterangan,
        kader=kader,
    )

    db.add(new_iuran)
    await db.commit()

    return {"message": "Iuran berhasil ditambahkan"}


@app.post("/api/iuran")
async def create_iuran(
    tanggal: str = Form(...),
    total: int = Form(...),
    keterangan: str = Form(None),
    kader: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    new_iuran = Iuran(
        tanggal=datetime.strptime(tanggal, "%Y-%m-%d").date(),
        total=total,
        keterangan=keterangan,
        kader=kader,
    )

    db.add(new_iuran)
    await db.commit()

    return {"message": "Iuran berhasil ditambahkan"}
