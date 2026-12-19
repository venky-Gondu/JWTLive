# Inside security.py

# Add a unique ID (jti) to your payloads for better blacklisting
import uuid
import jwt
import os
from pathlib import Path
from dotenv import load_dotenv
from pwdlib import PasswordHash
from datetime import datetime, timedelta, timezone

load_dotenv(Path(__file__).resolve().with_name(".env"))
SECRET_KEY = os.getenv("JWT_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY must be set in the environment or project .env file.")

ALGORITHM = "HS256"
ISSUER = "my-auth-server"
AUDIENCE = "my-fastapi-api"

def create_access_token(user_id: str, role: str,password_changed_at:datetime):
    payload = {
        "sub": user_id,
        "role": role,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc)+ timedelta(minutes=15), # Short lifespan
        "jti": str(uuid.uuid4()), # Unique ID for blacklisting
        "iss": ISSUER,
        "aud": AUDIENCE,
        "pwd_Changed_at":password_changed_at.isoformat() # <--- BAKE IT IN
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")

def create_refresh_token(user_id: str,password_changed_at:datetime):
    payload = {
        "sub": user_id,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc)+ timedelta(days=7), # Long lifespan
        "jti": str(uuid.uuid4()),
        "iss":ISSUER,
        "aud": AUDIENCE,
        "pwd_Changed_at":password_changed_at.isoformat()
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")

def verify_token(token: str):
    return jwt.decode(
        token, 
        SECRET_KEY,
        algorithms=[ALGORITHM],
        issuer=ISSUER,
        audience=AUDIENCE,
        options={
            "require": ["sub","exp","iat","iss","aud","jti"]
        }


        )

def verify_refresh_token(token: str):
    # You might want to add extra checks here, like ensuring it's actually a refresh token
    return jwt.decode(
            token, 
            SECRET_KEY,
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={
                "require": ["sub","exp","iat","iss","aud","jti"]
            }
    
    
        )