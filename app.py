from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from pydantic import BaseModel

from auth import authenticate_user

from security import (create_access_token,verify_token)

import jwt

app=FastAPI()

bearer_schema= HTTPBearer()

class LoginRequest(BaseModel):
    email:str
    password:str

@app.post("/login")
def login(data: LoginRequest):
    user= authenticate_user(
        data.email,
        data.password
    )
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )
    token=create_access_token(user_id=user["id"],role=user["role"])

    return {
        "access_token": token,
        "token_type": "bearer"
    }


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(
        bearer_schema
    )
):

    token = credentials.credentials

    try:
        payload = verify_token(token)

        return {
            "user_id": payload["sub"],
            "role": payload["role"]
        }

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )

@app.get("/profile")
def profile(user=Depends(get_current_user)):

    return {
        "message": "Authenticated successfully",
        "user": user
    }

@app.get("/admin")
def admin(user=Depends(get_current_user)):

    if user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Insufficient permissions"
        )

    return {"message": "Welcome admin"}