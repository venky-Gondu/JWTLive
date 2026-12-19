from fastapi import FastAPI, HTTPException, Depends, Response, Request
from pydantic import BaseModel
from auth import authenticate_user,get_user_by_id,update_user_password_and_timestamp,verify_password
from pwdlib import PasswordHash

from datetime import datetime,timedelta,timezone
from security import (
    create_access_token, 
    create_refresh_token,  # You need to add this to security.py
    verify_token,
    verify_refresh_token   # You need to add this to security.py
)
import jwt
password_hash = PasswordHash.recommended()
app = FastAPI()

# WARNING: In production, use Redis for this blacklist! 
# An in-memory set will reset on server restart and consume RAM.
token_blacklist = set() 
class LoginRequest(BaseModel):
    email: str
    password: str

class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str

# --- Helper Functions for Secure Cookies ---
def set_auth_cookies(response: Response, access_token: str, refresh_token: str):
    # 1. Access Token (Short-lived: 15 mins)
    response.set_cookie(
        key="access_token",
        value=f"Bearer {access_token}",
        httponly=True,       # Prevents JavaScript from reading it (Stops XSS)
        secure=True,         # Only sent over HTTPS (Set to False for local HTTP dev)
        samesite="lax",      # Prevents CSRF attacks
        max_age=120,         # 2 minutes in seconds
        path="/"
    )
    # 2. Refresh Token (Long-lived: 7 days)
    response.set_cookie(
        key="refresh_token",
        value=f"Bearer {refresh_token}",
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=180,      # 7 days in seconds
        path="/refresh"      # Restrict this cookie to only be sent to the /refresh endpoint
    )

def clear_auth_cookies(response: Response):
    response.delete_cookie(key="access_token", path="/")
    response.delete_cookie(key="refresh_token", path="/refresh")

# --- Endpoints ---

@app.post("/login")
def login(response: Response, data: LoginRequest):
    user = authenticate_user(data.email, data.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    # 1. Get the timestamp from the user record
    pwd_changed_at = user["password_changed_at"] 
    
    # 2. Pass it to the token creators
    access_token = create_access_token(user["id"], user["role"], pwd_changed_at)
    refresh_token = create_refresh_token(user["id"], pwd_changed_at)
    
    set_auth_cookies(response, access_token, refresh_token)
    return {"message": "Login successful"}



# Dependency to extract and verify user from Cookie instead of Header
def get_current_user(request: Request):
    auth_cookie = request.cookies.get("access_token")
    if not auth_cookie or not auth_cookie.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = auth_cookie.split(" ")[1]

     # Check if token is blacklisted (revoked)
    if token in token_blacklist:
        raise HTTPException(status_code=401, detail="Token has been revoked")
    
    try:
        payload=verify_token(token)
        user=get_user_by_id(payload["sub"])
        if not user:
            raise HTTPException(status_code=401, detail="User not Found")
        token_pwd_time = datetime.fromisoformat(payload["pwd_Changed_at"])
        db_pwd_time = user["password_changed_at"]
        
        # If the token's time is OLDER than the DB time, the password was changed!
        if token_pwd_time < db_pwd_time:
            raise HTTPException(
                status_code=401, 
                detail="Token revoked: Password was changed. Please log in again."
            )
        # ----------------------------------------
        return {
            "user_id": payload["sub"],
            "role": payload["role"]
        }
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

@app.post("/refresh")
def refresh_access_token(request: Request, response: Response):
    auth_cookie = request.cookies.get("refresh_token")
    if not auth_cookie or not auth_cookie.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    token = auth_cookie.split(" ")[1]
    
    try:
        payload = verify_refresh_token(token)
        
        # --- PASSWORD CHANGE REVOCATION CHECK ---
        user = get_user_by_id(payload["sub"])
        token_pwd_time = datetime.fromisoformat(payload["pwd_Changed_at"])
        
        if token_pwd_time < user["password_changed_at"]:
            raise HTTPException(status_code=401, detail="Refresh token revoked due to password change")
        # ----------------------------------------

        new_access_token = create_access_token(
            user_id=payload["sub"], 
            role=user["role"], 
            password_changed_at=user["password_changed_at"] # Use current DB time
        )
        
        response.set_cookie(
            key="access_token",
            value=f"Bearer {new_access_token}",
            httponly=True, secure=False, samesite="lax", max_age=900, path="/"
        )
        return {"message": "Token refreshed"}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

@app.post("/logout")
def logout(request: Request, response: Response, user=Depends(get_current_user)):
    # 1. Blacklist the current access token so it can't be reused
    auth_cookie = request.cookies.get("access_token")
    if auth_cookie:
        token = auth_cookie.split(" ")[1]
        token_blacklist.add(token)
        
    # 2. Clear the cookies from the browser
    clear_auth_cookies(response)
    return {"message": "Successfully logged out"}

@app.get("/profile")
def profile(user=Depends(get_current_user)):
    return {
        "message": "Authenticated successfully",
        "user": user
    }

@app.get("/admin")
def admin(user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    return {"message": "Welcome admin"}



# --- NEW: CHANGE PASSWORD ENDPOINT ---
@app.post("/change-password")
def change_password(
    data: ChangePasswordRequest,
    response: Response,
    user=Depends(get_current_user)
):
    # 1. Fetch the full user object from DB
    db_user = get_user_by_id(user["user_id"])
    if not db_user:
        raise HTTPException(status_code=401, detail="No user Found")
    # 2. Verify the old password
    if not verify_password(data.old_password, db_user["password"]):
        raise HTTPException(status_code=400, detail="Incorrect old password")

    # 3. Hash the new password
    new_hashed_password = password_hash.hash(data.new_password)
    
    # 4. Update DB with new password and current timestamp
    if not update_user_password_and_timestamp(user["user_id"], new_hashed_password):
        raise HTTPException(status_code=404, detail="User not found")
    
    # 5. Clear cookies to force re-login
    clear_auth_cookies(response)
    
    return {"message": "Password changed successfully. Please log in again."}