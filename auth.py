from pwdlib import PasswordHash
from datetime import datetime, timezone

password_hash = PasswordHash.recommended()

fake_user={
    "Venkatesh@example.com":{
        "id": "user_123",
        "name":"venky",
        "email":"Venkatesh@example.com",
        "password": password_hash.hash("demo-password"),
        "password_changed_at": datetime.now(timezone.utc), # <--- ADD THIS FIELD
        "role": "Farmer"
    }
}

def authenticate_user(email:str,password:str):
    user=fake_user.get(email)

    if not user:
        return None
    if not password_hash.verify(
        password,
        user["password"]
    ):
        return None
    return user 

def get_user_by_id(data:str):
    return next(
        (user for user in fake_user.values() if user["id"] == data),
        None
    )

def update_user_password_and_timestamp(user_id: str, new_hashed_password: str):
    # Example: db.query(User).filter(User.id == user_id).update({
    #     "hashed_password": new_hashed_password,
    #     "password_changed_at": datetime.utcnow()
    # })
    # db.commit()

    user = get_user_by_id(user_id)
    if not user:
        return False
    user["password"] = new_hashed_password
    user["password_changed_at"] = datetime.now(timezone.utc)
    return True

def verify_password(old_pass:str, user_pass:str):
    return password_hash.verify(old_pass, user_pass)