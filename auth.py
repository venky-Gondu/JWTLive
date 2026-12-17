from pwdlib import PasswordHash


password_hash = PasswordHash.recommended()

fake_user={
    "Venkatesh@example.com":{
        "id": "user_123",
        "name":"venky",
        "email":"Venkatesh@example.com",
        "password": password_hash.hash("demo-password"),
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