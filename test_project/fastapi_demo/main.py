from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel
from services.user_service import UserService
from services.auth_service import AuthService

app = FastAPI(title="My App")

class LoginRequest(BaseModel):
    username: str
    password: str

class UserResponse(BaseModel):
    user_id: int
    username: str
    email: str

def get_user_service():
    return UserService()

def get_auth_service():
    return AuthService("super_secret_key_12345")

@app.post("/login")
async def login(request: LoginRequest, auth: AuthService = Depends(get_auth_service)):
    token = auth.authenticate(request.username, request.password)
    if not token:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"access_token": token, "token_type": "bearer"}

@app.get("/users/{user_id}")
async def get_user(user_id: int, svc: UserService = Depends(get_user_service)):
    user_data = svc.get_by_id(user_id)
    if not user_data:
        raise HTTPException(status_code=404, detail="User not found")
    return UserResponse(**user_data)
