from fastapi import APIRouter, Depends

from src.api.dependencies import CurrentUserDep, get_auth_service
from src.api.schemas import (
    AuthResponse,
    ChangePasswordRequest,
    CurrentUserResponse,
    LoginRequest,
    ProfileUpdateRequest,
    RefreshTokenRequest,
    RegisterRequest,
)
from src.services.auth_service import AuthService

router = APIRouter()


@router.post("/register", response_model=AuthResponse)
def register(
    request: RegisterRequest,
    auth_service: AuthService = Depends(get_auth_service),
) -> AuthResponse:
    return auth_service.register(request)


@router.post("/login", response_model=AuthResponse)
def login(
    request: LoginRequest,
    auth_service: AuthService = Depends(get_auth_service),
) -> AuthResponse:
    return auth_service.login(request)


@router.post("/refresh", response_model=AuthResponse)
def refresh(
    request: RefreshTokenRequest,
    auth_service: AuthService = Depends(get_auth_service),
) -> AuthResponse:
    return auth_service.refresh(request)


@router.post("/logout")
def logout(
    request: RefreshTokenRequest,
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, str]:
    auth_service.logout(request)
    return {"detail": "Logged out successfully"}


@router.get("/me", response_model=CurrentUserResponse)
def me(
    current_user: CurrentUserDep,
    auth_service: AuthService = Depends(get_auth_service),
) -> CurrentUserResponse:
    return auth_service.get_me(current_user)


@router.put("/profile", response_model=CurrentUserResponse)
def update_profile(
    request: ProfileUpdateRequest,
    current_user: CurrentUserDep,
    auth_service: AuthService = Depends(get_auth_service),
) -> CurrentUserResponse:
    return auth_service.update_profile(current_user, request)


@router.put("/change-password")
def change_password(
    request: ChangePasswordRequest,
    current_user: CurrentUserDep,
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, str]:
    auth_service.change_password(current_user, request)
    return {"detail": "Password updated successfully"}