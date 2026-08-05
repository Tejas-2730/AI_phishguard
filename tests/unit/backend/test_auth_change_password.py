import sys
from pathlib import Path
import uuid

# Add the backend folder to sys.path so python can resolve app imports
backend_dir = str(Path(__file__).resolve().parents[3] / "backend")
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from unittest.mock import AsyncMock, MagicMock
import pytest
from fastapi import status
from fastapi.testclient import TestClient

from app.core.dependencies import get_current_user, get_async_session
from app.models.user import User
from app.core.security import hash_password
from main import app


@pytest.fixture
def mock_user():
    return User(
        id=uuid.uuid4(),
        email="test@example.com",
        hashed_password=hash_password("OldPassword1"),
        is_active=True,
        is_verified=True,
        user_roles=[],
    )


@pytest.fixture
def client(mock_user):
    # Mock database session
    mock_db = AsyncMock()
    mock_db.commit = AsyncMock()
    mock_db.add = MagicMock()

    app.dependency_overrides[get_async_session] = lambda: mock_db
    app.dependency_overrides[get_current_user] = lambda: mock_user

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def test_change_password_success(client, mock_user):
    payload = {
        "current_password": "OldPassword1",
        "new_password": "NewPassword2!",
        "confirm_password": "NewPassword2!",
    }
    response = client.put("/api/v1/auth/change-password", json=payload)
    assert response.status_code == status.HTTP_200_OK
    assert "Password changed successfully" in response.json()["message"]


def test_change_password_incorrect_current(client, mock_user):
    payload = {
        "current_password": "WrongPassword1",
        "new_password": "NewPassword2",
        "confirm_password": "NewPassword2",
    }
    response = client.put("/api/v1/auth/change-password", json=payload)
    assert response.status_code == status.HTTP_400_BAD_REQUEST
    assert response.json()["detail"] == "Incorrect current password"


def test_change_password_mismatch_new(client, mock_user):
    payload = {
        "current_password": "OldPassword1",
        "new_password": "NewPassword2",
        "confirm_password": "DifferentPassword3",
    }
    response = client.put("/api/v1/auth/change-password", json=payload)
    assert response.status_code == status.HTTP_400_BAD_REQUEST
    assert response.json()["detail"] == "New password and confirmation password do not match"


def test_change_password_invalid_strength(client, mock_user):
    payload = {
        "current_password": "OldPassword1",
        "new_password": "weak",
        "confirm_password": "weak",
    }
    response = client.put("/api/v1/auth/change-password", json=payload)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
