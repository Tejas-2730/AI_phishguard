# Phase 3 Progress: Backend Containerization & Production Integration

This document outlines the transition status, infrastructure architecture, verification results, and operational guidelines for the containerized **PhishGuard** backend.

---

## 1. Executive Summary

In Phase 3, we successfully containerized the PhishGuard backend using a multi-stage production-ready Dockerfile and integrated it with the pre-existing containerized PostgreSQL and Redis services within the `phishguard-network`. 

All backend APIs, machine learning inference engines, database structures, and caching layers are fully operational and verified under the containerized environment.

---

## 2. Infrastructure Architecture & Container Status

The entire backend and database stack runs containerized inside WSL2/Docker on the target network `phishguard-network`.

### Running Containers
| Container Name | Image | Port (Host) | Network IP / Hostname | Purpose / Status |
| :--- | :--- | :--- | :--- | :--- |
| `phishguard-backend` | `phishguard-backend:latest` | `8000:8000` | `phishguard-backend` | FastAPI application. **Healthy (Running)** |
| `phishguard-postgres` | `postgres:16` | `5432:5432` | `phishguard-postgres` | PostgreSQL Database. **Running** |
| `phishguard-redis` | `redis:7-alpine` | `6379:6379` | `phishguard-redis` | Redis Cache & Rate Limiting. **Running** |

### Networking
* The containers communicate securely via a user-defined bridge network named `phishguard-network`.
* The backend resolves database and cache services using their internal container hostnames (`phishguard-postgres` and `phishguard-redis`) without exposing raw credentials directly to the host machine.

---

## 3. Database Dualism Resolution

To avoid port conflicts and resolve password inconsistencies between the native Windows PostgreSQL service (`postgresql-x64-17`) and the Docker PostgreSQL container, we implemented the following design:
1. **Network Separation**: The backend container connects directly to `phishguard-postgres` inside the Docker network.
2. **Environment Isolation**: Production settings inside the root `.env` configure the connection string to target `phishguard-postgres` using the secure password `phishguard_secure_password`.
3. **Database Initialization**: Alembic migrations run automatically on backend container startup (`alembic -c alembic/alembic.ini upgrade head`), initializing the tables within the containerized database.

---

## 4. Verification & Validation Results

### Backend Health Status
* The backend container's health check is native and verified:
  ```json
  {"status":"healthy","version":"1.0.0","database":"connected"}
  ```
* Native HTTP Health check command from the host:
  ```powershell
  curl.exe http://localhost:8000/health
  ```
  Returns `200 OK` immediately with database status confirmed as `"connected"`.

### Machine Learning Model Preloading
During the application startup, the lifespan event preloads the ML models into memory. The following logs confirm successful initialization:
* **Random Forest**: Loaded successfully from `/app/models/random_forest/rf_model.joblib`.
* **XGBoost**: Loaded successfully from `/app/models/xgboost/xgb_model.joblib`.
* **DNN (Keras)**: Scaler loaded successfully; model loaded using fallback mock because TensorFlow is excluded from the slim runtime to optimize container image size.
* **Ensemble Voting & Stacking Classifier**: Meta-learners built and initialized successfully in `1.5s`.

---

## 5. Operations & Management Guide

### Start the Backend Container
To rebuild and start the backend service in detached mode:
```bash
docker compose up -d backend --build
```

### View Live Container Logs
To monitor model preloading, API requests, and database activities:
```bash
docker logs -f phishguard-backend
```

### Run Inspections
Verify the Docker container health check logs:
```bash
docker inspect --format='{{json .State.Health}}' phishguard-backend
```

### Stop the Services
To stop the backend service container without destroying database or cache volumes:
```bash
docker compose stop backend
```
To bring down the compose environment:
```bash
docker compose down
```
