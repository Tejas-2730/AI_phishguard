.PHONY: help install dev build up down migrate test lint

help:
	@echo "PhishGuard – Available commands:"
	@echo "  make install     Install all dependencies"
	@echo "  make dev         Start local development servers"
	@echo "  make up          Start Docker Compose services"
	@echo "  make down        Stop Docker Compose services"
	@echo "  make migrate     Run Alembic database migrations"
	@echo "  make pipeline    Run dataset pipeline"
	@echo "  make train       Train all ML models"

install:
	cd backend && pip install -r requirements.txt
	cd frontend && npm install

dev:
	@echo "Starting backend..."
	cd backend && uvicorn main:app --reload --port 8000 &
	@echo "Starting frontend..."
	cd frontend && npm run dev

up:
	docker-compose up -d

down:
	docker-compose down

migrate:
	cd backend && alembic -c alembic/alembic.ini upgrade head

pipeline:
	python run_pipeline.py --skip-download

train:
	cd ml && python -c "print('Run: python ml/train_all.py')"
