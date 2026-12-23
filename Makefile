PY ?= .venv/bin/python
ifeq ($(OS),Windows_NT)
PY ?= ../.venv/Scripts/python.exe
endif

.PHONY: install test lint up down web

install:
	python -m venv .venv && .venv/bin/pip install -e "backend[dev]" || \
	.venv/Scripts/python.exe -m pip install -e "backend[dev]"

test: lint
	cd backend && $(PY) -m pytest

lint:
	cd backend && $(PY) -m ruff check app tests && $(PY) -m bandit -c pyproject.toml -r app -q

up:
	docker compose -f infra/docker-compose.yml up --build

down:
	docker compose -f infra/docker-compose.yml down -v

web:
	cd frontend && npm install && npm run dev
