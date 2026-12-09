COMPOSE := docker compose -f ops/compose/compose.yaml

.PHONY: up up-full down logs lint format typecheck test test-unit test-int migrate loadtest demo

up:
	$(COMPOSE) --profile core up -d --build

up-full:
	$(COMPOSE) --profile full up -d --build

down:
	$(COMPOSE) --profile full down -v

logs:
	$(COMPOSE) --profile core logs -f

migrate:
	uv run alembic upgrade head

lint:
	uv run ruff check .
	uv run ruff format --check .

format:
	uv run ruff format .
	uv run ruff check --fix .

typecheck:
	uv run mypy apps tests tools

test-unit:
	uv run pytest tests/unit

test-int:
	uv run pytest tests/integration

prover:
	uv run python -m tools.prover.run

loadtest:
	uv run python -m tools.loadtest.cli run --label local --out-dir docs/evidence/load

test: lint typecheck test-unit

demo: up
	curl -sf http://localhost:8000/v1/readyz
