COMPOSE := docker compose -f ops/compose/compose.yaml

.PHONY: up up-full down logs lint format typecheck test test-unit test-int migrate loadtest demo openapi tf-lint tf-plan cloud-down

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

demo: up-full
	uv run python -m tools.seed.demo --base-url http://localhost:8000 --grafana-url http://localhost:3000

openapi:
	uv run python -m tools.export_openapi --out docs/api/openapi.json

tf-lint:
	terraform -chdir=ops/terraform/envs/dev fmt -check -recursive ../../
	tflint --recursive --chdir=ops/terraform

tf-plan:
	terraform -chdir=ops/terraform/envs/dev init -backend=false
	terraform -chdir=ops/terraform/envs/dev validate
	terraform -chdir=ops/terraform/envs/demo init -backend=false
	terraform -chdir=ops/terraform/envs/demo validate

cloud-down:
	terraform -chdir=ops/terraform/envs/dev destroy -auto-approve
