"""Orchestrator and CLI entrypoint for the Phase 02 Tenant Isolation Prover."""

import argparse
import asyncio
from pathlib import Path

import httpx
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from testcontainers.postgres import PostgresContainer

from aegis.core.config import Settings
from aegis.core.crypto import build_key_provider
from aegis.db.engine import build_async_engine, build_runtime_engine
from aegis.main import create_app
from tools.prover.checks import run_attack_matrix, run_rls_mutation_check
from tools.prover.report import (
    ProverCheckResult,
    ProverReport,
    build_report,
    write_report_artifacts,
)
from tools.prover.stateful import run_hypothesis_stateful_prover
from tools.prover.transport import StreamingASGITransport
from tools.seed.seed_tenants import seed_colliding_tenants


async def _noop_redis_probe() -> None:
    return None


async def execute_prover_suite(
    *,
    settings: Settings,
    html_out: Path | None = None,
    json_out: Path | None = None,
    hypothesis_examples: int = 15,
    hypothesis_steps: int = 8,
) -> ProverReport:
    """Run seed, migration lint, mutation test, 8 attack vectors, and stateful Prover."""
    admin_engine = build_async_engine(settings)
    app_engine = build_runtime_engine(settings)
    key_provider = build_key_provider(settings)

    try:
        async with admin_engine.connect() as conn:
            pg_version = str((await conn.execute(text("SHOW server_version"))).scalar_one())
        async with app_engine.connect() as conn:
            app_db_user = str((await conn.execute(text("SELECT current_user"))).scalar_one())

        seeded = await seed_colliding_tenants(
            admin_engine=admin_engine,
            app_engine=app_engine,
            settings=settings,
            key_provider=key_provider,
        )

        # Mutation check executes while both tenants have live documents.
        mutation_result, mutation_detected_leak = await run_rls_mutation_check(
            admin_engine,
            app_engine,
        )

        # Hypothesis stateful prover executes before destructive offboard vector.
        stateful_result = await run_hypothesis_stateful_prover(
            app_settings=settings,
            env_data=seeded,
            max_examples=hypothesis_examples,
            stateful_step_count=hypothesis_steps,
        )

        app = create_app(
            settings,
            redis_probe=_noop_redis_probe,
            key_provider=key_provider,
        )
        all_checks: list[ProverCheckResult] = [mutation_result, stateful_result]
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=StreamingASGITransport(app=app),
                base_url="http://testserver",
            ) as client,
        ):
            matrix_results = await run_attack_matrix(
                admin_engine=admin_engine,
                app_engine=app_engine,
                client=client,
                key_provider=key_provider,
                env_data=seeded,
            )
            all_checks.extend(matrix_results)

        report = build_report(
            postgres_version=pg_version,
            app_db_user=app_db_user,
            checks=all_checks,
            hypothesis_examples=hypothesis_examples,
            hypothesis_steps_per_example=hypothesis_steps,
            mutation_detected_leak=mutation_detected_leak,
        )
        write_report_artifacts(report, html_path=html_out, json_path=json_out)
        return report
    finally:
        await app_engine.dispose()
        await admin_engine.dispose()


async def run_ephemeral_prover(
    *,
    html_out: Path | None,
    json_out: Path | None,
    hypothesis_examples: int,
    hypothesis_steps: int,
) -> ProverReport:
    """Spin up an isolated PostgresContainer, apply Alembic migrations, and run Prover."""
    with PostgresContainer("pgvector/pgvector:pg16", driver="asyncpg") as pg:
        database_url = pg.get_connection_url()
        alembic_cfg = Config("alembic.ini")
        alembic_cfg.set_main_option("sqlalchemy.url", database_url)
        await asyncio.to_thread(command.upgrade, alembic_cfg, "head")

        settings = Settings(env="ci", database_url=database_url)
        return await execute_prover_suite(
            settings=settings,
            html_out=html_out,
            json_out=json_out,
            hypothesis_examples=hypothesis_examples,
            hypothesis_steps=hypothesis_steps,
        )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint running the full Tenant Isolation Prover against Testcontainers."""
    parser = argparse.ArgumentParser(description="Run AEGIS Phase 02 Tenant Isolation Prover.")
    parser.add_argument(
        "--html-out",
        type=Path,
        default=Path("docs/evidence/phase-02/prover-report.html"),
        help="Path for self-contained HTML Prover report",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=Path("docs/evidence/phase-02/prover-report.json"),
        help="Path for JSON Prover report",
    )
    parser.add_argument("--examples", type=int, default=15, help="Hypothesis max_examples")
    parser.add_argument("--steps", type=int, default=8, help="Hypothesis stateful_step_count")
    args = parser.parse_args(argv)

    report = asyncio.run(
        run_ephemeral_prover(
            html_out=args.html_out,
            json_out=args.json_out,
            hypothesis_examples=args.examples,
            hypothesis_steps=args.steps,
        )
    )
    for check in report.checks:
        status_str = "PASS" if check.passed else "FAIL"
        print(f"[{status_str}] {check.vector_id} ({check.layer}): {check.detail}")
    return 0 if report.all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
