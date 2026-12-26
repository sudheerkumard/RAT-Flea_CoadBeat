# Restore drill (PostgreSQL)

1. Take a backup: `pg_dump -Fc -f coadbeat.dump coadbeat`.
2. Create a fresh database: `createdb coadbeat_restore`.
3. Restore: `pg_restore -d coadbeat_restore coadbeat.dump`.
4. Point `COADBEAT_DATABASE_URL` at the restored database and start the API.
5. Run `alembic current` and `pytest backend/tests`.
6. Verify `/health`, `/api/v1/audit/verify`, and one report download.
7. Record the drill date and result in `docs/PRODUCTION_READINESS.md`.
