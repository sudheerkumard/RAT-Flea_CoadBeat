#!/bin/sh
set -eu

# Apply database migrations before the API starts.
# The local SQLite profile keeps Alembic state in the same data directory.
alembic upgrade head

exec "$@"
