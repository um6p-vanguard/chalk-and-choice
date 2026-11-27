"""Explicit one-shot initializer. Administration credentials never reach the API.

Only the named service database/roles are created. Existing credentials/owners
are never silently replaced. Run before migrations, not from Django startup.
"""
import os
import re
import time

import psycopg
from psycopg import sql


def required(name):
    value = os.environ.get(name, "")
    if not value:
        raise SystemExit(f"Missing required setting: {name}")
    return value


def identifier(name):
    value = required(name)
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", value):
        raise SystemExit(f"Invalid identifier setting: {name}")
    return value


def main():
    database = identifier("SERVICE_DB_NAME")
    migrator = identifier("SERVICE_DB_OWNER")
    app = identifier("SERVICE_DB_APP_USER")
    if len({database, migrator, app}) != 3:
        raise SystemExit("Use distinct database, migration-role and application-role names.")
    for name in ("POSTGRES_USER", "POSTGRES_PASSWORD", "PGHOST", "SERVICE_DB_OWNER_PASSWORD", "SERVICE_DB_APP_PASSWORD"):
        required(name)
    kwargs = dict(host=os.environ["PGHOST"], port=int(os.environ.get("PGPORT", "5432")), user=os.environ["POSTGRES_USER"], password=os.environ["POSTGRES_PASSWORD"], connect_timeout=3, autocommit=True)
    conn = None
    for _ in range(30):
        try:
            conn = psycopg.connect(dbname="postgres", **kwargs)
            break
        except psycopg.OperationalError:
            time.sleep(1)
    if conn is None:
        raise SystemExit("PostgreSQL initialization connection unavailable.")
    try:
        with conn:
            conn.execute("SET statement_timeout='10s'")
            conn.execute("SELECT pg_advisory_lock(hashtext(%s))", [database])
            for role, password in ((migrator, required("SERVICE_DB_OWNER_PASSWORD")), (app, required("SERVICE_DB_APP_PASSWORD"))):
                existing = conn.execute("SELECT rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls FROM pg_roles WHERE rolname=%s", [role]).fetchone()
                if existing and any(existing):
                    raise SystemExit("Existing service role has excessive cluster privileges.")
                if not existing:
                    conn.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}").format(sql.Identifier(role), sql.Literal(password)))
            owner = conn.execute("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=%s", [database]).fetchone()
            if owner and owner[0] != migrator:
                raise SystemExit("Existing service database has a different owner; review manually.")
            if not owner:
                conn.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(sql.Identifier(database), sql.Identifier(migrator)))
            conn.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(database)))
            conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}, {}").format(sql.Identifier(database), sql.Identifier(migrator), sql.Identifier(app)))
        with psycopg.connect(dbname=database, **kwargs) as service:
            service.execute("CREATE EXTENSION IF NOT EXISTS btree_gist")
            service.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
            service.execute(sql.SQL("GRANT USAGE, CREATE ON SCHEMA public TO {}").format(sql.Identifier(migrator)))
            service.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(app)))
            service.execute(sql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {}").format(sql.Identifier(migrator), sql.Identifier(app)))
            service.execute(sql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {}").format(sql.Identifier(migrator), sql.Identifier(app)))
            service.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}").format(sql.Identifier(app)))
            service.execute(sql.SQL("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {}").format(sql.Identifier(app)))
        print("Service database and least-privileged runtime access prepared; existing data preserved.")
    except psycopg.Error:
        raise SystemExit("Database initialization failed; inspect configuration/permissions securely.") from None


if __name__ == "__main__":
    main()
