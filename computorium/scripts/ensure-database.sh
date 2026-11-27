#!/usr/bin/env sh
set -eu
exec python "$(dirname "$0")/bootstrap_database.py"
