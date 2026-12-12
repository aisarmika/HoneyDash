#!/usr/bin/env python3
"""Create a local .env from .env.example with freshly generated secrets.

Usage: python3 scripts/init_env.py [--force]

Only uses the standard library, so it runs before any dependency is
installed. An existing .env is never overwritten unless --force is given.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / ".env.example"
TARGET = ROOT / ".env"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--force", action="store_true", help="overwrite an existing .env")
    args = parser.parse_args()

    if TARGET.exists() and not args.force:
        print(f"{TARGET} already exists; leaving it alone (use --force to regenerate).")
        return 0

    db_password = secrets.token_urlsafe(24)
    admin_password = secrets.token_urlsafe(15)
    generated = {
        "SECRET_KEY": secrets.token_urlsafe(48),
        "POSTGRES_PASSWORD": db_password,
        "ADMIN_INITIAL_PASSWORD": admin_password,
        "SENSOR_API_KEY": secrets.token_urlsafe(32),
    }

    lines = []
    for line in EXAMPLE.read_text().splitlines():
        key, sep, value = line.partition("=")
        if sep and not line.lstrip().startswith("#"):
            if key in generated:
                line = f"{key}={generated[key]}"
            elif key == "DATABASE_URL":
                line = f"{key}={value.replace('POSTGRES_PASSWORD_HERE', db_password)}"
        lines.append(line)

    fd = os.open(TARGET, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(lines) + "\n")

    admin_email = next(
        (ln.split("=", 1)[1] for ln in lines if ln.startswith("ADMIN_EMAIL=")),
        "admin@honeydash.local",
    )
    print(f"Wrote {TARGET} (mode 600) with random secrets.")
    print()
    print("  Dashboard login (first start only):")
    print(f"    email:    {admin_email}")
    print(f"    password: {admin_password}")
    print()
    print("Change the password after logging in, then delete ADMIN_INITIAL_PASSWORD from .env.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
