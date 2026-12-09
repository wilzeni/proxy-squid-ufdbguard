#!/usr/bin/env python3
"""Generate unique administrative authentication files."""

import argparse
import getpass
import json
import os
import re
import secrets
import warnings

from pathlib import Path
from pwdlib import PasswordHash


def validate_credentials(username, password):

    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",
        username,
    ):
        raise ValueError("Invalid administrator username.")

    if not 16 <= len(password) <= 256:
        raise ValueError(
            "Password must contain 16 to 256 characters."
        )


def write_private_file(path, content):

    fd = os.open(
        path,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW,
        0o600,
    )

    with os.fdopen(fd, "w", encoding="utf-8") as handle:

        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def create_bundle(output, username, password):

    validate_credentials(username, password)

    password_hash = PasswordHash.recommended().hash(
        password
    )

    if not password_hash.startswith("$argon2id$"):
        raise RuntimeError("Argon2id is required.")

    credentials = {
        "username": username,
        "password_hash": password_hash,
    }

    session_key = secrets.token_hex(32)

    output = Path(output)

    # Never overwrite an existing authentication directory.
    output.mkdir(mode=0o700, exist_ok=False)

    write_private_file(
        output / "admin.json",
        json.dumps(
            credentials,
            indent=2,
        ) + "\n",
    )

    write_private_file(
        output / "session.key",
        session_key + "\n",
    )


def main():

    os.umask(0o077)

    parser = argparse.ArgumentParser(
        description=__doc__
    )

    parser.add_argument(
        "--username",
        required=True,
    )

    parser.add_argument(
        "--output",
        type=Path,
        required=True,
    )

    args = parser.parse_args()

    if args.output.exists() or args.output.is_symlink():
        parser.exit(1, "Output already exists.\n")

    try:

        with warnings.catch_warnings():

            warnings.simplefilter(
                "error",
                getpass.GetPassWarning,
            )

            password = getpass.getpass(
                "Administrator password: "
            )

            confirmation = getpass.getpass(
                "Confirm password: "
            )

        if password != confirmation:
            raise ValueError("Passwords do not match.")

        create_bundle(
            args.output,
            args.username,
            password,
        )

    except (
        OSError,
        ValueError,
        RuntimeError,
        getpass.GetPassWarning,
    ) as error:

        parser.exit(
            1,
            f"Provisioning failed: {error}\n",
        )

    print("Authentication files generated.")
    print("Output:", args.output)
    print("Directory mode: 0700")
    print("File mode: 0600")


if __name__ == "__main__":
    main()
