#!/usr/bin/env python3
"""Render deployment files without installing them."""

import argparse
import pwd
import re
import sys

from pathlib import Path

PANEL = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(PANEL))

from backend.services.deployment import validate_hostname


def render(source, target, variables):

    if source.is_symlink():
        raise ValueError("Unexpected symbolic link.")

    content = source.read_text()

    for name, value in variables.items():

        content = content.replace(
            "@" + name + "@",
            str(value),
        )

    if re.search(r"@[A-Z][A-Z0-9_]*@", content):
        raise ValueError("Unresolved template variable.")

    target.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    target.write_text(content)


def main():

    parser = argparse.ArgumentParser(
        description=__doc__
    )

    parser.add_argument(
        "--hostname",
        required=True,
    )

    parser.add_argument(
        "--output",
        required=True,
        type=Path,
    )

    args = parser.parse_args()

    try:

        hostname = validate_hostname(args.hostname)

        account = pwd.getpwnam("ufdb")

        if account.pw_uid == 0 or account.pw_gid == 0:
            raise ValueError("Invalid ufdb account.")

        output = args.output

        output.mkdir(
            mode=0o700,
            exist_ok=False,
        )

        variables = {
            "PROXY_HOSTNAME": hostname,
            "UFDB_UID": account.pw_uid,
            "UFDB_GID": account.pw_gid,
        }

        for source in sorted(
            (PANEL / "systemd").rglob("*")
        ):

            if source.is_symlink():
                raise ValueError("Unexpected symbolic link.")

            if not source.is_file():
                continue

            relative = source.relative_to(
                PANEL / "systemd"
            )

            if relative.name.endswith(".in"):

                relative = relative.with_name(
                    relative.name[:-3]
                )

            render(
                source,
                output / "systemd" / relative,
                variables,
            )

        render(
            PANEL / "nginx/proxy-manager.conf.in",
            output / "nginx/proxy-manager",
            variables,
        )

        (output / "proxy-manager.env").write_text(
            f"PROXY_MANAGER_HOSTNAME={hostname}\n"
        )

    except (OSError, ValueError, KeyError) as error:

        parser.exit(
            1,
            f"Deployment error: {error}\n",
        )

    print("Hostname:", hostname)
    print("ufdb UID:", account.pw_uid)
    print("ufdb GID:", account.pw_gid)
    print("Output:", output)
    print("Deployment files rendered successfully.")


if __name__ == "__main__":
    main()
