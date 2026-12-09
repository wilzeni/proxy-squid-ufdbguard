"""Deployment-specific settings."""

import os
import re


def validate_hostname(value):

    if not isinstance(value, str):
        raise ValueError("Invalid hostname.")

    if len(value) > 253:
        raise ValueError("Hostname is too long.")

    labels = value.split(".")

    if len(labels) < 2:
        raise ValueError("A fully qualified hostname is required.")

    for label in labels:

        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label,
        ):
            raise ValueError("Invalid hostname.")

    if labels[-1].isdigit():
        raise ValueError("A DNS hostname is required.")

    return value


def public_hostname():

    return validate_hostname(
        os.environ.get("PROXY_MANAGER_HOSTNAME", "")
    )


def public_origin():

    return "https://" + public_hostname()
