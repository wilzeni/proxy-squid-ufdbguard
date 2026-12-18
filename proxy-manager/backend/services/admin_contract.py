"""Distinguish confirmed lock contention from an unconfirmed operation."""

_FALSE_FIELDS = (
    "ok", "operation_started", "status_uncertain", "recovery_required",
    "retry_allowed", "saved", "created", "deleted", "restored", "applied",
    "reload_requested", "reload_executed",
)
_BUSY_MESSAGE = "Bloqueio administrativo ocupado; operacao nao iniciada."


def lock_busy_contract(result):
    """Return (body, HTTP status), or None for a normal administrative reply.

    Only the exact, negative response emitted before acquiring the lock can
    assert that this request did not start. Never infer that from a timeout
    at the transport layer. Contradictory replies fail closed.
    """
    if "lock_busy" not in result:
        return None
    if (set(result) == set(_FALSE_FIELDS) | {"lock_busy", "error"}
            and result["lock_busy"] is True
            and all(result[field] is False for field in _FALSE_FIELDS)
            and result["error"] == _BUSY_MESSAGE):
        return dict(result), 503
    return {
        "ok": False,
        "status_uncertain": True,
        "retry_allowed": False,
        "error": "Resultado administrativo inconsistente. Verifique o estado antes de repetir.",
    }, 502
