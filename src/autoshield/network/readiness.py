"""Bounded readiness checks. Announcement is not proof of packet delivery."""

import time


def wait_for_capture(provider, timeout=30):
    if not 0 < timeout <= 60:
        raise ValueError("Capture readiness timeout must be in (0, 60]")
    started = time.monotonic()
    deadline = started + timeout
    while True:
        health = provider.health()
        if health.get("process_exit_code") is not None:
            raise RuntimeError(
                "Capture exited before readiness: " + str(health.get("diagnostics", []))
            )
        if provider.capture_announced.is_set():
            return {
                "announcement_seconds": time.monotonic() - started,
                "packet_delivery_verified": False,
            }
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                "Capture announcement deadline exceeded: "
                + str(health.get("diagnostics", []))
            )
        provider.capture_announced.wait(min(0.1, remaining))


def wait_for_condition(condition, alive, timeout=30):
    """Poll an explicit condition with process-health and deadline checks."""
    started = time.monotonic()
    while True:
        if not alive():
            raise RuntimeError("Owned process failed during readiness")
        if condition():
            return time.monotonic() - started
        if time.monotonic() - started >= timeout:
            raise TimeoutError("Readiness condition deadline exceeded")
        time.sleep(0.05)
