import threading
import pytest
from autoshield.network.readiness import wait_for_capture, wait_for_condition


class Provider:
    capture_announced = threading.Event()

    def __init__(self, code=None):
        self.code = code

    def health(self):
        return {"process_exit_code": self.code, "diagnostics": ["fixture"]}


def test_capture_exit_is_not_readiness():
    p = Provider(1)
    p.capture_announced.set()
    with pytest.raises(RuntimeError):
        wait_for_capture(p, 0.01)


def test_announcement_does_not_claim_packet_delivery():
    p = Provider()
    p.capture_announced.set()
    assert wait_for_capture(p, 0.01)["packet_delivery_verified"] is False


def test_readiness_deadline_and_process_failure():
    with pytest.raises(TimeoutError):
        wait_for_condition(lambda: False, lambda: True, 0.01)
    with pytest.raises(RuntimeError):
        wait_for_condition(lambda: True, lambda: False, 1)
