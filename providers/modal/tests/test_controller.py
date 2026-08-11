from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import pytest

from cloudeck_modal_provider.controller import (
    ModalConstructors,
    ModalWorkerController,
    ProviderConflict,
    SubmissionUncertain,
)


class Missing(Exception):
    pass


@dataclass
class Sandbox:
    object_id: str
    return_code: int | None = None
    terminated: bool = False

    def poll(self) -> int | None:
        return self.return_code

    def terminate(self, *, wait: bool = False) -> int | None:
        assert wait is True
        self.terminated = True
        return self.return_code

    def wait_until_ready(self, *, timeout: int) -> None:
        assert timeout == 5

    def exec(self, *command: str) -> Any:
        if "i6pn.modal.local" in command[-1]:
            return Process("fd00::5")
        return Process("")


@dataclass
class Output:
    value: str

    def read(self) -> str:
        return self.value


@dataclass
class Process:
    output: str

    @property
    def stdout(self) -> Output:
        return Output(self.output)

    def wait(self) -> int:
        return 0


class Store:
    def __init__(self) -> None:
        self.values: dict[str, Any] = {}

    def get(self, key: str, default: Any = None) -> Any:
        return self.values.get(key, default)

    def put(self, key: str, value: Any, *, skip_if_exists: bool = False) -> bool:
        if skip_if_exists and key in self.values:
            return False
        self.values[key] = value
        return True


LAUNCH_ID = "01912345-6789-7abc-8def-0123456789ab"


def request(resource_id: str | None = None) -> dict[str, Any]:
    return {
        "profile": {
            "provider": {
                "provider": "modal",
                "app_name": "workers",
                "runtime": "sandbox",
                "region": "us-east",
            },
            "command": ["worker"],
            "cpu_millis": 2000,
            "memory_mib": 1024,
            "timeout_seconds": 3600,
            "network": "egress",
        },
        "bootstrap_claims": {"launch_id": LAUNCH_ID},
        "target": {
            "launch_id": LAUNCH_ID,
            "provider_resource_id": resource_id,
        },
    }


def controller(
    *,
    create: Any,
    from_name: Any,
    from_id: Any,
    store: Store | None = None,
) -> ModalWorkerController:
    return ModalWorkerController(
        ModalConstructors(
            create,
            from_name,
            from_id,
            Missing,
            readiness_probe=lambda port: ("tcp", port),
        ),
        store or Store(),
        now=lambda: datetime(2026, 8, 11, tzinfo=UTC),
    )


def test_ensure_recovers_only_the_deterministic_name_after_ambiguous_create() -> None:
    accepted = Sandbox("sb-recovered")
    lookups = 0

    def from_name(app_name: str, name: str) -> Sandbox:
        nonlocal lookups
        assert app_name == "workers"
        assert name == f"cloudeck-{LAUNCH_ID}"
        lookups += 1
        if lookups == 1:
            raise Missing
        return accepted

    subject = controller(
        create=lambda *args, **kwargs: (_ for _ in ()).throw(TimeoutError()),
        from_name=from_name,
        from_id=lambda resource_id: accepted,
    )

    result = subject.ensure_worker(request(), image=object(), app=object(), secrets=[])

    assert result == {"provider_resource_id": "sb-recovered", "created": True}


def test_uncertain_create_is_not_resubmitted_without_named_recovery() -> None:
    store = Store()

    def missing(*args: str) -> Sandbox:
        raise Missing

    subject = controller(
        create=lambda *args, **kwargs: (_ for _ in ()).throw(TimeoutError()),
        from_name=missing,
        from_id=missing,
        store=store,
    )

    with pytest.raises(SubmissionUncertain):
        subject.ensure_worker(request(), image=object(), app=object(), secrets=[])
    with pytest.raises(SubmissionUncertain, match="not visible"):
        subject.ensure_worker(request(), image=object(), app=object(), secrets=[])


def test_private_ipv6_and_vm_runtime_use_v2_modal_options() -> None:
    captured: dict[str, Any] = {}
    value = request()
    value["profile"]["network"] = "egress_private_ipv6"
    value["profile"]["provider"]["runtime"] = "vm_sandbox"

    def create(*args: str, **options: Any) -> Sandbox:
        captured.update(options)
        return Sandbox("sb-created")

    subject = controller(
        create=create,
        from_name=lambda app, name: (_ for _ in ()).throw(Missing()),
        from_id=lambda resource_id: Sandbox(resource_id),
    )

    result = subject.ensure_worker(value, image=object(), app=object(), secrets=[])

    assert result == {"provider_resource_id": "sb-created", "created": True}
    assert captured["i6pn"] is True
    assert captured["experimental_options"] == {"vm_runtime": True}


def test_absence_requires_both_exact_id_and_deterministic_name_to_be_absent() -> None:
    existing = Sandbox("sb-existing")
    subject = controller(
        create=lambda: existing,
        from_name=lambda app, name: existing,
        from_id=lambda resource_id: (_ for _ in ()).throw(Missing()),
    )

    with pytest.raises(ProviderConflict, match="named"):
        subject.prove_absence(request("sb-old"))


def test_finished_exact_sandbox_proves_runtime_absence() -> None:
    finished = Sandbox("sb-old", return_code=137)

    def missing(*args: str) -> Sandbox:
        raise Missing

    subject = controller(
        create=lambda: None,
        from_name=missing,
        from_id=lambda resource_id: finished,
    )

    proof = subject.prove_absence(request("sb-old"))["proof"]

    assert proof["provider_resource_id"] == "sb-old"


def test_active_exact_sandbox_blocks_absence_proof() -> None:
    active = Sandbox("sb-old")
    subject = controller(
        create=lambda: None,
        from_name=lambda app, name: (_ for _ in ()).throw(Missing()),
        from_id=lambda resource_id: active,
    )

    with pytest.raises(ProviderConflict, match="exact"):
        subject.prove_absence(request("sb-old"))


def test_exact_absence_proof_is_bounded_and_content_addressed() -> None:
    def missing(*args: str) -> Sandbox:
        raise Missing

    subject = controller(
        create=lambda: None,
        from_name=missing,
        from_id=missing,
    )

    proof = subject.prove_absence(request("sb-old"))["proof"]

    assert proof["launch_id"] == LAUNCH_ID
    assert proof["provider_resource_id"] == "sb-old"
    assert len(proof["evidence_digest"]) == 64


def test_private_service_readiness_returns_one_canonical_endpoint() -> None:
    sandbox = Sandbox("sb-service")
    value = request("sb-service")
    value["profile"]["network"] = "egress_private_ipv6"
    value["service"] = {
        "protocol": "http",
        "port": 8080,
        "readiness": {
            "kind": "http",
            "path": "/ready",
            "expected_status": 200,
            "deadline_seconds": 60,
        },
    }
    subject = controller(
        create=lambda: sandbox,
        from_name=lambda app, name: sandbox,
        from_id=lambda resource_id: sandbox,
    )

    result = subject.inspect_worker(value)

    assert result["service_endpoint"] == {
        "protocol": "http",
        "host": "fd00::5",
        "port": 8080,
        "ready_at_unix_seconds": 1786406400,
    }
