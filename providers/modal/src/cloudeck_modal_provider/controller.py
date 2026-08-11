"""Exact identity, recovery, termination, and absence checks for Modal workers."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

LOGGER = logging.getLogger(__name__)


class Sandbox(Protocol):
    """Modal Sandbox operations used by the adapter."""

    object_id: str

    def poll(self) -> int | None:
        """Return the entrypoint exit code, or none while active."""

    def terminate(self, *, wait: bool = False) -> int | None:
        """Terminate this exact Sandbox."""

    def wait_until_ready(self, *, timeout: int) -> None:
        """Wait for the configured provider readiness probe."""

    def exec(self, *command: str) -> Any:
        """Run one bounded inspection command inside this Sandbox."""


class SubmissionStore(Protocol):
    """Durable state needed to fence uncertain creates."""

    def get(self, key: str, default: Any = None) -> Any:
        """Return one retained value."""

    def put(self, key: str, value: Any, *, skip_if_exists: bool = False) -> bool:
        """Store one retained value."""


class ProviderConflict(RuntimeError):
    """Provider state contradicts the requested exact operation."""


class SubmissionUncertain(RuntimeError):
    """A create or recovery lookup has no safe final answer."""


@dataclass(frozen=True, slots=True)
class ModalConstructors:
    """Pinned Modal SDK calls used by one runtime mode."""

    create: Callable[..., Sandbox]
    from_name: Callable[[str, str], Sandbox]
    from_id: Callable[[str], Sandbox]
    not_found_error: type[BaseException]
    readiness_timeout_error: type[BaseException] = TimeoutError
    readiness_probe: Callable[[int], Any] | None = None


class ModalWorkerController:
    """Implement CloudDeck's four provider operations for named Sandboxes."""

    def __init__(
        self,
        constructors: ModalConstructors,
        submissions: SubmissionStore,
        *,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        """Bind provider calls and durable ambiguous-submit state."""
        self._constructors = constructors
        self._submissions = submissions
        self._now = now

    def ensure_worker(
        self,
        request: dict[str, Any],
        *,
        image: Any,
        app: Any,
        secrets: list[Any],
    ) -> dict[str, Any]:
        """Create once or recover the same deterministic named Sandbox."""
        launch_id = _launch_id(request)
        profile = _modal_profile(request)
        name = sandbox_name(launch_id)
        existing = self._lookup_named(profile["app_name"], name)
        if existing is not None:
            return _ensure_response(existing, created=False)

        state_key = _submission_key(launch_id)
        submission = self._submissions.get(state_key)
        if submission is not None:
            raise SubmissionUncertain(
                "named Modal Sandbox is not visible after an uncertain create"
            )
        self._submissions.put(
            state_key,
            {"started_at": self._now().isoformat()},
            skip_if_exists=True,
        )

        worker_profile = request["profile"]
        command = worker_profile["command"]
        if not isinstance(command, list) or not command or not all(
            isinstance(value, str) and value for value in command
        ):
            raise ProviderConflict("worker command is not valid")
        options: dict[str, Any] = {
            "app": app,
            "image": image,
            "cpu": worker_profile["cpu_millis"] / 1000,
            "memory": worker_profile["memory_mib"],
            "timeout": worker_profile["timeout_seconds"],
            "region": profile["region"],
            "name": name,
            "secrets": secrets,
            "block_network": worker_profile["network"] == "isolated",
        }
        service = _service(request)
        experimental_options: dict[str, bool] = {}
        if worker_profile["network"] == "egress_private_ipv6":
            experimental_options["i6pn"] = True
        if service is not None:
            if self._constructors.readiness_probe is None:
                raise ProviderConflict("Modal service readiness probe is not configured")
            options["readiness_probe"] = self._constructors.readiness_probe(service["port"])
        if profile["runtime"] == "vm_sandbox":
            experimental_options["vm_runtime"] = True
        if experimental_options:
            options["experimental_options"] = experimental_options
        try:
            sandbox = self._constructors.create(*command, **options)
        except Exception as source:
            LOGGER.exception("Modal Sandbox create failed for launch %s", launch_id)
            try:
                recovered = self._lookup_named(profile["app_name"], name)
            except Exception as recovery_source:
                raise SubmissionUncertain(
                    "Modal Sandbox create and named recovery are uncertain"
                ) from recovery_source
            if recovered is not None:
                return _ensure_response(recovered, created=True)
            raise SubmissionUncertain(
                "Modal Sandbox create may have been accepted"
            ) from source
        return _ensure_response(sandbox, created=True)

    def inspect_worker(self, request: dict[str, Any]) -> dict[str, Any]:
        """Inspect the exact id, or the deterministic name before id publication."""
        sandbox = self._resolve_target(request)
        if sandbox is None:
            return {
                "provider_resource_id": None,
                "state": "absent",
                "exit_code": None,
                "service_endpoint": None,
            }
        return_code = sandbox.poll()
        service_endpoint = None
        if return_code is None:
            service = _service(request)
            if service is not None:
                service_endpoint = self._probe_service(sandbox, service)
        return {
            "provider_resource_id": _object_id(sandbox),
            "state": "active" if return_code is None else "exited",
            "exit_code": return_code,
            "service_endpoint": service_endpoint,
        }

    def _probe_service(
        self, sandbox: Sandbox, service: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Perform one bounded provider and semantic readiness observation."""
        try:
            sandbox.wait_until_ready(timeout=5)
        except self._constructors.readiness_timeout_error:
            return None
        try:
            host_process = sandbox.exec("python", "-c", _IPV6_DISCOVERY)
            raw_host = host_process.stdout.read().strip()
            if host_process.wait() != 0:
                raise ProviderConflict("Modal private IPv6 discovery failed")
            if isinstance(raw_host, bytes):
                raw_host = raw_host.decode()
            host = str(ipaddress.IPv6Address(raw_host))
            canary = sandbox.exec("python", "-c", _canary_script(service, host))
            if canary.wait() != 0:
                return None
        except ProviderConflict:
            raise
        except Exception as error:
            raise SubmissionUncertain(
                "Modal managed service readiness observation is uncertain"
            ) from error
        return {
            "protocol": service["protocol"],
            "host": host,
            "port": service["port"],
            "ready_at_unix_seconds": int(self._now().timestamp()),
        }

    def terminate_worker(self, request: dict[str, Any]) -> dict[str, Any]:
        """Terminate one exact accepted provider resource and wait for acknowledgement."""
        resource_id = _required_text(request, "provider_resource_id")
        try:
            sandbox = self._constructors.from_id(resource_id)
        except self._constructors.not_found_error:
            return {"provider_resource_id": resource_id, "acknowledged": True}
        sandbox.terminate(wait=True)
        return {"provider_resource_id": resource_id, "acknowledged": True}

    def prove_absence(self, request: dict[str, Any]) -> dict[str, Any]:
        """Prove both exact-id and deterministic-name absence."""
        target = _required_mapping(request, "target")
        launch_id = _required_text(target, "launch_id")
        resource_id = target.get("provider_resource_id")
        if resource_id is not None:
            if not isinstance(resource_id, str) or not resource_id:
                raise ProviderConflict("provider resource id is not valid")
            try:
                self._constructors.from_id(resource_id)
            except self._constructors.not_found_error:
                pass
            else:
                raise ProviderConflict("exact Modal Sandbox still exists")
        profile = _modal_profile(request)
        if self._lookup_named(profile["app_name"], sandbox_name(launch_id)) is not None:
            raise ProviderConflict("named Modal Sandbox still exists")
        observed_at = int(self._now().timestamp())
        evidence = {
            "launch_id": launch_id,
            "provider_resource_id": resource_id,
            "observed_at_unix_seconds": observed_at,
            "provider": "modal",
            "state": "absent",
        }
        digest = hashlib.sha256(
            json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return {
            "proof": {
                "launch_id": launch_id,
                "provider_resource_id": resource_id,
                "observed_at_unix_seconds": observed_at,
                "evidence_digest": digest,
            }
        }

    def _resolve_target(self, request: dict[str, Any]) -> Sandbox | None:
        target = _required_mapping(request, "target")
        resource_id = target.get("provider_resource_id")
        if resource_id is not None:
            if not isinstance(resource_id, str) or not resource_id:
                raise ProviderConflict("provider resource id is not valid")
            try:
                return self._constructors.from_id(resource_id)
            except self._constructors.not_found_error:
                return None
        launch_id = _required_text(target, "launch_id")
        profile = _modal_profile(request)
        return self._lookup_named(profile["app_name"], sandbox_name(launch_id))

    def _lookup_named(self, app_name: str, name: str) -> Sandbox | None:
        try:
            return self._constructors.from_name(app_name, name)
        except self._constructors.not_found_error:
            return None


def sandbox_name(launch_id: str) -> str:
    """Return the deterministic Modal-safe name for one CloudDeck launch."""
    if len(launch_id) != 36 or any(
        character not in "0123456789abcdef-" for character in launch_id
    ):
        raise ProviderConflict("launch id cannot form a Modal Sandbox name")
    return f"cloudeck-{launch_id}"


def _ensure_response(sandbox: Sandbox, *, created: bool) -> dict[str, Any]:
    return {"provider_resource_id": _object_id(sandbox), "created": created}


def _object_id(sandbox: Sandbox) -> str:
    if not sandbox.object_id:
        raise ProviderConflict("Modal Sandbox omitted its exact object id")
    return sandbox.object_id


def _launch_id(request: dict[str, Any]) -> str:
    claims = _required_mapping(request, "bootstrap_claims")
    return _required_text(claims, "launch_id")


def _modal_profile(request: dict[str, Any]) -> dict[str, Any]:
    profile = _required_mapping(request, "profile")
    provider = _required_mapping(profile, "provider")
    if provider.get("provider") != "modal":
        raise ProviderConflict("worker profile is not for Modal")
    for field in ("app_name", "runtime", "region"):
        _required_text(provider, field)
    return provider


def _service(request: dict[str, Any]) -> dict[str, Any] | None:
    pool = _required_mapping(request, "pool") if "pool" in request else request
    service = pool.get("service")
    if service is None:
        return None
    if not isinstance(service, dict):
        raise ProviderConflict("managed service is not an object")
    protocol = _required_text(service, "protocol")
    port = service.get("port")
    readiness = service.get("readiness")
    if protocol not in {"http", "tcp"} or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ProviderConflict("managed service transport is invalid")
    if not isinstance(readiness, dict) or readiness.get("kind") != protocol:
        raise ProviderConflict("managed service readiness is invalid")
    return service


_IPV6_DISCOVERY = """
import socket
print(socket.getaddrinfo("i6pn.modal.local", None, socket.AF_INET6)[0][4][0])
"""


def _canary_script(service: dict[str, Any], host: str) -> str:
    protocol = service["protocol"]
    port = service["port"]
    if protocol == "tcp":
        return f"""
import socket
connection = socket.create_connection(({host!r}, {port}), timeout=2)
connection.close()
"""
    readiness = service["readiness"]
    path = readiness["path"]
    expected_status = readiness["expected_status"]
    return f"""
import http.client
connection = http.client.HTTPConnection({host!r}, {port}, timeout=2)
connection.request("GET", {path!r})
response = connection.getresponse()
raise SystemExit(0 if response.status == {expected_status} else 1)
"""


def _required_mapping(value: dict[str, Any], field: str) -> dict[str, Any]:
    result = value.get(field)
    if not isinstance(result, dict):
        raise ProviderConflict(f"{field} is not an object")
    return result


def _required_text(value: dict[str, Any], field: str) -> str:
    result = value.get(field)
    if not isinstance(result, str) or not result:
        raise ProviderConflict(f"{field} is not valid text")
    return result


def _submission_key(launch_id: str) -> str:
    return f"cloudeck-managed-submission:{launch_id}"
