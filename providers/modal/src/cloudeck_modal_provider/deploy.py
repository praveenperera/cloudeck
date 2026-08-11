"""Modal deployment for CloudDeck's authenticated managed worker adapter."""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
from typing import Any

import modal
from fastapi import FastAPI, Header, HTTPException, Request
from modal.exception import NotFoundError, TimeoutError as ModalTimeoutError

from cloudeck_modal_provider.controller import (
    ModalConstructors,
    ModalWorkerController,
    ProviderConflict,
    SubmissionUncertain,
)

LOGGER = logging.getLogger(__name__)
APP_NAME = os.environ.get("CLOUDECK_MODAL_APP_NAME", "cloudeck-managed-workers")
ADAPTER_TOKEN_SECRET = os.environ.get(
    "CLOUDECK_MODAL_ADAPTER_TOKEN_SECRET",
    "cloudeck-modal-adapter-token",
)
APP = modal.App(APP_NAME)
ADAPTER_IMAGE = modal.Image.debian_slim(python_version="3.12").pip_install(
    "fastapi==0.116.1",
    "modal==1.5.3",
)


def _controller(runtime: str) -> ModalWorkerController:
    submissions = modal.Dict.from_name(
        f"cloudeck-managed-submissions-v1-{APP_NAME}",
        create_if_missing=True,
    )
    if runtime not in {"sandbox", "vm_sandbox"}:
        raise ProviderConflict("Modal runtime is not supported")
    create = modal.Sandbox._experimental_create
    from_name = modal.Sandbox._experimental_from_name
    return ModalWorkerController(
        ModalConstructors(
            create=create,
            from_name=from_name,
            from_id=modal.Sandbox.from_id,
            not_found_error=NotFoundError,
            readiness_timeout_error=ModalTimeoutError,
            readiness_probe=modal.Probe.with_tcp,
        ),
        submissions,
    )


def _runtime(body: dict[str, Any]) -> str:
    profile = body.get("profile")
    provider = profile.get("provider") if isinstance(profile, dict) else None
    runtime = provider.get("runtime") if isinstance(provider, dict) else None
    if not isinstance(runtime, str):
        raise ProviderConflict("Modal runtime is missing")
    return runtime


def _launch_dependencies(body: dict[str, Any]) -> tuple[Any, Any, list[Any]]:
    profile = body["profile"]
    provider = profile["provider"]
    image = profile["image"]
    image_ref = f"{image['repository']}@sha256:{image['digest']}"
    registry_secret_name = profile.get("registry_auth_secret")
    registry_secret = (
        modal.Secret.from_name(registry_secret_name)
        if isinstance(registry_secret_name, str)
        else None
    )
    worker_image = modal.Image.from_registry(
        image_ref,
        secret=registry_secret,
    ).entrypoint([])
    app = modal.App.lookup(provider["app_name"], create_if_missing=True)
    allowed_secrets = [
        modal.Secret.from_name(name) for name in profile["allowed_secrets"]
    ]
    bootstrap_secret = modal.Secret.from_dict(
        {
            "CLOUDECK_BOOTSTRAP_URL": body["bootstrap_url"],
            "CLOUDECK_BOOTSTRAP_TOKEN": body["bootstrap_token"],
            "CLOUDECK_WORK_QUEUE_ID": body["bootstrap_claims"]["queue_id"],
            "CLOUDECK_WORKER_ID": body["bootstrap_claims"]["worker_id"],
        }
    )
    return worker_image, app, [*allowed_secrets, bootstrap_secret]


def _ensure_worker(value: dict[str, Any]) -> dict[str, Any]:
    image, app, secrets = _launch_dependencies(value)
    return _controller(_runtime(value)).ensure_worker(
        value,
        image=image,
        app=app,
        secrets=secrets,
    )


def _inspect_worker(value: dict[str, Any]) -> dict[str, Any]:
    return _controller(_runtime(value)).inspect_worker(value)


def _terminate_worker(value: dict[str, Any]) -> dict[str, Any]:
    return _controller("sandbox").terminate_worker(value)


def _prove_absence(value: dict[str, Any]) -> dict[str, Any]:
    return _controller(_runtime(value)).prove_absence(value)


@APP.function(
    image=ADAPTER_IMAGE,
    secrets=[modal.Secret.from_name(ADAPTER_TOKEN_SECRET)],
)
@modal.asgi_app()
def api() -> FastAPI:
    """Serve the four authenticated provider operations."""
    web = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)

    def authorize(authorization: str | None) -> None:
        expected = os.environ.get("CLOUDECK_MODAL_PROVIDER_TOKEN", "")
        supplied = authorization.removeprefix("Bearer ") if authorization else ""
        if not expected or not hmac.compare_digest(supplied, expected):
            raise HTTPException(status_code=401, detail="unauthorized")

    async def body(request: Request, authorization: str | None) -> dict[str, Any]:
        authorize(authorization)
        value = await request.json()
        if not isinstance(value, dict):
            raise HTTPException(status_code=400, detail="invalid request")
        return value

    @web.post("/v1/ensure_worker")
    async def ensure_worker(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        value = await body(request, authorization)
        try:
            return await asyncio.to_thread(_ensure_worker, value)
        except SubmissionUncertain as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        except ProviderConflict as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @web.post("/v1/inspect_worker")
    async def inspect_worker(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        value = await body(request, authorization)
        try:
            return await asyncio.to_thread(_inspect_worker, value)
        except ProviderConflict as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @web.post("/v1/terminate_worker")
    async def terminate_worker(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        value = await body(request, authorization)
        try:
            return await asyncio.to_thread(_terminate_worker, value)
        except ProviderConflict as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @web.post("/v1/prove_absence")
    async def prove_absence(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        value = await body(request, authorization)
        try:
            return await asyncio.to_thread(_prove_absence, value)
        except ProviderConflict as error:
            LOGGER.warning("Modal absence proof rejected: %s", error)
            raise HTTPException(status_code=409, detail=str(error)) from error

    return web
