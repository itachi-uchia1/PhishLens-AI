"""Versioned Central Integration Gateway routes (/api/v1/integrations/*)."""

from __future__ import annotations

import asyncio
import json
from typing import Annotated, Any

from anyio import CancelScope
from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.analyze import get_scan_pipeline_service
from app.config import Settings, get_settings
from app.database.crud import (
    IdempotencyLeaseLostError,
    complete_idempotency_reservation,
    count_feedback_entries,
    create_audit_event,
    create_feedback,
    create_scan_detail,
    get_scan_by_id,
    get_scan_detail_by_category,
    mark_idempotency_failed,
    reserve_idempotency_key,
)
from app.database.session import (
    get_db_session,
    get_session_factory,
    verify_database_health,
)
from app.schemas.integrations import (
    IntegrationCapabilitiesResponse,
    IntegrationFeedbackRequest,
    IntegrationFeedbackResponse,
    IntegrationHealthResponse,
    IntegrationScanRequest,
    IntegrationScanResponse,
    IntegrationSourceChannel,
)
from app.services.integrations import (
    AuthenticatedIntegrationClient,
    IntegrationAuthenticator,
    IntegrationAuthError,
    IntegrationEventPublisher,
    IntegrationRegistry,
    IntegrationRequestValidator,
    IntegrationResponseMapper,
    IntegrationValidationError,
    compute_feedback_payload_sha256,
    compute_scan_payload_sha256,
)
from app.services.ml_inference import MLInferenceAdapter
from app.services.scan_pipeline import ScanPersistenceError, ScanPipelineService
from app.utils.logging import get_logger

router = APIRouter(prefix="/api/v1/integrations", tags=["Integrations Gateway"])
_logger = get_logger("api.integrations")


def _json_error(status_code: int, error_code: str, detail: str) -> JSONResponse:
    """Return consistent, secret-free error payloads across gateway routes."""
    return JSONResponse(
        status_code=status_code,
        content={"error_code": error_code, "detail": detail},
    )


def _get_registry(settings: Settings) -> IntegrationRegistry:
    return IntegrationRegistry(settings)


def _get_ml_adapter(request: Request) -> MLInferenceAdapter | None:
    adapter = getattr(request.app.state, "ml_adapter", None)
    return adapter if isinstance(adapter, MLInferenceAdapter) else None


async def _parse_bounded_json_body(
    request: Request,
    *,
    max_bytes: int,
) -> dict[str, Any]:
    """Read raw body enforcing size limits before JSON parsing."""
    content_length_raw = request.headers.get("content-length")
    if content_length_raw is not None:
        try:
            content_length = int(content_length_raw)
        except ValueError as exc:
            raise IntegrationValidationError(
                400,
                "invalid_content_length",
                "Invalid Content-Length header.",
            ) from exc
        if content_length > max_bytes:
            raise IntegrationValidationError(
                413,
                "payload_too_large",
                f"Request body exceeds maximum {max_bytes} byte gateway limit.",
            )

    raw_bytes = await request.body()
    if len(raw_bytes) > max_bytes:
        raise IntegrationValidationError(
            413,
            "payload_too_large",
            f"Request body exceeds maximum {max_bytes} byte gateway limit.",
        )

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrationValidationError(
            422,
            "malformed_json",
            "Request body must contain valid UTF-8 JSON.",
        ) from exc

    if not isinstance(parsed, dict):
        raise IntegrationValidationError(
            422,
            "invalid_json_root",
            "JSON request root must be an object.",
        )
    return parsed


def _authenticate(
    request: Request,
    settings: Settings,
) -> AuthenticatedIntegrationClient:
    """Authenticate caller before reading/processing integration payloads."""
    authenticator = IntegrationAuthenticator(settings)
    return authenticator.authenticate(request)


async def _release_cancelled_idempotency_lease(
    session: AsyncSession,
    *,
    reservation_id: int | None,
    lease_token: str | None,
    lease_generation: int | None,
) -> None:
    """Best-effort fenced failure release when a cancelled task invalidates its session."""
    with CancelScope(shield=True):
        try:
            await session.rollback()
        except Exception:
            pass
        try:
            await session.close()
        except Exception:
            pass
        if (
            reservation_id is None
            or lease_token is None
            or lease_generation is None
        ):
            return
        try:
            factory = get_session_factory()
        except RuntimeError:
            factory = None
        if factory is not None:
            try:
                async with factory() as cleanup_session:
                    await mark_idempotency_failed(
                        cleanup_session,
                        reservation_id=reservation_id,
                        lease_token=lease_token,
                        lease_generation=lease_generation,
                    )
                return
            except Exception:
                return
        try:
            await mark_idempotency_failed(
                session,
                reservation_id=reservation_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
            )
        except Exception:
            pass


@router.get(
    "/health",
    response_model=IntegrationHealthResponse,
    summary="Integration gateway dependency health",
    responses={status.HTTP_503_SERVICE_UNAVAILABLE: {"model": IntegrationHealthResponse}},
)
async def integration_health(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> JSONResponse:
    """Report gateway health derived strictly from database and runtime engine states."""
    db_initialized = bool(getattr(request.app.state, "database_initialized", False))
    db_ready = await verify_database_health() if db_initialized else False
    ml_adapter = _get_ml_adapter(request)
    registry = _get_registry(settings)
    body = registry.build_health(database_ready=db_ready, ml_adapter=ml_adapter)
    http_status = (
        status.HTTP_200_OK if body.database_ready else status.HTTP_503_SERVICE_UNAVAILABLE
    )
    return JSONResponse(status_code=http_status, content=body.model_dump(mode="json"))


@router.get(
    "/capabilities",
    response_model=IntegrationCapabilitiesResponse,
    summary="Discover integration contracts, channels, and active engine capabilities",
)
async def integration_capabilities(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> IntegrationCapabilitiesResponse:
    """Expose honest runtime engine availability without triggering external provider calls."""
    registry = _get_registry(settings)
    return registry.build_capabilities(ml_adapter=_get_ml_adapter(request))


@router.post(
    "/scans",
    response_model=IntegrationScanResponse,
    status_code=status.HTTP_200_OK,
    summary="Submit scan via versioned central integration hub",
)
async def submit_integration_scan(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    pipeline: Annotated[ScanPipelineService, Depends(get_scan_pipeline_service)],
) -> IntegrationScanResponse | JSONResponse:
    """Authenticate client, validate channel contract, route to Policy Guard, and persist."""
    try:
        caller = _authenticate(request, settings)
    except IntegrationAuthError as exc:
        return _json_error(exc.status_code, exc.error_code, exc.detail)

    validator = IntegrationRequestValidator()
    publisher = IntegrationEventPublisher()
    registry = _get_registry(settings)
    mapper = IntegrationResponseMapper()

    try:
        raw_obj = await _parse_bounded_json_body(
            request,
            max_bytes=settings.INTEGRATION_MAX_REQUEST_BYTES,
        )
        raw_version = raw_obj.get("api_version")
        if isinstance(raw_version, str):
            validator.validate_api_version(raw_version)

        envelope = IntegrationScanRequest.model_validate(raw_obj)
        validator.validate_api_version(envelope.api_version)
        validator.validate_caller_binding(
            caller=caller,
            envelope_client_id=envelope.client_id,
            envelope_channel=envelope.source_channel.value,
        )
    except IntegrationValidationError as exc:
        return _json_error(exc.status_code, exc.error_code, exc.detail)
    except ValidationError as exc:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "error_code": "validation_error",
                "detail": "Integration scan payload failed strict schema validation.",
                "errors": [
                    {
                        "loc": list(err.get("loc", ())),
                        "msg": str(err.get("msg", "Invalid field.")),
                        "type": str(err.get("type", "value_error")),
                    }
                    for err in exc.errors()
                ],
            },
        )

    payload_sha256 = compute_scan_payload_sha256(envelope)
    effective_idem_key = envelope.idempotency_key or envelope.event_id
    reservation_id: int | None = None
    lease_token: str | None = None
    lease_generation: int | None = None
    if effective_idem_key:
        try:
            res_outcome = await reserve_idempotency_key(
                session,
                client_id=caller.client_id,
                scope="scan",
                idempotency_key=effective_idem_key,
                payload_sha256=payload_sha256,
                processing_ttl_seconds=settings.INTEGRATION_IDEMPOTENCY_PROCESSING_TTL_SECONDS,
            )
        except SQLAlchemyError as exc:
            await session.rollback()
            _logger.error("Idempotency reservation failed (exc_type=%s)", type(exc).__name__)
            return _json_error(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "persistence_unavailable",
                "Idempotency persistence unavailable; request failed closed.",
            )

        if res_outcome.outcome == "conflict":
            return _json_error(
                status.HTTP_409_CONFLICT,
                "idempotency_conflict",
                "Idempotency/event key already used with a different scan payload.",
            )
        if res_outcome.outcome == "in_progress":
            return _json_error(
                status.HTTP_409_CONFLICT,
                "idempotency_in_progress",
                "A scan request with this idempotency key is already processing.",
            )
        if res_outcome.outcome == "replay_completed":
            snapshot = res_outcome.response_snapshot
            if not isinstance(snapshot, dict):
                return _json_error(
                    status.HTTP_500_INTERNAL_SERVER_ERROR,
                    "corrupted_idempotency_snapshot",
                    "Stored completed idempotency record is missing response data.",
                )
            return IntegrationScanResponse.model_validate(snapshot).model_copy(
                update={"idempotent_replay": True}
            )
        reservation_id = res_outcome.reservation_id
        lease_token = res_outcome.lease_token
        lease_generation = res_outcome.lease_generation

    publisher.emit(
        "scan.accepted",
        client_id=caller.client_id,
        request_id=envelope.request_id,
        correlation_id=envelope.correlation_id,
        status="accepted",
    )

    warnings: list[str] = []
    if envelope.source_channel == IntegrationSourceChannel.BROWSER_EXTENSION:
        adapter_status = "active"
        internal_req = registry.browser_adapter.to_scan_request(envelope)
        client_obs = registry.browser_adapter.summarize_client_observations(envelope)
    elif envelope.source_channel == IntegrationSourceChannel.EMAIL_ENGINE:
        adapter_status = "email_adapter_scaffold_only"
        internal_req = registry.email_adapter.to_scan_request(envelope)
        client_obs = registry.email_adapter.summarize_client_observations(envelope)
        warnings.append(
            "Dedicated email-analysis engine adapter is not yet operational; output reflects "
            "fail-closed text sanitization and Policy Guard evaluation only."
        )
    else:
        adapter_status = "active"
        internal_req = registry.future_adapter.to_scan_request(envelope)
        client_obs = registry.future_adapter.summarize_client_observations(envelope)

    try:
        scan_result = await pipeline.analyze(internal_req, session=session, commit=False)
        integration_resp = mapper.map_scan_response(
            envelope=envelope,
            scan_response=scan_result,
            adapter_status=adapter_status,
            warnings=tuple(warnings),
        )
        await create_scan_detail(
            session,
            scan_id=integration_resp.scan_id,
            analysis_category="integration_envelope",
            decision_explanation=f"channel={caller.source_channel.value} status={adapter_status}",
            result_summary={
                "api_version": envelope.api_version,
                "client_id": caller.client_id,
                "source_channel": caller.source_channel.value,
                "scan_type": envelope.scan_type.value,
                "request_id": envelope.request_id,
                "event_id": envelope.event_id,
                "idempotency_key": effective_idem_key,
                "correlation_id": envelope.correlation_id,
                "payload_sha256": payload_sha256,
                "client_observations": client_obs,
                "response_snapshot": integration_resp.model_dump(mode="json"),
            },
            commit=False,
        )
        await create_audit_event(
            session,
            event_category="INTEGRATION_SCAN",
            scan_id=integration_resp.scan_id,
            action_summary=(
                f"client={caller.client_id} channel={caller.source_channel.value} "
                f"decision={integration_resp.final_decision.value}"
            ),
            metadata_json={
                "api_version": envelope.api_version,
                "client_id": caller.client_id,
                "source_channel": caller.source_channel.value,
                "request_id": envelope.request_id,
                "correlation_id": envelope.correlation_id,
                "adapter_status": adapter_status,
            },
            commit=False,
        )
        if (
            reservation_id is not None
            and lease_token is not None
            and lease_generation is not None
        ):
            await complete_idempotency_reservation(
                session,
                reservation_id=reservation_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
                resource_id=integration_resp.scan_id,
                response_snapshot=integration_resp.model_dump(mode="json"),
                commit=False,
            )
        await session.commit()
    except IdempotencyLeaseLostError:
        await session.rollback()
        _logger.warning(
            "Stale integration worker lost reservation lease prior to commit "
            "(client_id=%s, request_id=%s)",
            caller.client_id,
            envelope.request_id,
        )
        publisher.emit(
            "scan.failed",
            client_id=caller.client_id,
            request_id=envelope.request_id,
            correlation_id=envelope.correlation_id,
            status="lease_lost",
        )
        return _json_error(
            status.HTTP_409_CONFLICT,
            "idempotency_lease_lost",
            "Scan processing lease was reclaimed by a newer request; stale write rolled back.",
        )
    except asyncio.CancelledError:
        await _release_cancelled_idempotency_lease(
            session,
            reservation_id=reservation_id,
            lease_token=lease_token,
            lease_generation=lease_generation,
        )
        raise
    except (ScanPersistenceError, SQLAlchemyError) as exc:
        await session.rollback()
        if (
            reservation_id is not None
            and lease_token is not None
            and lease_generation is not None
        ):
            await mark_idempotency_failed(
                session,
                reservation_id=reservation_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
            )
        _logger.error("Atomic scan persistence failed (exc_type=%s)", type(exc).__name__)
        publisher.emit(
            "scan.failed",
            client_id=caller.client_id,
            request_id=envelope.request_id,
            correlation_id=envelope.correlation_id,
            status="persistence_error",
        )
        return _json_error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "persistence_unavailable",
            "Scan persistence unavailable; request failed closed.",
        )
    except Exception as exc:
        await session.rollback()
        if (
            reservation_id is not None
            and lease_token is not None
            and lease_generation is not None
        ):
            await mark_idempotency_failed(
                session,
                reservation_id=reservation_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
            )
        _logger.error("Integration scan execution failed (exc_type=%s)", type(exc).__name__)
        publisher.emit(
            "scan.failed",
            client_id=caller.client_id,
            request_id=envelope.request_id,
            correlation_id=envelope.correlation_id,
            status="internal_error",
        )
        return _json_error(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "scan_orchestration_failed",
            "Integration scan failed closed due to an internal error.",
        )

    publisher.emit(
        "scan.completed",
        client_id=caller.client_id,
        request_id=envelope.request_id,
        correlation_id=envelope.correlation_id,
        scan_id=integration_resp.scan_id,
        status=integration_resp.final_decision.value,
    )
    return integration_resp


@router.get(
    "/scans/{scan_id}",
    response_model=IntegrationScanResponse,
    summary="Retrieve integration scan verdict with strict client isolation",
)
async def get_integration_scan(
    scan_id: int,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> IntegrationScanResponse | JSONResponse:
    """Return scan result only to the authenticated client that submitted it."""
    try:
        caller = _authenticate(request, settings)
    except IntegrationAuthError as exc:
        return _json_error(exc.status_code, exc.error_code, exc.detail)

    scan = await get_scan_by_id(session, scan_id, include_details=False)
    if scan is None:
        return _json_error(status.HTTP_404_NOT_FOUND, "scan_not_found", "Scan not found.")

    envelope_detail = await get_scan_detail_by_category(
        session,
        scan_id=scan_id,
        analysis_category="integration_envelope",
    )
    summary = envelope_detail.result_summary if envelope_detail is not None else None
    owner_client_id = summary.get("client_id") if isinstance(summary, dict) else None
    if owner_client_id != caller.client_id:
        return _json_error(
            status.HTTP_403_FORBIDDEN,
            "cross_client_access_denied",
            "Authenticated client is not authorized to retrieve this scan.",
        )

    snapshot = summary.get("response_snapshot") if isinstance(summary, dict) else None
    if not isinstance(snapshot, dict):
        return _json_error(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "corrupted_scan_envelope",
            "Stored integration envelope metadata is unavailable.",
        )
    return IntegrationScanResponse.model_validate(snapshot)


@router.post(
    "/feedback",
    response_model=IntegrationFeedbackResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Persist historical analyst/extension feedback via integration gateway",
)
async def submit_integration_feedback(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> IntegrationFeedbackResponse | JSONResponse:
    """Persist validated feedback atomically as non-authoritative historical evidence."""
    try:
        caller = _authenticate(request, settings)
    except IntegrationAuthError as exc:
        return _json_error(exc.status_code, exc.error_code, exc.detail)

    validator = IntegrationRequestValidator()
    publisher = IntegrationEventPublisher()

    try:
        raw_obj = await _parse_bounded_json_body(
            request,
            max_bytes=settings.INTEGRATION_MAX_REQUEST_BYTES,
        )
        raw_version = raw_obj.get("api_version")
        if isinstance(raw_version, str):
            validator.validate_api_version(raw_version)

        feedback_req = IntegrationFeedbackRequest.model_validate(raw_obj)
        validator.validate_api_version(feedback_req.api_version)
        validator.validate_caller_binding(
            caller=caller,
            envelope_client_id=feedback_req.client_id,
            envelope_channel=feedback_req.source_channel.value,
        )
    except IntegrationValidationError as exc:
        return _json_error(exc.status_code, exc.error_code, exc.detail)
    except ValidationError as exc:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "error_code": "validation_error",
                "detail": "Integration feedback payload failed strict schema validation.",
                "errors": [
                    {
                        "loc": list(err.get("loc", ())),
                        "msg": str(err.get("msg", "Invalid field.")),
                        "type": str(err.get("type", "value_error")),
                    }
                    for err in exc.errors()
                ],
            },
        )

    payload_sha256 = compute_feedback_payload_sha256(feedback_req)
    effective_idem_key = feedback_req.idempotency_key or feedback_req.event_id
    reservation_id: int | None = None
    lease_token: str | None = None
    lease_generation: int | None = None
    if effective_idem_key:
        try:
            res_outcome = await reserve_idempotency_key(
                session,
                client_id=caller.client_id,
                scope="feedback",
                idempotency_key=effective_idem_key,
                payload_sha256=payload_sha256,
                processing_ttl_seconds=settings.INTEGRATION_IDEMPOTENCY_PROCESSING_TTL_SECONDS,
            )
        except SQLAlchemyError as exc:
            await session.rollback()
            _logger.error(
                "Feedback idempotency reservation failed (exc_type=%s)",
                type(exc).__name__,
            )
            return _json_error(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "persistence_unavailable",
                "Feedback idempotency persistence unavailable; request failed closed.",
            )

        if res_outcome.outcome == "conflict":
            return _json_error(
                status.HTTP_409_CONFLICT,
                "idempotency_conflict",
                "Feedback idempotency/event key already used with different content.",
            )
        if res_outcome.outcome == "in_progress":
            return _json_error(
                status.HTTP_409_CONFLICT,
                "idempotency_in_progress",
                "A feedback request with this idempotency key is already processing.",
            )
        if res_outcome.outcome == "replay_completed":
            snapshot = res_outcome.response_snapshot
            if not isinstance(snapshot, dict):
                return _json_error(
                    status.HTTP_500_INTERNAL_SERVER_ERROR,
                    "corrupted_idempotency_snapshot",
                    "Stored completed feedback idempotency record is missing data.",
                )
            return IntegrationFeedbackResponse.model_validate(snapshot).model_copy(
                update={"idempotent_replay": True}
            )
        reservation_id = res_outcome.reservation_id
        lease_token = res_outcome.lease_token
        lease_generation = res_outcome.lease_generation

    try:
        if feedback_req.scan_id is not None:
            scan = await get_scan_by_id(session, feedback_req.scan_id, include_details=False)
            if scan is None:
                if (
                    reservation_id is not None
                    and lease_token is not None
                    and lease_generation is not None
                ):
                    await mark_idempotency_failed(
                        session,
                        reservation_id=reservation_id,
                        lease_token=lease_token,
                        lease_generation=lease_generation,
                    )
                return _json_error(
                    status.HTTP_404_NOT_FOUND,
                    "scan_not_found",
                    "Referenced scan_id does not exist.",
                )
            envelope_detail = await get_scan_detail_by_category(
                session,
                scan_id=feedback_req.scan_id,
                analysis_category="integration_envelope",
            )
            owner = (
                (envelope_detail.result_summary or {}).get("client_id")
                if envelope_detail is not None
                else None
            )
            if owner != caller.client_id:
                if (
                    reservation_id is not None
                    and lease_token is not None
                    and lease_generation is not None
                ):
                    await mark_idempotency_failed(
                        session,
                        reservation_id=reservation_id,
                        lease_token=lease_token,
                        lease_generation=lease_generation,
                    )
                return _json_error(
                    status.HTTP_403_FORBIDDEN,
                    "cross_client_feedback_denied",
                    "Authenticated client cannot link feedback to another client's scan.",
                )

        fb_row = await create_feedback(
            session,
            feedback_type=feedback_req.feedback_category.value,
            user_feedback_value=feedback_req.user_action.value,
            scan_id=feedback_req.scan_id,
            notes=feedback_req.notes,
            commit=False,
        )
        await create_audit_event(
            session,
            event_category="INTEGRATION_FEEDBACK",
            scan_id=feedback_req.scan_id,
            action_summary=(
                f"client={caller.client_id} action={feedback_req.user_action.value} "
                f"category={feedback_req.feedback_category.value}"
            ),
            metadata_json={
                "api_version": feedback_req.api_version,
                "client_id": caller.client_id,
                "source_channel": caller.source_channel.value,
                "request_id": feedback_req.request_id,
                "event_id": feedback_req.event_id,
                "idempotency_key": effective_idem_key,
                "correlation_id": feedback_req.correlation_id,
                "feedback_id": fb_row.id,
                "payload_sha256": payload_sha256,
                "client_reported_verdict": feedback_req.client_reported_verdict,
                "client_reported_score": feedback_req.client_reported_score,
                "ignored_for_policy_authority": True,
            },
            commit=False,
        )
        total_entries = await count_feedback_entries(session)
        feedback_resp = IntegrationFeedbackResponse(
            feedback_id=fb_row.id,
            scan_id=fb_row.scan_id,
            client_id=caller.client_id,
            request_id=feedback_req.request_id,
            event_id=feedback_req.event_id,
            idempotency_key=effective_idem_key,
            idempotent_replay=False,
            correlation_id=feedback_req.correlation_id,
            user_action=feedback_req.user_action,
            feedback_category=feedback_req.feedback_category,
            total_entries=max(1, total_entries),
            advisory_note=(
                "Recorded as historical client observation only; "
                "backend Policy Guard verdict remains authoritative."
            ),
            recorded_at=fb_row.created_at,
        )
        if (
            reservation_id is not None
            and lease_token is not None
            and lease_generation is not None
        ):
            await complete_idempotency_reservation(
                session,
                reservation_id=reservation_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
                resource_id=fb_row.id,
                response_snapshot=feedback_resp.model_dump(mode="json"),
                commit=False,
            )
        await session.commit()
    except IdempotencyLeaseLostError:
        await session.rollback()
        return _json_error(
            status.HTTP_409_CONFLICT,
            "idempotency_lease_lost",
            "Feedback processing lease was reclaimed by a newer request; stale write rolled back.",
        )
    except asyncio.CancelledError:
        await _release_cancelled_idempotency_lease(
            session,
            reservation_id=reservation_id,
            lease_token=lease_token,
            lease_generation=lease_generation,
        )
        raise
    except SQLAlchemyError as exc:
        await session.rollback()
        if (
            reservation_id is not None
            and lease_token is not None
            and lease_generation is not None
        ):
            await mark_idempotency_failed(
                session,
                reservation_id=reservation_id,
                lease_token=lease_token,
                lease_generation=lease_generation,
            )
        _logger.error("Feedback persistence failed (exc_type=%s)", type(exc).__name__)
        return _json_error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "persistence_unavailable",
            "Feedback persistence failed; no record was written.",
        )

    publisher.emit(
        "feedback.recorded",
        client_id=caller.client_id,
        request_id=feedback_req.request_id,
        correlation_id=feedback_req.correlation_id,
        scan_id=feedback_req.scan_id,
        status=feedback_req.user_action.value,
    )

    return feedback_resp
