"""Scan endpoints. Handlers validate HTTP input, call use cases and map results to schemas;
scanning, policy and persistence logic live in the application layer."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, Form, Path, Query, Response, UploadFile, status
from starlette.concurrency import run_in_threadpool

from auditor.api.dependencies import ApiConfig, ApiServices, get_config, get_services
from auditor.api.schemas import (
    API_PREFIX,
    ErrorResponse,
    FindingOut,
    FindingPage,
    ScanDetail,
    ScanPage,
    ScanSummary,
    SeverityName,
)
from auditor.api.uploads import UploadError, UploadStager
from auditor.domain.scan import Scan
from auditor.domain.value_objects import ScanStatus
from auditor.ports.inbound import ScanCommand
from auditor.ports.outbound.repositories import FindingFilter, ScanFilter

router = APIRouter(prefix="/scans", tags=["scans"])

ScanId = Annotated[
    str,
    Path(
        pattern=r"^[A-Za-z0-9_-]{1,64}$",
        description="Scan identifier.",
        examples=["scan_seed_01_terraform-app"],
    ),
]
_ERRORS: dict[int | str, dict[str, Any]] = {
    400: {"model": ErrorResponse},
    401: {"model": ErrorResponse},
    404: {"model": ErrorResponse},
    422: {"model": ErrorResponse},
}


async def _read_uploads(files: list[UploadFile], limit: int) -> list[tuple[str | None, bytes]]:
    out: list[tuple[str | None, bytes]] = []
    remaining = limit
    try:
        for upload in files:
            data = await upload.read(remaining + 1)
            remaining -= len(data)
            if remaining < 0:
                raise UploadError(
                    413, "payload_too_large", f"Upload exceeds {limit // (1024 * 1024)} MB."
                )
            out.append((upload.filename, data))
    finally:
        for upload in files:
            await upload.close()
    return out


def _stage_and_scan(
    stager: UploadStager,
    services: ApiServices,
    uploads: list[tuple[str | None, bytes]],
    source_name: str,
    client: str,
) -> Scan:
    with stager.stage(uploads) as staged:  # temp dir removed even if the scan fails
        return services.run_scan.execute(
            ScanCommand(
                source_name=source_name,
                paths=staged.paths,
                root=staged.root,
                triggered_by=client,
                persist=True,
            )
        )


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=ScanDetail,
    summary="Upload IaC files and run a scan",
    description=(
        "Upload one or more `.tf`, `.yaml`, `.yml` or `.json` files, or `.zip` archives that "
        "contain only those, as `multipart/form-data` field `files`. Total size is limited "
        "(default 5 MB). Archives are checked for path traversal, symlinks, nested archives, "
        "unsupported files and zip bombs. Files that fail to parse are listed in `errors`; the "
        "remaining files are still scanned. The scan is stored and returned with its risk score."
    ),
    responses={**_ERRORS, 413: {"model": ErrorResponse}, 415: {"model": ErrorResponse}},
)
async def create_scan(
    response: Response,
    files: Annotated[list[UploadFile], File(description="IaC files or .zip archives.")],
    source_name: Annotated[
        str,
        Form(
            min_length=1,
            max_length=128,
            pattern=r"^[A-Za-z0-9._/ -]+$",
            description="Logical name of what was scanned (repo, app).",
            examples=["payments-infra"],
        ),
    ] = "upload",
    client: Annotated[
        Literal["api", "cli", "dashboard"], Form(description="Which client submitted the scan.")
    ] = "api",
    services: ApiServices = Depends(get_services),
    config: ApiConfig = Depends(get_config),
) -> ScanDetail:
    uploads = await _read_uploads(files, config.upload_limits.max_total_bytes)
    scan = await run_in_threadpool(
        _stage_and_scan,
        UploadStager(config.upload_limits),
        services,
        uploads,
        source_name.strip(),
        client,
    )
    response.headers["Location"] = f"{API_PREFIX}/scans/{scan.scan_id}"
    return ScanDetail.from_domain(scan)


@router.get("", response_model=ScanPage, summary="List scans (newest first)", responses=_ERRORS)
def list_scans(
    services: ApiServices = Depends(get_services),
    source_name: Annotated[str | None, Query(max_length=128)] = None,
    scan_status: Annotated[
        Literal["pending", "running", "completed", "failed"] | None, Query(alias="status")
    ] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ScanPage:
    query = ScanFilter(
        source_name=source_name,
        status=ScanStatus(scan_status) if scan_status else None,
        limit=limit,
        offset=offset,
    )
    scans, total = services.queries.list_scans(query)
    return ScanPage(
        items=[ScanSummary.from_domain(s) for s in scans], total=total, limit=limit, offset=offset
    )


@router.get(
    "/{scan_id}",
    response_model=ScanDetail,
    summary="Scan summary with risk breakdown",
    responses=_ERRORS,
)
def get_scan(scan_id: ScanId, services: ApiServices = Depends(get_services)) -> ScanDetail:
    return ScanDetail.from_domain(services.queries.get_scan(scan_id, include_findings=False))


@router.get(
    "/{scan_id}/findings",
    response_model=FindingPage,
    summary="Findings of a scan",
    description="Filters combine with AND. `severity` and `rule_id` may be repeated.",
    responses=_ERRORS,
)
def list_findings(
    scan_id: ScanId,
    services: ApiServices = Depends(get_services),
    severity: Annotated[list[SeverityName] | None, Query(description="Exact severities.")] = None,
    min_severity: Annotated[SeverityName | None, Query(description="At or above.")] = None,
    rule_id: Annotated[list[str] | None, Query(max_length=20)] = None,
    file: Annotated[
        str | None, Query(max_length=1024, description="Exact file path as reported in findings.")
    ] = None,
    resource_type: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> FindingPage:
    query = FindingFilter(
        scan_id=scan_id,
        severities=tuple(s.to_domain() for s in severity or ()),
        min_severity=min_severity.to_domain() if min_severity else None,
        rule_ids=tuple(rule_id or ()),
        source_file=file,
        resource_type=resource_type,
        limit=limit,
        offset=offset,
    )
    findings, total = services.queries.list_findings(query)
    return FindingPage(
        items=[FindingOut.from_domain(f) for f in findings], total=total, limit=limit, offset=offset
    )


@router.get(
    "/{scan_id}/report.sarif",
    summary="SARIF 2.1.0 report",
    description="Download the scan as SARIF for code-scanning tools (e.g. GitHub).",
    response_class=Response,
    responses={200: {"content": {"application/sarif+json": {}}}, **_ERRORS},
)
def sarif_report(scan_id: ScanId, services: ApiServices = Depends(get_services)) -> Response:
    body, media_type = services.reports.execute(scan_id, "sarif")
    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{scan_id}.sarif"'},
    )
