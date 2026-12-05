from typing import Optional

from fastapi import APIRouter, Depends, File, Query, Response, UploadFile
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.document_scan import (
    DocumentScanHistoryResponse,
    DocumentScanResultResponse,
)
from app.services.document_scanner_service import (
    SUPPORTED_EXTENSIONS,
    export_scan_report,
    get_document_scan_detail,
    get_max_file_size_bytes,
    query_document_scan_history,
    upload_and_scan_document,
)

router = APIRouter(prefix="/documents", tags=["Document Scanner"])


@router.get("/config")
def get_scanner_config():
    """Return supported document formats and configured max upload file size."""
    max_bytes = get_max_file_size_bytes()
    return {
        "supported_extensions": sorted(SUPPORTED_EXTENSIONS.keys()),
        "supported_types": sorted(SUPPORTED_EXTENSIONS.values()),
        "max_file_size_bytes": max_bytes,
        "max_file_size_mb": max_bytes // (1024 * 1024),
    }


@router.post("/scan", response_model=DocumentScanResultResponse)
async def scan_uploaded_document(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """Upload, extract, inspect, and evaluate a TXT/PDF/DOCX document through GATEWISE."""
    return await upload_and_scan_document(db=db, upload=file)


@router.get("/scans", response_model=DocumentScanHistoryResponse)
def list_document_scans(
    decision: Optional[str] = Query(default=None),
    date_range: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=200),
    limit: int = Query(default=40, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """Retrieve persistent Document Scanner history with filtering and search."""
    return query_document_scan_history(
        db=db,
        decision=decision,
        date_range=date_range,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/scans/{scan_id}", response_model=DocumentScanResultResponse)
def retrieve_document_scan_detail(
    scan_id: str,
    db: Session = Depends(get_db),
):
    """Retrieve complete scan report details for a scanned document."""
    return get_document_scan_detail(db=db, scan_id_or_uid=scan_id)


@router.get("/scans/{scan_id}/export")
def download_document_scan_report(
    scan_id: str,
    format: str = Query(default="json"),
    db: Session = Depends(get_db),
):
    """Export sanitized scan report without exposing raw sensitive contents."""
    content, media_type, filename = export_scan_report(db=db, scan_id_or_uid=scan_id, fmt=format)
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
