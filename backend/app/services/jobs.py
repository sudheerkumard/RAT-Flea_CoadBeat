"""Lightweight durable job queue.

Jobs are persisted in the database so a separate worker process can claim and
run them. The same service functions used by the API are called by the worker.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Job, utcnow

JOB_HANDLERS: dict[str, Callable[[Session, dict[str, Any]], dict[str, Any]]] = {}


def register(job_type: str, handler: Callable[[Session, dict[str, Any]], dict[str, Any]]) -> None:
    JOB_HANDLERS[job_type] = handler


def enqueue(db: Session, job_type: str, payload: dict[str, Any], *, tenant_id: int | None = None, created_by: str = "system", run_at: datetime | None = None) -> Job:
    if job_type not in JOB_HANDLERS:
        raise ValueError(f"Unknown job type '{job_type}'.")
    job = Job(tenant_id=tenant_id, job_type=job_type, payload=payload, created_by=created_by, run_at=run_at or utcnow())
    db.add(job)
    db.flush()
    return job


def claim_next(db: Session) -> Job | None:
    now = utcnow()
    job = db.scalars(
        select(Job).where(Job.status == "queued", Job.run_at <= now).order_by(Job.id).limit(1).with_for_update(skip_locked=True)
    ).first()
    if job is None:
        return None
    job.status = "running"
    job.started_at = now
    job.attempts += 1
    db.flush()
    return job


def run_one(db: Session, job: Job) -> Job:
    handler = JOB_HANDLERS.get(job.job_type)
    if handler is None:
        job.status = "failed"
        job.error = f"No handler for {job.job_type}."
        job.finished_at = utcnow()
        return job
    try:
        result = handler(db, job.payload or {})
        job.result = result
        job.status = "succeeded"
    except Exception as exc:  # noqa: BLE001
        job.error = f"{type(exc).__name__}: {exc}"
        if job.attempts < job.max_attempts:
            job.status = "queued"
            job.run_at = utcnow()
        else:
            job.status = "failed"
            job.finished_at = utcnow()
    if job.status in {"succeeded", "failed"}:
        job.finished_at = utcnow()
    db.commit()
    return job


def worker_loop(db_factory, poll_seconds: float = 2.0, max_jobs: int | None = None) -> None:
    processed = 0
    while max_jobs is None or processed < max_jobs:
        db = db_factory()
        try:
            job = claim_next(db)
            if job is None:
                db.close()
                time.sleep(poll_seconds)
                continue
            run_one(db, job)
            processed += 1
        finally:
            try:
                db.close()
            except Exception:
                pass


def _report_handler(db: Session, payload: dict[str, Any]) -> dict[str, Any]:
    from .reports import generate_report
    from ..models import Tenant, User

    tenant = db.get(Tenant, int(payload["tenant_id"]))
    user = db.get(User, int(payload["user_id"]))
    if tenant is None or user is None:
        raise ValueError("Tenant or user not found.")
    report = generate_report(db, tenant=tenant, user=user, report_type=payload["report_type"], fmt=payload.get("format", "pdf"))
    db.commit()
    db.refresh(report)
    return {"report_id": report.id, "format": report.format}


register("generate_report", _report_handler)


def _retention_handler(db: Session, payload: dict[str, Any]) -> dict[str, Any]:
    from datetime import timedelta

    days = int(payload.get("days", 90))
    cutoff = utcnow() - timedelta(days=days)
    from ..models import Report

    old = list(db.scalars(select(Report).where(Report.created_at < cutoff)).all())
    count = 0
    for report in old:
        db.delete(report)
        count += 1
    db.commit()
    return {"deleted_reports": count, "cutoff": cutoff.isoformat()}


register("retention_cleanup", _retention_handler)
