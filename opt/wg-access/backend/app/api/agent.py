from datetime import datetime, timezone
from ipaddress import IPv4Address
from uuid import UUID
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.services.commercial_transaction import lock_commercial_lifecycle
from app.config import settings
from app.db.session import get_db
from app.models import AccessGrant, ConnectionProfile, ConnectionSlot, Peer, PeerCredential, Plan, ProvisioningJob
from app.services.user_deletion import finalize_user_deletion_if_ready
from app.services.credential_service import CredentialServiceError, decrypt_profile_credential
from app.services.runtime_snapshot import replace_runtime_snapshot
from app.services.runtime_activity import observe_runtime_activity
from app.services.domain_v2 import (
    DomainV2Error,
    acknowledge_profile_job,
    record_profile_job_failure,
)

router = APIRouter(prefix="/agent", tags=["agent"])


def check_agent_token(x_agent_token: str | None = Header(default=None)):
    if not x_agent_token or x_agent_token != settings.agent_token:
        raise HTTPException(status_code=401, detail="invalid agent token")


class AgentPeerResponse(BaseModel):
    id: UUID
    node_id: str
    protocol: Literal["wireguard", "amneziawg"] = "wireguard"
    public_key: str
    preshared_key: str
    tunnel_ip: str
    paid_until: datetime | None
    enabled: bool

    class Config:
        from_attributes = True


@router.get("/peers", response_model=list[AgentPeerResponse])
def get_enabled_peers(
    node_id: str,
    protocol: Literal["wireguard", "amneziawg"] = "wireguard",
    db: Session = Depends(get_db),
    _: None = Depends(check_agent_token),
):
    result: list[AgentPeerResponse] = []

    if protocol == "wireguard":
        legacy = db.execute(
            select(Peer)
            .where(Peer.node_id == node_id)
            .where(Peer.enabled == True)
            .order_by(Peer.created_at.asc())
        ).scalars().all()
        for row in legacy:
            result.append(AgentPeerResponse.model_validate(row))

    profiles = db.execute(
        select(ConnectionProfile)
        .where(ConnectionProfile.node_id == node_id)
        .where(ConnectionProfile.protocol == protocol)
        .where(ConnectionProfile.status.in_(("provisioning", "active")))
        .where(ConnectionProfile.tunnel_ip.is_not(None))
        .order_by(ConnectionProfile.created_at.asc())
    ).scalars().all()
    for profile in profiles:
        credential = db.execute(
            select(PeerCredential)
            .where(
                PeerCredential.connection_profile_id == profile.id,
                PeerCredential.revoked_at.is_(None),
            )
            .order_by(PeerCredential.revision.desc())
        ).scalars().first()
        if credential is None or not credential.public_key:
            raise HTTPException(status_code=409, detail="profile credential is unavailable")
        try:
            secret = decrypt_profile_credential(credential)
        except CredentialServiceError as exc:
            raise HTTPException(status_code=503, detail="profile credential decrypt failed") from exc
        psk = secret.get("preshared_key")
        if not psk:
            raise HTTPException(status_code=409, detail="profile credential PSK is unavailable")
        result.append(
            AgentPeerResponse(
                id=profile.id,
                node_id=profile.node_id,
                protocol=profile.protocol,
                public_key=credential.public_key,
                preshared_key=psk,
                tunnel_ip=profile.tunnel_ip,
                paid_until=profile.expires_at,
                enabled=True,
            )
        )
    return result


YOOKASSA_REVIEW_PLAN_CODE = "yookassa-review"


class AgentReviewDirectResponse(BaseModel):
    tunnel_ips: list[str]


@router.get("/review-direct", response_model=AgentReviewDirectResponse)
def get_review_direct_desired(
    node_id: str,
    db: Session = Depends(get_db),
    _: None = Depends(check_agent_token),
):
    now = datetime.now(timezone.utc)
    rows = db.execute(
        select(ConnectionProfile.tunnel_ip)
        .join(ConnectionSlot, ConnectionSlot.id == ConnectionProfile.connection_slot_id)
        .join(AccessGrant, AccessGrant.id == ConnectionSlot.access_grant_id)
        .join(Plan, Plan.id == AccessGrant.plan_id)
        .where(Plan.code == YOOKASSA_REVIEW_PLAN_CODE)
        .where(AccessGrant.status == "active")
        .where(AccessGrant.valid_from <= now)
        .where(or_(AccessGrant.valid_until.is_(None), AccessGrant.valid_until > now))
        .where(ConnectionSlot.disabled_at.is_(None))
        .where(ConnectionProfile.node_id == node_id)
        .where(ConnectionProfile.status == "active")
        .where(ConnectionProfile.tunnel_ip.is_not(None))
        .order_by(ConnectionProfile.tunnel_ip.asc())
    ).scalars().all()
    tunnel_ips = sorted({str(value) for value in rows if value})
    return AgentReviewDirectResponse(tunnel_ips=tunnel_ips)


class AgentRoutingVariantResponse(BaseModel):
    protocol: Literal["wireguard", "amneziawg"]
    profile_id: UUID
    tunnel_ip: str


class AgentRoutingOverrideResponse(BaseModel):
    configuration_id: UUID
    selector: int = Field(ge=1, le=5)
    expires_at: datetime
    variants: list[AgentRoutingVariantResponse]


@router.get("/routing-overrides", response_model=list[AgentRoutingOverrideResponse])
def get_active_routing_overrides(
    node_id: str,
    db: Session = Depends(get_db),
    _: None = Depends(check_agent_token),
):
    now = datetime.now(timezone.utc)
    slots = db.execute(
        select(ConnectionSlot)
        .where(ConnectionSlot.disabled_at.is_(None))
        .where(ConnectionSlot.forced_selector.is_not(None))
        .where(ConnectionSlot.forced_until.is_not(None))
        .where(ConnectionSlot.forced_until > now)
        .order_by(ConnectionSlot.id.asc())
    ).scalars().all()

    slot_ids = [slot.id for slot in slots]
    variants_by_slot: dict[UUID, list[AgentRoutingVariantResponse]] = {}
    if slot_ids:
        profiles = db.execute(
            select(ConnectionProfile)
            .where(ConnectionProfile.connection_slot_id.in_(slot_ids))
            .where(ConnectionProfile.node_id == node_id)
            .where(ConnectionProfile.status == "active")
            .where(ConnectionProfile.tunnel_ip.is_not(None))
            .order_by(
                ConnectionProfile.connection_slot_id.asc(),
                ConnectionProfile.protocol.asc(),
                ConnectionProfile.id.asc(),
            )
        ).scalars().all()
        for profile in profiles:
            variants_by_slot.setdefault(profile.connection_slot_id, []).append(
                AgentRoutingVariantResponse(
                    protocol=profile.protocol,
                    profile_id=profile.id,
                    tunnel_ip=profile.tunnel_ip,
                )
            )

    result: list[AgentRoutingOverrideResponse] = []
    for slot in slots:
        if slot.forced_selector is None or slot.forced_until is None:
            continue
        result.append(
            AgentRoutingOverrideResponse(
                configuration_id=slot.id,
                selector=int(slot.forced_selector),
                expires_at=slot.forced_until,
                variants=variants_by_slot.get(slot.id, []),
            )
        )
    return result


class AgentJobResponse(BaseModel):
    id: UUID
    node_id: str
    action: str
    peer_id: UUID | None
    connection_profile_id: UUID | None
    operation_id: str | None
    desired_generation: str | None
    next_attempt_at: datetime | None
    payload_json: dict
    status: str
    attempts: int
    created_at: datetime

    class Config:
        from_attributes = True


class FailRequest(BaseModel):
    error: str


@router.get("/jobs", response_model=list[AgentJobResponse])
def get_pending_jobs(
    node_id: str,
    protocol: Literal["wireguard", "amneziawg"] = "wireguard",
    limit: int = 10,
    db: Session = Depends(get_db),
    _: None = Depends(check_agent_token),
):
    now = datetime.now(timezone.utc)
    profile_ids = select(ConnectionProfile.id).where(ConnectionProfile.protocol == protocol)
    visibility = ProvisioningJob.connection_profile_id.in_(profile_ids)
    if protocol == "wireguard":
        visibility = or_(ProvisioningJob.connection_profile_id.is_(None), visibility)
    rows = db.execute(
        select(ProvisioningJob)
        .where(ProvisioningJob.node_id == node_id)
        .where(ProvisioningJob.status == "pending")
        .where(or_(ProvisioningJob.next_attempt_at.is_(None), ProvisioningJob.next_attempt_at <= now))
        .where(visibility)
        .order_by(ProvisioningJob.created_at.asc())
        .limit(limit)
    ).scalars().all()
    return rows


@router.post("/jobs/{job_id}/start", response_model=AgentJobResponse)
def start_job(
    job_id: UUID,
    db: Session = Depends(get_db),
    _: None = Depends(check_agent_token),
):
    lock_commercial_lifecycle(db)
    job = db.execute(
        select(ProvisioningJob).where(ProvisioningJob.id == job_id).with_for_update().execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    if job.status != "pending":
        raise HTTPException(status_code=409, detail=f"job status is {job.status}")
    now = datetime.now(timezone.utc)
    if job.next_attempt_at is not None and job.next_attempt_at > now:
        raise HTTPException(status_code=409, detail="job retry is not due")

    job.status = "running"
    job.started_at = now
    job.next_attempt_at = None
    job.attempts += 1
    db.commit()
    db.refresh(job)
    return job


@router.post("/jobs/{job_id}/complete", response_model=AgentJobResponse)
def complete_job(
    job_id: UUID,
    db: Session = Depends(get_db),
    _: None = Depends(check_agent_token),
):
    lock_commercial_lifecycle(db)
    job = db.execute(
        select(ProvisioningJob).where(ProvisioningJob.id == job_id).with_for_update().execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    if job.status not in ("pending", "running"):
        raise HTTPException(status_code=409, detail=f"job status is {job.status}")
    try:
        acknowledge_profile_job(db, job=job)
    except DomainV2Error as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    profile_user_id = None
    if job.connection_profile_id is not None:
        profile = db.get(ConnectionProfile, job.connection_profile_id)
        if profile is not None:
            profile_user_id = profile.user_id

    job.status = "completed"
    job.completed_at = datetime.now(timezone.utc)
    job.next_attempt_at = None
    job.last_error = None
    db.commit()
    db.refresh(job)
    response = AgentJobResponse.model_validate(job)

    if profile_user_id is not None:
        if finalize_user_deletion_if_ready(db, user_id=profile_user_id):
            db.commit()
        else:
            db.rollback()
    return response


@router.post("/jobs/{job_id}/fail", response_model=AgentJobResponse)
def fail_job(
    job_id: UUID,
    payload: FailRequest,
    db: Session = Depends(get_db),
    _: None = Depends(check_agent_token),
):
    lock_commercial_lifecycle(db)
    job = db.execute(
        select(ProvisioningJob).where(ProvisioningJob.id == job_id).with_for_update().execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    if job.status not in ("pending", "running"):
        raise HTTPException(status_code=409, detail=f"job status is {job.status}")

    retried = record_profile_job_failure(db, job=job, error_text=payload.error)
    if job.connection_profile_id is None:
        job.status = "failed"
        job.completed_at = datetime.now(timezone.utc)
        job.last_error = str(payload.error or "agent failure")[:1000]
    elif not retried:
        job.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(job)
    return job

class RuntimeSnapshotRowRequest(BaseModel):
    profile_id: UUID
    protocol: Literal["wireguard", "amneziawg"]
    tunnel_ip: str
    selector: str = Field(pattern=r"^cs[1-5]$")
    active_now: bool
    active_state: bool
    last_active_at: datetime | None = None
    last_reassign_at: datetime | None = None
    last_handshake_at: datetime | None = None
    rx_bytes: int = Field(ge=0)
    tx_bytes: int = Field(ge=0)
    rx_bytes_per_second: float = Field(ge=0)
    tx_bytes_per_second: float = Field(ge=0)


class RuntimeExitCatalogEntryRequest(BaseModel):
    selector: int = Field(ge=1, le=5)
    display_name: str = Field(min_length=1, max_length=96)
    endpoint: str | None = Field(default=None, max_length=21)
    public_ip: str | None = Field(default=None, max_length=15)
    ip_observed_at: datetime | None = None

    @model_validator(mode="after")
    def validate_technical_details(self):
        if self.endpoint is not None:
            host, port = self.endpoint.split(":")
            if str(IPv4Address(host)) != host or not port.isdecimal() or str(int(port)) != port or not 1 <= int(port) <= 65535:
                raise ValueError("invalid endpoint")
        if self.public_ip is None:
            if self.ip_observed_at is not None:
                raise ValueError("observation without public IP")
        elif self.endpoint is None or str(IPv4Address(self.public_ip)) != self.public_ip or self.ip_observed_at is None or self.ip_observed_at.utcoffset() is None:
            raise ValueError("invalid public IP observation")
        return self


class RuntimeExitCatalogRequest(BaseModel):
    generated_at: datetime
    source_generation: str = Field(min_length=1, max_length=128)
    confirm_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    exits: list[RuntimeExitCatalogEntryRequest] = Field(min_length=5, max_length=5)

    @model_validator(mode="after")
    def validate_selectors(self):
        selectors = [item.selector for item in self.exits]
        if selectors != [1, 2, 3, 4, 5]:
            raise ValueError("exit catalog selectors must be exactly 1..5")
        if any(item.ip_observed_at is not None and (self.generated_at.utcoffset() is None or item.ip_observed_at > self.generated_at) for item in self.exits):
            raise ValueError("invalid catalog observation timestamp")
        return self


class RuntimeSnapshotRequest(BaseModel):
    generated_at: datetime
    sample_interval_seconds: float = Field(gt=0, le=60)
    rows: list[RuntimeSnapshotRowRequest] = Field(max_length=10000)
    exit_catalog: RuntimeExitCatalogRequest | None = None


class RuntimeSnapshotAccepted(BaseModel):
    status: str
    received_at: datetime
    rows: int


@router.post("/runtime-snapshot", response_model=RuntimeSnapshotAccepted)
def ingest_runtime_snapshot(
    payload: RuntimeSnapshotRequest,
    _: None = Depends(check_agent_token),
):
    snapshot = payload.model_dump(mode="python")
    received_at = replace_runtime_snapshot(snapshot)
    observe_runtime_activity(snapshot, received_at)
    return RuntimeSnapshotAccepted(status="accepted", received_at=received_at, rows=len(payload.rows))

