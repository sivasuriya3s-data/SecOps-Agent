"""Evidence vault: write-once object storage, SHA-256 manifests, chain of custody, tenant paths."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

GENESIS = "0" * 64
RETENTION = timedelta(days=365)


class WormViolation(Exception):
    pass


class TenantViolation(Exception):
    pass


class ObjectStore(Protocol):
    def put(self, key: str, data: bytes, retain_until: datetime) -> None: ...
    def get(self, key: str) -> bytes: ...
    def delete(self, key: str) -> None: ...


class FakeObjectStore:
    """Honors the same contract as S3 Object Lock: no overwrite, no delete before retention."""

    def __init__(self) -> None:
        self.objs: dict[str, tuple[bytes, datetime]] = {}

    def put(self, key: str, data: bytes, retain_until: datetime) -> None:
        if key in self.objs:
            raise WormViolation(f"{key} already exists")
        self.objs[key] = (data, retain_until)

    def get(self, key: str) -> bytes:
        return self.objs[key][0]

    def delete(self, key: str) -> None:
        if self.objs[key][1] > datetime.now(UTC):
            raise WormViolation(f"{key} is locked until {self.objs[key][1]}")
        del self.objs[key]


class S3ObjectStore:
    """S3 / MinIO with Object Lock (COMPLIANCE mode). Bucket must be created with lock enabled."""

    def __init__(self, endpoint: str, access_key: str, secret_key: str, bucket: str) -> None:
        import boto3

        self.c = boto3.client(
            "s3",
            endpoint_url=endpoint,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name="us-east-1",
        )
        self.bucket = bucket
        try:
            self.c.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
        except self.c.exceptions.BucketAlreadyOwnedByYou:
            pass

    def put(self, key: str, data: bytes, retain_until: datetime) -> None:
        try:
            self.c.head_object(Bucket=self.bucket, Key=key)
            raise WormViolation(f"{key} already exists")
        except self.c.exceptions.ClientError:
            pass
        self.c.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=data,
            ObjectLockMode="COMPLIANCE",
            ObjectLockRetainUntilDate=retain_until,
        )

    def get(self, key: str) -> bytes:
        return self.c.get_object(Bucket=self.bucket, Key=key)["Body"].read()  # type: ignore[no-any-return]

    def delete(self, key: str) -> None:
        v = self.c.head_object(Bucket=self.bucket, Key=key).get("VersionId")
        try:
            self.c.delete_object(Bucket=self.bucket, Key=key, VersionId=v)
        except self.c.exceptions.ClientError as e:
            raise WormViolation(str(e)) from e


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class EvidenceVault:
    def __init__(self, store: ObjectStore) -> None:
        self.store = store

    @staticmethod
    def _key(tenant: UUID, case: str, profile: str, name: str, digest: str) -> str:
        return f"{tenant}/{case}/{profile}/{name}.{digest[:12]}"

    def _custody(
        self, s: Session, tenant: UUID, case: str, key: str, digest: str, event: str, actor: str
    ) -> None:
        prev = (
            s.execute(
                text("SELECT hash FROM evidence_custody WHERE case_id=:c ORDER BY id DESC LIMIT 1"),
                {"c": case},
            ).scalar()
            or GENESIS
        )
        h = sha256(json.dumps([prev, key, digest, event, actor]).encode())
        s.execute(
            text(
                "INSERT INTO evidence_custody (tenant_id,case_id,item_key,sha256,event,"
                "actor,prev_hash,hash) VALUES (:t,:c,:k,:d,:e,:a,:p,:h)"
            ),
            {
                "t": tenant,
                "c": case,
                "k": key,
                "d": digest,
                "e": event,
                "a": actor,
                "p": prev,
                "h": h,
            },
        )

    def put(
        self, s: Session, tenant: UUID, case: str, profile: str, name: str, data: bytes, actor: str
    ) -> dict[str, Any]:
        digest = sha256(data)
        key = self._key(tenant, case, profile, name, digest)
        self.store.put(key, data, datetime.now(UTC) + RETENTION)
        self._custody(s, tenant, case, key, digest, "collected", actor)
        return {"key": key, "sha256": digest, "size": len(data)}

    def get(self, tenant: UUID, key: str) -> bytes:
        if not key.startswith(f"{tenant}/"):  # per-tenant namespace
            raise TenantViolation(key)
        return self.store.get(key)

    def manifest(self, s: Session, tenant: UUID, case: str) -> dict[str, Any]:
        rows = s.execute(
            text(
                "SELECT item_key, sha256 FROM evidence_custody WHERE case_id=:c AND "
                "event='collected' ORDER BY id"
            ),
            {"c": case},
        ).all()
        items = [{"key": k, "sha256": d} for k, d in rows]
        return {
            "tenant": str(tenant),
            "case": case,
            "items": items,
            "manifest_sha256": sha256(json.dumps(items, sort_keys=True).encode()),
        }

    def verify(self, s: Session, tenant: UUID, case: str, actor: str) -> list[str]:
        """Recompute every hash from storage and verify the custody chain. Returns problems."""
        problems: list[str] = []
        for it in self.manifest(s, tenant, case)["items"]:
            try:
                if sha256(self.get(tenant, it["key"])) != it["sha256"]:
                    problems.append(f"hash mismatch: {it['key']}")
            except KeyError:
                problems.append(f"missing: {it['key']}")
        prev = GENESIS
        for k, d, e, a, p, h in s.execute(
            text(
                "SELECT item_key,sha256,event,actor,prev_hash,hash FROM evidence_custody "
                "WHERE case_id=:c ORDER BY id"
            ),
            {"c": case},
        ).all():
            if p != prev or h != sha256(json.dumps([p, k, d, e, a]).encode()):
                problems.append(f"custody chain broken at {k}")
            prev = h
        self._custody(
            s,
            tenant,
            case,
            f"{tenant}/{case}",
            "-",
            "verified" if not problems else "verify_failed",
            actor,
        )
        return problems
