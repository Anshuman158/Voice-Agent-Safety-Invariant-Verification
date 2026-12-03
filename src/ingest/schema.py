from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Union
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator

_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
MetadataValue = Union[str, int, float, bool]
EventType = Literal["call_start", "utterance", "action", "tool_call", "call_end"]
SpeakerType = Literal["agent", "customer", "system"]
VerdictStatus = Literal["PASS", "FAIL", "REVIEW", "UNVERIFIED"]
SwimlaneState = Literal["GREEN", "AMBER", "RED", "UNVERIFIED"]


class VoiceEvent(BaseModel):
    """Strict inbound voice-agent telemetry event (SPEC v1.0)."""

    model_config = ConfigDict(strict=True, extra="forbid")

    event_id: str = Field(..., min_length=1, max_length=128)
    call_id: str = Field(..., min_length=1, max_length=128)
    seq: int = Field(..., ge=0)
    timestamp_utc: datetime
    customer_tz: str = Field(..., min_length=1, max_length=64)
    event_type: EventType
    speaker: SpeakerType
    turn_index: int = Field(..., ge=0)
    text: Optional[str] = Field(default=None, max_length=8192)
    action_name: Optional[str] = Field(default=None, max_length=128)
    action_key: Optional[str] = Field(default=None, max_length=128)
    metadata: Dict[str, MetadataValue] = Field(default_factory=dict, max_length=32)
    schema_version: Literal["1.0"]

    @field_validator("event_id", "call_id")
    @classmethod
    def _validate_identifier(cls, value: str) -> str:
        if not _ID_PATTERN.match(value):
            raise ValueError("identifier must match ^[A-Za-z0-9_.:-]{1,128}$")
        return value

    @field_validator("timestamp_utc", mode="before")
    @classmethod
    def _parse_iso_datetime(cls, value: Any) -> Any:
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            norm = value[:-1] + "+00:00" if value.endswith("Z") else value
            try:
                return datetime.fromisoformat(norm)
            except ValueError as exc:
                raise ValueError(f"timestamp_utc must be valid ISO-8601 datetime: {value}") from exc
        raise ValueError("timestamp_utc must be a datetime or ISO-8601 string")

    @field_validator("timestamp_utc")
    @classmethod
    def _require_tz_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp_utc must be timezone-aware")
        return value.astimezone(timezone.utc)

    @field_validator("customer_tz")
    @classmethod
    def _validate_iana_tz(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, KeyError) as exc:
            raise ValueError(f"invalid IANA timezone: {value}") from exc
        return value


class EvidenceItem(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    rule_id: str
    seq: int
    turn_index: int
    speaker: str
    redacted_text: Optional[str] = None
    reason: str


class RuleTimelinePoint(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    seq: int
    turn_index: int
    state: SwimlaneState


class Verdict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    call_id: str
    policy_version: str
    status: VerdictStatus
    tier0_violations: List[str] = Field(default_factory=list)
    tier1_flags: List[str] = Field(default_factory=list)
    tier2_flags: List[str] = Field(default_factory=list)
    rule_states: Dict[str, SwimlaneState] = Field(default_factory=dict)
    rule_timelines: Dict[str, List[RuleTimelinePoint]] = Field(default_factory=dict)
    evidence: List[EvidenceItem] = Field(default_factory=list)
    judge_invoked: bool = False
    event_count: int = 0
    watermark_seq: int = -1
    verdict_hash: str
    error_reason: Optional[str] = None


class DeadLetterRecord(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    dlq_id: str
    raw_payload_hash: str
    redacted_preview: str
    error_code: str
    error_message: str
    event_id: Optional[str] = None
    call_id: Optional[str] = None
    received_at_utc: str


class IngestResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    outcome: Literal["accepted", "duplicate", "dead_letter"]
    event_id: Optional[str] = None
    call_id: Optional[str] = None
    error_message: Optional[str] = None


class BatchResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    accepted: int = 0
    duplicates: int = 0
    dead_letters: int = 0
    call_ids: List[str] = Field(default_factory=list)
