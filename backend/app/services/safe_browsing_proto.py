"""Protobuf descriptor bindings and fail-closed decoder for Safe Browsing v5 hashes:search.

Matches Google's official googleapis/googleapis schema:
- File: google/security/safebrowsing/v5/safebrowsing.proto
- Tree commit: 4d8abb3f02f14d2906b2bb1f478e17afd95ec4fc (2025-10-08T21:29:12Z)
- Proto revision: 15c2796558c56d399130d3b9bf8adf053cca4c69 (2025-07-07T22:47:27Z)
- See backend/docs/BACKEND_SETUP.md for full schema provenance and maintenance steps.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from threading import Lock
from typing import Any

from google.protobuf import (  # type: ignore[import-untyped]
    descriptor_pb2,
    descriptor_pool,
    message_factory,
)
from google.protobuf.duration_pb2 import Duration  # type: ignore[import-untyped]
from google.protobuf.message import DecodeError  # type: ignore[import-untyped]

_PROTO_LOCK = Lock()
_SEARCH_HASHES_RESPONSE_CLS: type[Any] | None = None

_KNOWN_THREAT_TYPES: dict[int, str] = {
    0: "THREAT_TYPE_UNSPECIFIED",
    1: "MALWARE",
    2: "SOCIAL_ENGINEERING",
    3: "UNWANTED_SOFTWARE",
    4: "POTENTIALLY_HARMFUL_APPLICATION",
}

_KNOWN_THREAT_ATTRIBUTES: dict[int, str] = {
    0: "THREAT_ATTRIBUTE_UNSPECIFIED",
    1: "CANARY",
    2: "FRAME_ONLY",
}

_NANOS_PER_SECOND_MAX = 999_999_999
_FULL_HASH_BYTES_LEN = 32


class SafeBrowsingProtobufError(ValueError):
    """Raised when a Safe Browsing v5 protobuf payload cannot be decoded safely."""


@dataclass(frozen=True, slots=True)
class DecodedFullHashDetail:
    """Decoded FullHashDetail entry preserving raw enum numbers for fail-closed handling."""

    threat_type_value: int
    threat_type_name: str | None
    attribute_values: tuple[int, ...]
    attribute_names: tuple[str | None, ...]

    @property
    def has_disregarded_enum(self) -> bool:
        """Return True if threat_type or any attribute is unspecified or unrecognized."""
        if self.threat_type_value not in {1, 2, 3, 4}:
            return True
        return any(attr not in {1, 2} for attr in self.attribute_values)


@dataclass(frozen=True, slots=True)
class DecodedFullHash:
    """Decoded 32-byte FullHash record from SearchHashesResponse."""

    full_hash: bytes
    details: tuple[DecodedFullHashDetail, ...]


@dataclass(frozen=True, slots=True)
class DecodedSearchHashesResponse:
    """Decoded SearchHashesResponse validated against the official v5 proto schema."""

    full_hashes: tuple[DecodedFullHash, ...]
    has_cache_duration: bool
    cache_duration_seconds: float | None
    has_unknown_fields: bool


def _build_enum_descriptor(
    enum_proto: descriptor_pb2.EnumDescriptorProto,
    name: str,
    values: Sequence[tuple[str, int]],
) -> None:
    """Populate a protobuf EnumDescriptorProto with explicit name/number pairs."""
    enum_proto.name = name
    for value_name, value_number in values:
        val = enum_proto.value.add()
        val.name = value_name
        val.number = value_number


def _get_search_hashes_response_cls() -> type[Any]:
    """Build and cache dynamic protobuf classes for google.security.safebrowsing.v5."""
    global _SEARCH_HASHES_RESPONSE_CLS
    if _SEARCH_HASHES_RESPONSE_CLS is not None:
        return _SEARCH_HASHES_RESPONSE_CLS

    with _PROTO_LOCK:
        if _SEARCH_HASHES_RESPONSE_CLS is not None:
            return _SEARCH_HASHES_RESPONSE_CLS

        pool = descriptor_pool.Default()
        full_name = "google.security.safebrowsing.v5.SearchHashesResponse"

        try:
            existing_desc = pool.FindMessageTypeByName(full_name)
        except KeyError:
            duration_file_name = Duration.DESCRIPTOR.file.name
            file_proto = descriptor_pb2.FileDescriptorProto()
            file_proto.name = "google/security/safebrowsing/v5/safebrowsing_hashes_runtime.proto"
            file_proto.package = "google.security.safebrowsing.v5"
            file_proto.syntax = "proto3"
            file_proto.dependency.append(duration_file_name)

            threat_type_enum = file_proto.enum_type.add()
            _build_enum_descriptor(
                threat_type_enum,
                "ThreatType",
                [
                    ("THREAT_TYPE_UNSPECIFIED", 0),
                    ("MALWARE", 1),
                    ("SOCIAL_ENGINEERING", 2),
                    ("UNWANTED_SOFTWARE", 3),
                    ("POTENTIALLY_HARMFUL_APPLICATION", 4),
                ],
            )

            threat_attr_enum = file_proto.enum_type.add()
            _build_enum_descriptor(
                threat_attr_enum,
                "ThreatAttribute",
                [
                    ("THREAT_ATTRIBUTE_UNSPECIFIED", 0),
                    ("CANARY", 1),
                    ("FRAME_ONLY", 2),
                ],
            )

            full_hash_msg = file_proto.message_type.add()
            full_hash_msg.name = "FullHash"

            full_hash_field = full_hash_msg.field.add()
            full_hash_field.name = "full_hash"
            full_hash_field.number = 1
            full_hash_field.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
            full_hash_field.type = descriptor_pb2.FieldDescriptorProto.TYPE_BYTES

            details_field = full_hash_msg.field.add()
            details_field.name = "full_hash_details"
            details_field.number = 2
            details_field.label = descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED
            details_field.type = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE
            details_field.type_name = ".google.security.safebrowsing.v5.FullHash.FullHashDetail"

            detail_nested_msg = full_hash_msg.nested_type.add()
            detail_nested_msg.name = "FullHashDetail"

            detail_type_field = detail_nested_msg.field.add()
            detail_type_field.name = "threat_type"
            detail_type_field.number = 1
            detail_type_field.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
            detail_type_field.type = descriptor_pb2.FieldDescriptorProto.TYPE_ENUM
            detail_type_field.type_name = ".google.security.safebrowsing.v5.ThreatType"

            detail_attr_field = detail_nested_msg.field.add()
            detail_attr_field.name = "attributes"
            detail_attr_field.number = 2
            detail_attr_field.label = descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED
            detail_attr_field.type = descriptor_pb2.FieldDescriptorProto.TYPE_ENUM
            detail_attr_field.type_name = ".google.security.safebrowsing.v5.ThreatAttribute"

            resp_msg = file_proto.message_type.add()
            resp_msg.name = "SearchHashesResponse"

            full_hashes_field = resp_msg.field.add()
            full_hashes_field.name = "full_hashes"
            full_hashes_field.number = 1
            full_hashes_field.label = descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED
            full_hashes_field.type = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE
            full_hashes_field.type_name = ".google.security.safebrowsing.v5.FullHash"

            cache_field = resp_msg.field.add()
            cache_field.name = "cache_duration"
            cache_field.number = 2
            cache_field.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
            cache_field.type = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE
            cache_field.type_name = ".google.protobuf.Duration"

            pool.AddSerializedFile(file_proto.SerializeToString())
            existing_desc = pool.FindMessageTypeByName(full_name)

        _SEARCH_HASHES_RESPONSE_CLS = message_factory.GetMessageClass(existing_desc)
        return _SEARCH_HASHES_RESPONSE_CLS


def _has_unknown_fields_recursive(message: Any) -> bool:
    """Detect preserved unknown protobuf fields without relying on UnknownFields()."""
    before = message.SerializeToString()
    clone = message.__class__()
    clone.CopyFrom(message)
    clone.DiscardUnknownFields()
    after = clone.SerializeToString()
    return len(before) != len(after)


def decode_search_hashes_response(payload: bytes) -> DecodedSearchHashesResponse:
    """Decode and strictly validate a Safe Browsing v5 SearchHashesResponse payload."""
    if not payload:
        raise SafeBrowsingProtobufError(
            "Empty protobuf payload cannot represent a verified SearchHashesResponse."
        )

    response_cls = _get_search_hashes_response_cls()
    message = response_cls()
    try:
        message.ParseFromString(payload)
    except DecodeError as exc:
        raise SafeBrowsingProtobufError(
            "Invalid SearchHashesResponse wire encoding."
        ) from exc

    has_unknown_fields = _has_unknown_fields_recursive(message)
    has_full_hashes = len(message.full_hashes) > 0
    has_cache_duration = message.HasField("cache_duration")

    if not has_full_hashes and not has_cache_duration:
        raise SafeBrowsingProtobufError(
            "SearchHashesResponse contained no recognized full_hashes or cache_duration fields."
        )

    cache_duration_seconds: float | None = None
    if has_cache_duration:
        seconds = int(message.cache_duration.seconds)
        nanos = int(message.cache_duration.nanos)
        if seconds < 0 or nanos < 0 or nanos > _NANOS_PER_SECOND_MAX:
            raise SafeBrowsingProtobufError("SearchHashesResponse contained invalid Duration.")
        cache_duration_seconds = float(seconds) + (float(nanos) / 1_000_000_000.0)

    decoded_hashes: list[DecodedFullHash] = []
    for entry in message.full_hashes:
        full_hash_bytes = bytes(entry.full_hash)
        if len(full_hash_bytes) != _FULL_HASH_BYTES_LEN:
            raise SafeBrowsingProtobufError(
                f"FullHash entry must be {_FULL_HASH_BYTES_LEN} bytes, got {len(full_hash_bytes)}."
            )

        decoded_details: list[DecodedFullHashDetail] = []
        for detail in entry.full_hash_details:
            threat_val = int(detail.threat_type)
            attr_vals = tuple(int(attr) for attr in detail.attributes)
            decoded_details.append(
                DecodedFullHashDetail(
                    threat_type_value=threat_val,
                    threat_type_name=_KNOWN_THREAT_TYPES.get(threat_val),
                    attribute_values=attr_vals,
                    attribute_names=tuple(_KNOWN_THREAT_ATTRIBUTES.get(val) for val in attr_vals),
                )
            )

        decoded_hashes.append(
            DecodedFullHash(
                full_hash=full_hash_bytes,
                details=tuple(decoded_details),
            )
        )

    return DecodedSearchHashesResponse(
        full_hashes=tuple(decoded_hashes),
        has_cache_duration=has_cache_duration,
        cache_duration_seconds=cache_duration_seconds,
        has_unknown_fields=has_unknown_fields,
    )


def build_search_hashes_response_bytes(
    *,
    full_hashes: Sequence[tuple[bytes, Sequence[tuple[int, Sequence[int]]]]] = (),
    cache_seconds: int | None = None,
    cache_nanos: int = 0,
) -> bytes:
    """Serialize a SearchHashesResponse protobuf payload deterministically."""
    response_cls = _get_search_hashes_response_cls()
    message = response_cls()

    for full_hash_bytes, details in full_hashes:
        entry = message.full_hashes.add()
        entry.full_hash = full_hash_bytes
        for threat_type_val, attr_vals in details:
            detail = entry.full_hash_details.add()
            detail.threat_type = threat_type_val
            for attr in attr_vals:
                detail.attributes.append(attr)

    if cache_seconds is not None:
        message.cache_duration.seconds = cache_seconds
        message.cache_duration.nanos = cache_nanos

    return bytes(message.SerializeToString())


# What we have coded so far: Replaced urls:search decoder with verified hashes:search schema.
