"""
STIX 2.1 Serializer for shadow-intel ThreatIntelReport.
Transforms extracted CTI entities and observables into standardized STIX 2.1 Domain Objects,
Cyber Observables, and Relationship Objects bundled into a valid STIX 2.1 JSON Bundle.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from src.schemas import ThreatIntelReport

logger = logging.getLogger(__name__)

# Attempt to load official stix2 library
try:
    import stix2
    HAS_STIX2 = True
except ImportError:
    stix2 = None  # type: ignore[assignment]
    HAS_STIX2 = False


def _generate_stix_id(type_name: str) -> str:
    """Generate a deterministic or pseudo-random STIX 2.1 object identifier."""
    return f"{type_name}--{uuid.uuid4()}"


def _fallback_export_to_stix(report: ThreatIntelReport) -> dict[str, Any]:
    """
    Fallback STIX 2.1 Bundle serializer that constructs spec-compliant STIX 2.1 JSON
    without requiring the stix2 Python package.
    """
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    objects: list[dict[str, Any]] = []

    actor_objs: list[dict[str, Any]] = []
    malware_objs: list[dict[str, Any]] = []
    vuln_objs: list[dict[str, Any]] = []
    identity_objs: list[dict[str, Any]] = []

    # 1. Threat Actors
    for actor in report.threat_actors:
        actor_id = _generate_stix_id("threat-actor")
        obj = {
            "type": "threat-actor",
            "spec_version": "2.1",
            "id": actor_id,
            "created": now_iso,
            "modified": now_iso,
            "name": actor,
            "threat_actor_types": ["cybercrime", "ransomware"],
        }
        actor_objs.append(obj)
        objects.append(obj)

    # 2. Malware Families
    for mal in report.malware_families:
        mal_id = _generate_stix_id("malware")
        obj = {
            "type": "malware",
            "spec_version": "2.1",
            "id": mal_id,
            "created": now_iso,
            "modified": now_iso,
            "name": mal,
            "is_family": True,
        }
        malware_objs.append(obj)
        objects.append(obj)

    # 3. Vulnerabilities (CVEs)
    for cve in report.cves:
        vuln_id = _generate_stix_id("vulnerability")
        obj = {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": vuln_id,
            "created": now_iso,
            "modified": now_iso,
            "name": cve,
            "external_references": [{"source_name": "cve", "external_id": cve}],
        }
        vuln_objs.append(obj)
        objects.append(obj)

    # 4. Target Organizations (Identity)
    for target in report.targeted_organizations:
        ident_id = _generate_stix_id("identity")
        obj = {
            "type": "identity",
            "spec_version": "2.1",
            "id": ident_id,
            "created": now_iso,
            "modified": now_iso,
            "name": target,
            "identity_class": "organization",
        }
        identity_objs.append(obj)
        objects.append(obj)

    # 5. IPv4 Observables
    for ip in report.ip_addresses:
        ip_id = _generate_stix_id("ipv4-addr")
        obj = {
            "type": "ipv4-addr",
            "spec_version": "2.1",
            "id": ip_id,
            "value": ip,
        }
        objects.append(obj)

    # 6. SRO Relationships
    # ThreatActor -[uses]-> Malware
    for actor_obj in actor_objs:
        for mal_obj in malware_objs:
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": _generate_stix_id("relationship"),
                "created": now_iso,
                "modified": now_iso,
                "relationship_type": "uses",
                "source_ref": actor_obj["id"],
                "target_ref": mal_obj["id"],
            })

    # ThreatActor -[targets]-> Identity
    for actor_obj in actor_objs:
        for ident_obj in identity_objs:
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": _generate_stix_id("relationship"),
                "created": now_iso,
                "modified": now_iso,
                "relationship_type": "targets",
                "source_ref": actor_obj["id"],
                "target_ref": ident_obj["id"],
            })

    # Malware -[exploits]-> Vulnerability
    for mal_obj in malware_objs:
        for vuln_obj in vuln_objs:
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": _generate_stix_id("relationship"),
                "created": now_iso,
                "modified": now_iso,
                "relationship_type": "exploits",
                "source_ref": mal_obj["id"],
                "target_ref": vuln_obj["id"],
            })

    return {
        "type": "bundle",
        "id": _generate_stix_id("bundle"),
        "objects": objects,
    }


def export_to_stix(report: ThreatIntelReport) -> dict[str, Any]:
    """
    Convert a ThreatIntelReport into a serialized STIX 2.1 JSON Bundle dictionary.

    Args:
        report: Validated ThreatIntelReport model instance.

    Returns:
        dict: Standardized STIX 2.1 Bundle containing SDOs, SCOs, and SROs.
    """
    if not HAS_STIX2:
        logger.debug("stix2 library not installed, using built-in STIX 2.1 serializer.")
        return _fallback_export_to_stix(report)

    try:
        stix_objects: list[Any] = []
        threat_actors: list[Any] = []
        malware_list: list[Any] = []
        vulnerabilities: list[Any] = []
        identities: list[Any] = []

        # 1. SDOs: Threat Actors
        for actor_name in report.threat_actors:
            ta = stix2.ThreatActor(
                name=actor_name,
                threat_actor_types=["cybercrime"],
                allow_custom=True,
            )
            threat_actors.append(ta)
            stix_objects.append(ta)

        # 2. SDOs: Malware Families
        for mal_name in report.malware_families:
            mal = stix2.Malware(
                name=mal_name,
                is_family=True,
                allow_custom=True,
            )
            malware_list.append(mal)
            stix_objects.append(mal)

        # 3. SDOs: Vulnerabilities
        for cve in report.cves:
            vuln = stix2.Vulnerability(
                name=cve,
                external_references=[
                    stix2.ExternalReference(source_name="cve", external_id=cve)
                ],
                allow_custom=True,
            )
            vulnerabilities.append(vuln)
            stix_objects.append(vuln)

        # 4. SDOs: Targeted Identities
        for target in report.targeted_organizations:
            ident = stix2.Identity(
                name=target,
                identity_class="organization",
                allow_custom=True,
            )
            identities.append(ident)
            stix_objects.append(ident)

        # 5. SCOs: IPv4 Observables
        for ip in report.ip_addresses:
            ip_obs = stix2.IPv4Address(value=ip, allow_custom=True)
            stix_objects.append(ip_obs)

        # 6. SROs: Relationships
        for ta in threat_actors:
            for mal in malware_list:
                rel = stix2.Relationship(
                    source_ref=ta.id,
                    target_ref=mal.id,
                    relationship_type="uses",
                    allow_custom=True,
                )
                stix_objects.append(rel)

        for ta in threat_actors:
            for ident in identities:
                rel = stix2.Relationship(
                    source_ref=ta.id,
                    target_ref=ident.id,
                    relationship_type="targets",
                    allow_custom=True,
                )
                stix_objects.append(rel)

        for mal in malware_list:
            for vuln in vulnerabilities:
                rel = stix2.Relationship(
                    source_ref=mal.id,
                    target_ref=vuln.id,
                    relationship_type="exploits",
                    allow_custom=True,
                )
                stix_objects.append(rel)

        bundle = stix2.Bundle(objects=stix_objects, allow_custom=True)
        return json.loads(bundle.serialize())

    except Exception as exc:
        logger.warning(
            "stix2 library encounter error during serialization: %s. Falling back to native serializer.",
            exc,
        )
        return _fallback_export_to_stix(report)
