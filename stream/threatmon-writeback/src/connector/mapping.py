"""Read a live stream update event of a ThreatMon Incident or Case.

Shapes seen on OpenCTI 7 (live stream, update event):
    - ``data.external_references`` holds the reference written by the import
      connector: ``{"source_name": "ThreatMon", "external_id": "<alarm code>"}``.
    - ``data.extensions[<OpenCTI extension>]`` holds ``creator_ids`` (set by the
      platform, not editable by users) and the current ``workflow_status_name``.
    - ``context.patch`` lists the JSON-patch operations of this change. A
      workflow change patches ``.../workflow_id`` and ``.../workflow_status_name``
      (the template name, e.g. ``CLOSED``).
    - ``origin.user_id`` is the user who made the change (``applicant_id`` when a
      worker writes on behalf of a connector).
"""

from __future__ import annotations

import re
from typing import Any

from pycti import CaseIncident, Incident

THREATMON_SOURCE = "ThreatMon"
OCTI_EXTENSION = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"
ENTITY_TYPES = {"incident", "case-incident"}

# The statuses ThreatMon accepts on PATCH /v1/incident/status.
THREATMON_STATUSES = ("Open", "In Progress", "Ignore", "Resolved", "False Positive")

_WORKFLOW_ID_FIELD = "workflow_id"
_WORKFLOW_NAME_FIELD = "workflow_status_name"


def normalize_workflow_name(name: Any) -> str:
    """`In progress`, `in-progress` and `IN_PROGRESS` all become `IN_PROGRESS`."""
    return re.sub(r"[\s\-_]+", "_", str(name or "").strip()).upper()


def _octi_extension(entity: dict[str, Any]) -> dict[str, Any]:
    extensions = entity.get("extensions")
    if isinstance(extensions, dict):
        octi = extensions.get(OCTI_EXTENSION)
        if isinstance(octi, dict):
            return octi
    return {}


def entity_type(entity: dict[str, Any]) -> str:
    return str(entity.get("type") or entity.get("entity_type") or "").lower()


def creator_ids(entity: dict[str, Any]) -> set[str]:
    """The OpenCTI users who created the entity (set by the platform)."""
    return {str(i) for i in _octi_extension(entity).get("creator_ids") or [] if i}


def alarm_code(entity: dict[str, Any]) -> int | None:
    """The ThreatMon alarm code from the import connector's external reference."""
    for ref in entity.get("external_references") or []:
        if not isinstance(ref, dict) or ref.get("source_name") != THREATMON_SOURCE:
            continue
        external_id = str(ref.get("external_id") or "").strip()
        if re.fullmatch(r"[0-9]{1,18}", external_id):
            return int(external_id)
    return None


def alarm_stix_id(kind: str, code: int) -> str:
    """The STIX ID the import connector gives the entity of this alarm."""
    name = f"ThreatMon alarm {code}"
    if kind == "case-incident":
        return CaseIncident.generate_id(name=name, created=None)
    return Incident.generate_id(name=name, created=None)


def bound_to_alarm(entity: dict[str, Any], code: int) -> bool:
    """Whether the entity was created by the import for this alarm code.

    External references can be edited by users, so the code they carry is only
    trusted when the STIX ID the import derived from it is one of the entity's
    IDs (OpenCTI keeps it in ``stix_ids`` of its extension).
    """
    expected = alarm_stix_id(entity_type(entity), code)
    if entity.get("id") == expected:
        return True
    return expected in (_octi_extension(entity).get("stix_ids") or [])


def changed_workflow_name(payload: dict[str, Any]) -> str | None:
    """The new workflow status name if this event changed the workflow status.

    The name comes from the event's patch, so a later change is never sent as
    this one. If the patch changes the workflow without naming it, the name
    from the entity in the event is used (it is the state after this change).
    """
    context = payload.get("context")
    patch = context.get("patch") if isinstance(context, dict) else None
    changed = False
    for operation in patch if isinstance(patch, list) else []:
        if not isinstance(operation, dict):
            continue
        if operation.get("op") not in ("add", "replace"):
            continue
        key = str(operation.get("path") or "").rsplit("/", 1)[-1]
        if key == _WORKFLOW_NAME_FIELD and operation.get("value"):
            return str(operation["value"])
        if key == _WORKFLOW_ID_FIELD:
            changed = True
    if changed:
        data = payload.get("data")
        name = _octi_extension(data).get(_WORKFLOW_NAME_FIELD) if data else None
        return str(name) if name else None
    return None


def made_by(payload: dict[str, Any]) -> set[str]:
    """The IDs of the users behind this change."""
    origin = payload.get("origin")
    if not isinstance(origin, dict):
        return set()
    return {str(origin[key]) for key in ("user_id", "applicant_id") if origin.get(key)}


def build_remarks(entity: dict[str, Any], workflow_name: str, status: str) -> str:
    """The remark stored in the ThreatMon alarm history."""
    kind = "Case" if entity_type(entity) == "case-incident" else "Incident"
    name = str(entity.get("name") or "").strip()
    text = (
        f"Set to {status} in OpenCTI: {kind} moved to workflow status {workflow_name}."
    )
    if name:
        text += f" {kind}: {name}"
    return text[:2000]
