"""IPQS builder module."""

from typing import Dict, List, Optional

import pycti
from pycti import OpenCTIConnectorHelper, StixCoreRelationship
from stix2 import (
    AutonomousSystem,
    Bundle,
    Identity,
    Indicator,
    IPv4Address,
    Relationship,
)
from stix2.exceptions import InvalidValueError

from .constants import RiskColor, RiskCriticality, to_bool

# Mapping from risk criticality to the OpenCTI label hex colour. Several
# criticality levels intentionally share the same colour so the operator
# sees a consistent ``red / amber / grey`` palette in the UI.
_CRITICALITY_COLOR = {
    RiskCriticality.CLEAN: RiskColor.GREY.value,
    RiskCriticality.LOW: RiskColor.GREY.value,
    RiskCriticality.MEDIUM: RiskColor.YELLOW.value,
    RiskCriticality.SUSPICIOUS: RiskColor.YELLOW.value,
    RiskCriticality.HIGH: RiskColor.RED.value,
    RiskCriticality.CRITICAL: RiskColor.RED.value,
    RiskCriticality.INVALID: RiskColor.RED.value,
}


class IPQSBuilder:
    """Translate IPQS responses into STIX objects."""

    # Plain-string verdict labels used by the malware-file-scanner
    # branch (the fraud-and-risk-scoring branches use the
    # ``RiskCriticality`` enum instead). Kept on the class rather than
    # alongside the enums in ``constants.py`` because they are only
    # ever consumed here and the colour values intentionally match the
    # ``RiskColor.RED`` / ``RiskColor.GREY`` palette without referring
    # back to the enum at the call site.
    _LABEL_COLOR_MALICIOUS = "#D10028"
    _LABEL_COLOR_CLEAN = "#CDCDCD"

    def __init__(
        self,
        helper: OpenCTIConnectorHelper,
        author: Identity,
        observable: dict,
        score: int,
        default_object_marking_refs: Optional[List[str]] = None,
    ) -> None:
        """Initialise builder.

        ``default_object_marking_refs`` is used as a fallback when the
        enriched observable does not carry any explicit marking, so STIX
        objects produced by the Artifact / failure-note branches (which
        do not go through the fraud-scoring branches' implicit
        marking-by-observable code path) are never unintentionally
        unmarked.
        """
        self.helper = helper
        self.author = author
        self.bundle = [self.author]
        self.observable = observable
        self.score = score
        self.default_object_marking_refs = list(default_object_marking_refs or [])

        # Update score of observable. Failure must not abort the
        # enrichment — the indicator + relationship are still valuable
        # even when the observable score cannot be persisted.
        try:
            self.helper.api.stix_cyber_observable.update_field(
                id=self.observable["id"],
                input={"key": "x_opencti_score", "value": str(self.score)},
            )
        except Exception as error:  # pylint: disable=broad-exception-caught
            self.helper.log_error(
                f"[IPQS] Unable to update x_opencti_score on observable "
                f"{self.observable.get('id')}: {error}"
            )

    def _get_object_marking_refs(self) -> List[str]:
        """Extract object marking references from the observable.

        OpenCTI exposes markings through the GraphQL ``objectMarking``
        list (objects with a ``standard_id``) but some representations
        may already provide plain marking ids. Both shapes are
        supported. Falsy / non-string entries (``None``, empty strings,
        partially-populated marking dicts with a ``"standard_id"`` key
        whose value is ``None`` / ``""``) are skipped so the returned
        list cannot poison ``stix2``'s serialiser with falsy refs, and
        duplicates are collapsed in-order. When the observable carries
        no usable markings, the connector's default marking is used
        as a fallback.
        """
        candidates: List[str] = []
        raw_markings = self.observable.get("objectMarking")
        if raw_markings is None:
            raw_markings = self.observable.get("object_marking_refs")
        if isinstance(raw_markings, list):
            for marking in raw_markings:
                if isinstance(marking, dict):
                    standard_id = marking.get("standard_id")
                    if isinstance(standard_id, str) and standard_id:
                        candidates.append(standard_id)
                elif isinstance(marking, str) and marking:
                    candidates.append(marking)
        # Deduplicate while preserving order — mirrors what
        # ``IPQSConnector._observable_marking_refs`` does for the
        # failure-Note path so the two callers cannot diverge on the
        # marking-list shape we hand to ``stix2``.
        seen: set = set()
        object_marking_refs: List[str] = []
        for ref in candidates:
            if ref not in seen:
                seen.add(ref)
                object_marking_refs.append(ref)
        if not object_marking_refs:
            object_marking_refs = list(self.default_object_marking_refs)
        return object_marking_refs

    def create_ip_resolves_to(self, ipv4: str) -> None:
        """Create the IPv4-Address and link it to the observable.

        Parameters
        ----------
        ipv4 : str
            IPv4-Address to link.
        """
        self.helper.log_debug(f"[IPQS] creating ipv4-address {ipv4}")
        ipv4_stix = IPv4Address(
            value=ipv4,
            custom_properties={
                "created_by_ref": self.author.id,
                "x_opencti_score": self.score,
            },
        )
        relationship = Relationship(
            id=StixCoreRelationship.generate_id(
                "resolves-to",
                self.observable["standard_id"],
                ipv4_stix.id,
            ),
            relationship_type="resolves-to",
            created_by_ref=self.author,
            source_ref=self.observable["standard_id"],
            target_ref=ipv4_stix.id,
            confidence=self.helper.connect_confidence_level,
            allow_custom=True,
        )
        self.bundle += [ipv4_stix, relationship]

    def create_asn_belongs_to(self, asn) -> None:
        """Create AutonomousSystem and a `belongs-to` relationship."""
        self.helper.log_debug(f"[IPQS] creating asn {asn}")
        as_stix = AutonomousSystem(number=asn, name=asn, rir=asn)
        relationship = Relationship(
            id=StixCoreRelationship.generate_id(
                "belongs-to",
                self.observable["standard_id"],
                as_stix.id,
            ),
            relationship_type="belongs-to",
            created_by_ref=self.author,
            source_ref=self.observable["standard_id"],
            target_ref=as_stix.id,
            confidence=self.helper.connect_confidence_level,
            allow_custom=True,
        )
        self.bundle += [as_stix, relationship]

    def create_indicator_based_on(
        self,
        labels,
        pattern: str,
        indicator_value: str,
        description: str,
        *,
        detection: Optional[bool] = None,
        sensitive: bool = False,
        public_name: Optional[str] = None,
    ) -> None:
        """Create an Indicator and the matching ``based-on`` relationship.

        ``labels`` accepts either:

        * the legacy OpenCTI label dict ``{"value": <label-string>}``
          returned by :meth:`update_labels` — used by the
          fraud-and-risk-scoring + Darkweb-Leak helpers, where
          ``labels["value"]`` is wrapped in a list so the STIX
          ``labels`` property is always an array; or
        * a plain ``List[str]`` of label strings — used by the
          malware-file-scanner branch (:meth:`malware_file_detection`)
          which has already attached the label to the observable as a
          side effect.

        Three independent knobs control the metadata / privacy surface
        of the created Indicator:

        * ``detection`` — when provided, sets
          ``x_opencti_detection`` and ``x_opencti_main_observable_type``
          custom properties so OpenCTI's detection rules can pick up
          the malware-file-scanner verdict.
        * ``sensitive`` — when :data:`True`, the debug log echoes the
          indicator id but **never** the raw STIX pattern. This protects
          *all* PII-bearing leak lookups: a ``credential`` (plaintext
          password) AND an ``account_login`` (username / email), both
          of which would otherwise be reconstructible from the
          logged pattern.
        * ``public_name`` — overrides the indicator ``name`` carried on
          the STIX object. Used for ``credential`` lookups, where
          embedding the plaintext password as the indicator name would
          be unsafe; ``account_login`` lookups leave this :data:`None`
          so the username / email stays visible in OpenCTI's UI search
          index (it is the public identifier of the account, just not
          something that should land in connector logs verbatim).

        The pattern itself is still stored on the :class:`Indicator`
        (it is required by STIX), but ``sensitive`` controls whether
        the connector's own debug log ever echoes it.
        """
        indicator_name = public_name or indicator_value
        log_pattern = "***REDACTED-PATTERN***" if sensitive else pattern
        indicator_id = pycti.Indicator.generate_id(pattern)
        self.helper.log_debug(
            f"[IPQS] creating indicator {indicator_id} with pattern {log_pattern}"
        )

        # Backwards-compatible labels handling: the fraud-scoring +
        # Darkweb-Leak helpers return a label dict with a ``value``
        # key; the malware-file-scanner helper returns a plain list of
        # strings.
        if isinstance(labels, dict) and "value" in labels:
            indicator_labels = [labels["value"]]
        elif isinstance(labels, list):
            indicator_labels = labels
        else:
            indicator_labels = []

        custom_properties: Dict[str, object] = {"x_opencti_score": self.score}
        if detection is not None:
            custom_properties["x_opencti_detection"] = bool(detection)
            custom_properties["x_opencti_main_observable_type"] = self.observable.get(
                "entity_type"
            )

        object_marking_refs = self._get_object_marking_refs()

        try:
            indicator = Indicator(
                id=indicator_id,
                created_by_ref=self.author,
                name=indicator_name,
                description=description,
                confidence=self.helper.connect_confidence_level,
                pattern=pattern,
                pattern_type="stix",
                custom_properties=custom_properties,
                labels=indicator_labels,
                object_marking_refs=object_marking_refs,
            )
        except InvalidValueError as error:
            # stix2 validates the pattern, including the format of a hash
            # value, and InvalidValueError is not a ValueError. Skip only
            # this indicator so the rest of the enrichment is still sent.
            meta = {"indicator_id": indicator_id, "pattern": log_pattern}
            if not sensitive:
                # The stix2 message quotes the rejected value.
                meta["error"] = str(error)
            self.helper.connector_logger.warning(
                "[IPQS] Invalid STIX indicator, skipping it", meta=meta
            )
            return
        relationship = Relationship(
            id=StixCoreRelationship.generate_id(
                "based-on",
                indicator.id,
                self.observable["standard_id"],
            ),
            relationship_type="based-on",
            created_by_ref=self.author,
            source_ref=indicator.id,
            target_ref=self.observable["standard_id"],
            confidence=self.helper.connect_confidence_level,
            allow_custom=True,
            object_marking_refs=object_marking_refs,
        )
        self.bundle += [indicator, relationship]

    # ------------------------------------------------------------------
    # Artifact / malware-file-scanner branch
    # ------------------------------------------------------------------
    def add_reference(self, ipqs_resp: dict, observable: dict) -> None:
        """Attach an IPQS external reference to the enriched observable.

        Skips silently when the IPQS response does not include a
        ``request_id`` (e.g., cached responses) since OpenCTI requires
        an ``external_id`` on external references.
        """
        request_id = ipqs_resp.get("request_id")
        if not request_id:
            self.helper.log_debug(
                "[IPQS] no request_id in response, skipping external reference."
            )
            return
        try:
            external_reference = self.helper.api.external_reference.create(
                source_name="IPQS File Analyzer",
                external_id=str(request_id),
                description="IPQS file scan analysis",
            )
            self.helper.api.stix_cyber_observable.add_external_reference(
                id=observable["id"],
                external_reference_id=external_reference["id"],
            )
        except Exception as error:  # pylint: disable=broad-exception-caught
            self.helper.log_error(
                f"[IPQS] Unable to attach IPQS external reference to observable "
                f"{observable.get('id')}: {error}"
            )

    def malware_file_detection(self, detected: bool) -> List[str]:
        """Return the labels matching the IPQS malware-scan verdict.

        Also attaches the label to the observable as a side effect so the
        observable's UI labels stay in sync with the indicator's labels.
        """
        if not isinstance(detected, bool):
            detected = str(detected).strip().lower() == "true"

        if detected:
            risk_criticality = "Malicious"
            hex_color = self._LABEL_COLOR_MALICIOUS
        else:
            risk_criticality = "Clean"
            hex_color = self._LABEL_COLOR_CLEAN

        self.update_labels(risk_criticality, hex_color)
        return [risk_criticality]

    def send_bundle(self) -> str:
        """Serialize and send the bundle to be inserted.

        The debug log only emits a per-type summary of the bundle
        contents, never the full STIX objects. Indicators built for
        Darkweb-Leak User-Account observables embed the plaintext
        credential in their ``pattern``; logging the entire bundle
        would otherwise leak that secret into any centralised log
        aggregator.
        """
        if self.bundle is not None:
            type_counts: Dict[str, int] = {}
            for stix_object in self.bundle:
                stix_type = (
                    getattr(stix_object, "type", None) or stix_object.__class__.__name__
                )
                type_counts[stix_type] = type_counts.get(stix_type, 0) + 1
            summary = ", ".join(
                f"{count} {stix_type}"
                for stix_type, count in sorted(type_counts.items())
            )
            self.helper.log_debug(
                f"[IPQS] sending bundle ({len(self.bundle)} objects: {summary})"
            )
            serialized_bundle = Bundle(
                objects=self.bundle, allow_custom=True
            ).serialize()
            bundles_sent = self.helper.send_stix2_bundle(serialized_bundle)
            return f"Sent {len(bundles_sent)} stix bundle(s) for worker import"
        return "Nothing to attach"

    # ------------------------------------------------------------------
    # Risk scoring helpers
    # ------------------------------------------------------------------
    @staticmethod
    def criticality_color(criticality: RiskCriticality) -> str:
        """Map a :class:`RiskCriticality` to its hex colour."""
        return _CRITICALITY_COLOR.get(criticality, RiskColor.WHITE.value)

    def ip_address_risk_scoring(self):
        """Compute the verdict label for an IPv4 observable."""
        match self.score:
            case 100:
                risk_criticality = RiskCriticality.CRITICAL
            case s if 85 <= s <= 99:
                risk_criticality = RiskCriticality.HIGH
            case s if 75 <= s <= 84:
                risk_criticality = RiskCriticality.MEDIUM
            case s if 60 <= s <= 74:
                risk_criticality = RiskCriticality.SUSPICIOUS
            case _:
                risk_criticality = RiskCriticality.CLEAN
        return self._verdict_label(risk_criticality)

    def email_address_risk_scoring(self, disposable, valid):
        """Compute the verdict label for an Email observable.

        Disposable mailbox providers and IPQS-flagged invalid addresses
        both surface a high-severity OpenCTI label
        (``IPQS:VERDICT="CRITICAL"`` / ``"INVALID"``) so the analyst
        immediately sees the verdict in the UI.

        IPQS encodes ``disposable`` / ``valid`` either as native JSON
        booleans or as the strings ``"True"`` / ``"False"`` depending on
        the endpoint version, so both inputs are normalised through
        :func:`to_bool` before the ``match`` statement: a native
        ``True`` from the API would otherwise fall through the
        ``"True"`` string pattern and silently produce the wrong
        verdict.
        """
        disposable = to_bool(disposable)
        valid = to_bool(valid)
        match (disposable, valid, self.score):
            case (True, _, _):
                # Disposable -> CRITICAL (same label as the IPQS UI).
                risk_criticality = RiskCriticality.CRITICAL
            case (_, False, _):
                risk_criticality = RiskCriticality.INVALID
            case (_, _, 100):
                risk_criticality = RiskCriticality.HIGH
            case (_, _, s) if 88 <= s <= 99:
                risk_criticality = RiskCriticality.MEDIUM
            case (_, _, s) if 80 <= s <= 87:
                risk_criticality = RiskCriticality.LOW
            case _:
                risk_criticality = RiskCriticality.CLEAN
        return self._verdict_label(risk_criticality)

    def url_risk_scoring(self, malware, phishing):
        """Compute the verdict label for a URL or Domain observable.

        Both ``malware`` and ``phishing`` IPQS flags collapse to
        ``IPQS:VERDICT="CRITICAL"`` in OpenCTI — the same label the
        IPQS portal uses for these high-severity verdicts.

        IPQS encodes ``malware`` / ``phishing`` either as native JSON
        booleans or as the strings ``"True"`` / ``"False"`` depending
        on the endpoint version, so both inputs are normalised through
        :func:`to_bool` before the ``match`` statement (see the
        rationale on :meth:`email_address_risk_scoring`).
        """
        malware = to_bool(malware)
        phishing = to_bool(phishing)
        match (malware, phishing, self.score):
            case (True, _, _) | (_, True, _):
                # Malware / phishing -> CRITICAL.
                risk_criticality = RiskCriticality.CRITICAL
            case (_, _, s) if s >= 90:
                risk_criticality = RiskCriticality.HIGH
            case (_, _, s) if 80 <= s <= 89:
                risk_criticality = RiskCriticality.MEDIUM
            case (_, _, s) if 70 <= s <= 79:
                risk_criticality = RiskCriticality.LOW
            case (_, _, s) if 55 <= s <= 69:
                risk_criticality = RiskCriticality.SUSPICIOUS
            case _:
                risk_criticality = RiskCriticality.CLEAN
        return self._verdict_label(risk_criticality)

    def phone_address_risk_scoring(self, valid, active):
        """Compute the verdict label for a Phone observable.

        IPQS encodes ``valid`` / ``active`` either as native JSON
        booleans or as the strings ``"True"`` / ``"False"`` depending
        on the endpoint version, so both inputs are normalised through
        :func:`to_bool` before the ``match`` statement (see the
        rationale on :meth:`email_address_risk_scoring`).
        """
        valid = to_bool(valid)
        active = to_bool(active)
        match (valid, active, self.score):
            case (False, _, _) | (_, False, _):
                risk_criticality = RiskCriticality.MEDIUM
            case (_, _, s) if 90 <= s <= 100:
                risk_criticality = RiskCriticality.HIGH
            case (_, _, s) if 80 <= s <= 89:
                risk_criticality = RiskCriticality.LOW
            case (_, _, s) if 50 <= s <= 79:
                risk_criticality = RiskCriticality.SUSPICIOUS
            case _:
                risk_criticality = RiskCriticality.CLEAN
        return self._verdict_label(risk_criticality)

    def leak_risk_scoring(self, exposed: bool, plain_text_password: bool = False):
        """Compute the verdict label for a Darkweb-Leak User-Account.

        The user account is considered ``CRITICAL`` whenever IPQS
        reports that it has been exposed (``exposed=True``) or that a
        plain-text password is known (``plain_text_password=True``).
        Otherwise the verdict is ``CLEAN``.
        """
        risk_criticality = (
            RiskCriticality.CRITICAL
            if exposed or plain_text_password
            else RiskCriticality.CLEAN
        )
        return self._verdict_label(risk_criticality)

    def _verdict_label(self, criticality: RiskCriticality):
        """Persist the ``IPQS:VERDICT`` label for ``criticality``."""
        hex_color = self.criticality_color(criticality)
        tag_name = f'IPQS:VERDICT="{criticality.value}"'
        return self.update_labels(tag_name, hex_color)

    def update_labels(self, tag, hex_color):
        """Create the label in OpenCTI and attach it to the observable."""
        self.helper.log_debug("[IPQS] updating labels.")
        tag_vt = self.helper.api.label.create(value=tag, color=hex_color)
        self.helper.api.stix_cyber_observable.add_label(
            id=self.observable["id"], label_id=tag_vt["id"]
        )
        return tag_vt
