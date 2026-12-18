"""The observable the indicator's value is (builder.py:346, utils/observables.py)."""

import ipaddress
from typing import Any, ClassVar

from shared.transformer import Criticality, StixObjectCreator
from stix2.v21 import (
    URL,
    DomainName,
    EmailAddress,
    EmailMessage,
    File,
    IPv4Address,
    IPv6Address,
    Mutex,
)
from stix2.v21.base import _STIXBase21

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.transform.base import HASH_KINDS, observable_kind


class ObservableCreator(StixObjectCreator[CrowdStrikeIndicator, _STIXBase21]):
    """One observable, of the STIX type the indicator's ``type`` gives. The
    connector logs and goes on when this fails (builder.py:363): nice to have."""

    criticality: ClassVar[Criticality] = Criticality.NICE_TO_HAVE

    def transform(self, item: CrowdStrikeIndicator) -> list[_STIXBase21]:
        kind = observable_kind(item)
        if kind is None:
            return []
        return [self.observable(kind, item.indicator)]

    def observable(self, kind: str, value: str) -> _STIXBase21:
        """The observable of ``kind`` holding ``value`` (utils/observables.py)."""
        if kind == "ip-address":
            version = ipaddress.ip_address(value).version
            return (IPv6Address if version == 6 else IPv4Address)(value=value)
        if kind == "ip-address-block":
            version = ipaddress.ip_network(value).version
            return (IPv6Address if version == 6 else IPv4Address)(value=value)
        if kind in HASH_KINDS:
            return File(hashes={kind: value})
        if kind == "file-name":
            return File(name=value)
        if kind == "mutex":
            return Mutex(name=value)
        if kind == "email-subject":
            return EmailMessage(is_multipart=False, subject=value)
        classes: dict[str, Any] = {
            "domain-name": DomainName,
            "email-addr": EmailAddress,
            "url": URL,
        }
        return classes[kind](value=value)
