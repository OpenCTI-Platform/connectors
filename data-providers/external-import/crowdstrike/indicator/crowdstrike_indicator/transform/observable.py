"""The observable the indicator's value is (builder.py:346, utils/observables.py)."""

import ipaddress
from typing import Any, ClassVar

from shared.stix_extensions import (
    OBSERVABLE_COMMON,
    CryptocurrencyWallet,
    ObservableCommonExtension,
    UserAgent,
)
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
from crowdstrike_indicator.transform.base import HASH_KINDS, indicator_labels, observable_kind


class ObservableCreator(StixObjectCreator[CrowdStrikeIndicator, _STIXBase21]):
    """One observable, of the STIX type the indicator's ``type`` gives, carrying
    the indicator's labels. The connector logs and goes on when this fails
    (builder.py:363): nice to have."""

    criticality: ClassVar[Criticality] = Criticality.NICE_TO_HAVE

    def transform(self, item: CrowdStrikeIndicator) -> list[_STIXBase21]:
        kind = observable_kind(item)
        if kind is None:
            return []
        labels = indicator_labels(item)
        common: dict[str, Any] = {}
        if labels:
            common["extensions"] = {OBSERVABLE_COMMON.id: ObservableCommonExtension(labels=labels)}
        return [self.observable(kind, item.indicator, common)]

    def observable(self, kind: str, value: str, common: dict[str, Any]) -> _STIXBase21:
        """The observable of ``kind`` holding ``value`` (utils/observables.py)."""
        if kind == "ip-address":
            version = ipaddress.ip_address(value).version
            return (IPv6Address if version == 6 else IPv4Address)(value=value, **common)
        if kind == "ip-address-block":
            version = ipaddress.ip_network(value).version
            return (IPv6Address if version == 6 else IPv4Address)(value=value, **common)
        if kind in HASH_KINDS:
            return File(hashes={kind: value}, **common)
        if kind == "file-name":
            return File(name=value, **common)
        if kind == "mutex":
            return Mutex(name=value, **common)
        if kind == "email-subject":
            return EmailMessage(is_multipart=False, subject=value, **common)
        classes: dict[str, Any] = {
            "domain-name": DomainName,
            "email-addr": EmailAddress,
            "url": URL,
            "user-agent": UserAgent,
            "cryptocurrency-wallet": CryptocurrencyWallet,
        }
        return classes[kind](value=value, **common)
