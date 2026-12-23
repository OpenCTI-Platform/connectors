"""OpenCTI models that `connectors-sdk` does not provide yet.

- `RevocableIndicator`: an SDK `Indicator` that can carry the STIX `revoked`
  flag (ThreatMon marks an IOC "inactive" when it is no longer seen).
- `AlarmIncident`, `AlarmCaseIncident`: SDK `Incident` and `CaseIncident`
  whose ID depends only on the ThreatMon alarm code. The SDK computes the ID
  from the name and `created`; the name carries the alarm title, so an
  edited title would otherwise create a second incident for the same alarm.
- `CryptocurrencyWallet`: the OpenCTI "Cryptocurrency-Wallet" observable.
  ThreatMon publishes Ethereum wallets (sanctions lists) as `domain-name`
  values.
"""

from connectors_sdk.models import (
    BaseCustomObservableEntity,
    CaseIncident,
    Incident,
    Indicator,
)
from pycti import CaseIncident as PyctiCaseIncident
from pycti import (
    CustomObjectCaseIncident,
    CustomObservableCryptocurrencyWallet,
)
from pycti import Incident as PyctiIncident
from pydantic import Field
from stix2.v21 import Incident as Stix2Incident
from stix2.v21 import Indicator as Stix2Indicator


def alarm_id_name(alarm_code: int) -> str:
    """The name the alarm IDs are computed from (never shown)."""
    return f"ThreatMon alarm {alarm_code}"


class AlarmIncident(Incident):
    """An `Incident` identified by its ThreatMon alarm code."""

    alarm_code: int = Field(description="The ThreatMon alarm code.")

    def to_stix2_object(self) -> Stix2Incident:
        """Make the STIX object, with an ID that only depends on the alarm code."""
        properties = {k: v for k, v in super().to_stix2_object().items() if k != "id"}
        return Stix2Incident(
            id=PyctiIncident.generate_id(
                name=alarm_id_name(self.alarm_code), created=None
            ),
            allow_custom=True,
            **properties,
        )


class AlarmCaseIncident(CaseIncident):
    """A `CaseIncident` identified by its ThreatMon alarm code."""

    alarm_code: int = Field(description="The ThreatMon alarm code.")

    def to_stix2_object(self) -> CustomObjectCaseIncident:
        """Make the STIX object, with an ID that only depends on the alarm code."""
        properties = {k: v for k, v in super().to_stix2_object().items() if k != "id"}
        return CustomObjectCaseIncident(
            id=PyctiCaseIncident.generate_id(
                name=alarm_id_name(self.alarm_code), created=None
            ),
            allow_custom=True,
            **properties,
        )


class RevocableIndicator(Indicator):
    """An `Indicator` with the STIX `revoked` property."""

    revoked: bool | None = Field(
        default=None,
        description="True when the source no longer considers the indicator valid.",
    )

    def to_stix2_object(self) -> Stix2Indicator:
        """Make the STIX object, adding `revoked` when it is set."""
        indicator = super().to_stix2_object()
        if not self.revoked:
            return indicator
        # Rebuild instead of `new_version()`: `new_version` moves `modified`
        # to now, which fails when the source `created` is in the future.
        # The id is the one the SDK generated with `pycti.Indicator.generate_id`.
        properties = {k: v for k, v in indicator.items() if k not in ("id", "revoked")}
        return Stix2Indicator(
            id=indicator["id"], revoked=True, allow_custom=True, **properties
        )


class CryptocurrencyWallet(BaseCustomObservableEntity):
    """The OpenCTI "Cryptocurrency-Wallet" observable."""

    value: str = Field(
        description="The wallet address.",
        min_length=1,
    )

    def to_stix2_object(self) -> CustomObservableCryptocurrencyWallet:
        """Make the STIX object."""
        return CustomObservableCryptocurrencyWallet(
            value=self.value,
            **self._common_stix2_properties(),
        )
