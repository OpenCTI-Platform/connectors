"""The pySigma backend of LogScale, with the queries LogScale refuses or misreads corrected.

Seen with pysigma-backend-crowdstrike 3.0.0. A keyword or a case sensitive value
is written between quotes inside a regular expression: it would only match text
that holds the quotes, so the rule would wrongly be reported as not seen.
"""

from typing import Any

from sigma.backends.crowdstrike import LogScaleBackend
from sigma.conversion.state import ConversionState


class HuntLogScaleBackend(LogScaleBackend):
    """Translates Sigma to queries that LogScale runs as the rule means them."""

    def convert_condition_field_eq_val_cidr(
        self, cond: Any, state: ConversionState
    ) -> Any:
        expression = super().convert_condition_field_eq_val_cidr(cond, state)
        expression.value = f'"{expression.value}"'  # refused without quotes
        return expression

    def convert_condition_val_str(self, cond: Any, state: ConversionState) -> str:
        return f"/{self.convert_value_str_re(cond.value, state)}/i"

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: Any, state: ConversionState
    ) -> str:
        # The same regular expression as for any other value, without its `i` flag.
        return str(self.convert_condition_field_eq_val_str(cond, state)).removesuffix(
            "i"
        )
