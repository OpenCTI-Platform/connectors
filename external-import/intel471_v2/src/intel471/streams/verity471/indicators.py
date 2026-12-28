from .base import Verity471Stream


class Verity471IndicatorsStream(Verity471Stream):
    label = "indicators"
    group_label = "indicators"
    api_payload_objects_key = "indicators"
    api_class_name = "IndicatorsApi"
    api_method_name = "get_indicators_stream"
    size = 100

    def _extra_stix_settings(self, backfill: bool) -> dict:
        # On the initial import there is no point creating indicators that have
        # already expired. Later runs send everything, so updates and revocations of
        # indicators already in OpenCTI get through even after their expiry.
        return {"skip_expired_indicators": backfill}
