"""A BreachSpider device check response, abridged from the API (POST /api/v1/assets/correlate-cves)."""

RESPONSE = {
    "api": {"version": "1.0.0", "request_id": "bs-req-test"},
    "data": {
        "results": [
            {
                "asset_id": "opencti-software",
                "resolution": {
                    "status": "resolved",
                    "confidence_band": "HIGH",
                    "vendor": {"name": "Moxa"},
                    "product": {"name": "EDS-518A"},
                },
                "needs_review": False,
                "cves_page": {"page": 1, "total": 2, "has_more": False},
                "warnings": [],
                "cves": [
                    {
                        "cve_id": "CVE-2024-9137",
                        "description": "The affected product lacks an authentication check.",
                        "applicability": "CONFIRMED_AFFECTED",
                        "applicability_reason": "confirmed (affected 1.0 to 3.11)",
                        "match_tier": "RANGE",
                        "affected_range": {
                            "version_start": "1.0",
                            "version_start_inclusive": True,
                            "version_end": "3.11",
                            "version_end_inclusive": True,
                        },
                        "fix": {
                            "available": True,
                            "action": "upgrade to security patch 3.11.2",
                            "source": "manual_curation",
                            "document": "MPSA-241156",
                        },
                        "scoring": {
                            "cvss": {
                                "score": 9.4,
                                "severity": "CRITICAL",
                                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H",
                            },
                            "epss": {"score": 0.0085, "percentile": 0.55653},
                        },
                        "exploitation": {"kev_flagged": False},
                        "classification": {"cwes": [{"id": 306}]},
                        "references": {
                            "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-9137",
                            "breachspider_url": "https://breachspider.com/ics-cve/CVE-2024-9137",
                            "vendor_advisories": [
                                {
                                    "url": "https://www.moxa.com/en/support/product-support/security-advisory/mpsa-241154"
                                }
                            ],
                        },
                    },
                    {
                        "cve_id": "CVE-2020-0001",
                        "applicability": "POSSIBLY_AFFECTED",
                        "applicability_reason": "listed for the product; version not compared",
                        "fix": {"available": None},
                    },
                ],
            }
        ]
    },
}
