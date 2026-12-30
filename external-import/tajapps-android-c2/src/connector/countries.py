"""Names of the countries, as OpenCTI writes them."""

import pycountry

# The names of OpenCTI's own list of countries (the "opencti" datasets connector) that
# differ from pycountry's. With the same name, the connector reuses the country that is
# already in the platform instead of creating a second one.
OPENCTI_NAMES = {
    "BO": "Bolivia (Plurinational State of)",
    "BQ": "Bonaire",
    "CD": "Democratic Republic of the Congo",
    "CI": "Côte d’Ivoire",
    "FM": "Micronesia (Federated States of)",
    "GB": "United Kingdom of Great Britain and Northern Ireland",
    "HK": "Hong Kong Special Administrative Region",
    "IR": "Iran (Islamic Republic of)",
    "KP": "Democratic People's Republic of Korea",
    "KR": "Republic of Korea",
    "LA": "Lao People's Democratic Republic",
    "MD": "Republic of Moldova",
    "MF": "Saint Martin (French Part)",
    "MO": "Macao Special Administrative Region",
    "PS": "State of Palestine",
    "SH": "Saint Helena",
    "SJ": "Svalbard and Jan Mayen Islands",
    "SY": "Syrian Arab Republic",
    "TR": "Turkey",
    "TZ": "United Republic of Tanzania",
    "US": "United States of America",
    "VA": "Holy See",
    "VE": "Venezuela (Bolivarian Republic of)",
    "VG": "British Virgin Islands",
    "VI": "United States Virgin Islands",
    "VN": "Viet Nam",
    "WF": "Wallis and Futuna Islands",
}


def country_name(code: str) -> str | None:
    """Return the name of a country from its ISO 3166 two-letter code."""
    if code in OPENCTI_NAMES:
        return OPENCTI_NAMES[code]
    country = pycountry.countries.get(alpha_2=code)
    if not country:
        return None
    return getattr(country, "common_name", country.name)
