from rflib.ioc_extractor import extract_iocs

_SHA256 = "a" * 64


def _as_set(text):
    return {(ioc["type"], ioc["name"]) for ioc in extract_iocs(text)}


def test_extracts_each_ioc_type():
    text = (
        "| IP | 8.8.4.4 |\n| Domain | Evil-Domain.com |\n"
        f"| URL | https://bad.example.org/a/b.php?x=1 |\n| Hash | {_SHA256.upper()} |"
    )

    assert _as_set(text) == {
        ("IpAddress", "8.8.4.4"),
        ("InternetDomainName", "evil-domain.com"),
        ("URL", "https://bad.example.org/a/b.php?x=1"),
        ("Hash", _SHA256),
    }


def test_refangs_defanged_values():
    assert _as_set("hxxps://bad[.]example[.]org/x and 8[.]8[.]4[.]4") == {
        ("URL", "https://bad.example.org/x"),
        ("IpAddress", "8.8.4.4"),
    }


def test_url_host_is_not_reported_as_a_domain():
    assert _as_set("see https://bad.example.org/x.") == {
        ("URL", "https://bad.example.org/x")
    }


def test_ignores_private_ips_file_names_and_emails():
    text = "10.0.0.1 and setup.exe and user@mail.example.com and 999.1.1.1"

    assert _as_set(text) == set()


def test_deduplicates_and_handles_empty_text():
    assert len(extract_iocs("8.8.4.4, 8.8.4.4")) == 1
    assert extract_iocs(None) == []


def test_ignores_email_local_parts_and_urls_with_credentials():
    text = "john.doe@example.com and https://admin:S3cret@db.acme.com/x"

    assert _as_set(text) == set()
