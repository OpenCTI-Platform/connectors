"""OTI Labs answers, as the API sent them (2026-12-23, long lists shortened)."""

# A registered domain.
DOMAIN = {
    "domain": "microsoft.com",
    "report_url": "https://oti-labs.com/report/microsoft.com",
    "registered": True,
    "dns": {
        "A": ["150.171.109.74"],
        "AAAA": ["2603:1061:14:75::1"],
        "MX": ["10 microsoft-com.mail.protection.outlook.com."],
        "TXT": ['"d365mktkey=ZGFU0tlXPekPusNHPo5QQQWpVf0gic0xpuKroNy3NQEx"'],
        "NS": [
            "ns1-39.azure-dns.com.",
            "ns3-39.azure-dns.org.",
            "ns4-39.azure-dns.info.",
            "ns2-39.azure-dns.net.",
        ],
        "CAA": ['0 contactemail "caarecordaware@microsoft.com"'],
        "SOA": [
            "ns1-39.azure-dns.com. azuredns-hostmaster.microsoft.com. 1 3600 300 2419200 300"
        ],
        "networks": {
            "150.171.109.74": {
                "asn": 8075,
                "as_name": "MICROSOFT-CORP-MSN-AS-BLOCK",
                "network": "Microsoft Corporation",
            },
            "2603:1061:14:75::1": {
                "asn": 8075,
                "as_name": "MICROSOFT-CORP-MSN-AS-BLOCK",
                "network": "Microsoft Corporation",
            },
        },
    },
    "ssl": {
        "issuer": "CN=Microsoft TLS G2 RSA CA OCSP 10,O=Microsoft Corporation,C=US",
        "subject": "CN=microsoft.com,O=Microsoft Corporation,L=Redmond,ST=WA,C=US",
        "valid_from": "2026-12-07T10:37:14+00:00",
        "valid_to": "2027-03-17T09:37:14+00:00",
        "days_until_expiry": 83,
        "serial_number": "1628088511201183422439125727780182727716380271",
        "sans": ["microsoft.com", "s.microsoft.com"],
        "signature_algorithm": "sha384WithRSAEncryption",
    },
    "whois": {
        "handle": "2724960_DOMAIN_COM-VRSN",
        "ldhName": "MICROSOFT.COM",
        "status": [
            "client delete prohibited",
            "client transfer prohibited",
            "client update prohibited",
            "server delete prohibited",
            "server transfer prohibited",
            "server update prohibited",
        ],
        "registrar": "MarkMonitor Inc.",
        "created": "1991-05-02T04:00:00Z",
        "updated": "2026-01-29T18:46:57Z",
        "expires": "2027-05-03T04:00:00Z",
        "nameservers": [
            "NS1-39.AZURE-DNS.COM",
            "NS2-39.AZURE-DNS.NET",
            "NS3-39.AZURE-DNS.ORG",
            "NS4-39.AZURE-DNS.INFO",
        ],
        "_source": "iana-bootstrap:https://rdap.verisign.com/com/v1/",
    },
    "subdomains": {
        "count": 1459,
        "live_count": None,
        "returned": 1459,
        "subdomains": [
            "04bb462a-3730-48e5-84db-56f42351ec71.microsoft.com",
            "05c50d84-b811-498b-b2d0-d720f443091c.microsoft.com",
        ],
        "sources_used": [
            "history: 0 found",
            "certspotter: 126 found",
            "rapiddns: 57 found",
            "dns-brute: 144 found",
            "thc: enriching",
            "liveness: enriching",
        ],
        "pools": [{"zone": "*.ads.microsoft.com", "count": 183}],
    },
    "email_security": {
        "spf": {
            "present": True,
            "records": [
                "v=spf1 include:_spf-a.microsoft.com include:_spf-b.microsoft.com include:_spf-ssg-a.msft.net include:_spf1-meo.microsoft.com -all"
            ],
        },
        "dmarc": {
            "present": True,
            "records": [
                "v=DMARC1; p=reject; pct=100; rua=mailto:itex-rua@microsoft.com; ruf=mailto:itex-ruf@microsoft.com; fo=1"
            ],
            "policy": "reject",
            "inherited_from": None,
        },
        "dkim": {"found": ["selector2"], "records": []},
    },
}

# A hostname: the registration and the DMARC policy are those of the domain above it.
HOSTNAME = {
    "domain": "docs.github.com",
    "report_url": "https://oti-labs.com/report/docs.github.com",
    "registered": None,
    "note": "docs.github.com is a hostname under github.com. Hostnames have no registration of their own: the WHOIS data is github.com's.",
    "dns": {
        "A": [
            "185.199.109.154",
            "185.199.110.154",
            "185.199.111.154",
            "185.199.108.154",
        ],
        "AAAA": [
            "2606:50c0:8003::154",
            "2606:50c0:8001::154",
            "2606:50c0:8002::154",
            "2606:50c0:8000::154",
        ],
        "MX": [],
        "TXT": [],
        "NS": [],
        "CAA": [],
        "SOA": [],
        "networks": {
            "185.199.109.154": {
                "asn": 54113,
                "as_name": "FASTLY",
                "network": "Fastly, Inc.",
            },
            "185.199.110.154": {
                "asn": 54113,
                "as_name": "FASTLY",
                "network": "Fastly, Inc.",
            },
            "185.199.111.154": {
                "asn": 54113,
                "as_name": "FASTLY",
                "network": "Fastly, Inc.",
            },
            "185.199.108.154": {
                "asn": 54113,
                "as_name": "FASTLY",
                "network": "Fastly, Inc.",
            },
            "2606:50c0:8003::154": {
                "asn": 54113,
                "as_name": "FASTLY",
                "network": "Fastly, Inc.",
            },
            "2606:50c0:8001::154": {
                "asn": 54113,
                "as_name": "FASTLY",
                "network": "Fastly, Inc.",
            },
            "2606:50c0:8002::154": {
                "asn": 54113,
                "as_name": "FASTLY",
                "network": "Fastly, Inc.",
            },
            "2606:50c0:8000::154": {
                "asn": 54113,
                "as_name": "FASTLY",
                "network": "Fastly, Inc.",
            },
        },
    },
    "ssl": {
        "issuer": "CN=YR2,O=Let's Encrypt,C=US",
        "subject": "CN=*.github.io",
        "valid_from": "2026-11-28T23:45:45+00:00",
        "valid_to": "2027-02-26T23:45:44+00:00",
        "days_until_expiry": 65,
        "serial_number": "582654350845709298623152301145781176257637",
        "sans": [
            "*.github.com",
            "*.github.io",
            "*.githubusercontent.com",
            "github.com",
            "github.io",
            "githubusercontent.com",
        ],
        "signature_algorithm": "sha256WithRSAEncryption",
    },
    "whois": {
        "handle": "1264983250_DOMAIN_COM-VRSN",
        "ldhName": "GITHUB.COM",
        "status": [
            "client delete prohibited",
            "client transfer prohibited",
            "client update prohibited",
        ],
        "registrar": "MarkMonitor Inc.",
        "created": "2007-10-09T18:20:50Z",
        "updated": "2026-09-07T09:22:52Z",
        "expires": "2028-10-09T18:20:50Z",
        "nameservers": [
            "DNS1.P08.NSONE.NET",
            "DNS2.P08.NSONE.NET",
            "DNS3.P08.NSONE.NET",
            "DNS4.P08.NSONE.NET",
            "NS-1283.AWSDNS-32.ORG",
            "NS-1707.AWSDNS-21.CO.UK",
            "NS-421.AWSDNS-52.COM",
            "NS-520.AWSDNS-01.NET",
        ],
        "_source": "iana-bootstrap:https://rdap.verisign.com/com/v1/",
        "registered_domain": "github.com",
    },
    "subdomains": {
        "count": 1,
        "live_count": 1,
        "returned": 1,
        "subdomains": ["docs.github.com"],
        "sources_used": [
            "rapiddns: 0 found",
            "thc: 1 found",
            "history: 0 found",
            "certspotter: 0 found",
            "dns-brute: 0 found",
            "tls-certs: 0 found",
            "permutations: 0 found",
        ],
        "live": [
            {
                "host": "docs.github.com",
                "ip": "185.199.108.154",
                "asn": 54113,
                "as_name": "FASTLY",
                "network": "Fastly, Inc.",
            }
        ],
    },
    "email_security": {
        "spf": {"present": False, "records": []},
        "dmarc": {
            "present": False,
            "records": [],
            "policy": "reject",
            "inherited_from": "github.com",
            "inherited_records": [
                "v=DMARC1; p=quarantine; sp=reject; pct=100; rua=mailto:dmarc@github.com; ruf=mailto:dmarc@github.com; fo=1"
            ],
        },
        "dkim": {"found": [], "records": []},
    },
}

# A domain nobody registered.
UNREGISTERED = {
    "domain": "nxdomain-zz-9931.com",
    "report_url": "https://oti-labs.com/report/nxdomain-zz-9931.com",
    "registered": False,
    "note": "nxdomain-zz-9931.com is not registered: the registry has no record of it and it has no DNS records. It may be available to register.",
    "dns": {
        "A": [],
        "AAAA": [],
        "MX": [],
        "TXT": [],
        "NS": [],
        "CAA": [],
        "SOA": [],
        "networks": {},
    },
    "ssl": {
        "error": "no DNS records: this name doesn't resolve, so there is no certificate to read"
    },
    "whois": {
        "error": "not registered: the registry has no record of this domain",
        "domain": "nxdomain-zz-9931.com",
        "attempts": [
            "iana[com]: direct status 404",
            "port43[com]: whois.verisign-grs.com no-match",
        ],
    },
    "subdomains": {
        "count": 0,
        "live_count": 0,
        "returned": 0,
        "subdomains": [],
        "live": [],
        "pools": [],
        "sources_used": ["skipped: domain is not registered"],
    },
    "email_security": {
        "spf": {"present": False, "records": []},
        "dmarc": {
            "present": False,
            "records": [],
            "policy": None,
            "inherited_from": None,
        },
        "dkim": {"found": [], "records": []},
    },
}
