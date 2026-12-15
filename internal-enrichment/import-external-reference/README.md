# OpenCTI Import External Reference Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |
| Error Observability | 2026-12-02 | Partial |

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
  - [Requirements](#requirements)
- [Configuration](#configuration)
- [Deployment](#deployment)
  - [Docker Deployment](#docker-deployment)
  - [FIPS Image](#fips-image)
  - [Manual Deployment](#manual-deployment)
- [Usage](#usage)
- [Behavior](#behavior)
  - [Data Flow](#data-flow)
  - [Processing Details](#processing-details)
  - [Network Access and Proxies](#network-access-and-proxies)
  - [Generated Objects](#generated-objects)
- [Debugging](#debugging)
- [Additional Information](#additional-information)

---

## Introduction

This connector allows organizations to import external references as PDF files or Markdown files. When an external reference URL is processed, the connector fetches the content and stores it as an attached file in OpenCTI.

This is useful for:
- Archiving external threat intelligence reports
- Creating offline copies of referenced materials
- Converting web pages to PDF or Markdown format

---

## Installation

### Requirements

- OpenCTI Platform >= 5.0.0
- wkhtmltopdf (for PDF conversion)
- Network access to external reference URLs, directly or through a proxy (see [Network Access and Proxies](#network-access-and-proxies))

---

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

---

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

Example `docker-compose.yml`:

```yaml
version: '3'
services:
  connector-import-external-reference:
    image: opencti/connector-import-external-reference:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_NAME=ImportExternalReference
      - CONNECTOR_SCOPE=External-Reference
      - CONNECTOR_AUTO=false
      - CONNECTOR_CONFIDENCE_LEVEL=15
      - CONNECTOR_LOG_LEVEL=error
      - IMPORT_EXTERNAL_REFERENCE_IMPORT_AS_PDF=true
      - IMPORT_EXTERNAL_REFERENCE_IMPORT_AS_MD=true
      - IMPORT_EXTERNAL_REFERENCE_IMPORT_PDF_AS_MD=true
    restart: always
```

### FIPS Image

The image tagged `<version>-fips` (amd64 only) is built from `Dockerfile_fips`, on the Filigran Alpine FIPS base image. Its browser never connects to the network: the connector fetches every request of the page from Python, through the system OpenSSL and its FIPS provider, and hands the responses to the browser. A request the browser would still send itself fails.

It behaves as the default image, except that:

- the server certificate of every request is verified, so a page served with an invalid certificate is not imported;
- the requests are sent with HTTP/1.1, from Python rather than from the browser, which bot protections may tell apart;
- the redirects of a resource or of a frame are followed before the browser receives the response, so a page opened through such a redirect keeps the URL it was requested with;
- service workers and WebSockets are not available to the page;
- the destination checks and the upstream proxies of [Network Access and Proxies](#network-access-and-proxies) apply to these requests, which Python sends as it sends direct downloads. With an `https://` proxy, Python connects to the proxy, not the browser, so the behavior described for direct downloads applies to every request of the page.

### Manual Deployment

1. Clone the repository
2. Copy `config.yml.sample` to `config.yml` and configure
3. Install dependencies: `pip install -r requirements.txt`
4. Install wkhtmltopdf for PDF generation
5. Run the connector

---

## Usage

The connector processes External Reference entities by:
1. Fetching content from the external reference URL
2. Converting the content to PDF and/or Markdown
3. Attaching the files to the external reference entity

Trigger enrichment:
- Manually via the OpenCTI UI on External Reference entities
- Automatically if `CONNECTOR_AUTO=true` (not recommended)

---

## Behavior

### Data Flow

```mermaid
flowchart LR
    A[External Reference] --> B[Import Connector]
    B --> C{URL Type}
    C -->|Web Page| D[Browser Render]
    C -->|PDF| E[Download PDF]
    D --> F{Output Format}
    E --> F
    F -->|PDF| G[Generate PDF]
    F -->|Markdown| H[Convert to MD]
    G --> I[Attach to Entity]
    H --> I
```

### Processing Details

1. **URL Caching**: Uses LRU cache to prevent fetching the same URL repeatedly
2. **Browser Rendering**: Uses headless browser to render JavaScript-heavy pages
3. **PDF Generation**: Converts web pages to PDF using wkhtmltopdf
4. **Markdown Conversion**: Extracts text content and formats as Markdown
5. **File Timestamping**: Optional timestamping to prevent file overwrites
6. **Size Limits**: Respects maximum download size configuration

### Network Access and Proxies

#### Upstream proxies

The connector honours the `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` environment variables, in upper or lower case, for downloads and for the browser. `ALL_PROXY` is ignored.

Supported proxy URLs: `http://`, `https://`, `socks4://`, `socks4a://`, `socks5://` and `socks5h://`.

The proxy is used as you configured it. Credentials go in the URL (`http://user:password@proxy:3128`, `socks5h://user:password@proxy:1080`); percent-encode special characters. A proxy URL with another scheme is ignored with a warning, and that traffic goes direct. So is, for the browser, an `http://` or `https://` proxy URL without a host or with an invalid port.

#### HTTPS proxies

With an `https://` proxy:

- the browser connects to the proxy over TLS and checks its certificate against the system's trusted certificates;
- direct downloads behave as Python's `urllib` does: `http` URLs reach the proxy over TLS, but `https` URLs send their `CONNECT` request without TLS. A proxy that only accepts TLS therefore fails for direct `https` downloads, and the credentials in the proxy URL travel in clear in that `CONNECT` request. Only put credentials in an `https://` proxy URL if the network between the connector and the proxy is trusted.

If the proxy certificate comes from an internal CA, mount a CA bundle into the container and set `SSL_CERT_FILE` to its path. Give a bundle that also holds the public CAs, for example the system bundle with your CA appended, since direct downloads check the certificates of the sites they fetch with the same setting.

### Generated Objects

| Object Type | Description |
|-------------|-------------|
| PDF File | Rendered PDF of the external reference URL |
| Markdown File | Text content converted to Markdown format |

---

## Debugging

Enable debug logging by setting `CONNECTOR_LOG_LEVEL=debug` to see:
- URL fetch operations
- Browser rendering status
- File conversion details

Common issues:
- **wkhtmltopdf not found**: Install wkhtmltopdf on your system
- **Timeout errors**: Increase browser timeout for slow pages
- **Size limit exceeded**: Adjust `max_download_size` if needed
- **No file attached**: Check that the URL and its redirects are reachable from the connector
- **"Ignoring the http proxy setting" (or "https") warning**: The proxy URL uses a scheme the connector does not support, so that traffic goes direct

---

## Additional Information

- [STIX 2.1 Specification](https://docs.oasis-open.org/cti/stix/v2.1/cs01/stix-v2.1-cs01.html)
- [wkhtmltopdf](https://wkhtmltopdf.org/)
