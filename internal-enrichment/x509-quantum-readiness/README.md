# OpenCTI X509 Quantum Readiness Connector

Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
  - [Requirements](#requirements)
- [Configuration variables](#configuration-variables)
- [Deployment](#deployment)
  - [Docker Deployment](#docker-deployment)
  - [Manual Deployment](#manual-deployment)
- [Usage](#usage)
- [Behavior](#behavior)

## Introduction

Analysts who hunt on threat infrastructure or monitor third parties see many
X.509 certificates in OpenCTI. This connector tells them which ones are not
quantum-ready: it adds the label `quantum-vulnerable` to every `X509-Certificate`
observable whose signature or public-key algorithm a cryptographically relevant
quantum computer can break.

It reads the algorithms already stored on the certificate
(`signature_algorithm` and `subject_public_key_algorithm`), so it labels the
certificates of every source (Censys, Shodan, Shadowserver, file imports...)
and the ones already in the platform. It makes no external call.

## Installation

### Requirements

- OpenCTI Platform >= 6.8.13
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors/tree/master/connectors-sdk)

## Configuration variables

Find all the configuration variables here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

The connector has no option of its own. Its defaults differ from other
enrichment connectors:

- `CONNECTOR_AUTO` is `true`: the connector costs no quota, so it enriches every
  certificate when it is created.
- `CONNECTOR_AUTO_UPDATE` is `true`: a certificate often arrives with its hashes
  only and gets its algorithms later from another enrichment, so the connector
  runs again when a certificate changes. A certificate that already has the
  label is skipped, so the label it adds does not start a loop. That label update
  still re-triggers any other `X509-Certificate` enrichment connector that runs
  with `CONNECTOR_AUTO_UPDATE=true`, paid ones included: check them before you
  deploy this one.
- `CONNECTOR_MAX_TLP` is `red`: nothing leaves OpenCTI, so every certificate can
  be enriched.

## Deployment

### Docker Deployment

Build the image with the provided `Dockerfile`:

```shell
docker build . -t opencti/connector-x509-quantum-readiness:latest
```

Set the environment variables in `docker-compose.yml`, then start the
connector:

```shell
docker compose up -d
```

### Manual Deployment

Create `config.yml` from `config.yml.sample`, install the dependencies, then
start the connector from `src`:

```shell
pip3 install -r requirements.txt
python3 main.py
```

## Usage

The connector enriches `X509-Certificate` observables:

- automatically, when a certificate is created (`CONNECTOR_AUTO=true`) or updated
  (`CONNECTOR_AUTO_UPDATE=true`);
- manually, from the "Enrichment" button of a certificate;
- from a playbook, with the "Enrich through connector" step.

To label the certificates already in the platform, enrich them in bulk from
the observables list, or with a playbook.

## Behavior

A certificate is `quantum-vulnerable` when its signature algorithm or its
public-key algorithm belongs to a classical public-key family: RSA, ECDSA,
ECDH, EdDSA (Ed25519, Ed448), DSA, DH, SM2 or GOST R 34.10. A certificate that
uses only ML-DSA, SLH-DSA, ML-KEM or FN-DSA gets no label. A composite (hybrid)
algorithm with a post-quantum component counts as post-quantum. A certificate
whose algorithms are missing or unknown gets no label.

Each source names algorithms its own way (`SHA256-RSA`, `sha256WithRSAEncryption`,
`ec`, `id-ecPublicKey`, OIDs such as `1.2.840.10045.2.1`): the connector maps
them all to one family before it decides.

The connector sends back the certificate it received, unchanged, with the label
added, so OpenCTI adds the label to the stored certificate and changes nothing
else, and the next steps of a playbook get the full certificate.

The connector has no author identity, on purpose: an author would replace the
certificate's `created_by_ref`. connector-linter reports it (VC301, VC302); this
is the expected exception for this connector.
