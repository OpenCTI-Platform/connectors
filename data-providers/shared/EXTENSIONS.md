# Shared STIX 2.1 extensions

A data provider outputs standard STIX 2.1. What STIX 2.1 cannot express goes
into the extensions below, defined once here and used by every provider, so
that the connector can convert any bundle without knowing which provider
produced it.

- **Neutral**: names and properties carry no OpenCTI nor provider vocabulary.
  The *Replaces* column only says which OpenCTI property or type each one
  stands for, for the downstream conversion.
- **Registered with `stix2`**: building an object checks the extension's
  properties; no `allow_custom` is needed.
- **Fixed ids**: every `extension-definition` has a fixed id and is created
  by the shared identity `identity--1aa56ba5-6f6f-41a4-a2af-ba4219bb5cbf`
  ("STIX data providers", `system`). Its `schema` is the JSON schema of the
  extension's properties. A change that breaks a schema gets a new id.
- **Not a provider's job**: a provider never defines its own extension. Data
  that neither STIX 2.1 nor these extensions can carry is dropped and
  reported; adding an extension is a change of this package.

## Use

```python
from stix2 import Bundle
from stix2.v21 import Indicator

from shared.stix_extensions import SCORE, Hostname, ScoreExtension

indicator = Indicator(
    pattern="[ipv4-addr:value = '198.51.100.1']",
    pattern_type="stix",
    extensions={SCORE.id: ScoreExtension(score=80)},
)
host = Hostname(value="srv01.corp.local")
bundle = Bundle(objects=[indicator, host])
```

A transform's bundle holds no header: objects reference the extensions they
use by id, without the shared identity nor the extension definitions.
(`bundle_header(extensions)` returns them for a consumer that needs a
self-describing bundle; transforms do not use it.)

In tests, `shared.stix_compliance.compliance_errors(bundle)` checks a bundle
as the transform returns it: no error from the OASIS validator (default mode),
no relationship of a type STIX does not suggest, and no custom property or object other than these
extensions.

## Extensions

### Property extensions

| Extension | Extension id | Properties (required in bold) | Replaces |
|---|---|---|---|
| `observable-common` | `extension-definition--5bf8acc7-6522-45bf-8f13-6d1a77892054` | description, labels, external_references | `x_opencti_description`, `x_opencti_labels`, `x_opencti_external_references` |
| `score` | `extension-definition--fca70092-11fe-4916-9960-a5f84f7fabc2` | **score** | `x_opencti_score` |
| `indicator-detection` | `extension-definition--442a9e76-1bb4-4fa7-853c-e70a2b757cff` | main_observable_type, detection | `x_opencti_main_observable_type`, `x_opencti_detection` |
| `vulnerability-assessment` | `extension-definition--86ebd9ba-6bd6-4464-a305-aae6d98f596d` | cvss_v2_vector, cvss_v2_base_score, cvss_v2_access_vector, cvss_v2_access_complexity, cvss_v2_authentication, cvss_v2_confidentiality_impact, cvss_v2_integrity_impact, cvss_v2_availability_impact, cvss_v2_exploitability, cvss_v2_temporal_score, cvss_v2_remediation_level, cvss_v2_report_confidence, cvss_v3_vector, cvss_v3_base_score, cvss_v3_base_severity, cvss_v3_attack_vector, cvss_v3_attack_complexity, cvss_v3_privileges_required, cvss_v3_user_interaction, cvss_v3_scope, cvss_v3_confidentiality_impact, cvss_v3_integrity_impact, cvss_v3_availability_impact, cvss_v3_exploit_code_maturity, cvss_v3_temporal_score, cvss_v3_remediation_level, cvss_v3_report_confidence, cvss_v4_vector, cvss_v4_base_score, cvss_v4_base_severity, cvss_v4_attack_vector, cvss_v4_attack_complexity, cvss_v4_attack_requirements, cvss_v4_privileges_required, cvss_v4_user_interaction, cvss_v4_vuln_confidentiality_impact, cvss_v4_vuln_integrity_impact, cvss_v4_vuln_availability_impact, cvss_v4_sub_confidentiality_impact, cvss_v4_sub_integrity_impact, cvss_v4_sub_availability_impact, cvss_v4_exploit_maturity, epss_score, epss_percentile, known_exploited, cwe, ssvc_exploitation, ssvc_automatable, ssvc_technical_impact, affected_products | `x_opencti_cvss_*`, `x_opencti_cvss_v2_*`, `x_opencti_cvss_v4_*`, `x_opencti_base_score`, `x_opencti_base_severity`, `x_opencti_epss_score`, `x_opencti_epss_percentile`, `x_opencti_cisa_kev`, `x_opencti_cwe`, `x_opencti_ssvc_*`, `x_opencti_product` |
| `aliases` | `extension-definition--9cc311cb-ddba-42f2-8faf-af0d63aa35c7` | **aliases** | `x_opencti_aliases` |
| `organization-profile` | `extension-definition--20ae21d6-35c9-4c18-9041-b49ce991c08b` | organization_type, reliability | `x_opencti_organization_type`, `x_opencti_reliability` |
| `file-names` | `extension-definition--8feb0c4d-220f-4e42-9929-2cc04d02b74b` | **additional_names** | `x_opencti_additional_names` |
| `attached-content` | `extension-definition--e335c464-657a-4f4f-ad12-99b8a6d904fc` | content, content_mime_type, files | `x_opencti_content`, `x_opencti_files` |

### New observable types (new-sco)

| Type | Extension id | Properties (required in bold) | Replaces |
|---|---|---|---|
| `hostname` | `extension-definition--831c99dd-fc3e-4129-b0f6-b26d79844459` | **value** | `Hostname` |
| `user-agent` | `extension-definition--149eea81-fe56-4f5f-b90e-2c1ce5b558c3` | **value** | `User-Agent` |
| `text` | `extension-definition--f9ae73a4-b7c1-49a0-9ffa-e0d772c43af8` | **value** | `Text` |
| `phone-number` | `extension-definition--a93803fa-1345-4ba9-84cc-d55094942070` | **value** | `Phone-Number` |
| `media-content` | `extension-definition--f0112df7-c6f7-4e05-bffb-d90eb48e9bee` | **url**, title, content, media_category, publication_date | `Media-Content` |
| `cryptocurrency-wallet` | `extension-definition--fe552ef9-081a-4e83-bee1-3eeb67eb9d74` | **value** | `Cryptocurrency-Wallet` |
| `persona` | `extension-definition--52ba2178-123e-4d03-a1be-e03b2be1977e` | **persona_name**, **persona_type** | `Persona` |
| `payment-card` | `extension-definition--2358d800-e18e-4699-b620-8624945012bd` | **card_number**, expiration_date, cvv, holder_name | `Payment-Card` |
| `credential` | `extension-definition--96e18cb8-30fc-4173-9105-f9a0e1ff64b0` | **value** | `Credential` |
| `bank-account` | `extension-definition--cc7fea95-f3a0-4269-a0fe-4921b0c7a000` | **iban**, bic, account_number | `Bank-Account` |
| `cryptographic-key` | `extension-definition--7e12b1f2-39f2-4fce-b58b-334a158426fb` | **value** | `Cryptographic-Key` |
| `ai-prompt` | `extension-definition--7d2def72-017f-492f-b8da-6748767473c3` | **value** | `AI-Prompt` |

### New domain object types (new-sdo)

| Type | Extension id | Properties (required in bold) | Replaces |
|---|---|---|---|
| `case-incident` | `extension-definition--43018531-fc7b-4ca9-af75-5ae9d6748707` | **name**, description, priority, severity_level, response_types, object_refs | `Case-Incident` |
| `channel` | `extension-definition--019487df-ea57-40bb-8a63-5e9b56c346d8` | **name**, description, channel_types, aliases | `Channel` |
| `task` | `extension-definition--0eedc4a3-710b-465b-92c1-5ccd4080cc50` | **name**, description, due_date, object_refs | `Task` |

## Not extensions

These `x_opencti_*` properties never go in a provider bundle:

| Property | Why |
|---|---|
| `x_opencti_created_by_ref`, marking `x_opencti_definition` / `x_opencti_definition_type`, `x_opencti_stix_ids` | Author, markings and ids: added by the connector |
| `x_opencti_create_indicator`, `x_opencti_create_observables`, `x_opencti_workflow_id`, `x_opencti_report_status`, `x_opencti_order`, `x_opencti_sighting_of_ref` | Instructions to the platform, not data |
| `x_opencti_location_type` | Standard: `region`, `country`, `city`, `administrative_area` of `location` |
| `x_opencti_type` | Standard: the right object type or `identity_class` |
| `x_mitre_id` | Standard: an external reference with `source_name: mitre-attack` and `external_id` |
