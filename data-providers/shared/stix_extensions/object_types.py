"""New object types: observables (new-sco) and domain objects (new-sdo).

Each class is a ``stix2`` object, registered with its extension: building one
fills its ``extensions`` with the ``new-sco`` / ``new-sdo`` marker, and, for
observables, computes the STIX 2.1 UUIDv5 id from ``id_contrib_props``.

    Hostname(value="mail.example.org")
"""

from typing import Any

from stix2 import properties as p
from stix2.v21 import CustomObject, CustomObservable

from shared.stix_extensions._framework import (
    ExtensionType,
    PropertySpec,
    SharedExtension,
)

_OBJECT_REFS = p.ListProperty(
    p.ReferenceProperty(valid_types=["SDO", "SCO", "SRO"], spec_version="2.1")
)


def _new_sco(
    id: str,
    object_type: str,
    class_name: str,
    description: str,
    properties: PropertySpec,
    id_contrib_props: list[str],
    replaces: str,
) -> tuple[SharedExtension, Any]:
    extension = SharedExtension(
        id=id,
        name=object_type,
        description=description,
        extension_type=ExtensionType.NEW_SCO,
        properties=properties,
        object_type=object_type,
        replaces=(replaces,),
    )
    cls = CustomObservable(
        object_type,
        list(properties),
        id_contrib_props=id_contrib_props,
        extension_name=id,
    )(type(class_name, (), {}))
    return extension, cls


def _new_sdo(
    id: str,
    object_type: str,
    class_name: str,
    description: str,
    properties: PropertySpec,
    replaces: str,
) -> tuple[SharedExtension, Any]:
    extension = SharedExtension(
        id=id,
        name=object_type,
        description=description,
        extension_type=ExtensionType.NEW_SDO,
        properties=properties,
        object_type=object_type,
        replaces=(replaces,),
    )
    cls = CustomObject(object_type, list(properties), extension_name=id)(
        type(class_name, (), {})
    )
    return extension, cls


def _single_value() -> PropertySpec:
    return [("value", p.StringProperty(required=True))]


# --- observables (new-sco) ---------------------------------------------------

HOSTNAME, Hostname = _new_sco(
    "extension-definition--831c99dd-fc3e-4129-b0f6-b26d79844459",
    "hostname",
    "Hostname",
    "A host name that is not a registered domain name (a machine name, a"
    " name resolved only inside a network).",
    _single_value(),
    ["value"],
    "Hostname",
)
USER_AGENT, UserAgent = _new_sco(
    "extension-definition--149eea81-fe56-4f5f-b90e-2c1ce5b558c3",
    "user-agent",
    "UserAgent",
    "The user agent string an HTTP client sends.",
    _single_value(),
    ["value"],
    "User-Agent",
)
TEXT, Text = _new_sco(
    "extension-definition--f9ae73a4-b7c1-49a0-9ffa-e0d772c43af8",
    "text",
    "Text",
    "A free text observed as such (a string, a keyword, a message).",
    _single_value(),
    ["value"],
    "Text",
)
PHONE_NUMBER, PhoneNumber = _new_sco(
    "extension-definition--a93803fa-1345-4ba9-84cc-d55094942070",
    "phone-number",
    "PhoneNumber",
    "A phone number, preferably in E.164 format.",
    _single_value(),
    ["value"],
    "Phone-Number",
)
MEDIA_CONTENT, MediaContent = _new_sco(
    "extension-definition--f0112df7-c6f7-4e05-bffb-d90eb48e9bee",
    "media-content",
    "MediaContent",
    "A piece of media published online (a post, an article, a video),"
    " identified by its URL.",
    [
        ("url", p.StringProperty(required=True)),
        ("title", p.StringProperty()),
        ("content", p.StringProperty()),
        ("media_category", p.StringProperty()),
        ("publication_date", p.TimestampProperty()),
    ],
    ["url"],
    "Media-Content",
)
CRYPTOCURRENCY_WALLET, CryptocurrencyWallet = _new_sco(
    "extension-definition--fe552ef9-081a-4e83-bee1-3eeb67eb9d74",
    "cryptocurrency-wallet",
    "CryptocurrencyWallet",
    "The address of a cryptocurrency wallet.",
    _single_value(),
    ["value"],
    "Cryptocurrency-Wallet",
)
PERSONA, Persona = _new_sco(
    "extension-definition--52ba2178-123e-4d03-a1be-e03b2be1977e",
    "persona",
    "Persona",
    "An online persona: a name and the kind of account or handle it is.",
    [
        ("persona_name", p.StringProperty(required=True)),
        ("persona_type", p.StringProperty(required=True)),
    ],
    ["persona_name", "persona_type"],
    "Persona",
)
PAYMENT_CARD, PaymentCard = _new_sco(
    "extension-definition--2358d800-e18e-4699-b620-8624945012bd",
    "payment-card",
    "PaymentCard",
    "A payment card, identified by its number.",
    [
        ("card_number", p.StringProperty(required=True)),
        ("expiration_date", p.StringProperty()),
        ("cvv", p.StringProperty()),
        ("holder_name", p.StringProperty()),
    ],
    ["card_number"],
    "Payment-Card",
)
CREDENTIAL, Credential = _new_sco(
    "extension-definition--96e18cb8-30fc-4173-9105-f9a0e1ff64b0",
    "credential",
    "Credential",
    "A secret used to authenticate (a password, a token), observed as such.",
    _single_value(),
    ["value"],
    "Credential",
)
BANK_ACCOUNT, BankAccount = _new_sco(
    "extension-definition--cc7fea95-f3a0-4269-a0fe-4921b0c7a000",
    "bank-account",
    "BankAccount",
    "A bank account, identified by its IBAN.",
    [
        ("iban", p.StringProperty(required=True)),
        ("bic", p.StringProperty()),
        ("account_number", p.StringProperty()),
    ],
    ["iban"],
    "Bank-Account",
)
CRYPTOGRAPHIC_KEY, CryptographicKey = _new_sco(
    "extension-definition--7e12b1f2-39f2-4fce-b58b-334a158426fb",
    "cryptographic-key",
    "CryptographicKey",
    "A cryptographic key, as text (a PEM block, a hexadecimal string).",
    _single_value(),
    ["value"],
    "Cryptographic-Key",
)
AI_PROMPT, AIPrompt = _new_sco(
    "extension-definition--7d2def72-017f-492f-b8da-6748767473c3",
    "ai-prompt",
    "AIPrompt",
    "A prompt sent to an AI model, observed in an attack or a campaign.",
    _single_value(),
    ["value"],
    "AI-Prompt",
)

# --- domain objects (new-sdo) ------------------------------------------------

CASE_INCIDENT, CaseIncident = _new_sdo(
    "extension-definition--43018531-fc7b-4ca9-af75-5ae9d6748707",
    "case-incident",
    "CaseIncident",
    "A case opened to handle an incident: its priority, severity, response"
    " types and the objects it is about.",
    [
        ("name", p.StringProperty(required=True)),
        ("description", p.StringProperty()),
        ("priority", p.StringProperty()),
        # "severity" is reserved by STIX for a future version.
        ("severity_level", p.StringProperty()),
        ("response_types", p.ListProperty(p.StringProperty)),
        ("object_refs", _OBJECT_REFS),
    ],
    "Case-Incident",
)
CHANNEL, Channel = _new_sdo(
    "extension-definition--019487df-ea57-40bb-8a63-5e9b56c346d8",
    "channel",
    "Channel",
    "A communication or publication channel (a forum, a Telegram channel, a"
    " website) used by a threat or to spread information.",
    [
        ("name", p.StringProperty(required=True)),
        ("description", p.StringProperty()),
        ("channel_types", p.ListProperty(p.StringProperty)),
        ("aliases", p.ListProperty(p.StringProperty)),
    ],
    "Channel",
)
TASK, Task = _new_sdo(
    "extension-definition--0eedc4a3-710b-465b-92c1-5ccd4080cc50",
    "task",
    "Task",
    "A task to do about some objects, with a due date.",
    [
        ("name", p.StringProperty(required=True)),
        ("description", p.StringProperty()),
        ("due_date", p.TimestampProperty()),
        ("object_refs", _OBJECT_REFS),
    ],
    "Task",
)

OBSERVABLE_TYPES = (
    HOSTNAME,
    USER_AGENT,
    TEXT,
    PHONE_NUMBER,
    MEDIA_CONTENT,
    CRYPTOCURRENCY_WALLET,
    PERSONA,
    PAYMENT_CARD,
    CREDENTIAL,
    BANK_ACCOUNT,
    CRYPTOGRAPHIC_KEY,
    AI_PROMPT,
)
DOMAIN_OBJECT_TYPES = (CASE_INCIDENT, CHANNEL, TASK)
