"""Connector logo encoding shared by the manifest generators.

Used by `generate_global_manifest/generate_global_manifest.py` (the root
`manifest.json`) and `generate_manifest_fragment/generate_manifest_fragment.py`
(the per-connector release fragment), so both embed the same downscaled logos.
"""

import base64
import io
from pathlib import Path

from PIL import Image

# Default logo used when a connector does not ship its own.
DEFAULT_LOGO_PATH = (
    Path(__file__).parent / "generate_global_manifest" / "connector_default_logo.png"
)

MIME_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".svg": "image/svg+xml",
}

# Maximum logo dimensions (in pixels) embedded in a manifest. Oversized logos
# bloat the base64 payload: unresized, they made the root manifest.json over
# 20 MB, too large to commit reliably through the GitHub API. Raster logos are
# downscaled (never upscaled, never cropped) so the aspect ratio is always
# preserved. SVGs are vector-based and left untouched.
MAX_LOGO_DIMENSION = 200

# Pillow format name for each supported raster extension, used to re-encode
# the resized image back to its original format.
PILLOW_FORMATS = {
    ".png": "PNG",
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".gif": "GIF",
}


def resize_logo_bytes(logo_data: bytes, suffix: str) -> bytes:
    """Downscale a raster logo to fit within MAX_LOGO_DIMENSION x MAX_LOGO_DIMENSION.

    Uses `Image.thumbnail`, which preserves the aspect ratio, never crops,
    and never upscales an image already smaller than the target size.
    SVGs (vector) are returned unchanged, and so is a logo Pillow cannot read
    or re-encode: a big logo is better than none.
    """
    if suffix not in PILLOW_FORMATS:
        return logo_data

    try:
        return _resize_raster_logo(logo_data, suffix)
    except (OSError, ValueError) as err:
        print(
            f"⚠️ Warning: could not resize a {suffix} logo, embedding it as is: {err}"
        )
        return logo_data


def _resize_raster_logo(logo_data: bytes, suffix: str) -> bytes:
    """Downscale a raster logo, raising when Pillow cannot handle it."""
    with Image.open(io.BytesIO(logo_data)) as image:
        if image.width <= MAX_LOGO_DIMENSION and image.height <= MAX_LOGO_DIMENSION:
            return logo_data

        image.thumbnail((MAX_LOGO_DIMENSION, MAX_LOGO_DIMENSION), Image.LANCZOS)

        buffer = io.BytesIO()
        if PILLOW_FORMATS[suffix] == "PNG" and image.mode not in ("RGBA", "RGB", "P"):
            image = image.convert("RGBA")
        if PILLOW_FORMATS[suffix] == "JPEG" and image.mode in ("RGBA", "P"):
            image = image.convert("RGB")
        image.save(buffer, format=PILLOW_FORMATS[suffix])
        return buffer.getvalue()


def encode_logo_to_base64(logo_path: Path) -> str:
    """Read a logo file, downscale it if needed, and encode it as a base64 data URL."""
    suffix = logo_path.suffix.lower()
    with open(logo_path, "rb") as logo_file:
        logo_data = logo_file.read()
    logo_data = resize_logo_bytes(logo_data, suffix)
    mime_type = MIME_TYPES.get(suffix, "image/png")
    encoded_logo = base64.b64encode(logo_data).decode("utf-8")
    return f"data:{mime_type};base64,{encoded_logo}"
