#!/bin/bash

set -eo pipefail # exit on error

generate_manifest=$(find . -name "generate_global_manifest.py")
requirements="$(dirname "$generate_manifest")/requirements.txt"
printf "\nGenerating manifest file...\n"
# Logos are downscaled with Pillow (see shared/tools/composer/manifest_logo.py).
# Use the current Python when it already has requirements.txt installed (CI
# does), otherwise a throwaway uv environment.
if python -c "import PIL" >/dev/null 2>&1; then
  python "$generate_manifest"
elif command -v uv >/dev/null 2>&1; then
  uv run --quiet --no-project --with-requirements "$requirements" python "$generate_manifest"
else
  echo "❌- Pillow is missing: run 'pip install -r ${requirements}' or install uv." >&2
  exit 1
fi

# Ensure manifest is created
manifest_exists=$(find "$(pwd)" -name "manifest.json")

if [ -f "$manifest_exists" ]; then
  echo "✅- Manifest well created !"
else
  echo "❌- Manifest not created !"
fi

