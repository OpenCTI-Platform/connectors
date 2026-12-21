# PowerShell equivalent of generate_global_manifest.sh

# Set error action preference to stop on error
$ErrorActionPreference = "Stop"

# Find generate_global_manifest.py
$generate_manifest = Get-ChildItem -Path . -Recurse -Filter "generate_global_manifest.py" | Select-Object -First 1

$requirements = Join-Path $generate_manifest.DirectoryName "requirements.txt"

Write-Host "`nGenerating manifest file..."
# Logos are downscaled with Pillow (see shared/tools/composer/manifest_logo.py).
# Use the current Python when it already has requirements.txt installed,
# otherwise a throwaway uv environment.
python -c "import PIL" 2>$null
if ($LASTEXITCODE -eq 0) {
    python "$($generate_manifest.FullName)"
} elseif (Get-Command uv -ErrorAction SilentlyContinue) {
    uv run --quiet --no-project --with-requirements "$requirements" python "$($generate_manifest.FullName)"
} else {
    throw "Pillow is missing: run 'pip install -r $requirements' or install uv."
}
if ($LASTEXITCODE -ne 0) {
    throw "Manifest generation failed."
}

# Ensure manifest is created
$manifest_exists = Get-ChildItem -Path (Get-Location) -Recurse -Filter "manifest.json" | Select-Object -First 1

if ($manifest_exists -and (Test-Path $manifest_exists.FullName)) {
    Write-Host "✅- Manifest well created !" -ForegroundColor Green
} else {
    Write-Host "❌- Manifest not created !" -ForegroundColor Red
}
