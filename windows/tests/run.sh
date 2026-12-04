#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the Windows script tests (PSScriptAnalyzer + Pester) in the official
# PowerShell container, so no local pwsh is needed. Uses podman, else docker.
set -euo pipefail
cd "$(dirname "$0")/../.."
engine=$(command -v podman || command -v docker) || { echo "need podman or docker"; exit 1; }
exec "$engine" run --rm -v "$PWD/windows:/windows:ro,z" "${PWSH_IMAGE:-mcr.microsoft.com/powershell:7.5-ubuntu-24.04}" \
  pwsh -NoProfile -File /windows/tests/Invoke-Tests.ps1
