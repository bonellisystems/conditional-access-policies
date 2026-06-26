# M365 Conditional Access Hardening Baseline

Curated Microsoft Entra Conditional Access baseline for a Microsoft 365 tenant under active attack.

This repository intentionally does not vendor the downloaded community repositories. Those repos were used as source material; this repo contains only the selected policy payloads, support metadata, and installation tooling.

## Install

Prerequisite:

```powershell
Install-Module Microsoft.Graph -Scope CurrentUser
```

Dry run:

```powershell
.\scripts\Install-CaBaseline.ps1 -TenantId <tenant-id> -WhatIf
```

Install report-only policies:

```powershell
.\scripts\Install-CaBaseline.ps1 -TenantId <tenant-id>
```

Install tenant-specific templates that need named locations or object IDs:

```powershell
.\scripts\Install-CaBaseline.ps1 -TenantId <tenant-id> -IncludeTenantSpecific
```

Every policy is forced to `enabledForReportingButNotEnforced` at install time. The script prompts before each policy unless `-Force` is supplied.

## Layout

- `policies/standard`: policies installed by default.
- `policies/tenant-specific`: policies that require tenant-specific object IDs or named locations.
- `config/support-groups.json`: support groups the installer creates or reuses.
- `config/install.manifest.json`: policy order, defense rationale, and install defaults.
- `docs/policy-matrix.md`: what we deploy, defer, and reject from the source repos.

## Why Fewer Policies Than The Source Repos?

We do care about the larger policy inventory. We are not blindly copying it.

Several source policies duplicate each other, rely on tenant-specific named locations, use weaker variants of a stronger policy, or create operational risk during active compromise. This baseline keeps the high-confidence controls in the default path and moves environment-dependent controls into `tenant-specific`.

