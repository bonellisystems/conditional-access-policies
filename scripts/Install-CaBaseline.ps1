<#
.SYNOPSIS
Installs the curated Microsoft 365 Conditional Access hardening baseline from JSON policy files.

.DESCRIPTION
Connects to Microsoft Graph once using the normal interactive WAM path on Windows, creates or reuses
support groups, resolves placeholders in JSON policies, and creates or updates Conditional Access policies.
All policies are forced to enabledForReportingButNotEnforced at install time.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$TenantId,
    [string]$GraphBaseUri,
    [string[]]$PolicyId = @(),
    [switch]$IncludeTenantSpecific,
    [switch]$Force
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ManifestPath = Join-Path $RepoRoot "config/install.manifest.json"
$SupportGroupsPath = Join-Path $RepoRoot "config/support-groups.json"

function ConvertTo-NativeObject {
    param([object]$InputObject)

    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $hash = @{}
        foreach ($key in $InputObject.Keys) {
            $hash[$key] = ConvertTo-NativeObject -InputObject $InputObject[$key]
        }
        return $hash
    }
    if ($InputObject -is [pscustomobject]) {
        $hash = @{}
        foreach ($property in $InputObject.PSObject.Properties) {
            $hash[$property.Name] = ConvertTo-NativeObject -InputObject $property.Value
        }
        return $hash
    }
    if ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [string]) {
        return @($InputObject | ForEach-Object { ConvertTo-NativeObject -InputObject $_ })
    }
    return $InputObject
}

function Read-JsonFile {
    param([Parameter(Mandatory)] [string]$Path)
    return ConvertTo-NativeObject -InputObject (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
}

function Escape-ODataString {
    param([string]$Value)
    return $Value.Replace("'", "''")
}

function Invoke-GraphJson {
    param(
        [Parameter(Mandatory)] [ValidateSet("GET", "POST", "PATCH")] [string]$Method,
        [Parameter(Mandatory)] [string]$Uri,
        [object]$Body
    )

    $params = @{
        Method      = $Method
        Uri         = $Uri
        ErrorAction = "Stop"
    }

    if ($PSBoundParameters.ContainsKey("Body")) {
        $params.Body = ($Body | ConvertTo-Json -Depth 50)
        $params.ContentType = "application/json"
    }

    return Invoke-MgGraphRequest @params
}

function Read-YesNo {
    param(
        [Parameter(Mandatory)] [string]$Prompt,
        [bool]$Default = $true
    )

    if ($Force) { return $Default }

    $suffix = if ($Default) { "[Y/n]" } else { "[y/N]" }
    while ($true) {
        $answer = Read-Host "$Prompt $suffix"
        if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
        switch -Regex ($answer.Trim()) {
            "^(y|yes)$" { return $true }
            "^(n|no)$"  { return $false }
            default     { Write-Host "Enter yes or no." -ForegroundColor Yellow }
        }
    }
}

function Read-List {
    param(
        [Parameter(Mandatory)] [string]$Prompt,
        [string[]]$Default = @()
    )

    if ($Force) { return $Default }

    $defaultText = if ($Default.Count -gt 0) { " Default: $($Default -join ',')" } else { "" }
    $raw = Read-Host "$Prompt$defaultText"
    if ([string]::IsNullOrWhiteSpace($raw)) { return $Default }
    return @($raw.Split(",") | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function New-MailNickname {
    param([string]$DisplayName)
    $base = ($DisplayName -replace "[^A-Za-z0-9]", "")
    if ([string]::IsNullOrWhiteSpace($base)) { $base = "group" }
    if ($base.Length -gt 40) { $base = $base.Substring(0, 40) }
    return "$base$((New-Guid).Guid.Substring(0, 8))"
}

function Get-GroupByDisplayName {
    param([string]$DisplayName)
    $filter = [Uri]::EscapeDataString("displayName eq '$(Escape-ODataString $DisplayName)'")
    $result = Invoke-GraphJson -Method GET -Uri "$GraphBaseUri/groups?`$filter=$filter&`$select=id,displayName"
    return @($result.value)
}

function Ensure-Group {
    param([Parameter(Mandatory)] [hashtable]$Definition)

    $existing = @(Get-GroupByDisplayName -DisplayName $Definition.displayName)
    if ($existing.Count -gt 1) {
        throw "Multiple groups named '$($Definition.displayName)' exist. Rename one or resolve manually."
    }
    if ($existing.Count -eq 1) {
        Write-Host "Using group: $($Definition.displayName) ($($existing[0].id))"
        return $existing[0].id
    }

    $body = @{
        displayName     = $Definition.displayName
        description     = $Definition.description
        mailEnabled     = $false
        mailNickname    = New-MailNickname -DisplayName $Definition.displayName
        securityEnabled = $true
    }

    if ($PSCmdlet.ShouldProcess($Definition.displayName, "Create support security group")) {
        $created = Invoke-GraphJson -Method POST -Uri "$GraphBaseUri/groups" -Body $body
        Write-Host "Created group: $($Definition.displayName) ($($created.id))" -ForegroundColor Green
        return $created.id
    }

    return "00000000-0000-0000-0000-000000000000"
}

function Resolve-SupportGroups {
    param([object[]]$Definitions)

    $map = @{}
    foreach ($definition in $Definitions) {
        $map[$definition.key] = Ensure-Group -Definition $definition
    }
    return $map
}

function Get-PolicyInputs {
    param([hashtable]$ManifestPolicy)

    $inputs = @{}
    if (-not $ManifestPolicy.Contains("inputs")) { return $inputs }

    foreach ($input in @($ManifestPolicy.inputs)) {
        if ($input.type -eq "stringArray") {
            $values = Read-List -Prompt $input.prompt
            if ($input.required -and $values.Count -eq 0) {
                throw "Required input '$($input.key)' was not provided."
            }
            $inputs[$input.key] = @($values)
            continue
        }

        $value = if ($Force) { "" } else { Read-Host $input.prompt }
        if ($input.required -and [string]::IsNullOrWhiteSpace($value)) {
            throw "Required input '$($input.key)' was not provided."
        }
        $inputs[$input.key] = $value
    }

    return $inputs
}

function Resolve-TokenString {
    param(
        [string]$Value,
        [hashtable]$GroupMap,
        [hashtable]$InputMap
    )

    if ($Value -match "^\{\{group:([^}]+)\}\}$") {
        $key = $Matches[1]
        if (-not $GroupMap.ContainsKey($key)) { throw "Unknown group token: $Value" }
        return $GroupMap[$key]
    }
    if ($Value -match "^\{\{input:([^}]+)\}\}$") {
        $key = $Matches[1]
        if (-not $InputMap.ContainsKey($key)) { throw "Unknown input token: $Value" }
        return $InputMap[$key]
    }

    return $Value
}

function Resolve-Tokens {
    param(
        [object]$Value,
        [hashtable]$GroupMap,
        [hashtable]$InputMap
    )

    if ($null -eq $Value) { return $null }

    if ($Value -is [string]) {
        return Resolve-TokenString -Value $Value -GroupMap $GroupMap -InputMap $InputMap
    }

    if ($Value -is [System.Collections.IDictionary]) {
        $hash = @{}
        foreach ($key in $Value.Keys) {
            $hash[$key] = Resolve-Tokens -Value $Value[$key] -GroupMap $GroupMap -InputMap $InputMap
        }
        return $hash
    }

    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @($Value)
        if ($items.Count -eq 1 -and $items[0] -is [string] -and $items[0] -match "^\{\{input:([^}]+)\}\}$") {
            return @(Resolve-TokenString -Value $items[0] -GroupMap $GroupMap -InputMap $InputMap)
        }

        $resolved = @()
        foreach ($item in $items) {
            $resolved += Resolve-Tokens -Value $item -GroupMap $GroupMap -InputMap $InputMap
        }
        return $resolved
    }

    return $Value
}

function Remove-ReadOnlyPolicyFields {
    param([hashtable]$Policy)

    foreach ($key in @("@odata.context", "@odata.id", "@odata.editLink", "id", "templateId", "createdDateTime", "modifiedDateTime", "deletedDateTime", "partialEnablementStrategy", "#microsoft.graph.restore")) {
        if ($Policy.Contains($key)) { $Policy.Remove($key) }
    }
    return $Policy
}

function Get-CaPolicyByDisplayName {
    param([Parameter(Mandatory)] [string]$DisplayName)
    $filter = [Uri]::EscapeDataString("displayName eq '$(Escape-ODataString $DisplayName)'")
    $result = Invoke-GraphJson -Method GET -Uri "$GraphBaseUri/identity/conditionalAccess/policies?`$filter=$filter"
    return @($result.value)
}

function Upsert-CaPolicy {
    param([Parameter(Mandatory)] [hashtable]$Policy)

    $Policy["state"] = $ReportOnlyState
    $Policy = Remove-ReadOnlyPolicyFields -Policy $Policy
    $displayName = $Policy["displayName"]

    $json = $Policy | ConvertTo-Json -Depth 50
    if ($json -match "\{\{[^}]+\}\}") {
        throw "Unresolved placeholder found in $displayName."
    }

    $existing = @(Get-CaPolicyByDisplayName -DisplayName $displayName)
    if ($existing.Count -gt 1) {
        throw "Multiple Conditional Access policies named '$displayName' exist. Resolve duplicates before continuing."
    }

    if ($existing.Count -eq 1) {
        if ($PSCmdlet.ShouldProcess($displayName, "Update Conditional Access policy as report-only")) {
            Invoke-GraphJson -Method PATCH -Uri "$GraphBaseUri/identity/conditionalAccess/policies/$($existing[0].id)" -Body $Policy | Out-Null
            Write-Host "Updated report-only policy: $displayName" -ForegroundColor Green
        }
        return
    }

    if ($PSCmdlet.ShouldProcess($displayName, "Create Conditional Access policy as report-only")) {
        Invoke-GraphJson -Method POST -Uri "$GraphBaseUri/identity/conditionalAccess/policies" -Body $Policy | Out-Null
        Write-Host "Created report-only policy: $displayName" -ForegroundColor Green
    }
}

function Connect-GraphOnce {
    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        throw "Microsoft.Graph.Authentication is not installed. Run: Install-Module Microsoft.Graph -Scope CurrentUser"
    }

    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

    $setGraphOption = Get-Command Set-MgGraphOption -ErrorAction SilentlyContinue
    if ($null -ne $setGraphOption) {
        if ($setGraphOption.Parameters.ContainsKey("EnableLoginByWAM")) {
            Set-MgGraphOption -EnableLoginByWAM $true -ErrorAction SilentlyContinue | Out-Null
        }
        elseif ($setGraphOption.Parameters.ContainsKey("DisableLoginByWAM")) {
            Set-MgGraphOption -DisableLoginByWAM $false -ErrorAction SilentlyContinue | Out-Null
        }
    }

    $scopes = @(
        "Policy.ReadWrite.ConditionalAccess",
        "Policy.Read.All",
        "Directory.Read.All",
        "Group.ReadWrite.All"
    )

    $connectParams = @{
        Scopes       = $scopes
        ContextScope = "Process"
        NoWelcome    = $true
    }
    if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
        $connectParams.TenantId = $TenantId
    }

    Write-Host "Connecting to Microsoft Graph once. Use the WAM sign-in window when prompted." -ForegroundColor Cyan
    Connect-MgGraph @connectParams
    $context = Get-MgContext
    Write-Host "Connected tenant: $($context.TenantId)"
    Write-Host "Connected account: $($context.Account)"
}

$manifest = Read-JsonFile -Path $ManifestPath
if ([string]::IsNullOrWhiteSpace($GraphBaseUri)) {
    $GraphBaseUri = $manifest.graphBaseUri
}
$ReportOnlyState = $manifest.reportOnlyState

Connect-GraphOnce

$groupMap = Resolve-SupportGroups -Definitions (Read-JsonFile -Path $SupportGroupsPath)

foreach ($policyEntry in @($manifest.policies)) {
    if ($PolicyId.Count -gt 0 -and $PolicyId -notcontains $policyEntry.id) {
        continue
    }
    if (-not $policyEntry.installByDefault -and -not $IncludeTenantSpecific) {
        Write-Host "Skipping tenant-specific policy $($policyEntry.id). Use -IncludeTenantSpecific to include it." -ForegroundColor DarkYellow
        continue
    }

    $policyPath = Join-Path $RepoRoot $policyEntry.file
    $policy = Read-JsonFile -Path $policyPath

    Write-Host ""
    Write-Host "$($policyEntry.id): $($policy.displayName)" -ForegroundColor Cyan
    Write-Host "Defense: $($policyEntry.primaryDefense)"
    if (-not (Read-YesNo -Prompt "Create/update this policy in report-only mode?" -Default $true)) {
        Write-Host "Skipped: $($policy.displayName)" -ForegroundColor Yellow
        continue
    }

    $inputMap = Get-PolicyInputs -ManifestPolicy $policyEntry
    $resolvedPolicy = Resolve-Tokens -Value $policy -GroupMap $groupMap -InputMap $inputMap
    Upsert-CaPolicy -Policy $resolvedPolicy
}

Write-Host ""
Write-Host "Finished. All created/updated policies were left in report-only state: $ReportOnlyState" -ForegroundColor Green
