#Requires -Version 5.1

# WinLynis - Audit de posture de sécurité Windows (MVP)
# Compatible Windows PowerShell 5.1 et PowerShell 7+
# Lecture seule par défaut - aucune modification du système n'est effectuée.

$script:ModuleRoot = $PSScriptRoot
$script:ModuleVersion = '1.1.0'
$script:RunCache = @{}
$script:TempDirectory = $null
$script:LogBuffer = New-Object 'System.Collections.Generic.List[string]'
$script:OsInfo = $null

#region Helpers génériques

function Write-WlynLog {
    [CmdletBinding()]
    param(
        [string]$Level,
        [string]$Message
    )

    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    [void]$script:LogBuffer.Add($line)
}

function Write-WlynTextFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Content
    )

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Test-WlynIsAdmin {
    [CmdletBinding()]
    param()

    if ($env:OS -ne 'Windows_NT') {
        return $false
    }

    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
        return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Get-WlynOsInfo {
    [CmdletBinding()]
    param()

    if ($null -ne $script:OsInfo) {
        return $script:OsInfo
    }

    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $build = 0
    [void][int]::TryParse([string]$os.BuildNumber, [ref]$build)

    $productType = 1
    try {
        $productType = [int]$os.ProductType
    }
    catch {
        $productType = 1
    }

    $osProfile = 'Unknown'
    if ($productType -eq 1) {
        if ($build -ge 22000) {
            $osProfile = 'Win11'
        }
        elseif ($build -ge 10240) {
            $osProfile = 'Win10'
        }
        else {
            $osProfile = 'WinLegacy'
        }
    }
    else {
        if ($build -ge 20348) {
            $osProfile = 'Server2022'
        }
        elseif ($build -ge 17763) {
            $osProfile = 'Server2019'
        }
        elseif ($build -ge 14393) {
            $osProfile = 'Server2016'
        }
        else {
            $osProfile = 'ServerLegacy'
        }
    }

    $script:OsInfo = [pscustomobject]@{
        Profile      = $osProfile
        Build        = $build
        Version      = [string]$os.Version
        Caption      = [string]$os.Caption
        ProductType  = $productType
        Architecture = [string]$os.OSArchitecture
        Is64Bit      = [Environment]::Is64BitOperatingSystem
    }
    return $script:OsInfo
}

function ConvertTo-WlynDateTime {
    [CmdletBinding()]
    param([AllowNull()]$Value)

    if ($null -eq $Value) {
        return $null
    }
    if ($Value -is [datetime]) {
        return $Value
    }

    $text = ([string]$Value).Trim()
    if ($text.Length -eq 0) {
        return $null
    }

    if ($text -match '^\d{14}\.\d{6}[+-]\d{3}$') {
        try {
            return [System.Management.ManagementDateTimeConverter]::ToDateTime($text)
        }
        catch {
            Write-Verbose 'Conversion DMTF indisponible, tentative de lecture de date standard.'
        }
    }

    try {
        return [datetime]::Parse($text, [System.Globalization.CultureInfo]::InvariantCulture)
    }
    catch {
        return $null
    }
}

function ConvertTo-WlynDisplayValue {
    [CmdletBinding()]
    param([AllowNull()]$Value)

    if ($null -eq $Value) {
        return '(null)'
    }
    if ($Value -is [bool]) {
        if ($Value) { return 'True' }
        return 'False'
    }
    if ($Value -is [array]) {
        return (($Value | ForEach-Object { [string]$_ }) -join ', ')
    }
    if ($Value -is [pscustomobject] -or $Value -is [hashtable]) {
        try {
            return ($Value | ConvertTo-Json -Compress -Depth 5)
        }
        catch {
            return [string]$Value
        }
    }
    return [string]$Value
}

function Format-WlynExpected {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Expected)

    $operator = ''
    if ($Expected.PSObject.Properties['operator']) {
        $operator = [string]$Expected.operator
    }
    $value = $null
    if ($Expected.PSObject.Properties['value']) {
        $value = $Expected.value
    }

    switch ($operator.ToLowerInvariant()) {
        'equals' {
            return ('= {0}' -f (ConvertTo-WlynDisplayValue $value))
        }
        'not_equals' {
            return ('<> {0}' -f (ConvertTo-WlynDisplayValue $value))
        }
        'in' {
            return ('dans [{0}]' -f ((@($value) | ForEach-Object { [string]$_ }) -join ', '))
        }
        'not_in' {
            return ('hors [{0}]' -f ((@($value) | ForEach-Object { [string]$_ }) -join ', '))
        }
        'gte' {
            return ('>= {0}' -f (ConvertTo-WlynDisplayValue $value))
        }
        'lte' {
            return ('<= {0}' -f (ConvertTo-WlynDisplayValue $value))
        }
        'gt' {
            return ('> {0}' -f (ConvertTo-WlynDisplayValue $value))
        }
        'lt' {
            return ('< {0}' -f (ConvertTo-WlynDisplayValue $value))
        }
        'between' {
            return ('entre {0} et {1}' -f $Expected.min, $Expected.max)
        }
        'ends_with' {
            return ('se termine par {0}' -f (ConvertTo-WlynDisplayValue $value))
        }
        'contains' {
            return ('contient {0}' -f (ConvertTo-WlynDisplayValue $value))
        }
        default {
            return ('{0} {1}' -f $operator, (ConvertTo-WlynDisplayValue $value))
        }
    }
}

function Test-WlynComparison {
    [CmdletBinding()]
    param(
        [AllowNull()]$Actual,
        [Parameter(Mandatory = $true)][string]$Operator,
        [AllowNull()]$ExpectedValue,
        [AllowNull()]$Min,
        [AllowNull()]$Max
    )

    switch ($Operator.ToLowerInvariant()) {
        'equals' {
            return ($Actual -eq $ExpectedValue)
        }
        'not_equals' {
            return ($Actual -ne $ExpectedValue)
        }
        'in' {
            return (@($ExpectedValue) -contains $Actual)
        }
        'not_in' {
            return (-not (@($ExpectedValue) -contains $Actual))
        }
        'gte' {
            return ([double]$Actual -ge [double]$ExpectedValue)
        }
        'lte' {
            return ([double]$Actual -le [double]$ExpectedValue)
        }
        'gt' {
            return ([double]$Actual -gt [double]$ExpectedValue)
        }
        'lt' {
            return ([double]$Actual -lt [double]$ExpectedValue)
        }
        'between' {
            return (([double]$Actual -ge [double]$Min) -and ([double]$Actual -le [double]$Max))
        }
        'ends_with' {
            return ([string]$Actual).EndsWith([string]$ExpectedValue, [System.StringComparison]::OrdinalIgnoreCase)
        }
        'contains' {
            if ($Actual -is [string]) {
                return ($Actual.IndexOf([string]$ExpectedValue, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
            }
            return (@($Actual) -contains $ExpectedValue)
        }
        default {
            throw "Opérateur de comparaison non supporté : $Operator"
        }
    }
}

function New-WlynOutcome {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Crée uniquement un objet en mémoire, aucune modification système.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('PASS', 'FAIL', 'WARN', 'NA', 'ERROR')][string]$Status,
        [AllowNull()][string]$Actual = '',
        [AllowNull()][string]$Expected = '',
        [AllowNull()][string]$Detail = ''
    )

    return [pscustomobject]@{
        Status   = $Status
        Actual   = $Actual
        Expected = $Expected
        Detail   = $Detail
    }
}

function Get-WlynRegistryValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return @{ Exists = $false; Value = $null }
    }

    $item = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
    $property = $item.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return @{ Exists = $false; Value = $null }
    }

    return @{ Exists = $true; Value = $property.Value }
}

#endregion

#region Catalogue

function Get-WinLynisCatalog {
    <#
    .SYNOPSIS
        Charge le catalogue déclaratif WinLynis.
    .DESCRIPTION
        Retourne l'objet catalogue complet (métadonnées, catégories et contrôles).
    .PARAMETER CatalogPath
        Chemin optionnel vers un autre fichier controls.json.
    #>
    [CmdletBinding()]
    param([string]$CatalogPath)

    if ([string]::IsNullOrWhiteSpace($CatalogPath)) {
        $CatalogPath = Join-Path (Join-Path $script:ModuleRoot 'catalog') 'controls.json'
    }

    if (-not (Test-Path -LiteralPath $CatalogPath)) {
        throw "Catalogue WinLynis introuvable : $CatalogPath"
    }

    try {
        $raw = Get-Content -LiteralPath $CatalogPath -Raw -Encoding UTF8 -ErrorAction Stop
        $catalog = $raw | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Impossible de lire le catalogue JSON $CatalogPath : $($_.Exception.Message)"
    }

    if ($null -eq $catalog -or $null -eq $catalog.controls) {
        throw "Catalogue WinLynis invalide : propriété 'controls' absente."
    }

    return $catalog
}

#endregion

#region Collecteurs de politique locale

function Get-WlynWorkingDirectory {
    [CmdletBinding()]
    param()

    $directory = [string]$script:TempDirectory
    if ([string]::IsNullOrWhiteSpace($directory) -or -not (Test-Path -LiteralPath $directory)) {
        throw "Répertoire de travail WinLynis indisponible pour l'export temporaire."
    }
    return $directory
}

function Get-WlynSeceditData {
    [CmdletBinding()]
    param()

    if ($script:RunCache.ContainsKey('secedit')) {
        return $script:RunCache['secedit']
    }

    $workingDir = Get-WlynWorkingDirectory
    $tempFile = Join-Path $workingDir ('WinLynis-secedit-' + [guid]::NewGuid().ToString('N') + '.inf')
    try {
        & secedit.exe /export /cfg ('"' + $tempFile + '"') /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit.exe a retourné le code $LASTEXITCODE"
        }
        if (-not (Test-Path -LiteralPath $tempFile)) {
            throw 'Le fichier exporté par secedit est introuvable.'
        }

        $content = [System.IO.File]::ReadAllText($tempFile)
        $section = ''
        $data = @{}
        foreach ($line in ($content -split "`r?`n")) {
            $trimmed = $line.Trim()
            if ($trimmed.Length -eq 0 -or $trimmed.StartsWith(';')) {
                continue
            }
            if ($trimmed.StartsWith('[') -and $trimmed.EndsWith(']')) {
                $section = $trimmed.Substring(1, $trimmed.Length - 2).Trim()
                continue
            }
            if ($section -ieq 'System Access') {
                $separator = $trimmed.IndexOf('=')
                if ($separator -gt 0) {
                    $key = $trimmed.Substring(0, $separator).Trim()
                    $rawValue = $trimmed.Substring($separator + 1).Trim()
                    $number = 0
                    if ([int]::TryParse($rawValue, [ref]$number)) {
                        $data[$key] = $number
                    }
                    else {
                        $data[$key] = $rawValue
                    }
                }
            }
        }

        $script:RunCache['secedit'] = $data
        return $data
    }
    finally {
        if (Test-Path -LiteralPath $tempFile) {
            Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
        }
    }
}

function ConvertFrom-WlynAuditSettingValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][int]$Value)

    switch ($Value) {
        0 { return 'No Auditing' }
        1 { return 'Success' }
        2 { return 'Failure' }
        3 { return 'Success and Failure' }
        4 { return 'No Auditing' }
        default { return "Unknown($Value)" }
    }
}

function Test-WlynAuditRequirement {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][int]$SettingValue,
        [Parameter(Mandatory = $true)][string]$Required
    )

    $hasSuccess = (($SettingValue -band 1) -ne 0)
    $hasFailure = (($SettingValue -band 2) -ne 0)

    switch ($Required.Trim()) {
        'Success and Failure' { return ($hasSuccess -and $hasFailure) }
        'Success'             { return $hasSuccess }
        'Failure'             { return $hasFailure }
        'No Auditing'         { return ((-not $hasSuccess) -and (-not $hasFailure)) }
        default               { return $false }
    }
}

function Get-WlynAuditPolicyMap {
    [CmdletBinding()]
    param()

    if ($script:RunCache.ContainsKey('auditpol')) {
        return $script:RunCache['auditpol']
    }

    # auditpol /backup produit un CSV dont la dernière colonne "Setting Value" est numérique
    # (0/4 = No Auditing, 1 = Success, 2 = Failure, 3 = Success and Failure). L'en-tête et
    # les colonnes textuelles peuvent être localisés : ils ne sont jamais interprétés.
    $workingDir = Get-WlynWorkingDirectory
    $tempFile = Join-Path $workingDir ('WinLynis-auditpol-' + [guid]::NewGuid().ToString('N') + '.csv')
    try {
        $backupOutput = @(& auditpol.exe /backup ('/file:"' + $tempFile + '"') 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol.exe /backup a retourné le code $LASTEXITCODE : $($backupOutput -join ' ')"
        }
        if (-not (Test-Path -LiteralPath $tempFile)) {
            throw 'Le fichier de sauvegarde auditpol est introuvable.'
        }

        $rawLines = @(Get-Content -LiteralPath $tempFile -ErrorAction Stop)
        $cleanLines = @($rawLines | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        if ($cleanLines.Count -lt 2) {
            throw 'Fichier auditpol vide ou sans ligne de données.'
        }

        $header = @('Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion', 'Value')
        $rows = @($cleanLines | Select-Object -Skip 1 | ConvertFrom-Csv -Header $header -ErrorAction Stop)
        $map = @{}
        foreach ($row in $rows) {
            $guid = (([string]$row.Guid).Trim().Trim('{', '}')).ToLowerInvariant()
            if ($guid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
                continue
            }
            $valueText = ([string]$row.Value).Trim()
            if ($valueText -notmatch '^[0-4]$') {
                continue
            }
            # Les lignes par-utilisateur portent un SID comme cible ; on ne garde que la
            # politique système (cible textuelle, éventuellement localisée).
            if (([string]$row.Target).Trim() -match '^S-1-') {
                continue
            }
            if ($map.ContainsKey($guid)) {
                continue
            }
            $settingValue = [int]$valueText
            $map[$guid] = @{
                Guid       = $guid
                Value      = $settingValue
                Raw        = "SettingValue=$settingValue"
                Normalized = (ConvertFrom-WlynAuditSettingValue -Value $settingValue)
            }
        }

        if ($map.Count -eq 0) {
            throw "Aucune politique d’audit exploitable dans le fichier auditpol /backup."
        }

        $script:RunCache['auditpol'] = $map
        return $map
    }
    finally {
        if (Test-Path -LiteralPath $tempFile) {
            Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
        }
    }
}

#endregion

#region Collecteurs PowerShell / CIM

function Get-WlynDefenderStatusCache {
    [CmdletBinding()]
    param()

    if ($script:RunCache.ContainsKey('mpstatus')) {
        return $script:RunCache['mpstatus']
    }

    try {
        $null = Get-Command -Name Get-MpComputerStatus -ErrorAction Stop
        $data = Get-MpComputerStatus -ErrorAction Stop
        $script:RunCache['mpstatus'] = @{ Ok = $true; Data = $data }
    }
    catch {
        $script:RunCache['mpstatus'] = @{ Ok = $false; Error = $_.Exception.Message }
    }
    return $script:RunCache['mpstatus']
}

function Get-WlynDefenderPreferenceCache {
    [CmdletBinding()]
    param()

    if ($script:RunCache.ContainsKey('mppreference')) {
        return $script:RunCache['mppreference']
    }

    try {
        $null = Get-Command -Name Get-MpPreference -ErrorAction Stop
        $data = Get-MpPreference -ErrorAction Stop
        $script:RunCache['mppreference'] = @{ Ok = $true; Data = $data }
    }
    catch {
        $script:RunCache['mppreference'] = @{ Ok = $false; Error = $_.Exception.Message }
    }
    return $script:RunCache['mppreference']
}

function Get-WlynDeviceGuardCache {
    [CmdletBinding()]
    param()

    if ($script:RunCache.ContainsKey('deviceguard')) {
        return $script:RunCache['deviceguard']
    }

    try {
        $data = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop
        $script:RunCache['deviceguard'] = @{ Ok = $true; Data = $data }
    }
    catch {
        $script:RunCache['deviceguard'] = @{ Ok = $false; Error = $_.Exception.Message }
    }
    return $script:RunCache['deviceguard']
}

function Get-WlynEditionIdCache {
    [CmdletBinding()]
    param()

    if ($script:RunCache.ContainsKey('editionid')) {
        return $script:RunCache['editionid']
    }

    $edition = ''
    try {
        $value = Get-WlynRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'EditionID'
        if ($value.Exists -and $null -ne $value.Value) {
            $edition = [string]$value.Value
        }
    }
    catch {
        $edition = ''
    }
    $script:RunCache['editionid'] = $edition
    return $edition
}

function Get-WlynFirewallProfilesCache {
    [CmdletBinding()]
    param()

    if ($script:RunCache.ContainsKey('firewall')) {
        return $script:RunCache['firewall']
    }

    try {
        $data = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        $script:RunCache['firewall'] = @{ Ok = $true; Data = $data }
    }
    catch {
        $script:RunCache['firewall'] = @{ Ok = $false; Error = $_.Exception.Message }
    }
    return $script:RunCache['firewall']
}

function Invoke-WlynRegistryControl {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Control)

    $expected = $Control.expected
    $expectedText = Format-WlynExpected -Expected $expected
    try {
        $res = Get-WlynRegistryValue -Path ([string]$Control.target.path) -Name ([string]$Control.target.name)
    }
    catch {
        return New-WlynOutcome -Status 'WARN' -Actual 'Lecture impossible' -Expected $expectedText `
            -Detail "Lecture du registre impossible : $($_.Exception.Message)"
    }

    if (-not $res.Exists) {
        $missingStatus = 'FAIL'
        if ($expected.PSObject.Properties['missing']) {
            $missingStatus = ([string]$expected.missing).ToUpperInvariant()
            if ($missingStatus -notin @('PASS', 'FAIL', 'WARN', 'NA')) {
                $missingStatus = 'FAIL'
            }
        }
        return New-WlynOutcome -Status $missingStatus -Actual '(absent)' -Expected $expectedText -Detail 'Valeur absente dans le registre.'
    }

    $passed = Test-WlynComparison -Actual $res.Value -Operator ([string]$expected.operator) `
        -ExpectedValue $expected.value -Min $expected.min -Max $expected.max
    $actualText = ConvertTo-WlynDisplayValue $res.Value

    if ($passed) {
        return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Valeur conforme.'
    }
    return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'Valeur non conforme.'
}

function Invoke-WlynCimControl {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Control)

    $target = $Control.target
    $expected = $Control.expected
    $expectedText = ('CIM {0} / propriété {1} {2}' -f $target.class, $expected.property, (Format-WlynExpected -Expected $expected))

    $params = @{
        ClassName   = [string]$target.class
        ErrorAction = 'Stop'
    }
    if ($target.PSObject.Properties['namespace'] -and -not [string]::IsNullOrWhiteSpace([string]$target.namespace)) {
        $params['Namespace'] = [string]$target.namespace
    }
    if ($target.PSObject.Properties['filter'] -and -not [string]::IsNullOrWhiteSpace([string]$target.filter)) {
        $params['Filter'] = [string]$target.filter
    }

    try {
        $instances = @(Get-CimInstance @params)
    }
    catch {
        return New-WlynOutcome -Status 'WARN' -Actual 'Lecture impossible' -Expected $expectedText `
            -Detail "Lecture CIM impossible : $($_.Exception.Message)"
    }
    if ($target.PSObject.Properties['match'] -and $null -ne $target.match) {
        $match = $target.match
        $instances = @($instances | Where-Object {
            $property = $_.PSObject.Properties[[string]$match.property]
            if ($null -eq $property) { return $false }
            return (Test-WlynComparison -Actual $property.Value -Operator ([string]$match.operator) -ExpectedValue $match.value)
        })
    }

    if ($instances.Count -eq 0) {
        return New-WlynOutcome -Status 'WARN' -Actual '(introuvable)' -Expected $expectedText -Detail 'Aucune instance CIM correspondante.'
    }

    $instance = $instances[0]
    $propertyName = [string]$expected.property
    $valueProperty = $instance.PSObject.Properties[$propertyName]
    if ($null -eq $valueProperty) {
        return New-WlynOutcome -Status 'WARN' -Actual '(propriété absente)' -Expected $expectedText -Detail "La propriété CIM $propertyName n'est pas exposée."
    }

    $actualValue = $valueProperty.Value
    $actualText = ConvertTo-WlynDisplayValue $actualValue
    $passed = Test-WlynComparison -Actual $actualValue -Operator ([string]$expected.operator) -ExpectedValue $expected.value

    $identity = ''
    if ($instance.PSObject.Properties['SID'] -and $null -ne $instance.SID) {
        $identity = " (SID $($instance.SID))"
    }
    elseif ($instance.PSObject.Properties['Caption'] -and $null -ne $instance.Caption) {
        $identity = " ($($instance.Caption))"
    }

    if ($passed) {
        return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail "Instance CIM conforme$identity."
    }
    return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail "Instance CIM non conforme$identity."
}

function Invoke-WlynSeceditControl {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Control)

    try {
        $data = Get-WlynSeceditData
    }
    catch {
        return New-WlynOutcome -Status 'WARN' -Actual 'Indisponible' -Expected 'Export secedit de la politique locale' `
            -Detail "Export secedit impossible : $($_.Exception.Message)"
    }

    $actualParts = New-Object 'System.Collections.Generic.List[string]'
    $expectedParts = New-Object 'System.Collections.Generic.List[string]'
    $failures = New-Object 'System.Collections.Generic.List[string]'

    foreach ($property in $Control.expected.PSObject.Properties) {
        $key = [string]$property.Name
        $rule = $property.Value
        $expectedText = '{0} {1}' -f $key, (Format-WlynExpected -Expected $rule)
        [void]$expectedParts.Add($expectedText)

        if (-not $data.ContainsKey($key)) {
            [void]$actualParts.Add("$key=(absent)")
            [void]$failures.Add("$key (absent)")
            continue
        }

        $value = $data[$key]
        [void]$actualParts.Add("$key=$value")
        $passed = Test-WlynComparison -Actual $value -Operator ([string]$rule.operator) `
            -ExpectedValue $rule.value -Min $rule.min -Max $rule.max
        if (-not $passed) {
            [void]$failures.Add("$key=$value")
        }
    }

    $actualText = ($actualParts.ToArray() -join '; ')
    $expectedText = ($expectedParts.ToArray() -join '; ')
    if ($failures.Count -eq 0) {
        return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Politique locale conforme.'
    }
    return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText `
        -Detail ("Valeurs non conformes : {0}" -f ($failures.ToArray() -join '; '))
}

function Invoke-WlynAuditPolControl {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Control)

    $expectedParts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($subcategory in @($Control.target.subcategories)) {
        [void]$expectedParts.Add(('{0}: {1}' -f $subcategory.name, $subcategory.required))
    }
    $expectedText = ($expectedParts.ToArray() -join '; ')

    try {
        $map = Get-WlynAuditPolicyMap
    }
    catch {
        return New-WlynOutcome -Status 'WARN' -Actual 'Indisponible' -Expected $expectedText `
            -Detail "Lecture auditpol impossible : $($_.Exception.Message)"
    }

    $actualParts = New-Object 'System.Collections.Generic.List[string]'
    $failures = New-Object 'System.Collections.Generic.List[string]'
    $unknown = New-Object 'System.Collections.Generic.List[string]'

    foreach ($subcategory in @($Control.target.subcategories)) {
        $guid = (([string]$subcategory.guid).Trim().Trim('{', '}')).ToLowerInvariant()
        if (-not $map.ContainsKey($guid)) {
            [void]$unknown.Add([string]$subcategory.name)
            continue
        }
        $entry = $map[$guid]
        [void]$actualParts.Add(('{0}: {1} (SettingValue={2})' -f $subcategory.name, $entry.Normalized, $entry.Value))
        if (-not (Test-WlynAuditRequirement -SettingValue ([int]$entry.Value) -Required ([string]$subcategory.required))) {
            [void]$failures.Add([string]$subcategory.name)
        }
    }

    $actualText = if ($actualParts.Count -gt 0) { $actualParts.ToArray() -join '; ' } else { '(aucune sous-catégorie trouvée)' }

    if ($failures.Count -gt 0) {
        return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText `
            -Detail ("Sous-catégorie(s) non conforme(s) : {0}" -f ($failures.ToArray() -join ', '))
    }
    if ($unknown.Count -gt 0) {
        return New-WlynOutcome -Status 'WARN' -Actual $actualText -Expected $expectedText `
            -Detail ("Sous-catégorie(s) absente(s) de la sortie auditpol : {0}" -f ($unknown.ToArray() -join ', '))
    }
    return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail "Stratégie d’audit avancée conforme."
}

function Invoke-WlynPowerShellCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Control)

    $collector = [string]$Control.target.collector
    $expected = $Control.expected

    switch ($collector) {
        'os_build_minimum' {
            $os = Get-WlynOsInfo
            $thresholdProperty = $expected.PSObject.Properties[$os.Profile]
            if ($null -eq $thresholdProperty) {
                return New-WlynOutcome -Status 'NA' -Actual "$($os.Profile) build $($os.Build)" `
                    -Expected 'Seuil de build par OS' -Detail 'Aucun seuil défini pour ce profil OS.'
            }
            $minimum = [int]$thresholdProperty.Value
            $expectedText = "Build $($os.Profile) >= $minimum"
            $actualText = "$($os.Profile) build $($os.Build) (version $($os.Version))"
            if ($os.Build -ge $minimum) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Build conforme au seuil minimal.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'Build inférieur au seuil minimal retenu.'
        }

        'latest_hotfix_age' {
            $maxDays = [int]$expected.max_days
            $expectedText = "Dernier correctif daté il y a <= $maxDays jours"
            $latestDate = $null
            $latestId = ''

            try {
                $fixes = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop)
                foreach ($fix in $fixes) {
                    $date = ConvertTo-WlynDateTime -Value $fix.InstalledOn
                    if ($null -ne $date -and ($null -eq $latestDate -or $date -gt $latestDate)) {
                        $latestDate = $date
                        $latestId = [string]$fix.HotFixID
                    }
                }
            }
            catch {
                Write-Verbose "Win32_QuickFixEngineering indisponible : $($_.Exception.Message)"
            }

            if ($null -eq $latestDate) {
                try {
                    $hotfixes = @(Get-HotFix -ErrorAction Stop)
                    foreach ($hotfix in $hotfixes) {
                        $date = ConvertTo-WlynDateTime -Value $hotfix.InstalledOn
                        if ($null -ne $date -and ($null -eq $latestDate -or $date -gt $latestDate)) {
                            $latestDate = $date
                            $latestId = [string]$hotfix.HotFixID
                        }
                    }
                }
                catch {
                    Write-Verbose "Get-HotFix indisponible : $($_.Exception.Message)"
                }
            }

            if ($null -eq $latestDate) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Aucun correctif daté détecté' -Expected $expectedText `
                    -Detail 'Impossible de déterminer une date de correctif (Win32_QuickFixEngineering et Get-HotFix sans date exploitable) : état indéterminé, pas un FAIL.'
            }

            $age = [math]::Floor(((Get-Date) - $latestDate).TotalDays)
            $actualText = "Dernier correctif $latestId le $($latestDate.ToString('yyyy-MM-dd')) (il y a $age jours)"
            if ($age -le $maxDays) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Correctif récent détecté.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'Correctif trop ancien ou système non mis à jour.'
        }

        'pending_reboot' {
            $expectedText = 'Aucun redémarrage en attente'
            $sources = New-Object 'System.Collections.Generic.List[string]'
            $checks = @(
                @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'; Label = 'CBS RebootPending' },
                @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'; Label = 'WindowsUpdate RebootRequired' }
            )
            foreach ($check in $checks) {
                if (Test-Path -LiteralPath $check.Path) {
                    [void]$sources.Add($check.Label)
                }
            }
            $pendingFileRename = Get-WlynRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations'
            if ($pendingFileRename.Exists -and $null -ne $pendingFileRename.Value) {
                $pendingOperations = @($pendingFileRename.Value | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
                if ($pendingOperations.Count -gt 0) {
                    [void]$sources.Add('PendingFileRenameOperations')
                }
            }

            $pending = ($sources.Count -gt 0)
            if ($pending) {
                return New-WlynOutcome -Status 'FAIL' -Actual ("En attente : {0}" -f ($sources.ToArray() -join ', ')) `
                    -Expected $expectedText -Detail 'Un redémarrage est requis pour finaliser les opérations en cours.'
            }
            return New-WlynOutcome -Status 'PASS' -Actual 'Aucun redémarrage en attente' -Expected $expectedText -Detail 'Aucun marqueur de redémarrage en attente.'
        }

        'defender_status_property' {
            $propertyName = [string]$Control.target.property
            $expectedText = "$propertyName $(Format-WlynExpected -Expected $expected)"
            $cache = Get-WlynDefenderStatusCache
            if (-not $cache.Ok) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Indisponible' -Expected $expectedText `
                    -Detail "Microsoft Defender non disponible ou inaccessible : $($cache.Error)"
            }
            $property = $cache.Data.PSObject.Properties[$propertyName]
            if ($null -eq $property -or $null -eq $property.Value) {
                return New-WlynOutcome -Status 'WARN' -Actual '(propriété absente)' -Expected $expectedText `
                    -Detail "La propriété $propertyName n'est pas exposée par cette version de Defender."
            }
            $actualValue = $property.Value
            $actualText = ConvertTo-WlynDisplayValue $actualValue
            $passed = Test-WlynComparison -Actual $actualValue -Operator ([string]$expected.operator) -ExpectedValue $expected.value
            if ($passed) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'État Defender conforme.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'État Defender non conforme.'
        }

        'defender_asr' {
            $rules = @($Control.target.rules)
            $minBlocked = [int]$expected.min_blocked
            $blockAction = [int]$expected.block_action
            $expectedText = "Au moins $minBlocked règles ASR en Block (action $blockAction)"

            $cache = Get-WlynDefenderPreferenceCache
            if (-not $cache.Ok) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Indisponible' -Expected $expectedText `
                    -Detail "Get-MpPreference inaccessible : $($cache.Error)"
            }
            $preferences = $cache.Data
            $idsProperty = $preferences.PSObject.Properties['AttackSurfaceReductionRules_Ids']
            $actionsProperty = $preferences.PSObject.Properties['AttackSurfaceReductionRules_Actions']
            if ($null -eq $idsProperty -and $null -eq $actionsProperty) {
                return New-WlynOutcome -Status 'WARN' -Actual 'ASR non exposé' -Expected $expectedText `
                    -Detail 'Les propriétés ASR ne sont pas exposées par Get-MpPreference sur ce système.'
            }

            $ids = @()
            if ($null -ne $idsProperty -and $null -ne $idsProperty.Value) { $ids = @($idsProperty.Value) }
            $actions = @()
            if ($null -ne $actionsProperty -and $null -ne $actionsProperty.Value) { $actions = @($actionsProperty.Value) }

            $blockedCount = 0
            $detailParts = New-Object 'System.Collections.Generic.List[string]'
            foreach ($rule in $rules) {
                $ruleId = ([string]$rule.id).ToLowerInvariant()
                $foundAction = $null
                for ($i = 0; $i -lt $ids.Count; $i++) {
                    if (([string]$ids[$i]).ToLowerInvariant() -eq $ruleId) {
                        if ($i -lt $actions.Count) {
                            $foundAction = [int]$actions[$i]
                        }
                        else {
                            $foundAction = -1
                        }
                        break
                    }
                }
                $state = 'absent'
                if ($null -ne $foundAction) {
                    switch ($foundAction) {
                        0 { $state = 'Disabled' }
                        1 { $state = 'Block'; $blockedCount++ }
                        2 { $state = 'Audit' }
                        6 { $state = 'Warn' }
                        default { $state = "action=$foundAction" }
                    }
                }
                [void]$detailParts.Add(('{0}: {1}' -f $rule.name, $state))
            }

            $actualText = "$blockedCount/$($rules.Count) règles principales en Block"
            if ($blockedCount -ge $minBlocked) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText `
                    -Detail ($detailParts.ToArray() -join '; ')
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText `
                -Detail ($detailParts.ToArray() -join '; ')
        }

        'defender_cloud' {
            $expectedMap = [int]$expected.MAPSReporting
            $expectedConsent = [int]$expected.SubmitSamplesConsent
            $expectedText = "MAPSReporting=$expectedMap ; SubmitSamplesConsent=$expectedConsent"
            $cache = Get-WlynDefenderPreferenceCache
            if (-not $cache.Ok) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Indisponible' -Expected $expectedText `
                    -Detail "Get-MpPreference inaccessible : $($cache.Error)"
            }
            $preferences = $cache.Data
            $mapsProperty = $preferences.PSObject.Properties['MAPSReporting']
            $consentProperty = $preferences.PSObject.Properties['SubmitSamplesConsent']
            if ($null -eq $mapsProperty -or $null -eq $consentProperty) {
                return New-WlynOutcome -Status 'WARN' -Actual '(propriétés absentes)' -Expected $expectedText `
                    -Detail 'Les préférences de protection cloud ne sont pas exposées.'
            }
            $actualMap = [int]$mapsProperty.Value
            $actualConsent = [int]$consentProperty.Value
            $actualText = "MAPSReporting=$actualMap ; SubmitSamplesConsent=$actualConsent"
            if ($actualMap -eq $expectedMap -and $actualConsent -eq $expectedConsent) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Protection cloud conforme.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'Protection cloud non conforme.'
        }

        'bitlocker_system' {
            $expectedText = "ProtectionStatus=$($expected.protection_status) ; VolumeStatus=$($expected.volume_status) ; protecteurs >= $($expected.key_protectors_min)"
            try {
                $null = Get-Command -Name Get-BitLockerVolume -ErrorAction Stop
            }
            catch {
                return New-WlynOutcome -Status 'NA' -Actual 'Module BitLocker indisponible' -Expected $expectedText `
                    -Detail "Le module BitLocker n’est pas disponible sur ce système."
            }
            try {
                $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
            }
            catch {
                return New-WlynOutcome -Status 'WARN' -Actual 'Lecture impossible' -Expected $expectedText `
                    -Detail "Lecture BitLocker impossible : $($_.Exception.Message)"
            }
            if ($null -eq $volume) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Volume système introuvable' -Expected $expectedText `
                    -Detail 'Aucun volume BitLocker retourné pour le volume système.'
            }
            $protectionStatus = [string]$volume.ProtectionStatus
            $volumeStatus = [string]$volume.VolumeStatus
            $percentage = [string]$volume.EncryptionPercentage
            $protectors = 0
            if ($volume.PSObject.Properties['KeyProtector'] -and $null -ne $volume.KeyProtector) {
                $protectors = @($volume.KeyProtector).Count
            }
            $actualText = "ProtectionStatus=$protectionStatus ; VolumeStatus=$volumeStatus ; chiffrement=$percentage% ; protecteurs=$protectors"

            $passed = ($protectionStatus -eq [string]$expected.protection_status) -and
                      ($volumeStatus -eq [string]$expected.volume_status) -and
                      ($protectors -ge [int]$expected.key_protectors_min)
            if ($passed) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Volume système protégé par BitLocker.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText `
                -Detail "BitLocker n’est pas entièrement actif/protégé sur le volume système."
        }

        'secure_boot' {
            $wanted = [bool]$expected.enabled
            $expectedText = "Secure Boot activé : $wanted"
            try {
                $registryValue = Get-WlynRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name 'UEFISecureBootEnabled'
                if ($registryValue.Exists) {
                    $enabled = ([int]$registryValue.Value -eq 1)
                    $source = 'registre UEFI'
                }
                else {
                    try {
                        $enabled = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
                        $source = 'Confirm-SecureBootUEFI'
                    }
                    catch {
                        return New-WlynOutcome -Status 'FAIL' -Actual 'Indisponible' -Expected $expectedText `
                            -Detail 'Secure Boot non supporté ou firmware UEFI indisponible (BIOS hérité ?).'
                    }
                }
            }
            catch {
                return New-WlynOutcome -Status 'WARN' -Actual 'Lecture impossible' -Expected $expectedText `
                    -Detail "Lecture de l’état Secure Boot impossible : $($_.Exception.Message)"
            }
            $actualText = "Secure Boot=$enabled (source: $source)"
            if ($enabled -eq $wanted) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'État Secure Boot conforme.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'Secure Boot doit être activé dans le firmware UEFI.'
        }

        'device_guard' {
            $service = $Control.target.service
            $isVbsTarget = ($service -eq 'vbs')
            if ($isVbsTarget) {
                $expectedText = 'VirtualizationBasedSecurityStatus = 2 (running)'
            }
            else {
                $serviceCode = [int]$service
                $expectedText = "SecurityServicesRunning contient $serviceCode"
            }

            # Credential Guard (service 1) n'est licencié que sur Enterprise/Education et éditions serveur.
            if (-not $isVbsTarget -and $serviceCode -eq 1) {
                $editionId = Get-WlynEditionIdCache
                $entitledEditions = @(
                    'Enterprise', 'EnterpriseN', 'EnterpriseS', 'EnterpriseSN', 'EnterpriseEval', 'EnterpriseNEval',
                    'EnterpriseSEval', 'EnterpriseG', 'EnterpriseGN', 'Education', 'EducationN', 'IoTEnterprise'
                )
                if (-not [string]::IsNullOrWhiteSpace($editionId) -and ($entitledEditions -notcontains $editionId)) {
                    return New-WlynOutcome -Status 'NA' -Actual "EditionID=$editionId" -Expected $expectedText `
                        -Detail "Credential Guard n'est pas pris en charge sur cette édition Windows (Enterprise ou Education requis)."
                }
            }

            $cache = Get-WlynDeviceGuardCache
            if (-not $cache.Ok) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Indisponible' -Expected $expectedText `
                    -Detail "Win32_DeviceGuard non accessible : $($cache.Error)"
            }
            $deviceGuard = $cache.Data

            $availableProperty = $deviceGuard.PSObject.Properties['AvailableSecurityProperties']
            $available = @()
            if ($null -ne $availableProperty -and $null -ne $availableProperty.Value) {
                $available = @($availableProperty.Value | ForEach-Object { [int]$_ })
            }
            $hasAvailableInfo = ($available.Count -gt 0)
            # Bit 0x1 = Base Virtualization Support (disponible dans Win32_DeviceGuard.AvailableSecurityProperties).
            $virtualizationAvailable = (-not $hasAvailableInfo) -or ($available -contains 1)
            if ($hasAvailableInfo) { $availableText = '[' + ($available -join ', ') + ']' } else { $availableText = '(non exposé)' }

            $statusProperty = $deviceGuard.PSObject.Properties['VirtualizationBasedSecurityStatus']
            $vbsStatus = $null
            if ($null -ne $statusProperty -and $null -ne $statusProperty.Value) {
                $vbsStatus = [int]$statusProperty.Value
            }
            if ($null -ne $vbsStatus) { $vbsText = [string]$vbsStatus } else { $vbsText = '(absent)' }

            if ($isVbsTarget) {
                if ($null -eq $vbsStatus) {
                    return New-WlynOutcome -Status 'WARN' -Actual '(propriété absente)' -Expected $expectedText `
                        -Detail 'VirtualizationBasedSecurityStatus absent.'
                }
                $labels = @{ 0 = 'Not enabled'; 1 = 'Enabled, not running'; 2 = 'Running' }
                $label = 'Unknown'
                if ($labels.ContainsKey($vbsStatus)) { $label = $labels[$vbsStatus] }
                $actualText = "VirtualizationBasedSecurityStatus=$vbsStatus ($label) ; AvailableSecurityProperties=$availableText"
                $passed = (($vbsStatus -eq 2) -eq [bool]$expected.running)
                if ($passed) {
                    return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail "VBS en cours d'exécution."
                }
                if (-not $virtualizationAvailable) {
                    return New-WlynOutcome -Status 'NA' -Actual $actualText -Expected $expectedText `
                        -Detail "Virtualisation matérielle non exposée (AvailableSecurityProperties=$availableText) : VBS non applicable sur cette VM."
                }
                return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail "VBS n'est pas en cours d'exécution."
            }

            $running = @()
            $runningProperty = $deviceGuard.PSObject.Properties['SecurityServicesRunning']
            if ($null -ne $runningProperty -and $null -ne $runningProperty.Value) {
                $running = @($runningProperty.Value | ForEach-Object { [int]$_ })
            }
            $names = New-Object 'System.Collections.Generic.List[string]'
            foreach ($code in $running) {
                switch ($code) {
                    1 { [void]$names.Add('Credential Guard') }
                    2 { [void]$names.Add('HVCI') }
                    3 { [void]$names.Add('System Guard') }
                    4 { [void]$names.Add('SMM Firmware Measurement') }
                    default { [void]$names.Add("service=$code") }
                }
            }
            $actualText = "SecurityServicesRunning=[$($running -join ', ')] ($($names.ToArray() -join ', ')) ; VBS=$vbsText ; AvailableSecurityProperties=$availableText"
            $isRunning = ($running -contains $serviceCode)
            $passed = ($isRunning -eq [bool]$expected.running)
            if ($passed) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Service VBS demandé actif.'
            }
            if (-not $virtualizationAvailable) {
                return New-WlynOutcome -Status 'NA' -Actual $actualText -Expected $expectedText `
                    -Detail "Virtualisation matérielle non exposée (AvailableSecurityProperties=$availableText) : service VBS non applicable sur cette VM."
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText `
                -Detail "Le service VBS demandé n'est pas en cours d'exécution."
        }

        'firewall_enabled' {
            $expectedText = 'Enabled=True sur les 3 profils de pare-feu'
            $cache = Get-WlynFirewallProfilesCache
            if (-not $cache.Ok) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Indisponible' -Expected $expectedText `
                    -Detail "Get-NetFirewallProfile inaccessible : $($cache.Error)"
            }
            $firewallProfiles = @($cache.Data)
            if ($firewallProfiles.Count -eq 0) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Aucun profil' -Expected $expectedText -Detail 'Aucun profil de pare-feu retourné.'
            }
            $parts = New-Object 'System.Collections.Generic.List[string]'
            $allEnabled = $true
            foreach ($firewallProfile in $firewallProfiles) {
                $enabled = ([string]$firewallProfile.Enabled -eq 'True')
                if (-not $enabled) { $allEnabled = $false }
                [void]$parts.Add(('{0}={1}' -f $firewallProfile.Name, $enabled))
            }
            $actualText = ($parts.ToArray() -join '; ')
            if ($allEnabled) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Pare-feu actif sur tous les profils.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'Au moins un profil de pare-feu est désactivé.'
        }

        'firewall_inbound_block' {
            $expectedText = 'DefaultInboundAction=Block sur les 3 profils de pare-feu'
            $cache = Get-WlynFirewallProfilesCache
            if (-not $cache.Ok) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Indisponible' -Expected $expectedText `
                    -Detail "Get-NetFirewallProfile inaccessible : $($cache.Error)"
            }
            $firewallProfiles = @($cache.Data)
            if ($firewallProfiles.Count -eq 0) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Aucun profil' -Expected $expectedText -Detail 'Aucun profil de pare-feu retourné.'
            }
            $parts = New-Object 'System.Collections.Generic.List[string]'
            $allBlock = $true
            foreach ($firewallProfile in $firewallProfiles) {
                $action = [string]$firewallProfile.DefaultInboundAction
                if ($action -ne 'Block') { $allBlock = $false }
                [void]$parts.Add(('{0}={1}' -f $firewallProfile.Name, $action))
            }
            $actualText = ($parts.ToArray() -join '; ')
            if ($allBlock) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Action entrante par défaut conforme.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'Au moins un profil autorise le trafic entrant par défaut.'
        }

        'smb1_disabled' {
            $expectedText = 'mrxsmb10 absent ou Start=4 ; SMB1 serveur absent ou 0'
            $driver = Get-WlynRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' -Name 'Start'
            $server = Get-WlynRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1'

            $driverOk = $true
            $driverText = 'absent'
            if ($driver.Exists) {
                $driverText = "Start=$($driver.Value)"
                $driverOk = ([int]$driver.Value -eq 4)
            }
            $serverOk = $true
            $serverText = 'absent'
            if ($server.Exists) {
                $serverText = "SMB1=$($server.Value)"
                $serverOk = ([int]$server.Value -eq 0)
            }
            $actualText = "mrxsmb10=$driverText ; SMB1=$serverText"
            if ($driverOk -and $serverOk) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'SMBv1 désactivé.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'SMBv1 semble encore activé.'
        }

        'smb_signing' {
            $expectedText = 'RequireSecuritySignature=1 côté client ET serveur'
            $client = Get-WlynRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -Name 'RequireSecuritySignature'
            $server = Get-WlynRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'RequireSecuritySignature'

            $clientText = '(absent)'
            $clientOk = $false
            if ($client.Exists) { $clientText = [string]$client.Value; $clientOk = ([int]$client.Value -eq 1) }
            $serverText = '(absent)'
            $serverOk = $false
            if ($server.Exists) { $serverText = [string]$server.Value; $serverOk = ([int]$server.Value -eq 1) }

            $actualText = "Client=$clientText ; Serveur=$serverText"
            if ($clientOk -and $serverOk) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Signature SMB obligatoire côté client et serveur.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'Signature SMB non obligatoire sur au moins un côté.'
        }

        'smb_guest_auth' {
            $expectedAllowed = [bool]$expected.insecure_guest_allowed
            $expectedText = "EnableInsecureGuestLogons=$expectedAllowed"
            $allowed = $false
            $source = ''
            $determined = $true
            try {
                $config = Get-SmbClientConfiguration -ErrorAction Stop
                $property = $config.PSObject.Properties['EnableInsecureGuestLogons']
                if ($null -eq $property) { throw 'Propriété EnableInsecureGuestLogons absente.' }
                $allowed = [bool]$property.Value
                $source = 'Get-SmbClientConfiguration'
            }
            catch {
                $policy = Get-WlynRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' -Name 'AllowInsecureGuestAuth'
                $systemValue = Get-WlynRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -Name 'AllowInsecureGuestAuth'
                if ($policy.Exists) {
                    $allowed = ([int]$policy.Value -eq 1)
                    $source = 'registre politique'
                }
                elseif ($systemValue.Exists) {
                    $allowed = ([int]$systemValue.Value -eq 1)
                    $source = 'registre système'
                }
                else {
                    $determined = $false
                    $source = 'état indéterminé'
                }
            }
            if (-not $determined) {
                return New-WlynOutcome -Status 'WARN' -Actual 'Indéterminé' -Expected $expectedText `
                    -Detail "Impossible de déterminer l’état effectif des connexions invité SMB (Get-SmbClientConfiguration inaccessible et aucune valeur de registre explicite)."
            }
            $actualText = "EnableInsecureGuestLogons=$allowed (source: $source)"
            if ($allowed -eq $expectedAllowed) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Connexions invité SMB non sécurisées désactivées.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'Connexions invité SMB non sécurisées autorisées.'
        }

        'rdp_nla' {
            $expectedText = 'RDP désactivé OU UserAuthentication=1 (NLA)'
            $denyValue = Get-WlynRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections'
            if ($denyValue.Exists -and [int]$denyValue.Value -eq 1) {
                return New-WlynOutcome -Status 'PASS' -Actual 'RDP désactivé (fDenyTSConnections=1)' -Expected $expectedText `
                    -Detail 'RDP est désactivé ; NLA sans objet.'
            }
            $nlaValue = Get-WlynRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication'
            $nlaOn = $nlaValue.Exists -and ([int]$nlaValue.Value -eq 1)
            $nlaText = '(absent)'
            if ($nlaValue.Exists) { $nlaText = [string]$nlaValue.Value }
            $actualText = "RDP actif ou non désactivé ; UserAuthentication=$nlaText"
            if ($nlaOn) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'NLA est requis pour RDP.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'RDP est actif sans NLA obligatoire.'
        }

        'local_admins_count' {
            $maxMembers = [int]$expected.max_members
            $groupSid = 'S-1-5-32-544'
            if ($Control.target.PSObject.Properties['group_sid'] -and -not [string]::IsNullOrWhiteSpace([string]$Control.target.group_sid)) {
                $groupSid = [string]$Control.target.group_sid
            }
            $expectedText = "<= $maxMembers membres dans le groupe $groupSid"
            $members = @()
            $source = ''
            try {
                $group = Get-CimInstance -ClassName Win32_Group -Filter "LocalAccount=True AND SID='$groupSid'" -ErrorAction Stop
                if ($null -eq $group) {
                    throw "Groupe local $groupSid introuvable via CIM."
                }
                $members = @(Get-CimAssociatedInstance -InputObject $group -Association Win32_GroupUser -ErrorAction Stop)
                $source = 'CIM Win32_GroupUser'
            }
            catch {
                try {
                    $members = @(Get-LocalGroupMember -SID $groupSid -ErrorAction Stop)
                    $source = 'Get-LocalGroupMember'
                }
                catch {
                    return New-WlynOutcome -Status 'WARN' -Actual 'Lecture impossible' -Expected $expectedText `
                        -Detail "Impossible d’énumérer les membres du groupe ${groupSid} : $($_.Exception.Message)"
                }
            }
            $count = @($members).Count
            $names = @($members | ForEach-Object {
                $name = ''
                if ($_.PSObject.Properties['Name'] -and $null -ne $_.Name) { $name = [string]$_.Name }
                elseif ($_.PSObject.Properties['Caption'] -and $null -ne $_.Caption) { $name = [string]$_.Caption }
                $name
            } | Where-Object { $_.Length -gt 0 })
            $actualText = "$count membre(s)"
            if ($names.Count -gt 0) {
                $actualText = "$count membre(s) : $($names -join ', ')"
            }
            if ($count -le $maxMembers) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail "Source : $source."
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText `
                -Detail "Trop de membres dans le groupe administrateurs local (source : $source)."
        }

        'ps_module_logging' {
            $expectedText = "EnableModuleLogging=1 ; ModuleNames['*']='*'"
            $enable = Get-WlynRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' -Name 'EnableModuleLogging'
            $wildcard = Get-WlynRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' -Name '*'

            $enableText = '(absent)'
            $enableOk = $false
            if ($enable.Exists) { $enableText = [string]$enable.Value; $enableOk = ([int]$enable.Value -eq 1) }
            $wildcardText = '(absent)'
            $wildcardOk = $false
            if ($wildcard.Exists -and [string]$wildcard.Value -eq '*') { $wildcardText = '*'; $wildcardOk = $true }
            elseif ($wildcard.Exists) { $wildcardText = [string]$wildcard.Value }

            $actualText = "EnableModuleLogging=$enableText ; ModuleNames[*]=$wildcardText"
            if ($enableOk -and $wildcardOk) {
                return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Journalisation des modules PowerShell active pour tous les modules.'
            }
            return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText -Detail 'Journalisation des modules PowerShell incomplète.'
        }

        'event_log_sizes' {
            $expectedParts = New-Object 'System.Collections.Generic.List[string]'
            $actualParts = New-Object 'System.Collections.Generic.List[string]'
            $nonCompliant = New-Object 'System.Collections.Generic.List[string]'
            $unreadable = New-Object 'System.Collections.Generic.List[string]'

            foreach ($property in $expected.PSObject.Properties) {
                $logName = [string]$property.Name
                $minimumKb = [int]$property.Value
                [void]$expectedParts.Add("$logName >= $minimumKb Ko")
                try {
                    $log = Get-WinEvent -ListLog $logName -ErrorAction Stop
                    $sizeKb = [int][math]::Round(($log.MaximumSizeInBytes / 1KB), 0)
                    [void]$actualParts.Add("$logName=$sizeKb Ko")
                    if ($sizeKb -lt $minimumKb) {
                        [void]$nonCompliant.Add($logName)
                    }
                }
                catch {
                    [void]$actualParts.Add("$logName=(indisponible)")
                    [void]$unreadable.Add($logName)
                }
            }

            $expectedText = ($expectedParts.ToArray() -join '; ')
            $actualText = ($actualParts.ToArray() -join '; ')
            if ($nonCompliant.Count -gt 0) {
                return New-WlynOutcome -Status 'FAIL' -Actual $actualText -Expected $expectedText `
                    -Detail ("Journal(aux) trop petit(s) : {0}" -f ($nonCompliant.ToArray() -join ', '))
            }
            if ($unreadable.Count -gt 0) {
                return New-WlynOutcome -Status 'WARN' -Actual $actualText -Expected $expectedText `
                    -Detail ("Journal(aux) illisible(s) : {0}" -f ($unreadable.ToArray() -join ', '))
            }
            return New-WlynOutcome -Status 'PASS' -Actual $actualText -Expected $expectedText -Detail 'Tailles des journaux conformes.'
        }

        default {
            return New-WlynOutcome -Status 'ERROR' -Actual '' -Expected '' -Detail "Collecteur inconnu : $collector"
        }
    }
}

#endregion

#region Moteur d'évaluation

function Get-WlynControlVerification {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Control)

    if ($Control.PSObject.Properties['verification'] -and -not [string]::IsNullOrWhiteSpace([string]$Control.verification)) {
        return [string]$Control.verification
    }

    switch (([string]$Control.method).ToLowerInvariant()) {
        'registry' {
            return "Get-ItemProperty -LiteralPath '$($Control.target.path)' -Name '$($Control.target.name)'"
        }
        'cim' {
            return "Get-CimInstance -ClassName $($Control.target.class) -Filter `"$($Control.target.filter)`""
        }
        'secedit' {
            return 'secedit /export /cfg <OutputDir>\WinLynis-secedit-*.inf /areas SECURITYPOLICY /quiet'
        }
        'auditpol' {
            return 'auditpol /backup /file:<OutputDir>\WinLynis-auditpol-*.csv (colonnes Subcategory GUID + Setting Value)'
        }
        'powershell' {
            return "Collecteur WinLynis : $($Control.target.collector)"
        }
        default {
            return [string]$Control.method
        }
    }
}

function Read-WlynExclusionProfile {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Profil d'exclusion introuvable : $Path"
    }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
        $profileData = $raw | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Profil d'exclusion JSON invalide ($Path) : $($_.Exception.Message)"
    }
    if ($null -eq $profileData) {
        throw "Profil d'exclusion JSON vide ($Path)."
    }

    $name = ''
    if ($profileData.PSObject.Properties['name'] -and $null -ne $profileData.name) { $name = [string]$profileData.name }
    $description = ''
    if ($profileData.PSObject.Properties['description'] -and $null -ne $profileData.description) { $description = [string]$profileData.description }

    $excludeIds = @()
    if ($profileData.PSObject.Properties['exclude_ids'] -and $null -ne $profileData.exclude_ids) {
        $excludeIds = @($profileData.exclude_ids | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_.Length -gt 0 })
    }
    $excludeCategories = @()
    if ($profileData.PSObject.Properties['exclude_categories'] -and $null -ne $profileData.exclude_categories) {
        $excludeCategories = @($profileData.exclude_categories | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_.Length -gt 0 })
    }
    $excludeSeverity = @()
    if ($profileData.PSObject.Properties['exclude_severity'] -and $null -ne $profileData.exclude_severity) {
        $excludeSeverity = @($profileData.exclude_severity | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_.Length -gt 0 })
    }

    return [pscustomobject]@{
        name              = $name
        description       = $description
        exclude_ids       = @($excludeIds)
        exclude_categories = @($excludeCategories)
        exclude_severity  = @($excludeSeverity)
    }
}

function Invoke-WlynControl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Control,
        [Parameter(Mandatory = $true)]$OsInfo,
        [Parameter(Mandatory = $true)][bool]$IsAdmin
    )

    $status = 'ERROR'
    $actual = ''
    $expectedText = ''
    $detail = ''
    $verification = Get-WlynControlVerification -Control $Control
    $requiresAdmin = $false
    if ($Control.PSObject.Properties['requires_admin']) {
        $requiresAdmin = [bool]$Control.requires_admin
    }

    try {
        $targets = @($Control.os_target)
        if ($targets -notcontains $OsInfo.Profile) {
            $status = 'NA'
            $actual = $OsInfo.Profile
            $expectedText = ($targets -join ', ')
            $detail = "Contrôle non applicable à l'OS détecté ($($OsInfo.Profile))."
        }
        elseif ($requiresAdmin -and -not $IsAdmin) {
            $status = 'WARN'
            $actual = 'Droits insuffisants'
            $expectedText = 'Exécution élevée (Administrateur)'
            $detail = "Contrôle nécessitant des droits administrateur : non évalué pour éviter un faux FAIL."
        }
        else {
            $method = ([string]$Control.method).ToLowerInvariant()
            switch ($method) {
                'registry'   { $outcome = Invoke-WlynRegistryControl -Control $Control }
                'cim'        { $outcome = Invoke-WlynCimControl -Control $Control }
                'secedit'    { $outcome = Invoke-WlynSeceditControl -Control $Control }
                'auditpol'   { $outcome = Invoke-WlynAuditPolControl -Control $Control }
                'powershell' { $outcome = Invoke-WlynPowerShellCollector -Control $Control }
                default {
                    $outcome = New-WlynOutcome -Status 'ERROR' -Actual '' -Expected '' -Detail "Méthode inconnue : $($Control.method)"
                }
            }
            $status = [string]$outcome.Status
            $actual = [string]$outcome.Actual
            $expectedText = [string]$outcome.Expected
            $detail = [string]$outcome.Detail
        }
    }
    catch {
        $status = 'ERROR'
        $actual = '(non évalué)'
        if ([string]::IsNullOrWhiteSpace($expectedText)) {
            $expectedText = '(voir définition du contrôle)'
        }
        $detail = "Exception lors de l'évaluation : $($_.Exception.Message)"
    }

    $result = [ordered]@{
        id               = [string]$Control.id
        category         = [string]$Control.category
        title            = [string]$Control.title
        reference        = [string]$Control.reference
        severity         = [string]$Control.severity
        weight           = [int]$Control.weight
        method           = [string]$Control.method
        status           = $status
        actual           = $actual
        expected         = $expectedText
        detail           = $detail
        verification     = $verification
        remediation      = [string]$Control.remediation
        remediation_code = [string]$Control.remediation_code
        os_target        = @($Control.os_target)
        requires_admin   = $requiresAdmin
    }
    return [pscustomobject]$result
}

function Get-WlynStatistics {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()]$Results,
        [Parameter(Mandatory = $true)]$Catalog
    )

    $statusNames = @('PASS', 'FAIL', 'WARN', 'NA', 'ERROR')
    $overallCounts = @{}
    foreach ($name in $statusNames) { $overallCounts[$name] = 0 }

    $categoryMap = @{}
    $categoryOrder = New-Object 'System.Collections.Generic.List[string]'
    foreach ($category in @($Catalog.categories)) {
        $id = [string]$category.id
        $categoryOrder.Add($id)
        $categoryMap[$id] = @{
            Label    = [string]$category.label
            Counts   = @{ PASS = 0; FAIL = 0; WARN = 0; NA = 0; ERROR = 0 }
            Earned   = 0
            Possible = 0
        }
    }

    $globalEarned = 0
    $globalPossible = 0

    foreach ($result in @($Results)) {
        $status = [string]$result.status
        if (-not $overallCounts.ContainsKey($status)) {
            $overallCounts[$status] = 0
        }
        $overallCounts[$status] = [int]$overallCounts[$status] + 1

        $categoryId = [string]$result.category
        if (-not $categoryMap.ContainsKey($categoryId)) {
            $categoryOrder.Add($categoryId)
            $categoryMap[$categoryId] = @{
                Label    = $categoryId
                Counts   = @{ PASS = 0; FAIL = 0; WARN = 0; NA = 0; ERROR = 0 }
                Earned   = 0
                Possible = 0
            }
        }
        $entry = $categoryMap[$categoryId]
        if (-not $entry.ContainsKey('Counts')) { $entry['Counts'] = @{} }
        if (-not $entry['Counts'].ContainsKey($status)) { $entry['Counts'][$status] = 0 }
        $entry['Counts'][$status] = [int]$entry['Counts'][$status] + 1

        if ($status -eq 'PASS' -or $status -eq 'FAIL') {
            $weight = [int]$result.weight
            $entry['Possible'] = [int]$entry['Possible'] + $weight
            $globalPossible += $weight
            if ($status -eq 'PASS') {
                $entry['Earned'] = [int]$entry['Earned'] + $weight
                $globalEarned += $weight
            }
        }
        $categoryMap[$categoryId] = $entry
    }

    $categories = New-Object 'System.Collections.Generic.List[object]'
    foreach ($id in $categoryOrder) {
        $entry = $categoryMap[$id]
        $totalCounts = 0
        foreach ($value in $entry['Counts'].Values) { $totalCounts += [int]$value }
        if ($totalCounts -eq 0) { continue }

        $score = $null
        if ([int]$entry['Possible'] -gt 0) {
            $score = [math]::Round((([double]$entry['Earned'] / [double]$entry['Possible']) * 100.0), 1)
        }
        $countObject = [pscustomobject]@{
            PASS  = [int]$entry['Counts']['PASS']
            FAIL  = [int]$entry['Counts']['FAIL']
            WARN  = [int]$entry['Counts']['WARN']
            NA    = [int]$entry['Counts']['NA']
            ERROR = [int]$entry['Counts']['ERROR']
        }
        $categories.Add([pscustomobject]@{
            category        = $id
            label           = $entry['Label']
            score           = $score
            counts          = $countObject
            earned_weight   = [int]$entry['Earned']
            possible_weight = [int]$entry['Possible']
        })
    }

    $globalScore = $null
    if ($globalPossible -gt 0) {
        $globalScore = [math]::Round((([double]$globalEarned / [double]$globalPossible) * 100.0), 1)
    }

    $globalCountsObject = [pscustomobject]@{
        PASS  = [int]$overallCounts['PASS']
        FAIL  = [int]$overallCounts['FAIL']
        WARN  = [int]$overallCounts['WARN']
        NA    = [int]$overallCounts['NA']
        ERROR = [int]$overallCounts['ERROR']
    }

    return [pscustomobject]@{
        global_score    = $globalScore
        counts          = $globalCountsObject
        earned_weight   = $globalEarned
        possible_weight = $globalPossible
        categories      = @($categories.ToArray())
    }
}

function Get-WlynSeverityRank {
    [CmdletBinding()]
    param([string]$Severity)

    switch ($Severity) {
        'High'   { return 3 }
        'Medium' { return 2 }
        'Low'    { return 1 }
        default  { return 0 }
    }
}

#endregion

#region Baseline / diff

function Read-WlynBaseline {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Fichier baseline introuvable : $Path"
    }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
        $baseline = $raw | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Baseline JSON invalide ($Path) : $($_.Exception.Message)"
    }
    if ($null -eq $baseline -or -not $baseline.PSObject.Properties['results']) {
        throw "Baseline JSON invalide ($Path) : propriété 'results' absente."
    }

    $entries = @($baseline.results)
    if ($entries.Count -eq 0) {
        throw "Baseline JSON invalide ($Path) : aucun résultat dans 'results'."
    }
    $validStatuses = @('PASS', 'FAIL', 'WARN', 'NA', 'ERROR')
    $seenIds = @{}
    foreach ($entry in $entries) {
        if ($null -eq $entry -or -not $entry.PSObject.Properties['id'] -or [string]::IsNullOrWhiteSpace([string]$entry.id)) {
            throw "Baseline JSON invalide ($Path) : résultat sans propriété 'id'."
        }
        if (-not $entry.PSObject.Properties['status'] -or $validStatuses -notcontains [string]$entry.status) {
            throw "Baseline JSON invalide ($Path) : statut absent ou inconnu pour '$([string]$entry.id)'."
        }
        $id = [string]$entry.id
        if ($seenIds.ContainsKey($id)) {
            throw "Baseline JSON invalide ($Path) : identifiant dupliqué '$id'."
        }
        $seenIds[$id] = $true
    }
    return $baseline
}

function Add-WlynDiff {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()]$Results,
        [Parameter(Mandatory = $true)]$Baseline,
        [Parameter(Mandatory = $true)][string]$BaselinePath,
        [AllowNull()]$AfterScore
    )

    $baselineMap = @{}
    foreach ($entry in @($Baseline.results)) {
        $baselineMap[[string]$entry.id] = [string]$entry.status
    }

    $diffCounts = [ordered]@{
        FIXED     = 0
        REGRESSED = 0
        NEW       = 0
        CHANGED   = 0
        UNCHANGED = 0
    }
    $fixedIds = New-Object 'System.Collections.Generic.List[string]'
    $regressedIds = New-Object 'System.Collections.Generic.List[string]'
    $newIds = New-Object 'System.Collections.Generic.List[string]'
    $changedIds = New-Object 'System.Collections.Generic.List[string]'

    foreach ($result in @($Results)) {
        $id = [string]$result.id
        $status = [string]$result.status
        if (-not $baselineMap.ContainsKey($id)) {
            $delta = 'NEW'
            $baselineStatus = ''
        }
        else {
            $baselineStatus = [string]$baselineMap[$id]
            if ($baselineStatus -eq 'FAIL' -and $status -eq 'PASS') {
                $delta = 'FIXED'
            }
            elseif ($baselineStatus -eq 'PASS' -and $status -eq 'FAIL') {
                $delta = 'REGRESSED'
            }
            elseif ($baselineStatus -ne $status) {
                $delta = 'CHANGED'
            }
            else {
                $delta = 'UNCHANGED'
            }
        }
        Add-Member -InputObject $result -NotePropertyName 'baseline_status' -NotePropertyValue $baselineStatus -Force
        Add-Member -InputObject $result -NotePropertyName 'delta' -NotePropertyValue $delta -Force
        $diffCounts[$delta] = [int]$diffCounts[$delta] + 1

        switch ($delta) {
            'FIXED'     { [void]$fixedIds.Add($id) }
            'REGRESSED' { [void]$regressedIds.Add($id) }
            'NEW'       { [void]$newIds.Add($id) }
            'CHANGED'   { [void]$changedIds.Add($id) }
        }
    }

    $baselineDate = ''
    if ($Baseline.PSObject.Properties['scan'] -and $Baseline.scan.PSObject.Properties['completed_at']) {
        $baselineDate = [string]$Baseline.scan.completed_at
    }
    if ([string]::IsNullOrWhiteSpace($baselineDate) -and $Baseline.PSObject.Properties['scan'] -and $Baseline.scan.PSObject.Properties['started_at']) {
        $baselineDate = [string]$Baseline.scan.started_at
    }
    $baselineVersion = ''
    if ($Baseline.PSObject.Properties['version'] -and $null -ne $Baseline.version) {
        $baselineVersion = [string]$Baseline.version
    }

    $beforeScore = $null
    if ($Baseline.PSObject.Properties['score'] -and $null -ne $Baseline.score -and
        $Baseline.score.PSObject.Properties['global_score'] -and $null -ne $Baseline.score.global_score) {
        $beforeScore = [double]$Baseline.score.global_score
    }
    $afterScoreValue = $null
    if ($null -ne $AfterScore) {
        $afterScoreValue = [double]$AfterScore
    }
    $scoreDelta = $null
    if ($null -ne $beforeScore -and $null -ne $afterScoreValue) {
        $scoreDelta = [math]::Round(($afterScoreValue - $beforeScore), 1)
    }

    $baselineIds = @($baselineMap.Keys | Sort-Object)
    $afterIds = @($Results | ForEach-Object { [string]$_.id } | Sort-Object -Unique)
    $commonCount = 0
    foreach ($id in $afterIds) {
        if ($baselineMap.ContainsKey($id)) { $commonCount++ }
    }
    $sameScope = (($baselineIds -join '|') -eq ($afterIds -join '|'))

    return [pscustomobject]@{
        baseline_path         = $BaselinePath
        baseline_version      = $baselineVersion
        baseline_completed_at = $baselineDate
        counts                = [pscustomobject]$diffCounts
        fixed_ids             = @($fixedIds.ToArray())
        regressed_ids         = @($regressedIds.ToArray())
        new_ids               = @($newIds.ToArray())
        changed_ids           = @($changedIds.ToArray())
        score_before          = $beforeScore
        score_after           = $afterScoreValue
        score_delta           = $scoreDelta
        scope                 = [pscustomobject]@{
            before_count = $baselineIds.Count
            after_count  = $afterIds.Count
            common_count = $commonCount
            same_scope   = $sameScope
        }
    }
}

#endregion

#region Sorties

function Show-WlynConsoleReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Payload,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()]$Results,
        [AllowNull()]$BaselineDiff,
        [AllowNull()][string]$JsonPath,
        [AllowNull()][string]$HtmlPath,
        [AllowNull()][string]$LogPath
    )

    $scan = $Payload.scan
    Write-Host ''
    Write-Host ('WinLynis {0} - Audit de posture Windows' -f $Payload.version) -ForegroundColor Cyan
    $adminText = 'Non'
    if ($scan.is_admin) { $adminText = 'Oui' }
    Write-Host ("Hôte : {0} | OS : {1} build {2} ({3}) | PowerShell {4} | Admin : {5}" -f `
        $scan.hostname, $scan.os_profile, $scan.os_build, $scan.os_caption, $scan.powershell, $adminText)
    Write-Host ("Début : {0} | Durée : {1} s" -f $scan.started_at, $scan.duration_seconds)

    if (-not $scan.is_admin) {
        Write-Host '[WARN] Session non élevée : les contrôles nécessitant Administrateur seront marqués WARN (non évalués).' -ForegroundColor Yellow
    }

    if ($scan.filters -and (($scan.filters.categories) -or ($scan.filters.severity))) {
        $parts = New-Object 'System.Collections.Generic.List[string]'
        if ($scan.filters.categories) { [void]$parts.Add(('Catégories: {0}' -f (@($scan.filters.categories) -join ', '))) }
        if ($scan.filters.severity) { [void]$parts.Add(('Sévérités: {0}' -f (@($scan.filters.severity) -join ', '))) }
        Write-Host ("Filtres actifs : {0}" -f ($parts.ToArray() -join ' | ')) -ForegroundColor DarkGray
    }
    if ($scan.exclusions -and $scan.exclusions.excluded_count -gt 0) {
        $profileLabel = ''
        if (-not [string]::IsNullOrWhiteSpace([string]$scan.exclusions.profile_name)) { $profileLabel = " - profil : $($scan.exclusions.profile_name)" }
        Write-Host ("Exclusions : {0} contrôle(s) exclu(s){1} [{2}]" -f `
            $scan.exclusions.excluded_count, $profileLabel, (@($scan.exclusions.excluded_ids) -join ', ')) -ForegroundColor DarkGray
    }

    Write-Host ''
    Write-Host 'Résumé par catégorie' -ForegroundColor White
    Write-Host ('{0,-16} {1,5} {2,5} {3,5} {4,5} {5,5} {6,7}' -f 'Catégorie', 'PASS', 'FAIL', 'WARN', 'NA', 'ERR', 'Score') -ForegroundColor DarkGray

    foreach ($category in @($Payload.score.categories)) {
        $scoreText = 'n/a'
        $scoreColor = 'Gray'
        if ($null -ne $category.score) {
            $scoreText = ('{0:0.0}' -f [double]$category.score)
            if ($category.score -ge 80) { $scoreColor = 'Green' }
            elseif ($category.score -ge 50) { $scoreColor = 'Yellow' }
            else { $scoreColor = 'Red' }
        }
        Write-Host ('{0,-16} {1,5} {2,5} {3,5} {4,5} {5,5} ' -f `
            $category.category, $category.counts.PASS, $category.counts.FAIL, $category.counts.WARN, $category.counts.NA, $category.counts.ERROR) -NoNewline
        Write-Host ('{0,7}' -f $scoreText) -ForegroundColor $scoreColor
    }

    Write-Host ''
    $counts = $Payload.score.counts
    Write-Host ("Résultat global : PASS={0} FAIL={1} WARN={2} NA={3} ERROR={4}" -f `
        $counts.PASS, $counts.FAIL, $counts.WARN, $counts.NA, $counts.ERROR)

    if ($null -eq $Payload.score.global_score) {
        Write-Host 'SCORE GLOBAL : n/a (aucun contrôle PASS/FAIL évalué)' -ForegroundColor Yellow
    }
    else {
        $globalScore = [double]$Payload.score.global_score
        $globalColor = 'Red'
        if ($globalScore -ge 80) { $globalColor = 'Green' }
        elseif ($globalScore -ge 50) { $globalColor = 'Yellow' }
        Write-Host ('SCORE GLOBAL : {0:0.0} / 100  (poids {1}/{2})' -f $globalScore, $Payload.score.earned_weight, $Payload.score.possible_weight) -ForegroundColor $globalColor
    }

    if ($null -ne $BaselineDiff) {
        $bc = $BaselineDiff.counts
        Write-Host ''
        Write-Host ("Comparaison baseline : {0}" -f $BaselineDiff.baseline_path) -ForegroundColor White
        $scoreBefore = 'n/a'
        if ($null -ne $BaselineDiff.score_before) { $scoreBefore = ('{0:0.0}' -f [double]$BaselineDiff.score_before) }
        $scoreAfter = 'n/a'
        if ($null -ne $BaselineDiff.score_after) { $scoreAfter = ('{0:0.0}' -f [double]$BaselineDiff.score_after) }
        $deltaText = 'n/a'
        if ($null -ne $BaselineDiff.score_delta) { $deltaText = ('{0:+0.0;-0.0;0.0}' -f [double]$BaselineDiff.score_delta) }
        Write-Host ("Score : {0} -> {1} (delta {2})" -f $scoreBefore, $scoreAfter, $deltaText) -ForegroundColor Cyan
        if ($BaselineDiff.scope -and -not $BaselineDiff.scope.same_scope) {
            Write-Host ("[WARN] Périmètres différents : baseline {0} contrôle(s), courant {1} ({2} commun(s)) - comparaison du score à interpréter avec prudence." -f `
                $BaselineDiff.scope.before_count, $BaselineDiff.scope.after_count, $BaselineDiff.scope.common_count) -ForegroundColor Yellow
        }
        Write-Host ("FIXED={0} REGRESSED={1} NEW={2} CHANGED={3} UNCHANGED={4}" -f `
            $bc.FIXED, $bc.REGRESSED, $bc.NEW, $bc.CHANGED, $bc.UNCHANGED) -ForegroundColor Cyan
        if (@($BaselineDiff.regressed_ids).Count -gt 0) {
            Write-Host ("REGRESSED : {0}" -f (@($BaselineDiff.regressed_ids) -join ', ')) -ForegroundColor Red
        }
        if (@($BaselineDiff.fixed_ids).Count -gt 0) {
            Write-Host ("FIXED     : {0}" -f (@($BaselineDiff.fixed_ids) -join ', ')) -ForegroundColor Green
        }
        if (@($BaselineDiff.new_ids).Count -gt 0) {
            Write-Host ("NEW       : {0}" -f (@($BaselineDiff.new_ids) -join ', ')) -ForegroundColor Cyan
        }
    }

    Write-Host ''
    $failures = @($Results | Where-Object { $_.status -eq 'FAIL' } | Sort-Object -Property `
        @{ Expression = { Get-WlynSeverityRank -Severity $_.severity }; Descending = $true },
        @{ Expression = { [int]$_.weight }; Descending = $true },
        @{ Expression = { $_.id }; Descending = $false })

    if ($failures.Count -eq 0) {
        Write-Host 'Aucun FAIL détecté sur les contrôles évalués.' -ForegroundColor Green
    }
    else {
        Write-Host ("Top FAIL ({0} au total, 10 premiers)" -f $failures.Count) -ForegroundColor White
        $top = @($failures | Select-Object -First 10)
        foreach ($failure in $top) {
            $color = 'Gray'
            switch ($failure.severity) {
                'High'   { $color = 'Red' }
                'Medium' { $color = 'Yellow' }
                'Low'    { $color = 'Cyan' }
            }
            Write-Host ("[{0,-6}] {1} {2} - {3}" -f $failure.severity.ToUpperInvariant(), $failure.id, $failure.category, $failure.title) -ForegroundColor $color
            Write-Host ("         Observé : {0}" -f $failure.actual) -ForegroundColor DarkGray
            Write-Host ("         Attendu : {0}" -f $failure.expected) -ForegroundColor DarkGray
            Write-Host ("         Vérif.  : {0}" -f $failure.verification) -ForegroundColor DarkGray
        }
        if ($failures.Count -gt $top.Count) {
            Write-Host ("... et {0} autre(s) FAIL dans le rapport." -f ($failures.Count - $top.Count)) -ForegroundColor DarkGray
        }
    }

    Write-Host ''
    if ($JsonPath) { Write-Host ("Rapport JSON : {0}" -f $JsonPath) -ForegroundColor Cyan }
    if ($HtmlPath) { Write-Host ("Rapport HTML : {0}" -f $HtmlPath) -ForegroundColor Cyan }
    if ($LogPath)  { Write-Host ("Journal log  : {0}" -f $LogPath) -ForegroundColor Cyan }
    Write-Host ''
}

function ConvertTo-WlynHtmlJson {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Payload)

    $json = ConvertTo-Json -InputObject $Payload -Depth 12 -Compress
    $json = $json.Replace('&', '\u0026').Replace('<', '\u003c').Replace('>', '\u003e')
    $json = $json.Replace([string][char]0x2028, '\u2028').Replace([string][char]0x2029, '\u2029')
    return $json
}

function Build-WlynHtmlReport {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Payload)

    $templatePath = Join-Path (Join-Path $script:ModuleRoot 'templates') 'report.html'
    if (-not (Test-Path -LiteralPath $templatePath)) {
        throw "Template HTML introuvable : $templatePath"
    }
    $template = Get-Content -LiteralPath $templatePath -Raw -Encoding UTF8 -ErrorAction Stop
    if ($template.IndexOf('__WINLYNIS_DATA_JSON__') -lt 0) {
        throw 'Template HTML invalide : marqueur __WINLYNIS_DATA_JSON__ absent.'
    }
    $jsonForHtml = ConvertTo-WlynHtmlJson -Payload $Payload
    return $template.Replace('__WINLYNIS_DATA_JSON__', $jsonForHtml)
}

#endregion

#region API publique

function Invoke-WinLynis {
    <#
    .SYNOPSIS
        Audit de posture de sécurité Windows (lecture seule) avec scoring, preuves et rapports.
    .DESCRIPTION
        Exécute les contrôles du catalogue WinLynis sur la machine locale, calcule un score
        pondéré 0-100 et produit un résumé console, un JSON horodaté, un HTML autonome
        et un journal texte. Aucune modification du système n'est effectuée. Les seuls
        fichiers créés sont les rapports demandés et les exports temporaires secedit/auditpol
        dans -OutputDir (supprimés immédiatement après lecture).
    .PARAMETER OutputDir
        Dossier de sortie des rapports et des exports temporaires. Défaut : .\reports
    .PARAMETER Format
        All (défaut), Console, Json ou Html.
    .PARAMETER Category
        Filtre sur une ou plusieurs catégories.
    .PARAMETER Severity
        Filtre sur une ou plusieurs sévérités (High, Medium, Low).
    .PARAMETER BaselinePath
        Chemin vers un rapport JSON WinLynis précédent pour calculer le diff (score avant/après,
        FIXED, REGRESSED, NEW, CHANGED, UNCHANGED).
    .PARAMETER ExcludePath
        Profil JSON d'exclusions (alias -ProfilePath) : exclude_ids, exclude_categories,
        exclude_severity, name, description.
    .PARAMETER ExcludeId
        Identifiants de contrôles à exclure du scan (ex: WLYN-NET-007).
    .EXAMPLE
        Import-Module .\WinLynis.psd1
        Invoke-WinLynis -OutputDir C:\Temp\WinLynis -Format All
    .EXAMPLE
        Invoke-WinLynis -Format Console -Category CRYPTO_BOOT,NETWORK_REMOTE
    .EXAMPLE
        Invoke-WinLynis -Format All -ExcludePath .\profiles\exclude.example.json
    .EXAMPLE
        Invoke-WinLynis -Format All -BaselinePath C:\Temp\WinLynis\WinLynis_HOST_20261220-100000.json
    #>
    [CmdletBinding()]
    param(
        [string]$OutputDir,
        [ValidateSet('All', 'Console', 'Json', 'Html')]
        [string]$Format = 'All',
        [ValidateSet('OS_PATCH', 'ACCOUNTS_UAC', 'DEFENDER_ASR', 'CRYPTO_BOOT', 'NETWORK_REMOTE', 'AUDIT_LOGGING')]
        [string[]]$Category,
        [ValidateSet('High', 'Medium', 'Low')]
        [string[]]$Severity,
        [string]$BaselinePath,
        [Alias('ProfilePath')]
        [string]$ExcludePath,
        [string[]]$ExcludeId
    )

    if ($env:OS -ne 'Windows_NT') {
        throw 'WinLynis doit être exécuté sous Windows (Windows PowerShell 5.1 ou PowerShell 7+).'
    }

    $startedAt = Get-Date
    $script:RunCache = @{}
    $script:LogBuffer = New-Object 'System.Collections.Generic.List[string]'
    $script:OsInfo = $null
    $script:TempDirectory = $null

    $isAdmin = Test-WlynIsAdmin
    $osInfo = Get-WlynOsInfo
    $catalog = Get-WinLynisCatalog

    $effectiveOutputDir = $OutputDir
    if ([string]::IsNullOrWhiteSpace($effectiveOutputDir)) {
        $effectiveOutputDir = Join-Path (Get-Location).Path 'reports'
    }
    elseif (-not [System.IO.Path]::IsPathRooted($effectiveOutputDir)) {
        $effectiveOutputDir = Join-Path (Get-Location).Path $effectiveOutputDir
    }
    if ((Test-Path -LiteralPath $effectiveOutputDir) -and -not (Test-Path -LiteralPath $effectiveOutputDir -PathType Container)) {
        throw "-OutputDir pointe vers un fichier et non un dossier : $effectiveOutputDir"
    }

    $resolvedBaseline = $null
    $baselineData = $null
    if (-not [string]::IsNullOrWhiteSpace($BaselinePath)) {
        $resolvedBaseline = $BaselinePath
        if (-not [System.IO.Path]::IsPathRooted($resolvedBaseline)) {
            $resolvedBaseline = Join-Path (Get-Location).Path $resolvedBaseline
        }
        $baselineData = Read-WlynBaseline -Path $resolvedBaseline
    }

    $resolvedExcludePath = $null
    $profileName = ''
    $profileDescription = ''
    $profileExcludeCategories = @()
    $profileExcludeSeverity = @()
    $requestedExcludeIdsList = New-Object 'System.Collections.Generic.List[string]'

    if (-not [string]::IsNullOrWhiteSpace($ExcludePath)) {
        $resolvedExcludePath = $ExcludePath
        if (-not [System.IO.Path]::IsPathRooted($resolvedExcludePath)) {
            $resolvedExcludePath = Join-Path (Get-Location).Path $resolvedExcludePath
        }
        $exclusionProfile = Read-WlynExclusionProfile -Path $resolvedExcludePath
        $profileName = [string]$exclusionProfile.name
        $profileDescription = [string]$exclusionProfile.description
        foreach ($id in @($exclusionProfile.exclude_ids)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$id)) { [void]$requestedExcludeIdsList.Add(([string]$id).Trim()) }
        }
        $profileExcludeCategories = @($exclusionProfile.exclude_categories)
        $profileExcludeSeverity = @($exclusionProfile.exclude_severity)
    }
    if ($ExcludeId -and $ExcludeId.Count -gt 0) {
        foreach ($id in @($ExcludeId)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$id)) { [void]$requestedExcludeIdsList.Add(([string]$id).Trim()) }
        }
    }
    $requestedExcludeIds = @($requestedExcludeIdsList.ToArray() | Select-Object -Unique)

    $allControlIds = @($catalog.controls | ForEach-Object { [string]$_.id })
    $unknownExcludeIds = @($requestedExcludeIds | Where-Object { $allControlIds -notcontains $_ })
    if ($unknownExcludeIds.Count -gt 0) {
        throw "Identifiant(s) de contrôle inconnu(s) dans les exclusions : $($unknownExcludeIds -join ', ')"
    }
    $knownCategories = @($catalog.categories | ForEach-Object { [string]$_.id })
    $unknownExcludeCategories = @($profileExcludeCategories | Where-Object { $knownCategories -notcontains $_ })
    if ($unknownExcludeCategories.Count -gt 0) {
        throw "Catégorie(s) inconnue(s) dans le profil d'exclusion : $($unknownExcludeCategories -join ', ')"
    }
    $validSeverities = @('High', 'Medium', 'Low')
    $unknownExcludeSeverities = @($profileExcludeSeverity | Where-Object { $validSeverities -notcontains $_ })
    if ($unknownExcludeSeverities.Count -gt 0) {
        throw "Sévérité(s) inconnue(s) dans le profil d'exclusion : $($unknownExcludeSeverities -join ', ')"
    }

    Write-WlynLog -Level 'INFO' -Message ("Démarrage WinLynis {0} sur {1} ({2} build {3})" -f $script:ModuleVersion, $env:COMPUTERNAME, $osInfo.Profile, $osInfo.Build)
    Write-WlynLog -Level 'INFO' -Message ("PowerShell {0} | Admin={1} | OutputDir={2}" -f $PSVersionTable.PSVersion.ToString(), $isAdmin, $effectiveOutputDir)
    if ($baselineData) {
        Write-WlynLog -Level 'INFO' -Message ("Baseline chargée : {0}" -f $resolvedBaseline)
    }
    if ($resolvedExcludePath) {
        Write-WlynLog -Level 'INFO' -Message ("Profil d'exclusion chargé : {0} ({1})" -f $resolvedExcludePath, $profileName)
    }

    $selectedControls = @($catalog.controls)
    if ($Category -and $Category.Count -gt 0) {
        $selectedControls = @($selectedControls | Where-Object { $Category -contains $_.category })
    }
    if ($Severity -and $Severity.Count -gt 0) {
        $selectedControls = @($selectedControls | Where-Object { $Severity -contains $_.severity })
    }
    if ($selectedControls.Count -eq 0) {
        throw 'Aucun contrôle ne correspond aux filtres demandés.'
    }

    $excludedApplied = @($selectedControls | Where-Object {
        ($requestedExcludeIds -contains [string]$_.id) -or
        ($profileExcludeCategories -contains [string]$_.category) -or
        ($profileExcludeSeverity -contains [string]$_.severity)
    } | ForEach-Object { [string]$_.id } | Sort-Object -Unique)
    $selectedControls = @($selectedControls | Where-Object { $excludedApplied -notcontains [string]$_.id })
    if ($selectedControls.Count -eq 0) {
        throw 'Tous les contrôles sélectionnés ont été exclus par le profil ou -ExcludeId.'
    }

    $writeJson = ($Format -eq 'All' -or $Format -eq 'Json')
    $writeHtml = ($Format -eq 'All' -or $Format -eq 'Html')
    $writeLog = ($Format -ne 'Console')
    $needsWorkingDirectory = $isAdmin -and (@($selectedControls | Where-Object { $_.method -eq 'secedit' -or $_.method -eq 'auditpol' }).Count -gt 0)

    if ($writeJson -or $writeHtml -or $writeLog -or $needsWorkingDirectory) {
        if (-not (Test-Path -LiteralPath $effectiveOutputDir)) {
            [void](New-Item -ItemType Directory -Path $effectiveOutputDir -Force -ErrorAction Stop)
        }
    }
    $script:TempDirectory = $effectiveOutputDir

    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($control in $selectedControls) {
        $result = Invoke-WlynControl -Control $control -OsInfo $osInfo -IsAdmin $isAdmin
        $results.Add($result)
        Write-WlynLog -Level $result.status -Message ("{0} | {1} | {2} | observe={3} | attendu={4} | {5} | verif={6}" -f `
            $result.id, $result.category, $result.title, $result.actual, $result.expected, $result.detail, $result.verification)
    }

    $statistics = Get-WlynStatistics -Results $results.ToArray() -Catalog $catalog
    $diff = $null
    if ($baselineData) {
        $diff = Add-WlynDiff -Results $results.ToArray() -Baseline $baselineData -BaselinePath $resolvedBaseline -AfterScore $statistics.global_score
    }

    $completedAt = Get-Date
    $duration = [math]::Round(($completedAt - $startedAt).TotalSeconds, 1)

    $filterCategories = @()
    if ($Category) { $filterCategories = @($Category) }
    $filterSeverity = @()
    if ($Severity) { $filterSeverity = @($Severity) }

    $payload = [ordered]@{
        tool           = 'WinLynis'
        version        = $script:ModuleVersion
        schema_version = '1.1'
        scan           = [ordered]@{
            id                    = [guid]::NewGuid().ToString()
            started_at            = $startedAt.ToString('o')
            completed_at          = $completedAt.ToString('o')
            duration_seconds      = $duration
            hostname              = [string]$env:COMPUTERNAME
            os_profile            = $osInfo.Profile
            os_build              = $osInfo.Build
            os_version            = $osInfo.Version
            os_caption            = $osInfo.Caption
            powershell            = $PSVersionTable.PSVersion.ToString()
            is_admin              = $isAdmin
            output_dir            = $effectiveOutputDir
            catalog_control_count = $catalog.controls.Count
            evaluated_count       = $results.Count
            filters               = [pscustomobject]@{
                categories = @($filterCategories)
                severity   = @($filterSeverity)
            }
            exclusions            = [pscustomobject]@{
                profile_name    = $profileName
                profile_path    = $resolvedExcludePath
                description     = $profileDescription
                excluded_count  = $excludedApplied.Count
                excluded_ids    = @($excludedApplied)
            }
        }
        score          = $statistics
        baseline       = $diff
        results        = @($results.ToArray())
    }

    $jsonPath = $null
    $htmlPath = $null
    $logPath = $null

    if ($writeJson -or $writeHtml -or $writeLog) {
        $timestamp = $startedAt.ToString('yyyyMMdd-HHmmss')
        $safeHost = [regex]::Replace([string]$env:COMPUTERNAME, '[^A-Za-z0-9._-]', '_')
        if ([string]::IsNullOrWhiteSpace($safeHost)) { $safeHost = 'host' }
        $baseName = "WinLynis_${safeHost}_${timestamp}"

        if ($writeJson) { $jsonPath = Join-Path $effectiveOutputDir ($baseName + '.json') }
        if ($writeHtml) { $htmlPath = Join-Path $effectiveOutputDir ($baseName + '.html') }
        if ($writeLog)  { $logPath  = Join-Path $effectiveOutputDir ($baseName + '.log') }
    }

    if ($writeJson) {
        $jsonText = ConvertTo-Json -InputObject $payload -Depth 12
        Write-WlynTextFile -Path $jsonPath -Content $jsonText
        Write-WlynLog -Level 'INFO' -Message ("Rapport JSON écrit : {0}" -f $jsonPath)
    }
    if ($writeHtml) {
        $html = Build-WlynHtmlReport -Payload $payload
        Write-WlynTextFile -Path $htmlPath -Content $html
        Write-WlynLog -Level 'INFO' -Message ("Rapport HTML écrit : {0}" -f $htmlPath)
    }
    if ($writeLog) {
        Write-WlynLog -Level 'INFO' -Message ("Fin de l'audit - score global={0} ; PASS={1} FAIL={2} WARN={3} NA={4} ERROR={5}" -f `
            $(if ($null -eq $statistics.global_score) { 'n/a' } else { [string]$statistics.global_score }),
            $statistics.counts.PASS, $statistics.counts.FAIL, $statistics.counts.WARN, $statistics.counts.NA, $statistics.counts.ERROR)
        Write-WlynTextFile -Path $logPath -Content (($script:LogBuffer.ToArray() -join [Environment]::NewLine) + [Environment]::NewLine)
    }

    Show-WlynConsoleReport -Payload $payload -Results $results.ToArray() -BaselineDiff $diff `
        -JsonPath $jsonPath -HtmlPath $htmlPath -LogPath $logPath
}

function Invoke-WinLynisFix {
    <#
    .SYNOPSIS
        Affiche un plan de remédiation (MVP : aucune modification système).
    .DESCRIPTION
        Squelette sûr pour le futur mode correctif. En MVP, la fonction est strictement
        informative : elle affiche les commandes de remédiation et le plan de sauvegarde
        préalable (secedit / reg export) sans jamais écrire dans le système.
        Utilisez -WhatIf pour visualiser les actions planifiées.
    .PARAMETER Id
        Identifiants de contrôles (ex: WLYN-NET-003).
    .PARAMETER Category
        Filtre par catégorie.
    .PARAMETER Severity
        Filtre par sévérité.
    .PARAMETER BackupDir
        Dossier de sauvegarde indicatif à créer avant toute remédiation future.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [string[]]$Id,
        [ValidateSet('OS_PATCH', 'ACCOUNTS_UAC', 'DEFENDER_ASR', 'CRYPTO_BOOT', 'NETWORK_REMOTE', 'AUDIT_LOGGING')]
        [string[]]$Category,
        [ValidateSet('High', 'Medium', 'Low')]
        [string[]]$Severity,
        [string]$BackupDir
    )

    if ([string]::IsNullOrWhiteSpace($BackupDir)) {
        $BackupDir = Join-Path (Get-Location).Path 'remediation-backup'
    }

    $catalog = Get-WinLynisCatalog
    $controls = @($catalog.controls)
    if ($Id -and $Id.Count -gt 0) {
        $controls = @($controls | Where-Object { $Id -contains $_.id })
    }
    if ($Category -and $Category.Count -gt 0) {
        $controls = @($controls | Where-Object { $Category -contains $_.category })
    }
    if ($Severity -and $Severity.Count -gt 0) {
        $controls = @($controls | Where-Object { $Severity -contains $_.severity })
    }

    Write-Warning 'WinLynisFix MVP : mode strictement informatif. Aucune modification du système ne sera appliquée.'

    foreach ($control in $controls) {
        $backupPlan = "secedit /export /cfg `"$BackupDir\secedit-avant.inf`" /areas SECURITYPOLICY ; reg export `"HKLM\SOFTWARE\Policies`" `"$BackupDir\reg-policies-avant.reg`" /y"
        $actionText = "Afficher la remédiation (aucune modification) : $($control.remediation_code)"
        if ($PSCmdlet.ShouldProcess($control.id, $actionText)) {
            [pscustomobject]@{
                id               = [string]$control.id
                category         = [string]$control.category
                title            = [string]$control.title
                severity         = [string]$control.severity
                remediation      = [string]$control.remediation
                remediation_code = [string]$control.remediation_code
                backup_dir       = $BackupDir
                backup_plan      = $backupPlan
                applied          = $false
                note             = 'MVP : plan uniquement, aucune écriture système.'
            }
        }
    }
}

#endregion

Export-ModuleMember -Function 'Invoke-WinLynis', 'Invoke-WinLynisFix', 'Get-WinLynisCatalog'
