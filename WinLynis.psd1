@{
    RootModule        = 'WinLynis.psm1'
    ModuleVersion     = '1.1.0'
    GUID              = 'd8675800-8c79-4bce-a304-d76c73e7946f'
    Author            = 'sbehbxl'
    CompanyName       = 'WinLynis'
    Copyright         = '(c) 2026 sbehbxl. MIT License.'
    Description       = 'WinLynis - Audit de posture de sécurité Windows (lecture seule, 37 contrôles, score pondéré, preuves, exclusions, diff baseline, rapports JSON/HTML autonomes).'
    PowerShellVersion = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport = @('Invoke-WinLynis', 'Invoke-WinLynisFix', 'Get-WinLynisCatalog')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{
            Tags = @('Windows', 'Security', 'Audit', 'Hardening', 'CIS', 'Lynis', 'Defender', 'BitLocker')
            LicenseUri = ''
            ProjectUri = 'https://github.com/sbehbxl/WinLynis'
        }
    }
}
