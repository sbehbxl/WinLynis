# WinLynis

**WinLynis** est un audit de posture de sécurité Windows en lecture seule, inspiré de
Lynis (score, preuves, diff avant/après, exclusions) et de HardeningKitty (catalogue
déclaratif, sévérités, méthodes registre/CIM/secedit/auditpol). C'est un module
PowerShell sans dépendance externe, utilisable hors ligne.

Version **1.1.0** — cible **Windows 10 / 11** (FR/EN) et **Windows Server 2022**.

> Ce module **n'applique aucune remédiation**. Toutes les opérations sont des lectures
> (registre, CIM, cmdlets en lecture, `secedit /export`, `auditpol /backup`).
> `Invoke-WinLynisFix` reste volontairement informatif (plan + `-WhatIf`).

## Arborescence

```text
WinLynis/
├── .gitignore
├── LICENSE
├── README.md
├── WinLynis.psd1
├── WinLynis.psm1
├── catalog/
│   └── controls.json
├── profiles/
│   └── exclude.example.json
└── templates/
    └── report.html
```

## Prérequis

- Windows 10, Windows 11 ou Windows Server 2022.
- Windows PowerShell 5.1 ou PowerShell 7+.
- Idéalement une session **élevée (Administrateur)** pour `secedit`, `auditpol` et
  les contrôles privilégiés. Sans élévation, ces contrôles passent en `WARN`
  (« Droits insuffisants ») et sont exclus du score — jamais de faux `FAIL`.
- Aucun accès réseau, aucune dépendance externe, aucun `Win32_Product`.

## Installation et audit

```powershell
# Se placer dans le dossier WinLynis
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass   # si nécessaire
Import-Module .\WinLynis.psd1 -Force

# Audit complet : console + JSON + HTML + log dans C:\Temp\WinLynis
Invoke-WinLynis -OutputDir C:\Temp\WinLynis -Format All

# Audit sans fichier de rapport (les exports temporaires secedit/auditpol
# sont créés puis supprimés dans -OutputDir)
Invoke-WinLynis -Format Console -OutputDir C:\Temp\WinLynis-Temp

# Filtres
Invoke-WinLynis -Format Console -Category NETWORK_REMOTE,CRYPTO_BOOT
Invoke-WinLynis -Format Console -Severity High

# Exclusions
Invoke-WinLynis -Format All -OutputDir C:\Temp\WinLynis -ExcludeId WLYN-DEF-005,WLYN-NET-007
Invoke-WinLynis -Format All -OutputDir C:\Temp\WinLynis -ExcludePath .\profiles\exclude.example.json
```

### Paramètres de `Invoke-WinLynis`

| Paramètre | Valeurs | Défaut | Rôle |
|---|---|---|---|
| `-OutputDir` | chemin | `.\reports` | Dossier des rapports et des exports temporaires |
| `-Format` | `All`, `Console`, `Json`, `Html` | `All` | `Console` n'écrit aucun rapport ; `Json`/`Html`/`All` écrivent aussi le log |
| `-Category` | `OS_PATCH`, `ACCOUNTS_UAC`, `DEFENDER_ASR`, `CRYPTO_BOOT`, `NETWORK_REMOTE`, `AUDIT_LOGGING` | toutes | Filtre les catégories |
| `-Severity` | `High`, `Medium`, `Low` | toutes | Filtre les sévérités |
| `-BaselinePath` | chemin d'un JSON WinLynis | aucun | Compare le scan courant à un scan précédent |
| `-ExcludePath` (alias `-ProfilePath`) | chemin d'un JSON d'exclusions | aucun | Profil d'exclusions (IDs, catégories, sévérités) |
| `-ExcludeId` | IDs de contrôles | aucun | Exclut directement des contrôles (validés contre le catalogue) |

## Profils d'exclusion (`exclude.json`)

Exemple fourni dans `profiles/exclude.example.json` :

```json
{
  "name": "exemple-serveur-stage",
  "description": "Exemple : exclure une règle ASR non déployée sur une VM de validation.",
  "exclude_ids": ["WLYN-DEF-005"],
  "exclude_categories": [],
  "exclude_severity": []
}
```

- `exclude_ids`, `exclude_categories`, `exclude_severity` sont optionnels et cumulables.
- Les IDs inconnus, catégories inconnues ou sévérités invalides font échouer le scan
  avec un message explicite (aucune faute de frappe silencieuse).
- Les contrôles exclus sont retirés du score et listés dans le JSON/console/HTML
  (`scan.exclusions`) ; le catalogue n'est jamais modifié.
- `-ExcludeId` et `-ExcludePath` peuvent être combinés.

## Baseline et diff avant/après

```powershell
# Scan de référence
Invoke-WinLynis -OutputDir C:\Temp\WinLynis -Format All

# Scan ultérieur avec comparaison
Invoke-WinLynis -OutputDir C:\Temp\WinLynis -Format All `
  -BaselinePath C:\Temp\WinLynis\WinLynis_NOMHOTE_20261220-100000.json
```

Le diff affiche et stocke :

- `score_before`, `score_after`, `score_delta` ;
- `counts` : `FIXED` (FAIL → PASS), `REGRESSED` (PASS → FAIL), `NEW` (absent de la
  baseline), `CHANGED` (autre changement), `UNCHANGED` ;
- `fixed_ids`, `regressed_ids`, `new_ids`, `changed_ids` ;
- `scope` : nombre de contrôles avant/après/communs et `same_scope`. Si les périmètres
  diffèrent (filtre, exclusion ou nouveau contrôle), un avertissement s'affiche : le
  score reste affiché mais doit être comparé avec prudence.
- Une baseline mal formée (ID manquant/dupliqué, statut inconnu) est rejetée.

## Catalogue de contrôles

**37 contrôles** répartis en 6 catégories :

| Catégorie | Nb | Contrôles |
|---|---:|---|
| `OS_PATCH` | 5 | Build minimale, dernier correctif (≤ 45 j), service Windows Update, redémarrage en attente, mises à jour auto non désactivées |
| `ACCOUNTS_UAC` | 9 | EnableLUA, ConsentPromptBehaviorAdmin, PromptOnSecureDesktop, Administrateur intégré (RID 500), Invité (RID 501), politique mot de passe/verrouillage, nombre d'admins locaux (SID `S-1-5-32-544`), protection LSA (`RunAsPPL`), cache WDigest (`UseLogonCredential`) |
| `DEFENDER_ASR` | 6 | Temps réel, antivirus actif, âge des signatures (≤ 7 j), Tamper Protection, règles ASR principales en Block, protection cloud |
| `CRYPTO_BOOT` | 5 | BitLocker volume système, Secure Boot, VBS, HVCI, Credential Guard |
| `NETWORK_REMOTE` | 7 | Pare-feu activé 3 profils, action entrante Block 3 profils, SMBv1 désactivé, signature SMB client+serveur, invité SMB non sécurisé, RDP/NLA, WinRM désactivé (clients) |
| `AUDIT_LOGGING` | 5 | Audit avancé Logon/Special Logon, Process Creation/Credential Validation, ScriptBlock logging, Module logging, tailles des journaux Security/System/Application |

### Schéma d'un contrôle

```json
{
  "id": "WLYN-NET-006",
  "category": "NETWORK_REMOTE",
  "title": "RDP exige Network Level Authentication (ou RDP désactivé)",
  "description": "Si RDP est activé (fDenyTSConnections = 0), UserAuthentication doit valoir 1 sur RDP-Tcp. Si RDP est désactivé, le contrôle est conforme.",
  "reference": "CIS Windows 11 Enterprise Benchmark (Remote Desktop Services) ; Microsoft Security Baseline",
  "severity": "High",
  "weight": 2,
  "method": "powershell",
  "verification": "Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections; Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication",
  "target": {"collector": "rdp_nla"},
  "expected": {"nla_required_if_rdp_enabled": true},
  "remediation": "Activer NLA pour RDP (UserAuthentication = 1) ou désactiver RDP si inutile.",
  "remediation_code": "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 1 -Type DWord",
  "os_target": ["Win10", "Win11", "Server2022"],
  "requires_admin": false
}
```

Champs requis : `id`, `category`, `title`, `reference`, `severity`, `weight` (1–3),
`method` (`registry` | `cim` | `powershell` | `auditpol` | `secedit`), `target`,
`expected`, `remediation`, `os_target` (sous-ensemble de `Win10`, `Win11`,
`Server2022`). Champs complémentaires : `description`, `verification`,
`remediation_code`, `requires_admin`.

Chaque résultat (JSON, HTML et console pour les FAIL) contient :

- `actual` : **valeur réellement lue** ou l'erreur/indisponibilité constatée ;
- `expected` : valeur attendue ;
- `verification` : **source / commande de vérification** issue du catalogue ;
- `detail` : explication, éléments bruts (SID, sous-catégories, etc.) ;
- `remediation` et `remediation_code` : remédiation exacte (non exécutée).

### Indépendance linguistique (Windows FR/EN)

- Aucun nom traduit de compte/groupe : SIDs (`S-1-5-32-544`, suffixes `-500`, `-501`),
  noms de classes/propriétés CIM.
- `secedit /export /cfg` : clés INF anglaises (`[System Access]`,
  `MinimumPasswordLength`, `PasswordComplexity`, `LockoutBadCount`, etc.), identiques
  sur un Windows français ; lecture via `[System.IO.File]::ReadAllText` (BOM géré).
- Audit avancé : `auditpol /backup` + lecture **GUID de sous-catégorie** et **Setting
  Value numérique** (`0/4` = No Auditing, `1` = Success, `2` = Failure,
  `3` = Success and Failure). L'en-tête et les libellés localisés ne sont jamais
  interprétés ; les lignes par-utilisateur (cible SID `S-1-...`) sont ignorées.
- Pare-feu : `Get-NetFirewallProfile -PolicyStore ActiveStore` (valeurs effectives,
  pas le magasin persistant `NotConfigured`).
- WDigest : valeur absente = 0 par défaut sur Windows 8.1/Server 2012 R2 et versions
  ultérieures, donc conforme (`missing: PASS`).

## Scoring

Statuts : `PASS`, `FAIL`, `WARN`, `NA`, `ERROR`.

- Seuls `PASS` et `FAIL` entrent dans le score : chaque contrôle apporte son `weight`
  (1 à 3) au dénominateur ; `PASS` l'ajoute au numérateur.
- `WARN` (droits insuffisants, lecture impossible, état indéterminé), `NA` (non
  applicable à l'OS, fonctionnalité/édition non prise en charge, virtualisation absente)
  et `ERROR` (exception inattendue) sont exclus du score.
- Score global = `arrondi(100 × poids_PASS / (poids_PASS + poids_FAIL), 1)`.
- Sous-score par catégorie selon la même formule.

## Windows Server 2022 et machines virtuelles

- Contrôles client-only (`NA` sur Server 2022) : `WLYN-CRY-001` (BitLocker),
  `WLYN-CRY-005` (Credential Guard), `WLYN-NET-007` (WinRM désactivé). Sur Server 2022,
  **34 contrôles sont applicables** au maximum (37 − 3) ; 3 `NA` ne font pas chuter le
  score.
- **VBS / HVCI** : si `Win32_DeviceGuard.AvailableSecurityProperties` n'expose pas la
  virtualisation matérielle (bit 1), le contrôle passe en `NA` (VM sans virtualisation
  imbriquée) au lieu d'un faux `FAIL`.
- **Credential Guard** : `NA` sur les éditions non éligibles (Home, Pro, Pro Education ;
  Enterprise/Education requis) et sur Server 2022 (contrôle client-only, géré par
  `os_target`).
- **BitLocker** : `NA` sur Server 2022 par `os_target` (même sans TPM dans la VM). Sur
  un poste client sans TPM, le contrôle reste évalué comme un écart de durcissement.
- Un contrôle inaccessible (cmdlet absente, droits insuffisants) produit `WARN`/`NA`
  avec la raison, jamais un faux `FAIL`.

## Lecture seule — garanties

- **Aucune écriture de configuration** : aucune clé de registre modifiée, aucun service
  modifié, aucune GPO appliquée, aucun `Set-MpPreference`, aucun `secedit /configure`,
  aucun `auditpol /set`.
- `secedit /export` et `auditpol /backup` sont des lectures ; ils écrivent uniquement un
  fichier temporaire (`WinLynis-secedit-*.inf`, `WinLynis-auditpol-*.csv`) **dans
  `-OutputDir`**, supprimé dans un bloc `finally`. Aucun fichier n'est plus écrit dans
  `%TEMP%`.
- Les seuls fichiers persistants sont les rapports demandés (JSON/HTML/log) dans
  `-OutputDir`.
- Pour une exécution **sans aucun fichier**, exclure les trois contrôles qui utilisent
  un export temporaire et rester en Console :

  ```powershell
  Invoke-WinLynis -Format Console -OutputDir C:\Temp\NonUtilise `
    -ExcludeId WLYN-ACC-006,WLYN-AUD-001,WLYN-AUD-002
  # Aucun dossier/fichier n'est créé (les 3 contrôles exclus sont tracés dans scan.exclusions).
  ```

- Aucun accès réseau, aucune télémétrie, aucune ressource CDN dans le HTML.
- `Invoke-WinLynisFix` n'écrit rien : plan informatif uniquement.

## Windows Server 2022 (VM de stage)

```powershell
# 1) PowerShell administrateur
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
Import-Module .\WinLynis.psd1 -Force

# 2) Audit (les 3 contrôles client-only passent NA)
Invoke-WinLynis -Format Console -OutputDir C:\Temp\WinLynis-Stage
Invoke-WinLynis -Format All -OutputDir C:\Temp\WinLynis-Stage

# 3) Vérifications dans le JSON
$f = Get-ChildItem C:\Temp\WinLynis-Stage\*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$r = Get-Content $f.FullName -Raw | ConvertFrom-Json
$r.scan.os_profile
$r.results.Count                                     # 37 (ou moins si exclusions/filtre)
$r.results | Group-Object status | Select-Object Name, Count
$r.results | Where-Object status -eq 'NA' | Select-Object id, title, actual
$r.results | Where-Object status -eq 'FAIL' | Select-Object id, actual, expected, verification

# 4) Plan de remédiation sans écriture
Invoke-WinLynisFix -Id WLYN-NET-003 -WhatIf
```

Attendu sur Server 2022 : 3 `NA` (BitLocker, Credential Guard, WinRM) ; les contrôles
VBS/HVCI/Credential Guard peuvent aussi être `NA` selon la virtualisation/l’édition.
Aucune écriture hors `C:\Temp\WinLynis-Stage` (hormis le fichier de rapport que vous
demandez) ; les exports temporaires y sont supprimés immédiatement.

## Checklist de validation Windows 11

```powershell
cd C:\Chemin\Vers\WinLynis
$PSVersionTable.PSVersion
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 1) Syntaxe
$errors = $null; $tokens = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
  (Resolve-Path .\WinLynis.psm1), [ref]$tokens, [ref]$errors)
if ($errors.Count) { $errors | Format-List; throw 'Erreurs de syntaxe' } else { 'Syntaxe PowerShell OK' }

# 2) Catalogue
Import-Module .\WinLynis.psd1 -Force
(Get-WinLynisCatalog).version                     # 1.1.0
(Get-WinLynisCatalog).controls.Count              # 37
(Get-WinLynisCatalog).controls | Group-Object category | Select-Object Name, Count
(Get-WinLynisCatalog).controls | Where-Object { -not $_.verification }   # doit être vide

# 3) Audit non-admin puis admin
Invoke-WinLynis -Format Console -OutputDir C:\Temp\WinLynis-Test
# Puis dans une console Administrateur :
Invoke-WinLynis -Format All -OutputDir C:\Temp\WinLynis-Test

# 4) Vérifier les preuves et le contenu
$json = Get-ChildItem C:\Temp\WinLynis-Test\*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$html = Get-ChildItem C:\Temp\WinLynis-Test\*.html | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$r = Get-Content $json.FullName -Raw | ConvertFrom-Json
$r.version
$r.results.Count                                  # 37
$r.results | Group-Object status | Select-Object Name, Count
$r.results | Where-Object { $_.status -in 'FAIL','WARN' } |
  Select-Object id, actual, expected, verification, remediation | Format-List

# HTML : ouvrir hors ligne, tester filtre statut + sévérité, recherche, clic sur un constat
# (le bloc "Vérification (source / commande)" doit être présent)

# 5) Exclusions
Invoke-WinLynis -Format Console -OutputDir C:\Temp\WinLynis-Test -ExcludeId WLYN-DEF-005
# Le JSON doit contenir scan.exclusions.excluded_ids = ["WLYN-DEF-005"]
Invoke-WinLynis -Format Console -OutputDir C:\Temp\WinLynis-Test -ExcludePath .\profiles\exclude.example.json

# 6) Baseline et diff de score
Invoke-WinLynis -Format All -OutputDir C:\Temp\WinLynis-Test
$base = Get-ChildItem C:\Temp\WinLynis-Test\*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Start-Sleep -Seconds 1
Invoke-WinLynis -Format Console -OutputDir C:\Temp\WinLynis-Test -BaselinePath $base.FullName
# Attendu : score_before = score_after, delta 0.0, tout UNCHANGED

# 7) Plan de remédiation sans écriture
Invoke-WinLynisFix -Id WLYN-NET-003 -WhatIf
Test-Path .\remediation-backup                     # False

# 8) Contrôles statiques
Select-String -Path .\WinLynis.psm1 -Pattern 'Win32_Product'       # aucun résultat
Select-String -Path .\templates\report.html -Pattern 'https?://'   # aucun résultat
```

Optionnel — analyse statique :

```powershell
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force
# PSUseSingularNouns est exclu : les noms publics Invoke-WinLynis/Get-WinLynisCatalog
# et le nom interne Get-WlynStatistics sont imposés par le contrat du module.
Invoke-ScriptAnalyzer -Path .\WinLynis.psm1 -Severity Error, Warning -ExcludeRule PSUseSingularNouns
Invoke-ScriptAnalyzer -Path .\WinLynis.psd1 -Severity Error, Warning -ExcludeRule PSUseSingularNouns
# Attendu : aucun résultat (fichiers .psm1/.psd1 en UTF-8 avec BOM pour PowerShell 5.1)
```

## Limites connues

- Pas de mode `-Fix` appliqué (plan seulement).
- Portée **machine uniquement** : pas de contrôles utilisateur (`HKCU`, politiques
  PowerShell utilisateur, Office utilisateur) ni de source GPO/Intune comme
  HardeningKitty.
- Pas de collecte AD/DC (Kerberos, LDAP signing, etc.) ni de contrôles Windows Hello,
  BitLocker To Go, RDP chiffrement ; le catalogue est extensible dans
  `catalog/controls.json`.
- Les références CIS/STIG/MS sont indicatives et doivent être confrontées au benchmark
  en vigueur dans votre organisation.
- Seuils « build minimal » et « dernier correctif ≤ 45 j » explicites dans le
  catalogue, à ajuster selon la politique interne.
- Le rapport HTML embarque les données du scan (noms de comptes locaux, chemins,
  valeurs de configuration) : aucun secret n'est collecté, mais le fichier doit être
  manipulé comme un document interne.

## Licence

MIT — voir `LICENSE`.
