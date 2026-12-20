# WinLynis

**WinLynis** est un audit de posture de sécurité Windows en lecture seule, inspiré de
Lynis : un module PowerShell, un catalogue déclaratif de contrôles, un score pondéré
0–100, un rapport HTML autonome (utilisable hors ligne) et un export JSON permettant
de comparer deux scans (baseline / diff).

Version MVP : **1.0.0** — cible **Windows 10 / 11** (FR/EN) et **Windows Server 2022**,
avec un catalogue extensible.

> Important : ce MVP **n'applique aucune remédiation**. Toutes les opérations sont
> des lectures (registre, CIM, `secedit /export`, `auditpol /get`, cmdlets en lecture).
> `Invoke-WinLynisFix` est volontairement informatif (plan + `-WhatIf`).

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
└── templates/
    └── report.html
```

- `WinLynis.psm1` : moteur de collecte, d'évaluation, de scoring, de diff et de rendu.
- `WinLynis.psd1` : manifeste du module (PowerShell 5.1 et 7+).
- `catalog/controls.json` : **35 contrôles** répartis en 6 catégories.
- `templates/report.html` : gabarit du rapport HTML 100 % autonome (CSS/JS embarqués,
  aucune CDN, aucune police externe, aucun appel réseau).

## Prérequis

- Windows 10, Windows 11 ou Windows Server 2022.
- Windows PowerShell 5.1 ou PowerShell 7+.
- Idéalement une session **élevée (Administrateur)** pour évaluer les contrôles
  privilégiés. Sans élévation, le module **ne plante pas** et ne produit pas de faux
  `FAIL` : les contrôles concernés sont marqués `WARN` (« Droits insuffisants ») et
  sont exclus du score.
- Aucune dépendance externe, aucun accès réseau, aucun `Win32_Product`.

## Installation et premier audit

```powershell
# Se placer dans le dossier WinLynis
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass   # si nécessaire
Import-Module .\WinLynis.psd1 -Force

# Audit complet : console + JSON + HTML + log dans .\reports
Invoke-WinLynis -OutputDir C:\Temp\WinLynis -Format All

# Audit sans aucun fichier de rapport (console uniquement)
Invoke-WinLynis -Format Console

# Filtres
Invoke-WinLynis -Format Console -Category NETWORK_REMOTE,CRYPTO_BOOT
Invoke-WinLynis -Format Console -Severity High
Invoke-WinLynis -Format All -Category DEFENDER_ASR -Severity High -OutputDir C:\Temp\WinLynis
```

### Paramètres de `Invoke-WinLynis`

| Paramètre | Valeurs | Défaut | Rôle |
|---|---|---|---|
| `-OutputDir` | chemin | `.\reports` | Dossier des rapports JSON/HTML/log |
| `-Format` | `All`, `Console`, `Json`, `Html` | `All` | `Console` n'écrit aucun fichier ; `Json`/`Html`/`All` écrivent aussi le log |
| `-Category` | `OS_PATCH`, `ACCOUNTS_UAC`, `DEFENDER_ASR`, `CRYPTO_BOOT`, `NETWORK_REMOTE`, `AUDIT_LOGGING` | tous | Filtre les catégories |
| `-Severity` | `High`, `Medium`, `Low` | toutes | Filtre les sévérités |
| `-BaselinePath` | chemin d'un JSON WinLynis | aucun | Compare le scan courant à un scan précédent |

### Baseline et diff

```powershell
# Scan de référence
Invoke-WinLynis -OutputDir C:\Temp\WinLynis -Format All
# Récupérer le JSON produit, par exemple :
# C:\Temp\WinLynis\WinLynis_NOMHOTE_20261220-100000.json

# Scan ultérieur avec comparaison
Invoke-WinLynis -OutputDir C:\Temp\WinLynis -Format All `
  -BaselinePath C:\Temp\WinLynis\WinLynis_NOMHOTE_20261220-100000.json
```

Deltas calculés par contrôle : `FIXED` (FAIL → PASS), `REGRESSED` (PASS → FAIL),
`NEW` (absent de la baseline), `CHANGED` (autre changement de statut), `UNCHANGED`.
Le diff est affiché en console, inclus dans le JSON et dans le HTML.

### Plan de remédiation (informatif uniquement)

```powershell
# Affiche le plan sans rien modifier (ShouldProcess / WhatIf)
Invoke-WinLynisFix -Id WLYN-NET-003 -WhatIf
Invoke-WinLynisFix -Category ACCOUNTS_UAC -WhatIf

# Sans -WhatIf : retourne uniquement des objets "plan" (applied = $false)
Invoke-WinLynisFix -Severity High
```

`Invoke-WinLynisFix` ne crée pas de sauvegarde et ne modifie rien dans ce MVP ; il
expose le plan de sauvegarde préalable indicatif (`secedit /export`, `reg export`)
et les commandes de remédiation. Une future version pourra implémenter un mode
`-Apply` avec sauvegarde obligatoire.

## Catalogue de contrôles

### Schéma d'un contrôle

Exemple complet (`WLYN-NET-006`) :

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
`Server2022`). Champs complémentaires : `description`, `remediation_code`,
`requires_admin`.

Formes de `target` / `expected` selon la méthode :

- `registry` : `target = { "path": "HKLM:\\...", "name": "Valeur" }`,
  `expected = { "operator": "equals|not_equals|in|gte|lte|between", "value": ... }`
  (option `"missing": "PASS|FAIL|WARN|NA"` pour les valeurs absentes).
- `cim` : `target = { "class", "namespace", "filter", "match": { "property", "operator", "value" }, "property" }`,
  `expected = { "operator", "property", "value" }`.
- `secedit` : `target = { "section": "System Access" }`,
  `expected = { "<Clé>": { "operator", "value" }, ... }`.
- `auditpol` : `target.subcategories = [ { "name", "guid", "required": "Success|Failure|Success and Failure" } ]`,
  `expected = { "mode": "at_least_required" }`.
- `powershell` : `target.collector` désigne un collecteur du moteur (OS, correctifs,
  Defender, ASR, BitLocker, Secure Boot, Device Guard, pare-feu, SMB, RDP, comptes
  locaux, PowerShell logging, journaux d'événements) ; `expected` porte les seuils
  ou valeurs attendues.

### Les 35 contrôles du MVP

| Catégorie | Nb | Contrôles |
|---|---:|---|
| `OS_PATCH` | 5 | Build minimale, dernier correctif (≤ 45 j), service Windows Update, redémarrage en attente, mises à jour auto non désactivées |
| `ACCOUNTS_UAC` | 7 | EnableLUA, ConsentPromptBehaviorAdmin, PromptOnSecureDesktop, Administrateur intégré (RID 500), Invité (RID 501), politique mot de passe/verrouillage, nombre d'admins locaux (SID `S-1-5-32-544`) |
| `DEFENDER_ASR` | 6 | Temps réel, antivirus actif, âge des signatures (≤ 7 j), Tamper Protection, règles ASR principales en Block, protection cloud |
| `CRYPTO_BOOT` | 5 | BitLocker volume système, Secure Boot, VBS, HVCI, Credential Guard |
| `NETWORK_REMOTE` | 7 | Pare-feu activé 3 profils, action entrante Block 3 profils, SMBv1 désactivé, signature SMB client+serveur, invité SMB non sécurisé, RDP/NLA, WinRM désactivé (clients) |
| `AUDIT_LOGGING` | 5 | Audit avancé Logon/Special Logon (GUID), Process Creation/Credential Validation (GUID), ScriptBlock logging, Module logging, tailles des journaux Security/System/Application |

Le fichier `catalog/controls.json` est la source de vérité. Les références CIS/STIG/MS
sont indicatives (les numéros de section varient selon la version du benchmark) et
doivent être confrontées au benchmark en vigueur dans votre organisation.

### Indépendance linguistique

- Aucun nom localisé de compte ou de groupe : SIDs (`S-1-5-32-544`, suffixe `-500`,
  `-501`) et noms de classes/propriétés CIM.
- Politique locale via `secedit /export /cfg` : les clés INF (`[System Access]`,
  `MinimumPasswordLength`, `PasswordComplexity`, `LockoutBadCount`, etc.) restent en
  anglais sur un Windows français.
- Audit avancé via `auditpol /get /category:* /r` : lecture par **GUID de
  sous-catégorie** ; la colonne d'inclusion (localisée `Succès et Échec`, `Échec`,
  `Aucun`, ou anglais) est normalisée en interne.
- Pare-feu via `Get-NetFirewallProfile -PolicyStore ActiveStore` (valeurs effectives
  et non le magasin persistant `NotConfigured`).

## Scoring

Statuts possibles : `PASS`, `FAIL`, `WARN`, `NA`, `ERROR`.

- Chaque contrôle `PASS` ou `FAIL` apporte son `weight` (1 à 3) au dénominateur.
- `PASS` apporte son `weight` au numérateur.
- `WARN` (droits insuffisants, donnée inaccessible), `NA` (non applicable à l'OS ou
  fonctionnalité absente) et `ERROR` (exception inattendue) sont **exclus du score**.
- Score global = `arrondi(100 × poids_PASS / (poids_PASS + poids_FAIL), 1)`.
- Sous-score calculé de la même façon par catégorie ; un score `n/a` s'affiche si
  aucun contrôle `PASS`/`FAIL` n'est évalué dans la catégorie.

## Sécurité et lecture seule

- **Aucune écriture de configuration** : pas de clé de registre modifiée, pas de
  `Set-MpPreference`, pas de GPO appliquée, pas de `secedit /configure`.
- `secedit /export` et `auditpol /get` sont des lectures. `secedit` écrit uniquement
  un fichier temporaire `.inf` dans `%TEMP%`, supprimé dans un bloc `finally`.
- `Get-WinEvent -ListLog` lit les métadonnées de taille des journaux ; aucun journal
  n'est effacé ni modifié.
- Les seuls fichiers persistants sont ceux demandés dans `-OutputDir` (JSON, HTML,
  log). Avec `-Format Console`, aucun fichier n'est créé (hors fichier temporaire
  `secedit` évoqué ci-dessus).
- Aucun `Win32_Product` (qui déclenche des réparations MSI) : télémétrie et
  correctifs via CIM en lecture.
- Aucun accès réseau, aucune télémétrie, aucune ressource CDN dans le HTML.
- Avertissement sans élévation : les contrôles `requires_admin` passent en `WARN`
  (jamais en faux `FAIL`).

## Windows Server 2022 (VM de stage) — lecture seule stricte

Procédure conseillée pour un audit de stage sans rien modifier au système :

```powershell
# 1) Ouvrir PowerShell en tant qu'administrateur sur la VM de stage
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 2) Importer le module depuis le dossier copié sur la VM
Import-Module .\WinLynis.psd1 -Force

# 3) Audit strictement informatif, sans fichier de rapport
Invoke-WinLynis -Format Console

# 4) Si un dossier de preuves est autorisé (hors système, ex. C:\Temp)
Invoke-WinLynis -Format All -OutputDir C:\Temp\WinLynis-Stage
```

Points de contrôle spécifiques Server 2022 :

- Trois contrôles sont **NA par conception** sur Server 2022 et ne faussent pas le
  score : `WLYN-CRY-001` (BitLocker, cible poste client), `WLYN-CRY-005`
  (Credential Guard, cible poste client), `WLYN-NET-007` (WinRM désactivé, cible
  poste client).
- Les 32 autres contrôles sont évalués. En cas de cmdlet Defender/BitLocker/module
  absente ou inaccessible, le statut est `WARN` ou `NA`, jamais un faux `FAIL`.
- Vérification après scan (avec l'export JSON) :

```powershell
$f = Get-ChildItem C:\Temp\WinLynis-Stage\*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$r = Get-Content $f.FullName -Raw | ConvertFrom-Json
$r.scan.os_profile                      # doit être Server2022
$r.results | Group-Object status | Select-Object Name, Count
$r.results | Where-Object status -eq 'NA' | Select-Object id, title
```

- Rappel : l'audit ne lance **jamais** `Invoke-WinLynisFix` ; le plan de remédiation
  reste purement indicatif et ne s'exécute pas (`-WhatIf`).

## Checklist de validation en VM Windows 10/11

À exécuter dans une VM de test (snapshot conseillé), d'abord en PowerShell standard,
puis en PowerShell **administrateur**.

### 1. Syntaxe et chargement

```powershell
$PSVersionTable.PSVersion

$errors = $null; $tokens = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
  (Resolve-Path .\WinLynis.psm1), [ref]$tokens, [ref]$errors)
if ($errors.Count) { $errors | Format-List; throw 'Erreurs de syntaxe PowerShell' }
'Syntaxe PowerShell OK'

Import-Module .\WinLynis.psd1 -Force -Verbose
Get-Command -Module WinLynis | Select-Object Name, Version

(Get-WinLynisCatalog).controls.Count            # attendu : 35
(Get-WinLynisCatalog).controls | Group-Object category | Select-Object Name, Count
```

### 2. Non-admin puis admin

```powershell
# Dans une fenêtre NON élevée : doit afficher un résumé et des WARN, aucun crash
Invoke-WinLynis -Format Console

# Dans une fenêtre Administrateur
Invoke-WinLynis -Format Console
# Attendu : aucun ERROR ; status possibles PASS/FAIL/WARN/NA
```

Vérifier que les contrôles `requires_admin` (ACC-006, CRY-001, CRY-003, CRY-004,
CRY-005, AUD-001, AUD-002) sont bien `WARN` sans élévation et ne sont pas comptés
comme `FAIL`.

### 3. Rapports et autonomie HTML

```powershell
Invoke-WinLynis -Format All -OutputDir C:\Temp\WinLynis-Test

$json = Get-ChildItem C:\Temp\WinLynis-Test\*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$html = Get-ChildItem C:\Temp\WinLynis-Test\*.html | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$log  = Get-ChildItem C:\Temp\WinLynis-Test\*.log  | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$json, $html, $log | Select-Object Name, Length

$r = Get-Content $json.FullName -Raw | ConvertFrom-Json
$r.results.Count                 # attendu : 35
$r.score.global_score
$r.results | Group-Object status | Select-Object Name, Count

# HTML : ouvrir dans un navigateur avec le réseau coupé ; filtres statut/catégorie/
# sévérité + recherche + clic sur un constat pour voir le détail et la remédiation.
# Vérifier qu'aucune requête externe n'est nécessaire :
Select-String -Path .\templates\report.html -Pattern 'https?://'
```

### 4. Filtres, absence de fichiers et sécurité

```powershell
Invoke-WinLynis -Format Console -Category NETWORK_REMOTE
Invoke-WinLynis -Format Console -Severity High

# Format Console ne doit créer aucun dossier/fichier de rapport :
Test-Path .\reports        # dans un dossier de travail vierge : False

# Aucun Win32_Product, aucune écriture de remédiation dans le module :
Select-String -Path .\WinLynis.psm1 -Pattern 'Win32_Product'
Select-String -Path .\WinLynis.psm1 -Pattern 'Set-MpPreference|Enable-BitLocker|secedit /configure'
```

### 5. Diff baseline sans modifier le système

```powershell
# 1) Scan de référence
Invoke-WinLynis -Format All -OutputDir C:\Temp\WinLynis-Test
$base = Get-ChildItem C:\Temp\WinLynis-Test\*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1

# 2) Même scan avec la baseline : tout doit être UNCHANGED
Invoke-WinLynis -Format Console -BaselinePath $base.FullName

# 3) Test de régression sans toucher au système : copier le JSON et forcer un statut
$copy = 'C:\Temp\WinLynis-Test\baseline-modifiee.json'
$obj = Get-Content $base.FullName -Raw | ConvertFrom-Json
$obj.results | ForEach-Object { if ($_.status -eq 'FAIL') { $_.status = 'PASS' } }
$obj | ConvertTo-Json -Depth 12 | Set-Content $copy -Encoding UTF8
Invoke-WinLynis -Format Console -BaselinePath $copy
# Les contrôles actuellement FAIL doivent ressortir REGRESSED.
```

### 6. Squelette de remédiation

```powershell
Invoke-WinLynisFix -Id WLYN-NET-003 -WhatIf     # affiche seulement le plan
Invoke-WinLynisFix -Severity High | Select-Object -First 1
# Vérifier applied = $false et qu'aucune clé/valeur système n'a changé.
```

### 7. Optionnel — analyse statique

```powershell
# Si le dépôt PSGallery est disponible :
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force
Invoke-ScriptAnalyzer -Path .\WinLynis.psm1, .\WinLynis.psd1 -Severity Error, Warning
```

## Limites connues et évolutions

- **Pas de mode `-Fix` appliqué** dans ce MVP : seules les commandes de remédiation
  sont proposées.
- Audit de la **politique locale** ; sur un poste joint au domaine, certaines valeurs
  effectives proviennent des GPO de domaine. `Get-NetFirewallProfile -PolicyStore ActiveStore`
  et `secedit /export` reflètent l'état local effectif ou la politique locale ; pour
  un audit d'OU/AD, prévoir une extension GPO/Intune.
- Tamper Protection et certaines règles ASR sont pilotées par Intune/Defender pour
  Endpoint ; le contrôle atteste de l'état local, pas de la source de gestion.
- Seuils « build minimal » et « dernier correctif ≤ 45 jours » volontairement
  explicites dans le catalogue, à ajuster selon la politique de l'organisation.
- Extensible : ajouter des contrôles dans `controls.json` (et, pour un nouveau
  collecteur `powershell`, une branche dans `Invoke-WlynPowerShellCollector`).
- Le rapport HTML embarque les données du scan : à manipuler comme un document
  interne (il peut révéler le nom des comptes locaux, chemins, etc. — aucun secret
  n'est collecté par le module).

## Licence

MIT — voir `LICENSE`.
