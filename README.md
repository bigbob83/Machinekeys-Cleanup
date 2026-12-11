# MachineKeys-Cleanup

Audit, mise en quarantaine, restauration et purge des fichiers de clés privées RSA de Windows. Conçu pour les serveurs IIS contenant un très grand nombre de fichiers dans `MachineKeys`.

## Prérequis

- Windows Server 2016, Windows PowerShell 5.1 (console ou ISE 64 bits), en administrateur.
- IIS et ses bibliothèques d'administration natives, `netsh.exe`.
- Volumes NTFS C: et D:, espace disponible suffisant sur D:.
- Sauvegarde indépendante restaurable et fenêtre de maintenance recommandée. Un snapshot VMware seul ne suffit pas.
- Accès au dossier de travail limité aux administrateurs et à SYSTEM. Ne pas utiliser un dossier partagé.

Les scripts ne nécessitent ni C#, ni `Add-Type`, ni module tiers. PowerShell 7 n'est pas garanti pour les opérations NTFS de copie et de restauration.

## Installation

Placer le projet dans `D:\MachineKeys-Cleanup` avec l'arborescence suivante :

```text
MachineKeys-Cleanup/
├── README.md
├── Scripts/
│   ├── Common.ps1
│   ├── Quarantine.Common.ps1
│   ├── 01-Audit-WindowsStore.ps1
│   ├── 02-Audit-IIS.ps1
│   ├── 03-Audit-SystemKeys.ps1
│   ├── 04-Merge-Exclusions.ps1
│   ├── 05-Quarantine-Keys.ps1
│   ├── 06-Restore-Keys.ps1
│   └── 07-Cleanup-Quarantine.ps1
├── Reports/
├── Logs/
├── Checkpoints/
└── Quarantine/Vault/
    ├── Data/             # Copies des clés, réparties de 00 à ff
    └── Runs/             # Manifestes et journaux par session
```

Les chemins sont définis dans `Common.ps1`, `Quarantine.Common.ps1` et le script 07. Le dossier source est `C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys`. Les fonctions communes ne se lancent pas seules.

```powershell
Set-Location 'D:\MachineKeys-Cleanup\Scripts'
```

## 1. Audit et exclusions

Lancer les scripts dans l'ordre et vérifier leurs résultats avant de poursuivre :

```powershell
.\01-Audit-WindowsStore.ps1
.\02-Audit-IIS.ps1
.\03-Audit-SystemKeys.ps1
.\04-Merge-Exclusions.ps1
```

| Script | Fonction | Rapport dans `Reports/` |
|---|---|---|
| 01 | Magasins de certificats LocalMachine, sauf REQUEST | `01_Exclusions_Store.csv` |
| 02 | Bindings HTTPS IIS et HTTP.sys | `02_Exclusions_Bindings.csv` |
| 03 | Sept préfixes système connus | `03_Exclusions_Systeme.csv` |
| 04 | Fusion des exclusions et anomalies | `04_RSA_A_Conserver.csv`, `04_Verifications.csv` |

Consulter `04_Verifications.csv` et `Logs/02_HTTPsys.log`. Les exclusions reposent sur les noms physiques exacts (`PROTECTED`) et les préfixes (`PROTECTED_PATTERN`). `REVIEW` signale une anomalie à examiner, `OUTSIDE_SCOPE` une clé hors périmètre et `INFO` une information.

**Une clé absente des exclusions n'est pas nécessairement inutilisée.** Les magasins utilisateurs, comptes de service, conteneurs applicatifs personnalisés et PFX ne sont pas inventoriés. Les sept préfixes ne constituent pas une liste exhaustive. Valider ces dépendances et tester la restauration sur un clone avant tout déplacement réel.

## 2. Mise en quarantaine — script 05

Le script parcourt progressivement MachineKeys sans constituer de liste complète en mémoire ni CSV de candidats. Il exclut les noms et préfixes protégés, applique les filtres de sélection et copie les fichiers sur D:. Avant suppression de l'original, il vérifie l'intégrité SHA-256 de la copie et écrit durablement le manifeste de restauration (nom, taille, dates, attributs et descripteur NTFS SDDL).

Le coffre et les dossiers de travail sont sécurisés par le script commun (ACL administrateurs et SYSTEM). Les ACL du dossier source ne sont pas modifiées. Les copies existantes sont vérifiées et ne sont pas écrasées. Un échec de copie ou de contrôle empêche la suppression correspondante.

### Test de copie sans suppression

```powershell
.\05-Quarantine-Keys.ps1 -Mode CopyTest -Threads 16 -BatchSize 500 -MaxFiles 1000
```

`CopyTest` crée de vraies copies et des manifestes sur D:, sans supprimer les originaux. Ne pas utiliser `-Execute` avec ce mode. Il n'existe pas de mode Simulation.

### Déplacement réel (maintenance)

Arrêter les services IIS WAS et W3SVC au préalable, après validation de la fenêtre de maintenance.

```powershell
.\05-Quarantine-Keys.ps1 -Threads 16 -BatchSize 500 -MaxFiles 1000 -Execute -SafetyValidated
```

`-SafetyValidated` atteste que les sauvegardes, anomalies, dépendances et tests de restauration ont été validés par l'opérateur. Contrôler les applications après chaque premier lot.

### Déplacement avec IIS actif (risque supplémentaire)

```powershell
.\05-Quarantine-Keys.ps1 -Threads 16 -BatchSize 500 -MaxFiles 50000 -Execute -SafetyValidated -AllowOnline
```

`-AllowOnline` autorise explicitement le déplacement à chaud. Une limite `-MaxFiles` non nulle est obligatoire. Une clé en cours d'utilisation peut provoquer une erreur ou une interruption applicative ; l'absence de verrou ne prouve pas qu'elle est inutilisée.

### Paramètres

| Paramètre | Défaut | Description |
|---|---:|---|
| `-Mode` | Full | `Full`, `CopyTest` ou `Retry` |
| `-Threads` | 8 | Nombre de workers (1–32) |
| `-BatchSize` | 1000 | Taille des lots (1–10000) |
| `-MaxFiles` | 1000 | Limite de candidats traités ; 0 = illimité hors mode à chaud |
| `-MinAgeHours` | 168 | Filtre d'âge (7 jours) ; 0 = désactivé |
| `-TargetFreeSpaceGB` | 50 | Objectif d'espace libre sur C: ; 0 = désactivé |
| `-MinFreeSpaceDGB` | 30 | Réserve d'espace libre sur D: |
| `-MaxErrors` | 0 | Seuil d'arrêt sur erreurs ; 0 = illimité |
| `-ProgressInterval` | 5 | Intervalle d'affichage en secondes |
| `-RetryCsv` | — | Chemin du journal d'erreurs en mode Retry |
| `-Execute` | — | Autorise la suppression des originaux |
| `-SafetyValidated` | — | Validation explicite des précautions |
| `-AllowOnline` | — | Autorise le déplacement avec IIS actif |

Les seuils d'espace et d'erreurs sont contrôlés par lot, sans garantie de plafond atomique. Les tailles utilisent les unités binaires PowerShell (1GB = 1 Gio).

### Interruption et reprise

`Ctrl+C` permet d'interrompre le traitement. Attendre l'arrêt complet, conserver le coffre et tous les journaux, puis relancer en mode Full. Les fichiers encore présents sur C: sont réénumérés. Le checkpoint est informatif ; il ne constitue pas un index de reprise stable. Un nouveau passage peut être nécessaire pour le reliquat.

Pour retraiter les erreurs, actualiser les audits puis utiliser le journal de la session concernée :

```powershell
$errors = 'D:\MachineKeys-Cleanup\Quarantine\Vault\Runs\<execution>\Quarantine_Errors.csv'
.\05-Quarantine-Keys.ps1 -Mode Retry -RetryCsv $errors -Threads 16 -BatchSize 500 -MaxFiles 1000 -Execute -SafetyValidated
```

Remplacer `<execution>` par le nom réel de la session. Les fichiers modifiés depuis le premier essai doivent être réévalués.

## 3. Restauration — script 06

Utiliser le manifeste `Quarantine_Prepared.csv`, **pas uniquement le journal Success** : une interruption peut survenir entre la suppression et la journalisation du succès.

```powershell
$manifest = 'D:\MachineKeys-Cleanup\Quarantine\Vault\Runs\<execution>\Quarantine_Prepared.csv'

# Tester la restauration d'une entree
.\06-Restore-Keys.ps1 -Manifest $manifest -MaxFiles 1 -Execute

# Restaurer un fichier precis
.\06-Restore-Keys.ps1 -Manifest $manifest -FileName 'nom_physique_exact' -Execute

# Restaurer toute la session
.\06-Restore-Keys.ps1 -Manifest $manifest -Execute
```

Le script vérifie le SHA-256, restaure les dates, attributs et ACL NTFS avec `Set-Acl`, sans écraser un fichier déjà présent. Les copies sur D: restent disponibles. `-MinFreeSpaceCGB` (défaut : 1 Gio) définit la réserve minimale sur C:. La restauration doit être effectuée sur le serveur d'origine, avec les privilèges requis. Elle n'est pas une sauvegarde complète de tous les attributs NTFS.

## 4. Purge définitive — script 07

**Irréversible.** À exécuter uniquement après validation des applications, expiration de la durée de conservation et vérification des sauvegardes. Arrêter les traitements 05 et 06 et s'assurer qu'aucune restauration n'est encore nécessaire.

```powershell
.\07-Cleanup-Quarantine.ps1 -Threads 8 -Execute
```

Le script utilise `cmd.exe /c rd /s /q` sur les sous-répertoires hexadécimaux de `Quarantine/Vault/Data`, en parallèle (1 à 32 processus). Il conserve le dossier Data et les manifestes de Runs. Il utilise le verrou commun `operation.lock`, affiche les erreurs et la durée totale. Après interruption, vérifier l'arrêt des processus avant de relancer. Les éventuels fichiers directement à la racine de Data ne sont pas supprimés. Le coffre doit uniquement contenir les données attendues, sans liens ni jonctions internes.

## Journaux

Chaque session crée un dossier `Quarantine/Vault/Runs/<execution>/`. Selon les événements, il contient :

| Fichier | Contenu |
|---|---|
| `Run_Info.txt` | Informations de session |
| `Quarantine_Prepared.csv` | Manifeste de restauration, écrit avant suppression |
| `Quarantine_Success.csv` | Suppressions réussies |
| `Quarantine_Errors.csv` | Erreurs et entrée du mode Retry |
| `Quarantine_Skipped.csv` | Fichiers ignorés et motifs (protégés, trop récents, etc.) |
| `Checkpoint.csv` | État informatif de progression |
| `Restore_*.csv` | Résultats de restauration |

Les CSV utilisent `;` comme séparateur. Les rapports, copies et journaux de quarantaine sont stockés sur D:.

## Performances et surveillance

Sur un serveur VMware testé, le meilleur débit observé à ce stade est d'environ 140 fichiers/s avec 16 threads et des lots de 500 (environ 30 heures pour 15 millions de fichiers à débit constant). Ce résultat n'est pas une garantie : mesurer le CPU, la latence disque, le datastore et l'impact sur IIS. Pour la purge, commencer à 8 processus et comparer avec 16.

Contrôle de l'espace disque sans parcourir les fichiers :

```powershell
Get-Volume -DriveLetter C,D |
    Select-Object DriveLetter,
        @{N='Libre_Gio';E={[math]::Round($_.SizeRemaining / 1GB,3)}}
```

Éviter l'inventaire récursif de millions de fichiers pendant le traitement. Surveiller les snapshots et consolidations VMware ainsi que l'espace du datastore. En cas de baisse inattendue de l'espace C:, examiner les nouveaux fichiers RSA, les journaux, le pagefile et les clichés VSS (`vssadmin list shadowstorage`).

## Sécurité et limites

- Les fichiers de quarantaine sont des clés privées sensibles. Ne jamais publier `Reports/`, `Logs/`, `Checkpoints/`, `Quarantine/`, certificats ou secrets sur GitHub. Vérifier `.gitignore` et `git status` ; les fichiers déjà suivis ne sont pas protégés par `.gitignore`.
- La copie intervolumes n'est pas une transaction atomique. Un nettoyage par exclusions ne garantit pas l'absence de dépendances applicatives. Les fichiers atypiques ou de plus de 1 Mio restent en place ; les métadonnées NTFS non prises en charge ne sont pas toutes sauvegardées.
- Des essais de quarantaine et de restauration ont été réalisés sur le serveur cible. La purge définitive n'a pas encore été validée sur ce serveur. Tester chaque évolution sur un clone représentatif.

## Références

- [Microsoft IIS Support — MachineKeys folder fills up quickly](https://techcommunity.microsoft.com/blog/IIS-Support-Blog/machinekeys-folder-fills-up-quickly/1608008)
- [Contribution communautaire — exclusions MachineKeys](https://techcommunity.microsoft.com/blog/iis-support-blog/machinekeys-folder-fills-up-quickly/1608008/replies/2076851)
