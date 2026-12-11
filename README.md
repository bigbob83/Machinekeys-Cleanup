# MachineKeys-Cleanup

## Objet

Phase 1 : inventorier les fichiers RSA à conserver dans `C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys` sur Windows Server 2016 avec IIS. Phase 2 : simulation, quarantaine réversible et restauration (version pilote, non testée sous Windows Server 2016). Aucune suppression définitive du coffre n'est incluse.

## Prérequis

- Windows PowerShell 5.1 / PowerShell ISE 64 bits, exécuté en administrateur.
- IIS et ses bibliothèques d'administration natives ; `netsh.exe`.
- Extraire le répertoire du projet sur `D:\MachineKeys-Cleanup`.
- Restreindre les permissions du répertoire de travail aux administrateurs et aux identités autorisées. Le `.gitignore` ne constitue pas un contrôle d'accès.

## Arborescence

```text
MachineKeys-Cleanup/
├── .gitignore
├── README.md
├── Scripts/
│   ├── Common.ps1
│   ├── 01-Audit-WindowsStore.ps1
│   ├── 02-Audit-IIS.ps1
│   ├── 03-Audit-SystemKeys.ps1
│   ├── 04-Merge-Exclusions.ps1
│   ├── Quarantine.Common.ps1
│   ├── 05-Quarantine-Keys.ps1
│   └── 06-Restore-Keys.ps1
├── Reports/
├── Logs/
├── Checkpoints/
└── Quarantine/
```

Les répertoires Checkpoints et Quarantine sont destinés aux phases de quarantaine et de reprise. Les fichiers `.gitkeep` permettent de conserver les dossiers vides dans Git.

## Exécution

Ne pas exécuter `Common.ps1` seul. Lancer les scripts ci-dessous dans l'ordre, un par un, et contrôler le succès de chacun avant de passer au suivant. Ne pas fusionner des rapports anciens ou incomplets.

```powershell
Set-Location 'D:\MachineKeys-Cleanup\Scripts'
.\01-Audit-WindowsStore.ps1
.\02-Audit-IIS.ps1
.\03-Audit-SystemKeys.ps1
.\04-Merge-Exclusions.ps1
```

| Script | Périmètre | Rapport |
|---|---|---|
| 01 | LocalMachine, sauf REQUEST ; identification des conteneurs CSP/CNG | `01_Exclusions_Store.csv` |
| 02 | Bindings HTTPS IIS et HTTP.sys | `02_Exclusions_Bindings.csv` et `Logs\02_HTTPsys.log` |
| 03 | Sept préfixes système connus, sans recherche dans les répertoires applicatifs | `03_Exclusions_Systeme.csv` |
| 04 | Fusion des exclusions et séparation des anomalies | `04_RSA_A_Conserver.csv`, `04_Verifications.csv` |

Les CSV utilisent le séparateur `;` et l'encodage UTF-8. `Common.ps1` contient les chemins de travail et les fonctions communes.

## Statuts

- `PROTECTED` : nom physique de fichier identifié dans MachineKeys, à conserver.
- `PROTECTED_PATTERN` : motif à protéger, même si aucun fichier correspondant n'a été trouvé.
- `OUTSIDE_SCOPE` : clé identifiée hors de MachineKeys.
- `REVIEW` : anomalie ou identification incomplète à examiner.
- `INFO` : information sans exclusion associée.

Le futur nettoyage devra respecter les noms exacts ET les motifs protégés. Examiner `04_Verifications.csv` et le journal HTTP.sys, notamment pour CCS. Un rapport sans erreur ne garantit pas que toutes les dépendances sont recensées.

## Limites et précautions

- Version reprenant les derniers scripts de la discussion, non testée intégralement sur Windows Server 2016. Pas de validation d'exécution dans l'environnement de création de l'archive.
- Magasins utilisateurs, comptes de service, demandes en attente et conteneurs personnalisés des applications volontairement hors inventaire. Pas d'analyse des PFX ni des clés publiques SHA-256.
- Les sept préfixes système sont issus des références et de la liste communautaire retenues ; ils ne constituent pas une liste Microsoft exhaustive ni une garantie de présence. La recherche native par filtre peut toujours être coûteuse avec des millions de fichiers.
- Ne pas considérer les fichiers absents du CSV maître comme automatiquement orphelins. Avant toute opération de quarantaine : validation des anomalies et du périmètre, sauvegarde indépendante restaurable, vérification de la capacité du datastore VMware et test de restauration. Le snapshot seul ne suffit pas.
- Les scripts d'audit n'exportent pas les clés privées et ne déplacent ni ne suppriment les fichiers MachineKeys.
- Ne jamais publier les rapports, journaux, fichiers de quarantaine, certificats ou secrets sur GitHub. Vérifier `git status` avant chaque commit. Les règles `.gitignore` ne protègent pas les fichiers déjà suivis par Git.

## Références

- [Microsoft IIS Support — MachineKeys folder fills up quickly](https://techcommunity.microsoft.com/blog/IIS-Support-Blog/machinekeys-folder-fills-up-quickly/1608008)
- [Contribution communautaire — exclusions MachineKeys](https://techcommunity.microsoft.com/blog/iis-support-blog/machinekeys-folder-fills-up-quickly/1608008/replies/2076851)
- [Microsoft — configuration partagée IIS](https://learn.microsoft.com/fr-fr/iis/manage/managing-your-configuration-settings/shared-configuration_264)
- [Microsoft — chiffrement des mots de passe IIS](https://learn.microsoft.com/fr-fr/iis/manage/configuring-security/using-encryption-to-protect-passwords)
- [Microsoft — CspKeyContainerInfo](https://learn.microsoft.com/fr-fr/dotnet/api/system.security.cryptography.cspkeycontainerinfo)
- [Microsoft — Netsh HTTP](https://learn.microsoft.com/fr-fr/windows-server/networking/technologies/netsh/netsh-http)

## Phase de quarantaine

Voir [README-Quarantaine.md](README-Quarantaine.md) pour les nouveaux scripts, la sélection directe à partir des exclusions, la copie test facultative, le déplacement direct, la reprise et la restauration. Les scripts 01 à 04 restent inchangés.
