# Quarantaine MachineKeys — version pilote

Windows Server 2016, Windows PowerShell 5.1 (ISE 64 bits, administrateur), NTFS C: et D:. Aucun C#, aucune dépendance externe. Placer les trois fichiers `.ps1` dans `D:\MachineKeys-Cleanup\Scripts`. Les scripts 01 à 04 et `Common.ps1` restent inchangés.

**Ce code n'a pas été exécuté sous Windows Server 2016.** Il faut vérifier la syntaxe, les droits, la restauration réelle et le débit sur un clone VMware avant toute suppression sur le serveur de production. Une sauvegarde indépendante restaurable et un espace datastore suffisant sont indispensables ; un snapshot seul ne suffit pas.

## Préparation

1. Actualiser les audits 01 à 04, examiner `04_Verifications.csv`, `02_HTTPsys.log` et valider les dépendances hors inventaire. Les exclusions exactes et les sept préfixes système sont exigés. Une clé absente du CSV n'est pas forcément orpheline.
2. Restreindre les permissions du répertoire `D:\MachineKeys-Cleanup` et de ses sous-dossiers (scripts, rapports, quarantaine) aux administrateurs et à SYSTEM. Vérifier propriétaire et héritage. Le script crée `Quarantine\Vault` avec ACL protégée, et refuse les ACL inattendues. Il ne modifie pas les ACL de MachineKeys. Ne pas partager le coffre ; utiliser un volume protégé (ex. BitLocker si disponible), restreindre les sauvegardes. Vérifier également que les parents du projet ne permettent pas sa substitution par un utilisateur non autorisé.
3. Vérifier la syntaxe sur le serveur, sans exécuter les scripts :

```powershell
Set-Location 'D:\MachineKeys-Cleanup\Scripts'
'Quarantine.Common.ps1','05-Quarantine-Keys.ps1','06-Restore-Keys.ps1' | ForEach-Object {
    $tokens = $null; $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location).Path $_),[ref]$tokens,[ref]$errors)
    if ($errors.Count) { $errors | Format-List; throw "Syntaxe invalide : $_" }
}
```

## 1. Liste d'exclusion et sélection directe

Le mode `Full` est le mode par défaut. Il lit `Reports\04_RSA_A_Conserver.csv` et énumère progressivement MachineKeys. Aucun CSV de candidats préalable ni mode de simulation. Les trois rapports d'audit et le rapport des anomalies restent nécessaires aux contrôles de cohérence. Les noms et les préfixes protégés sont exclus. Un fichier absent de la liste n'est pas forcément orphelin : l'opérateur assume ce risque après validation des dépendances et d'une sauvegarde restaurable. Le filtre d'âge par défaut est 168 heures. Les noms atypiques, fichiers spéciaux et fichiers de plus de 1 Mio restent en place. Les métadonnées sont capturées au moment de la sélection, puis revérifiées avant suppression.

## 2. Benchmark facultatif de copie sans suppression

```powershell
.\05-Quarantine-Keys.ps1 -Mode CopyTest -Threads 4 -MaxFiles 1000
```

Le mode CopyTest copie des clés privées dans le coffre sécurisé et écrit les manifestes, mais ne supprime aucun original. Il peut être lancé avec IIS actif. Pour comparer 4, 8 et 16 threads, les copies déjà existantes sont réutilisées : les mesures successives ne sont donc pas directement comparables sur le même lot. Observer CPU, latence API, latence datastore, débit et erreurs. La vérification SHA-256 ici porte sur les octets du fichier, pas sur la clé publique. Tester une restauration réelle et la comparaison de SDDL sur un clone représentatif avant d'autoriser le déplacement en production.

## 3. Déplacement réel — petit lot d'abord

```powershell
.\05-Quarantine-Keys.ps1 -Mode Full `
    -Threads 4 -BatchSize 1000 -MaxFiles 1000 `
    -TargetFreeSpaceGB 50 -MinFreeSpaceDGB 30 -Execute -SafetyValidated
```

`-SafetyValidated` est une attestation explicite de l'opérateur (sauvegarde, restauration testée, anomalies et risque du nettoyage par exclusions examinés). IIS doit être arrêté par défaut. Si l'arrêt est impossible, `-AllowOnline` autorise explicitement le risque de déplacement à chaud, uniquement avec un nombre maximal de fichiers non nul. Ce mode peut brièvement refuser des accès concurrents aux fichiers concernés. L'absence de verrou ne prouve pas qu'une clé est inutilisée. La méthode .NET n'est pas une transaction atomique intervolumes ; une substitution du nom par un processus concurrent reste possible. Préférer une fenêtre de maintenance.

## 4. Reliquat et reprise

Les chemins des journaux sont affichés à la fin de chaque exécution. Pour les fichiers en échec, actualiser les audits 01 à 04 et relancer :

```powershell
$errors = 'D:\MachineKeys-Cleanup\Quarantine\Vault\Runs\<execution>\Quarantine_Errors.csv'
.\05-Quarantine-Keys.ps1 -Mode Retry -RetryCsv $errors `
    -Threads 8 -MaxFiles 0 -TargetFreeSpaceGB 50 -Execute -SafetyValidated
```

Remplacer `<execution>` par le vrai nom du dossier. Les fichiers modifiés depuis le premier essai ne sont pas déplacés : ils doivent être réévalués. Après interruption, relancer Full : il réénumère les fichiers encore présents sur C:, vérifie les copies existantes et ne les écrase jamais. Une énumération d'un dossier modifié pendant le parcours peut manquer des entrées : relancer Full pour le reliquat. Les erreurs des lots précédents se traitent en Retry. Le checkpoint est informatif, pas un index stable dans le répertoire. Les seuils C:/D: sont contrôlés par lot, avec une réserve prudente ; ils ne sont pas des plafonds d'allocation atomiques.

## 5. Restauration

```powershell
$manifest = 'D:\MachineKeys-Cleanup\Quarantine\Vault\Runs\<execution>\Quarantine_Prepared.csv'
# Pendant la maintenance, apres validation du test sur clone :
.\06-Restore-Keys.ps1 -Manifest $manifest -Execute
# Pour restaurer seulement un fichier : ajouter -FileName 'nom_physique_exact'
```

Utiliser **Prepared**, pas uniquement Success : une interruption peut survenir après la suppression et avant l'écriture du journal de succès. `-Execute` est obligatoire pour restaurer. Le script ignore les fichiers déjà présents, sans jamais les écraser. Il vérifie la copie, réapplique les dates et le descripteur NTFS SDDL (propriétaire, groupe, DACL, SACL et héritage) sur un fichier temporaire protégé, puis le publie sans écrasement. Une restauration des droits peut échouer si les privilèges de sécurité/restauration sont insuffisants ou si l'héritage a changé ; le coffre reste intact. Le test sur clone est obligatoire. Les dates de dernier accès restent soumises au comportement NTFS. Les flux alternatifs, fichiers chiffrés/compressés/sparse et autres attributs spéciaux sont exclus ; les attributs étendus NTFS et la topologie des liens physiques ne sont pas sauvegardés par ce prototype.

## Paramètres principaux

| Paramètre | Défaut |
|---|---|
| Mode | Full |
| Threads | 8 (1 à 32) |
| BatchSize | 1 000 (1 à 10 000) |
| MaxFiles | 1 000 ; 0 = sans limite |
| MinAgeHours | 168 ; 0 = filtre désactivé  |
| TargetFreeSpaceGB | 50 ; 0 = pas d'objectif |
| MinFreeSpaceDGB | 30 |
| MaxErrors | 0 ; 0 = pas de limite, erreurs par fichier journalisées |
| ProgressInterval | 5 secondes |

## Journaux et données

`Quarantine\Vault\Data\00` à `ff` : fichiers originaux sous leurs noms exacts. `Quarantine\Vault\Runs\<execution>` : `Run_Info.txt`, `Quarantine_Prepared.csv`, `Quarantine_Success.csv`, `Quarantine_Errors.csv`, `Checkpoint.csv`. Les journaux n'existent que si le type d'événement correspondant est présent. Les manifestes contiennent des descripteurs de sécurité et des empreintes. Ne jamais les publier sur GitHub.

Les données sont copiées, vidées avec `Flush(true)`, vérifiées et journalisées avant retrait des originaux. Les sauvegardes ne sont jamais écrasées. Cette méthode ne contourne pas les ACL avec le mode backup de Robocopy : tout accès refusé ou échec de lecture de la SACL conserve l'original. Les contrôles et les flush par fichier peuvent être coûteux ; aucun débit réel ne peut être garanti. Le journal est vidé durablement par lot, sous réserve des garanties du stockage physique. La sauvegarde indépendante reste nécessaire.

Aucune suppression définitive de la quarantaine n'est incluse.
