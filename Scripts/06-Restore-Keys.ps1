[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Manifest,
    [string[]]$FileName,
    [ValidateRange(0,2147483647)][int]$MaxFiles = 0,
    [ValidateRange(1,100000)][int]$MinFreeSpaceCGB = 1,
    [switch]$Execute
)

. "$PSScriptRoot\Quarantine.Common.ps1"
Assert-Admin
if (-not $Execute) { throw 'Execute requis pour restaurer les fichiers.' }
$manifestPath = [IO.Path]::GetFullPath($Manifest)
$runs = Join-Path $QVault 'Runs'
if (-not $manifestPath.StartsWith("$runs\",[StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetFileName($manifestPath) -ne 'Quarantine_Prepared.csv') {
    throw 'Utiliser le manifeste Quarantine_Prepared.csv d une execution.'
}
Assert-PlainPath $manifestPath
Initialize-Vault
Assert-VaultAcl $manifestPath
$manifestLock = $null
$selected = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($name in $FileName) { Assert-KeyName $name; [void]$selected.Add($name) }
$stats = @{ Seen=0L; Restored=0L; Existing=0L; Errors=0L; Stop=$false }
$runId = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
$log = Join-Path (Split-Path -Parent $manifestPath) "Restore_$runId.csv"
$results = [Collections.Generic.List[object]]::new()
$lock = Open-VaultLock

function Restore-One($Row) {
    $inputStream = $outputStream = $null
    $temp = $null
    $published = $false
    try {
        Assert-KeyName $Row.FileName
        if ($Row.ComputerName -ne $env:COMPUTERNAME -or $Row.Status -ne 'PREPARED' -or
            $Row.SHA256 -notmatch '^[0-9a-f]{64}$' -or -not $Row.SDDL -or [long]$Row.Length -le 0 -or [long]$Row.Length -gt 1MB) { throw 'Manifeste invalide.' }
        $source = Get-VaultFile $Row.FileName
        $dest = Join-Path $QSource $Row.FileName
        Assert-PlainPath $source
        Assert-VaultAcl $source
        $item = Assert-StandardFile $source
        if ($item.Length -ne [long]$Row.Length) { throw 'Taille de la sauvegarde invalide.' }
        # Ne jamais ecraser, meme si le fichier present contient la meme cle.
        try {
            $null = [IO.File]::GetAttributes($dest)
            return (New-Outcome $Row 'EXISTS' 'Fichier deja present : aucun ecrasement.')
        }
        catch {
            if ($_.Exception.GetBaseException() -isnot [IO.FileNotFoundException]) { throw }
        }
        $allowed = [int][IO.FileAttributes]'Normal,Archive,Hidden,System,NotContentIndexed'
        if ([int]$Row.Attributes -band (-bnot $allowed)) { throw 'Attributs non pris en charge.' }
        $acl = [Security.AccessControl.FileSecurity]::new()
        $acl.SetSecurityDescriptorSddlForm($Row.SDDL,$QSections)
        $created = [DateTime]::new([long]$Row.CreationUtcTicks,[DateTimeKind]::Utc)
        $written = [DateTime]::new([long]$Row.LastWriteUtcTicks,[DateTimeKind]::Utc)
        $accessed = [DateTime]::new([long]$Row.LastAccessUtcTicks,[DateTimeKind]::Utc)
        $inputStream = [IO.File]::Open($source,'Open','Read','Read')
        if ((Get-StreamHash $inputStream) -ne $Row.SHA256) { throw 'Integrite de la sauvegarde invalide.' }
        if ([IO.DriveInfo]::new('C:\').AvailableFreeSpace -lt ($MinFreeSpaceCGB * 1GB + 2MB)) { throw 'Espace C: insuffisant.' }
        # Fichier provisoire dans le meme repertoire, puis publication sans ecrasement.
        $temp = Join-Path $QSource ('.mkc-restore-' + [Guid]::NewGuid().ToString('N') + '.tmp')
        $tempAcl = [Security.AccessControl.FileSecurity]::new()
        $tempAcl.SetAccessRuleProtection($true,$false)
        foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
            $tempAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow))
        }
        $outputStream = [IO.FileStream]::new($temp,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::None,65536,[IO.FileOptions]::None,$tempAcl)
        $inputStream.Position = 0
        $inputStream.CopyTo($outputStream)
        $outputStream.Flush($true)
        $outputStream.Dispose(); $outputStream = $null
        if ((Get-FileDigest $temp) -ne $Row.SHA256) { throw 'Copie de restauration invalide.' }
        [IO.File]::SetAttributes($temp,[IO.FileAttributes][int]$Row.Attributes)
        [IO.File]::SetCreationTimeUtc($temp,$created)
        [IO.File]::SetLastWriteTimeUtc($temp,$written)
        [IO.File]::SetLastAccessTimeUtc($temp,$accessed)
        # Set-Acl utilise le privilege de restauration du fournisseur Windows.
        Set-Acl -LiteralPath $temp -AclObject $acl -ErrorAction Stop
        if ((Get-KeySDDL $temp) -cne $Row.SDDL) { throw 'SDDL restaure non identique ; intervention manuelle requise.' }
        $info = [IO.FileInfo]::new($temp)
        if ($info.CreationTimeUtc.Ticks -ne $created.Ticks -or $info.LastWriteTimeUtc.Ticks -ne $written.Ticks -or
            [int]$info.Attributes -ne [int]$Row.Attributes) { throw 'Metadonnees restaurees non identiques.' }
        [IO.File]::Move($temp,$dest)
        $published = $true
        $temp = $null
        if ((Get-KeySDDL $dest) -cne $Row.SDDL) { throw 'Controle ACL apres restauration non identique.' }
        return (New-Outcome $Row 'RESTORED')
    }
    catch {
        $reason = $_.Exception.GetBaseException().Message
        if ($published) { $reason += ' ; fichier publie, verifier sans ecraser.' }
        if ($temp) { $reason += " ; temporaire eventuel : $temp" }
        return (New-Outcome $Row 'ERROR' $reason)
    }
    finally {
        if ($outputStream) { $outputStream.Dispose() }
        if ($inputStream) { $inputStream.Dispose() }
        if ($temp -and [IO.File]::Exists($temp)) { try { [IO.File]::Delete($temp) } catch { Write-Warning "Temporaire a examiner : $temp" } }
    }
}

try {
    $manifestLock = [IO.File]::Open($manifestPath,'Open','Read','Read')
    $limit = if ($MaxFiles -gt 0) { $MaxFiles } else { [int]::MaxValue }
    Import-Csv -LiteralPath $manifestPath -Delimiter ';' |
        Where-Object { $selected.Count -eq 0 -or $selected.Contains($_.FileName) } |
        Select-Object -First $limit | ForEach-Object {
            if ([IO.DriveInfo]::new('C:\').AvailableFreeSpace -lt ($MinFreeSpaceCGB * 1GB + 2MB)) { throw 'Espace C: insuffisant : arret de la restauration.' }
            $stats.Seen++
            $r = Restore-One $_
            if ($r.Status -eq 'RESTORED') { $stats.Restored++ }
            elseif ($r.Status -eq 'EXISTS') { $stats.Existing++ }
            elseif ($r.Status -eq 'ERROR') { $stats.Errors++; Write-Warning "$($r.FileName) : $($r.Reason)" }
            $results.Add($r)
            if ($results.Count -ge 500) { Write-Journal $log $results.ToArray(); $results.Clear() }
            if ($stats.Seen % 500 -eq 0) {
                Write-Progress -Activity 'Restauration MachineKeys' -Status "$($stats.Seen) examines | $($stats.Restored) restaures | $($stats.Errors) erreurs"
            }
        }
    Write-Journal $log $results.ToArray()
    $results.Clear()
    Write-Host "Examines=$($stats.Seen) | Restaures=$($stats.Restored) | Existants=$($stats.Existing) | Erreurs=$($stats.Errors)"
}
finally {
    if ($results.Count) { try { Write-Journal $log $results.ToArray() } catch { Write-Warning $_.Exception.Message } }
    if ($manifestLock) { $manifestLock.Dispose() }
    $lock.Dispose()
    Write-Progress -Activity 'Restauration MachineKeys' -Completed
    Write-Host "Journal : $log"
}
