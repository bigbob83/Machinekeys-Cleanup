# Fonctions communes : PowerShell 5.1 / .NET Framework
$ErrorActionPreference = 'Stop'
$QRoot = 'D:\MachineKeys-Cleanup'
$QSource = 'C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys'
$QVault = Join-Path $QRoot 'Quarantine\Vault'
$QSections = [Security.AccessControl.AccessControlSections]::All
$QNamePattern = '^[0-9a-f]{32}_[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$'
$QCheckedDirs = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$QTrusted = @('S-1-5-18','S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)

function Assert-Admin {
    $p = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrateur requis.' }
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5) { throw 'Utiliser Windows PowerShell 5.1.' }
    foreach ($drive in 'C:\','D:\') {
        if ([IO.DriveInfo]::new($drive).DriveFormat -ne 'NTFS') { throw "NTFS requis : $drive" }
    }
}

function Assert-PlainPath($Path) {
    $p = [IO.Path]::GetFullPath($Path)
    while ($p) {
        if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { throw "Lien ou jonction : $p" }
        $parent = [IO.Directory]::GetParent($p)
        $p = if ($parent) { $parent.FullName } else { $null }
    }
}

function Assert-VaultAcl($Path, [switch]$Root) {
    $sections = [Security.AccessControl.AccessControlSections]'Access,Owner'
    $acl = if ([IO.Directory]::Exists($Path)) { [IO.Directory]::GetAccessControl($Path,$sections) }
           else { [IO.File]::GetAccessControl($Path,$sections) }
    $sidType = [Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($sidType).Value -notin $QTrusted) { throw "Proprietaire non autorise : $Path" }
    if ($Root -and -not $acl.AreAccessRulesProtected) { throw 'Heritage NTFS actif sur le coffre.' }
    $full = @{}
    foreach ($rule in $acl.GetAccessRules($true,$true,$sidType)) {
        $sid = $rule.IdentityReference.Value
        if ($rule.AccessControlType -eq 'Allow') {
            if ($sid -notin $QTrusted) { throw "ACL non restrictive : $Path" }
            if (($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl) {
                if (-not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { $full[$sid] = $true }
            }
        }
    }
    if (-not ($full['S-1-5-18'] -and $full['S-1-5-32-544'])) { throw "ACL du coffre incomplete : $Path" }
}

# Securiser uniquement les chemins du projet, si necessaire.
function Initialize-ProjectAcl($Path, [switch]$Root) {
    $Path = [IO.Path]::GetFullPath($Path)
    if ($Path -ne $QRoot -and -not $Path.StartsWith("$QRoot\",[StringComparison]::OrdinalIgnoreCase)) {
        throw "Chemin hors projet : $Path"
    }
    Assert-PlainPath $Path

    try {
        Assert-VaultAcl $Path -Root:$Root
        return
    }
    catch {
        Write-Host "Securisation NTFS : $Path" -ForegroundColor Cyan
    }

    $isDir = [IO.Directory]::Exists($Path)
    $acl = if ($isDir) { [Security.AccessControl.DirectorySecurity]::new() }
           else { [Security.AccessControl.FileSecurity]::new() }
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))

    foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
        $identity = [Security.Principal.SecurityIdentifier]::new($sid)
        $inherit = if ($isDir) { [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit' }
                   else { [Security.AccessControl.InheritanceFlags]::None }
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $identity,
            [Security.AccessControl.FileSystemRights]::FullControl,
            $inherit,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }

    if ($isDir) { [IO.Directory]::SetAccessControl($Path,$acl) }
    else { [IO.File]::SetAccessControl($Path,$acl) }

    # Ne jamais poursuivre si la securisation a echoue.
    Assert-VaultAcl $Path -Root
}

function Initialize-Vault {
    Assert-PlainPath $QSource
    Initialize-ProjectAcl $QRoot -Root

    # Corriger aussi les ACL explicites des dossiers et rapports existants.
    foreach ($name in 'Scripts','Reports','Logs','Checkpoints') {
        $dir = Join-Path $QRoot $name
        if ([IO.Directory]::Exists($dir)) { Initialize-ProjectAcl $dir }
    }
    $reports = Join-Path $QRoot 'Reports'
    foreach ($name in '01_Exclusions_Store.csv','02_Exclusions_Bindings.csv',
        '03_Exclusions_Systeme.csv','04_RSA_A_Conserver.csv','04_Verifications.csv') {
        $path = Join-Path $reports $name
        if ([IO.File]::Exists($path)) { Initialize-ProjectAcl $path }
    }
    $scripts = Join-Path $QRoot 'Scripts'
    foreach ($name in 'Common.ps1','Quarantine.Common.ps1','01-Audit-WindowsStore.ps1',
        '02-Audit-IIS.ps1','03-Audit-SystemKeys.ps1','04-Merge-Exclusions.ps1',
        '05-Quarantine-Keys.ps1','06-Restore-Keys.ps1') {
        $path = Join-Path $scripts $name
        if ([IO.File]::Exists($path)) { Initialize-ProjectAcl $path }
    }

    $parent = Split-Path -Parent $QVault
    if (-not [IO.Directory]::Exists($parent)) { [void][IO.Directory]::CreateDirectory($parent) }
    Initialize-ProjectAcl $parent

    if (-not [IO.Directory]::Exists($QVault)) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
            $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($sid),
                [Security.AccessControl.FileSystemRights]::FullControl,
                [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
                [Security.AccessControl.PropagationFlags]::None,
                [Security.AccessControl.AccessControlType]::Allow)
            $acl.AddAccessRule($rule)
        }
        [void][IO.Directory]::CreateDirectory($QVault,$acl)
    }
    Initialize-ProjectAcl $QVault -Root
    foreach ($name in 'Data','Runs') {
        $dir = Join-Path $QVault $name
        [void][IO.Directory]::CreateDirectory($dir)
        Initialize-ProjectAcl $dir
    }
}

function Open-VaultLock {
    $path = Join-Path $QVault 'operation.lock'
    if ([IO.File]::Exists($path)) { Assert-PlainPath $path; Assert-VaultAcl $path }
    return [IO.File]::Open($path,'OpenOrCreate','ReadWrite','None')
}

function Assert-KeyName($Name) {
    if ([string]$Name -notmatch $QNamePattern) { throw "Nom MachineKeys non conforme : $Name" }
}

function Get-VaultFile($Name) {
    Assert-KeyName $Name
    $dir = Join-Path (Join-Path $QVault 'Data') $Name.Substring(0,2).ToLowerInvariant()
    return (Join-Path $dir $Name)
}

function Get-StreamHash($Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $Stream.Position = 0
        return [BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-','')
    }
    finally { $sha.Dispose() }
}

function Get-FileDigest($Path) {
    $stream = [IO.File]::Open($Path,'Open','Read','Read')
    try { Get-StreamHash $stream } finally { $stream.Dispose() }
}

function Get-KeySDDL($Path) {
    return [IO.File]::GetAccessControl($Path,$QSections).GetSecurityDescriptorSddlForm($QSections)
}

function Assert-StandardFile($Path) {
    $item = Get-Item -LiteralPath $Path -Force
    $allowed = [int][IO.FileAttributes]'Normal,Archive,Hidden,System,NotContentIndexed'
    if ($item.PSIsContainer -or ([int]$item.Attributes -band (-bnot $allowed))) { throw 'Attributs speciaux ou fichier en lecture seule : conserve.' }
    $streams = @(Get-Item -LiteralPath $Path -Stream '*' -Force)
    if (-not $streams.Count -or @($streams | Where-Object { $_.Stream -notin ':$DATA','$DATA' }).Count) { throw 'Flux NTFS additionnel ou non resolu : conserve.' }
    return $item
}

function Assert-CandidateFile($Row, $Path, [int]$MinAgeHours) {
    $item = Assert-StandardFile $Path
    if ($item.Length -ne [long]$Row.Length -or $item.CreationTimeUtc.Ticks -ne [long]$Row.CreationUtcTicks -or
        $item.LastWriteTimeUtc.Ticks -ne [long]$Row.LastWriteUtcTicks) { throw 'Fichier modifie depuis selection : conserve.' }
    if ($item.Length -le 0 -or $item.Length -gt 1MB) { throw 'Taille inhabituelle : conserve.' }
    $cutoff = [DateTime]::UtcNow.AddHours(-$MinAgeHours)
    if ($item.CreationTimeUtc -gt $cutoff -or $item.LastWriteTimeUtc -gt $cutoff) { throw 'Fichier trop recent : conserve.' }
    return $item
}

function New-Outcome($Row, $Status, $Reason = '') {
    [PSCustomObject]@{
        ComputerName = $env:COMPUTERNAME
        FileName = [string]$Row.FileName
        Length = [string]$Row.Length
        CreationUtcTicks = [string]$Row.CreationUtcTicks
        LastWriteUtcTicks = [string]$Row.LastWriteUtcTicks
        LastAccessUtcTicks = [string]$Row.LastAccessUtcTicks
        Attributes = [string]$Row.Attributes
        SHA256 = [string]$Row.SHA256
        SDDL = [string]$Row.SDDL
        Status = $Status
        Reason = ([string]$Reason -replace '[\r\n]+',' ')
        Utc = [DateTime]::UtcNow.ToString('o')
    }
}

function Write-Journal($Path, $Rows) {
    if (-not @($Rows).Count) { return }
    $new = -not [IO.File]::Exists($Path)
    $fs = [IO.File]::Open($Path,'Append','Write','Read')
    $writer = [IO.StreamWriter]::new($fs,[Text.UTF8Encoding]::new($false),65536,$true)
    try {
        $lines = @($Rows | ConvertTo-Csv -Delimiter ';' -NoTypeInformation)
        $start = if ($new -or $fs.Length -eq 0) { 0 } else { 1 }
        for ($i=$start; $i -lt $lines.Count; $i++) { $writer.WriteLine($lines[$i]) }
        $writer.Flush()
        $fs.Flush($true)
    }
    finally { $writer.Dispose(); $fs.Dispose() }
}

function Copy-CandidateKey($Row, [int]$MinAgeHours) {
    $inputStream = $outputStream = $null
    $temp = $null
    try {
        Assert-KeyName $Row.FileName
        $source = Join-Path $QSource $Row.FileName
        $dest = Get-VaultFile $Row.FileName
        $item = Assert-CandidateFile $Row $source $MinAgeHours
        $result = New-Outcome $Row 'PREPARED'
        $result.LastAccessUtcTicks = [string]$item.LastAccessTimeUtc.Ticks
        $result.Attributes = [string][int]$item.Attributes
        $inputStream = [IO.File]::Open($source,'Open','Read','Read')
        $null = Assert-CandidateFile $Row $source $MinAgeHours
        $result.SDDL = Get-KeySDDL $source
        $result.SHA256 = Get-StreamHash $inputStream
        $dir = Split-Path -Parent $dest
        if (-not $QCheckedDirs.Contains($dir)) {
            [void][IO.Directory]::CreateDirectory($dir)
            Assert-PlainPath $dir
            Assert-VaultAcl $dir
            [void]$QCheckedDirs.Add($dir)
        }
        if ([IO.File]::Exists($dest)) {
            Assert-PlainPath $dest
            Assert-VaultAcl $dest
            $null = Assert-StandardFile $dest
            if ((Get-FileDigest $dest) -ne $result.SHA256) { throw 'Copie existante differente : aucun ecrasement.' }
        }
        else {
            $temp = "$dest.partial-$([Guid]::NewGuid().ToString('N'))"
            $outputStream = [IO.File]::Open($temp,'CreateNew','Write','None')
            $inputStream.Position = 0
            $inputStream.CopyTo($outputStream)
            $outputStream.Flush($true)
            $outputStream.Dispose(); $outputStream = $null
            if ((Get-FileDigest $temp) -ne $result.SHA256) { throw 'Integrite de la copie invalide.' }
            Assert-VaultAcl $temp
            [IO.File]::Move($temp,$dest)
            $temp = $null
        }
        $null = Assert-CandidateFile $Row $source $MinAgeHours
        if ((Get-KeySDDL $source) -cne $result.SDDL) { throw 'Permissions modifiees pendant la copie.' }
        return $result
    }
    catch { return (New-Outcome $Row 'ERROR' $_.Exception.GetBaseException().Message) }
    finally {
        if ($outputStream) { $outputStream.Dispose() }
        if ($inputStream) { $inputStream.Dispose() }
        if ($temp -and [IO.File]::Exists($temp)) { try { [IO.File]::Delete($temp) } catch {} }
    }
}

function Remove-PreparedKey($Row, [int]$MinAgeHours) {
    $inputStream = $backupStream = $null
    try {
        Assert-KeyName $Row.FileName
        $source = Join-Path $QSource $Row.FileName
        $dest = Get-VaultFile $Row.FileName
        Assert-PlainPath $dest
        Assert-VaultAcl $dest
        $null = Assert-StandardFile $dest
        $backupStream = [IO.File]::Open($dest,'Open','Read','Read')
        if ((Get-StreamHash $backupStream) -ne $Row.SHA256) { throw 'Copie de quarantaine invalide.' }
        $item = Assert-CandidateFile $Row $source $MinAgeHours
        $inputStream = [IO.File]::Open($source,'Open','Read','Delete')
        $item = Assert-CandidateFile $Row $source $MinAgeHours
        $item.Refresh()
        if ($item.CreationTimeUtc.Ticks -ne [long]$Row.CreationUtcTicks -or $item.LastWriteTimeUtc.Ticks -ne [long]$Row.LastWriteUtcTicks -or $item.Length -ne [long]$Row.Length) { throw 'Source modifiee depuis la copie.' }
        if ((Get-StreamHash $inputStream) -ne $Row.SHA256 -or (Get-KeySDDL $source) -cne $Row.SDDL -or
            [int]$item.Attributes -ne [int]$Row.Attributes) { throw 'Source modifiee depuis la copie.' }
        # Pas de suppression tant que le journal PREPARED n'a pas ete valide par le pilote.
        # FileShare.Delete autorise notre suppression mais exclut les autres lectures/ecritures.
        # La suppression reste par nom : une substitution concurrente n'est pas atomiquement exclue.
        [IO.File]::Delete($source)
        $inputStream.Dispose(); $inputStream = $null
        if ([IO.File]::Exists($source)) { throw 'Source toujours presente ou recreee.' }
        return (New-Outcome $Row 'REMOVED')
    }
    catch { return (New-Outcome $Row 'ERROR' $_.Exception.GetBaseException().Message) }
    finally {
        if ($inputStream) { $inputStream.Dispose() }
        if ($backupStream) { $backupStream.Dispose() }
    }
}
