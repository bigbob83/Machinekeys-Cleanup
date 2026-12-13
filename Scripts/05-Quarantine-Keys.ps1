[CmdletBinding()]
param(
    [ValidateSet('CopyTest','Full','Retry')][string]$Mode = 'Full',
    [string]$RetryCsv,
    [ValidateRange(1,32)][int]$Threads = 8,
    [ValidateRange(1,10000)][int]$BatchSize = 1000,
    [ValidateRange(1,60)][int]$ProgressInterval = 5,
    [ValidateRange(0,2147483647)][int]$MaxFiles = 1000,
    [ValidateRange(0,876000)][int]$MinAgeHours = 168,
    [ValidateRange(0,100000)][int]$TargetFreeSpaceGB = 50,
    [ValidateRange(1,100000)][int]$MinFreeSpaceDGB = 30,
    [ValidateRange(0,2147483647)][int]$MaxErrors = 0,
    [switch]$Execute,
    [switch]$SafetyValidated,
    [switch]$AllowOnline
)

$sessionClock = [Diagnostics.Stopwatch]::StartNew()
. "$PSScriptRoot\Quarantine.Common.ps1"
Assert-Admin
$reports = Join-Path $QRoot 'Reports'
$master = Join-Path $reports '04_RSA_A_Conserver.csv'
$review = Join-Path $reports '04_Verifications.csv'
$runId = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
$clock = [Diagnostics.Stopwatch]::StartNew()
$startFree = [IO.DriveInfo]::new('C:\').AvailableFreeSpace
$realMove = $Mode -in 'Full','Retry'

# Exclusions exactes et prefixes issus du CSV maitre.
$exact = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$prefixes = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
if (-not [IO.File]::Exists($master)) { throw "CSV maitre absent : $master" }
Assert-PlainPath $master
$masterHash = Get-FileDigest $master
foreach ($row in (Import-Csv -LiteralPath $master -Delimiter ';')) {
    if ($row.ComputerName -ne $env:COMPUTERNAME -or -not $row.FileName) { throw 'CSV maitre invalide ou autre serveur.' }
    if ($row.Status -eq 'PROTECTED_PATTERN' -and $row.FileName -match '^([0-9a-f]{32}_?)\*$') {
        [void]$prefixes.Add($Matches[1])
    }
    elseif ($row.Status -eq 'PROTECTED' -and $row.FileName -notmatch '[\\/:*?"<>|]' -and $row.FileName -notin '.','..') {
        [void]$exact.Add($row.FileName)
    }
    else { throw "Exclusion invalide : $($row.FileName)" }
    if ($row.FullPath -ne (Join-Path $QSource $row.FileName)) { throw "Chemin d'exclusion inattendu : $($row.FullPath)" }
}
$systemPrefixes = @('6de9cb26d2b98c01ec4e9e8b34824aa2','76944fb33636aeddb9590521c2e8815a','d6d986f09a1ee04e24c949879fdb506c','c2319c42033a5ca7f44e731bfd3fa2b5','bedbf0b4da5f8061b6444baedf4c00b1','7a436fe806e483969f48a894af2fe9a1','f686aace6942fb7f7ceb231212eef4a4')
foreach ($prefix in $systemPrefixes) {
    if (-not ($prefixes.Contains($prefix) -or $prefixes.Contains($prefix + '_'))) { throw "Prefixe systeme manquant : $prefix" }
}
if ((Get-FileDigest $master) -ne $masterHash) { throw 'CSV maitre modifie pendant la lecture.' }
function Test-Protected($Name) {
    if ($exact.Contains($Name)) { return $true }
    if ($Name.Length -ge 33) {
        return ($prefixes.Contains($Name.Substring(0,32)) -or $prefixes.Contains($Name.Substring(0,33)))
    }
    return $false
}

# Controle des rapports et de leur stabilite.
$reviewHash = $null
if ([IO.File]::Exists($review)) { Assert-PlainPath $review; $reviewHash = Get-FileDigest $review }
function Assert-Reports {
    if ((Get-FileDigest $master) -ne $masterHash) { throw 'Exclusions modifiees : relancer le script.' }
    if ($reviewHash -and (Get-FileDigest $review) -ne $reviewHash) { throw 'Rapport des anomalies modifie : relancer.' }
    foreach ($name in '01_Exclusions_Store.csv','02_Exclusions_Bindings.csv','03_Exclusions_Systeme.csv') {
        $path = Join-Path $reports $name
        if (-not [IO.File]::Exists($path) -or [IO.File]::GetLastWriteTimeUtc($path) -gt [IO.File]::GetLastWriteTimeUtc($master)) {
            throw "Audit absent ou plus recent que le CSV maitre : $name"
        }
    }
}
Assert-Reports
Write-Host "Exclusions : $($exact.Count) fichiers, $($prefixes.Count) prefixes."

# Autorisation explicite : aucune suppression en CopyTest.
if ($realMove) {
    if ($AllowOnline -and $MaxFiles -eq 0) { throw 'Deplacement a chaud : MaxFiles doit etre limite.' }
    if (-not ($Execute -and $SafetyValidated)) { throw 'Execute et SafetyValidated requis : sauvegarde, restauration testee, anomalies et risque du nettoyage par exclusions valides.' }
    if (-not $reviewHash) { throw 'Rapport 04_Verifications.csv manquant.' }
    if (-not $AllowOnline -and @(Get-Service -Name 'WAS','W3SVC' -ErrorAction Stop | Where-Object Status -ne 'Stopped').Count) {
        throw 'IIS actif. Arreter IIS ou autoriser explicitement le risque avec AllowOnline.'
    }
}
elseif ($Execute) { throw 'CopyTest ne supprime rien. Ne pas utiliser Execute.' }

if ($Mode -eq 'Retry') {
    if (-not $RetryCsv) { throw 'RetryCsv requis en mode Retry.' }
    $inputPath = [IO.Path]::GetFullPath($RetryCsv)
    $runs = Join-Path $QVault 'Runs'
    if (-not $inputPath.StartsWith("$runs\",[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($inputPath) -ne 'Quarantine_Errors.csv') {
        throw 'RetryCsv doit provenir des journaux du coffre.'
    }
}
else {
    if ($RetryCsv) { throw 'RetryCsv reserve au mode Retry.' }
    $inputPath = $QSource
}
Assert-PlainPath $inputPath
if ($Mode -eq 'Retry') {
    $sample = Import-Csv -LiteralPath $inputPath -Delimiter ';' | Select-Object -First 1
    if (-not $sample) { throw 'Journal Retry vide.' }
    foreach ($column in 'ComputerName','FileName','Length','CreationUtcTicks','LastWriteUtcTicks','Status') {
        if ($column -notin $sample.PSObject.Properties.Name) { throw "Colonne manquante : $column" }
    }
}

Write-Host "[$(Get-Date -Format HH:mm:ss)] Initialisation du coffre et controle ACL..." -ForegroundColor Cyan
Initialize-Vault
Write-Host "[$(Get-Date -Format HH:mm:ss)] Coffre initialise. Verification des rapports..." -ForegroundColor Cyan
Assert-VaultAcl $reports
Assert-VaultAcl $master
if ($reviewHash) { Assert-VaultAcl $review }
if ($Mode -eq 'Retry') { Assert-VaultAcl $inputPath }
Write-Host "[$(Get-Date -Format HH:mm:ss)] Acquisition du verrou..." -ForegroundColor Cyan
$lock = Open-VaultLock
Write-Host "[$(Get-Date -Format HH:mm:ss)] Verrou acquis." -ForegroundColor Cyan
$inputLock = $masterLock = $pool = $null
$run = Join-Path (Join-Path $QVault 'Runs') $runId
try {
    # Garder les exclusions et le journal Retry stables pendant l'execution.
    $masterLock = [IO.File]::Open($master,'Open','Read','Read')
    if ($Mode -eq 'Retry') {
        Assert-VaultAcl $inputPath
        $inputLock = [IO.File]::Open($inputPath,'Open','Read','Read')
    }
    Assert-Reports
    [void][IO.Directory]::CreateDirectory($run)
    Assert-VaultAcl $run
    @('ComputerName=' + $env:COMPUTERNAME; 'Mode=' + $Mode; 'Input=' + $inputPath; 'MasterSHA256=' + $masterHash; 'ReviewSHA256=' + $reviewHash; 'Threads=' + $Threads; 'AllowOnline=' + $AllowOnline; 'SafetyValidated=' + $SafetyValidated) | Set-Content -LiteralPath (Join-Path $run 'Run_Info.txt') -Encoding UTF8
    $preparedLog = Join-Path $run 'Quarantine_Prepared.csv'
    $successLog = Join-Path $run 'Quarantine_Success.csv'
    $errorLog = Join-Path $run 'Quarantine_Errors.csv'
    $skippedLog = Join-Path $run 'Quarantine_Skipped.csv'
    $checkpointLog = Join-Path $run 'Checkpoint.csv'
    $helper = Join-Path $PSScriptRoot 'Quarantine.Common.ps1'
    $pool = [RunspaceFactory]::CreateRunspacePool(1,$Threads)
    Write-Host "[$(Get-Date -Format HH:mm:ss)] Ouverture du pool de runspaces..." -ForegroundColor Cyan
    $pool.Open()
    Write-Host "[$(Get-Date -Format HH:mm:ss)] Pool ouvert. Journaux : $run" -ForegroundColor Cyan
    $batch = [Collections.Generic.List[object]]::new()
    $stats = @{ Examined=0L; Queued=0L; Prepared=0L; Removed=0L; Errors=0L; Skipped=0L; Stop=$false }
    $progressActivity = "Quarantaine ($Mode, $Threads threads)"

    # Duree totale, y compris au-dela de 24 heures.
    function Get-SessionDuration {
        $elapsed = $sessionClock.Elapsed
        '{0:00}:{1:00}:{2:00}' -f [Math]::Floor($elapsed.TotalHours), $elapsed.Minutes, $elapsed.Seconds
    }

    function Invoke-Workers($Phase, $Items) {
        if (-not @($Items).Count) { return }
        $jobs = [Collections.Generic.List[object]]::new()
        $step = [int][Math]::Ceiling($Items.Count / [double]$Threads)
        $worker = {
            param($HelperPath,$Action,$Chunk,$Age)
            . $HelperPath
            foreach ($r in $Chunk) {
                if ($Action -eq 'Copy') { Copy-CandidateKey $r $Age }
                else { Remove-PreparedKey $r $Age }
            }
        }
        try {
            for ($i=0; $i -lt $Items.Count; $i += $step) {
                $end = [Math]::Min($i+$step-1,$Items.Count-1)
                $chunk = @($Items[$i..$end])
                $ps = [PowerShell]::Create()
                $ps.RunspacePool = $pool
                try {
                    [void]$ps.AddScript($worker.ToString()).AddArgument($helper).AddArgument($Phase).AddArgument($chunk).AddArgument($MinAgeHours)
                    $jobs.Add([PSCustomObject]@{ PS=$ps; Handle=$ps.BeginInvoke() })
                }
                catch { $ps.Dispose(); throw }
            }
            $lastUpdate = $clock.Elapsed.TotalSeconds
            while (@($jobs | Where-Object { -not $_.Handle.IsCompleted }).Count) {
                $pending = @($jobs | Where-Object { -not $_.Handle.IsCompleted })
                if ($pending.Count) { [void]$pending[0].Handle.AsyncWaitHandle.WaitOne(500) }
                if ($clock.Elapsed.TotalSeconds - $lastUpdate -ge $ProgressInterval) {
                    Write-Progress -Activity $progressActivity -Status "${Phase} : $($jobs.Count-$pending.Count)/$($jobs.Count) workers termines" -CurrentOperation "Retires : $($stats.Removed) | Erreurs : $($stats.Errors) | Duree : $(Get-SessionDuration)"
                    $lastUpdate = $clock.Elapsed.TotalSeconds
                }
            }
            foreach ($job in $jobs) {
                $output = $job.PS.EndInvoke($job.Handle)
                if ($job.PS.Streams.Error.Count) { throw "Erreur worker : $($job.PS.Streams.Error[0])" }
                $output
            }
        }
        finally { foreach ($job in $jobs) { $job.PS.Dispose() } }
    }

    function Invoke-Batch {
        if ($batch.Count -eq 0 -or $stats.Stop) { return }
        Write-Progress -Activity $progressActivity -Status "Verification du lot : $($batch.Count) candidats" -CurrentOperation "Duree : $(Get-SessionDuration)"
        Write-Host "[$(Get-Date -Format HH:mm:ss)] Lot de $($batch.Count) candidats : verification avant copie." -ForegroundColor Cyan
        Assert-Reports
        if ($realMove -and -not $AllowOnline -and @(Get-Service -Name 'WAS','W3SVC' | Where-Object Status -ne 'Stopped').Count) { throw 'IIS a redemarre : arret.' }
        $freeC = [IO.DriveInfo]::new('C:\').AvailableFreeSpace
        if ($realMove -and $TargetFreeSpaceGB -gt 0 -and $freeC -ge ($TargetFreeSpaceGB * 1GB)) { Write-Host "Objectif espace libre C: atteint." -ForegroundColor Cyan; $stats.Stop=$true; return }
        # Reserve conservatrice pour allocation NTFS, journaux et fichiers temporaires.
        $budget = 0L
        foreach ($r in $batch) { $budget += [long]([Math]::Ceiling([long]$r.Length / 65536.0)*65536 + 65536) }
        if ([IO.DriveInfo]::new('D:\').AvailableFreeSpace -lt ($MinFreeSpaceDGB * 1GB + $budget)) { throw 'Espace D: insuffisant pour le prochain lot.' }

        Write-Progress -Activity $progressActivity -Status "Copie du lot : $($batch.Count) candidats" -CurrentOperation "Duree : $(Get-SessionDuration)"
        Write-Host "[$(Get-Date -Format HH:mm:ss)] Copie du lot..." -ForegroundColor Cyan
        $copied = @(Invoke-Workers 'Copy' $batch.ToArray())
        if ($copied.Count -ne $batch.Count) { throw 'Nombre de resultats de copie incorrect : aucune suppression pour ce lot.' }
        $ok = @($copied | Where-Object Status -eq 'PREPARED')
        $bad = @($copied | Where-Object Status -eq 'ERROR')
        Write-Journal $errorLog $bad
        $stats.Errors += $bad.Count
        # Barriere durable : le manifeste est enregistre AVANT toute suppression.
        Write-Journal $preparedLog $ok
        $stats.Prepared += $ok.Count
        if ($MaxErrors -gt 0 -and $stats.Errors -ge $MaxErrors) { $stats.Stop=$true }
        if ($realMove -and $ok.Count -and -not $stats.Stop) {
            Assert-Reports
            if (-not $AllowOnline -and @(Get-Service -Name 'WAS','W3SVC' | Where-Object Status -ne 'Stopped').Count) { throw 'IIS a redemarre : arret avant suppression.' }
            Write-Progress -Activity $progressActivity -Status "Suppression du lot prepare : $($ok.Count) fichiers" -CurrentOperation "Duree : $(Get-SessionDuration)"
            Write-Host "[$(Get-Date -Format HH:mm:ss)] Suppression du lot prepare..." -ForegroundColor Cyan
            $removed = @(Invoke-Workers 'Remove' $ok)
            if ($removed.Count -ne $ok.Count) { throw 'Resultats incomplets : consulter Quarantine_Prepared.csv avant reprise.' }
            $success = @($removed | Where-Object Status -eq 'REMOVED')
            $failed = @($removed | Where-Object Status -eq 'ERROR')
            Write-Journal $successLog $success
            Write-Journal $errorLog $failed
            $stats.Removed += $success.Count
            $stats.Errors += $failed.Count
        }
        # Un checkpoint ne depasse jamais un lot non traite.
        if (-not $stats.Stop) {
            Write-Journal $checkpointLog @([PSCustomObject]@{ RowsRead=$stats.Examined; Queued=$stats.Queued; Removed=$stats.Removed; Errors=$stats.Errors; Utc=[DateTime]::UtcNow.ToString('o') })
        }
        $batch.Clear()
        $done = if ($realMove) { $stats.Removed } else { $stats.Prepared }
        $rate = [Math]::Round($done / [Math]::Max(1,$clock.Elapsed.TotalSeconds),1)
        $freeC = [IO.DriveInfo]::new('C:\').AvailableFreeSpace
        $freeD = [IO.DriveInfo]::new('D:\').AvailableFreeSpace
        $gain = [Math]::Round(($freeC-$startFree)/1GB,2)
        $msg = "Copies=$($stats.Prepared) | Retires=$($stats.Removed) | Erreurs=$($stats.Errors) | $rate fichiers/s | Gain net C: $gain Gio | D: $([Math]::Round($freeD/1GB,2)) Gio"
        Write-Progress -Activity $progressActivity -Status $msg -CurrentOperation "Duree : $(Get-SessionDuration)"
        Write-Host $msg
        if (($MaxErrors -gt 0 -and $stats.Errors -ge $MaxErrors) -or ($realMove -and $TargetFreeSpaceGB -gt 0 -and $freeC -ge ($TargetFreeSpaceGB*1GB))) { $stats.Stop=$true }
    }

    # Full : enumeration progressive, sans CSV de candidats.
    # Retry : relire uniquement les erreurs, sans scanner MachineKeys.
    function Get-Candidates {
        if ($Mode -eq 'Retry') {
            Import-Csv -LiteralPath $inputPath -Delimiter ';'
        }
        else {
            foreach ($path in [IO.Directory]::EnumerateFiles($QSource)) {
                [PSCustomObject]@{ ComputerName=$env:COMPUTERNAME; FileName=[IO.Path]::GetFileName($path) }
            }
        }
    }
    $batchNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $scanErrors = [Collections.Generic.List[object]]::new()
    $skippedRows = [Collections.Generic.List[object]]::new()

    # Journal des exclusions : ecriture tamponnee, sans I/O par fichier.
    function Flush-Skipped {
        if ($skippedRows.Count -eq 0) { return }
        Write-Journal $skippedLog $skippedRows.ToArray()
        $skippedRows.Clear()
    }

    function Add-Skipped($Name, $Reason) {
        $stats.Skipped++
        $skippedRows.Add([PSCustomObject]@{
            FileName = [string]$Name
            FullPath = "$QSource\$Name"
            Reason   = $Reason
        })
    }

    # Suivi du scan, meme si aucun candidat n'est encore eligible.
    $scanClock = [Diagnostics.Stopwatch]::StartNew()
    function Write-ScanProgress {
        $duration = Get-SessionDuration
        $status = "Examines : $($stats.Examined) | Ignores : $($stats.Skipped) | Lot : $($batch.Count)/$BatchSize"
        $operation = "Candidats : $($stats.Queued) | Retires : $($stats.Removed) | Erreurs : $($stats.Errors) | Duree : $duration"
        Write-Progress -Activity $progressActivity -Status "Enumeration - $status" -CurrentOperation $operation
        Write-Host "[$(Get-Date -Format HH:mm:ss)] Scan | $status | $operation" -ForegroundColor Cyan
        $scanClock.Restart()
    }

    Write-Host "[$(Get-Date -Format HH:mm:ss)] Debut enumeration : $inputPath" -ForegroundColor Cyan
    Write-ScanProgress
    try {
        Get-Candidates | ForEach-Object {
            if ($skippedRows.Count -ge 4096) { Flush-Skipped }
            $r = $_
            if ($scanClock.Elapsed.TotalSeconds -ge $ProgressInterval) {
                Write-ScanProgress
            }
            $stats.Examined++
            if ($r.ComputerName -ne $env:COMPUTERNAME) { throw 'Ligne issue d un autre serveur.' }
            if ($Mode -eq 'Retry' -and $r.Status -ne 'ERROR') { throw 'Ligne Retry non valide.' }
            if ($r.FileName -notmatch $QNamePattern) {
                Add-Skipped $r.FileName 'INVALID_FILENAME'; return
            }
            if (Test-Protected $r.FileName) {
                $reason = if ($exact.Contains($r.FileName)) { 'PROTECTED' } else { 'PROTECTED_PATTERN' }
                Add-Skipped $r.FileName $reason; return
            }
            $path = Join-Path $QSource $r.FileName
            try {
                $f = [IO.FileInfo]::new($path)
                $attributes = [IO.File]::GetAttributes($path)
                if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
                    Add-Skipped $r.FileName 'REPARSE_POINT'; return
                }
                if ($attributes -band [IO.FileAttributes]::Directory) {
                    Add-Skipped $r.FileName 'DIRECTORY'; return
                }
                $f.Refresh()
                $cutoff = [DateTime]::UtcNow.AddHours(-$MinAgeHours)
                if ($f.Length -le 0 -or $f.Length -gt 1MB) {
                    Add-Skipped $r.FileName 'INVALID_SIZE'; return
                }
                if ($f.CreationTimeUtc -gt $cutoff -or $f.LastWriteTimeUtc -gt $cutoff) {
                    Add-Skipped $r.FileName 'TOO_RECENT'; return
                }
                $fresh = [PSCustomObject]@{
                    ComputerName=$env:COMPUTERNAME; FileName=$r.FileName; Length=$f.Length
                    CreationUtcTicks=$f.CreationTimeUtc.Ticks; LastWriteUtcTicks=$f.LastWriteTimeUtc.Ticks
                }
                if ($Mode -eq 'Retry' -and $r.Length -and ($r.Length -ne [string]$fresh.Length -or $r.CreationUtcTicks -ne [string]$fresh.CreationUtcTicks -or $r.LastWriteUtcTicks -ne [string]$fresh.LastWriteUtcTicks)) {
                    throw 'Fichier modifie depuis le premier essai : conserver, reevaluer.'
                }
                $r = $fresh
            }
            catch {
                if ($_.Exception.GetBaseException() -is [IO.FileNotFoundException]) {
                    Add-Skipped $r.FileName 'FILE_NOT_FOUND'; return
                }
                if ($_.Exception.GetBaseException() -is [IO.DirectoryNotFoundException]) { throw }
                $scanErrors.Add((New-Outcome $r 'ERROR' $_.Exception.GetBaseException().Message))
                $stats.Errors++
                if ($scanErrors.Count -ge $BatchSize) { Write-Journal $errorLog $scanErrors.ToArray(); $scanErrors.Clear() }
                if ($MaxErrors -gt 0 -and $stats.Errors -ge $MaxErrors) { $stats.Stop=$true; throw 'MKC_STOP_OBJECTIF' }
                return
            }
            if ($batchNames.Add($r.FileName)) { $batch.Add($r); $stats.Queued++ }
            else { Add-Skipped $r.FileName 'DUPLICATE_IN_BATCH' }
            $limitReached = $MaxFiles -gt 0 -and $stats.Queued -ge $MaxFiles
            if ($batch.Count -ge $BatchSize -or $limitReached) {
                Invoke-Batch
                $batchNames.Clear()
                if ($stats.Stop -or $limitReached) { throw 'MKC_STOP_OBJECTIF' }
            }
        }
        if (-not $stats.Stop) { Invoke-Batch }
    }
    catch { if ($_.Exception.Message -ne 'MKC_STOP_OBJECTIF') { throw } }
    finally {
        try { Write-Journal $errorLog $scanErrors.ToArray() }
        finally { Flush-Skipped }
    }
    Write-Host "Termine : $($stats.Examined) examines, $($stats.Prepared) copies, $($stats.Removed) retires, $($stats.Errors) erreurs, $($stats.Skipped) ignores." -ForegroundColor Cyan
}
finally {
    if ($pool) { $pool.Dispose() }
    if ($inputLock) { $inputLock.Dispose() }
    if ($masterLock) { $masterLock.Dispose() }
    $lock.Dispose()
    Write-Progress -Activity "Quarantaine ($Mode, $Threads threads)" -Completed
    Write-Host "Journaux de cette execution : $run" -ForegroundColor Cyan

    $sessionClock.Stop()
    $elapsed = $sessionClock.Elapsed
    $duration = '{0:00} h {1:00} min {2:00} s' -f [Math]::Floor($elapsed.TotalHours), $elapsed.Minutes, $elapsed.Seconds
    Write-Host "Duree totale de la session : $duration" -ForegroundColor Cyan
}
