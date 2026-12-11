param(
    [ValidateRange(1,32)]
    [int]$Threads = 8,
    [switch]$Execute
)

$Path = 'D:\MachineKeys-Cleanup\Quarantine\Vault\Data'

if (-not $Execute) {
    throw "Utiliser -Execute pour confirmer la suppression definitive."
}

if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
    throw "Repertoire introuvable : $Path"
}

# Refus des points de jonction sur le chemin
$Parent = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
while ($null -ne $Parent) {
    if ($Parent.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Point de jonction detecte : $($Parent.FullName)"
    }
    $Parent = $Parent.Parent
}
# Verrou partage avec les scripts de quarantaine et de restauration
$LockPath = Join-Path (Split-Path -Parent $Path) 'operation.lock'
if (Test-Path -LiteralPath $LockPath) {
    if ((Get-Item -LiteralPath $LockPath -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Lien detecte : $LockPath"
    }
}
$Lock = [IO.File]::Open($LockPath, 'OpenOrCreate', 'ReadWrite', 'None')
try {

    # Recuperation des sous-repertoires uniquement
    $Dirs = @(Get-ChildItem -LiteralPath $Path -Directory -Force -ErrorAction Stop)
    foreach ($Dir in $Dirs) {
        if ($Dir.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Point de jonction detecte : $($Dir.FullName)"
        }
        # La quarantaine utilise des dossiers a deux caracteres hexadecimaux.
        if ($Dir.Name -notmatch '^[0-9a-fA-F]{2}$') {
            throw "Sous-repertoire inattendu : $($Dir.FullName)"
        }
    }

    $Total = $Dirs.Count
    $Index = 0
    $Done = 0
    $Errors = 0
    $Running = @()
    $Timer = [Diagnostics.Stopwatch]::StartNew()

    try {
        while ($Index -lt $Total -or $Running.Count -gt 0) {

            # Lancement des processus disponibles
            while ($Running.Count -lt $Threads -and $Index -lt $Total) {
                $Dir = $Dirs[$Index].FullName

                $Process = Start-Process `
                    -FilePath "$env:SystemRoot\System32\cmd.exe" `
                    -ArgumentList "/d /c rd /s /q `"$Dir`"" `
                    -WindowStyle Hidden `
                    -PassThru `
                    -ErrorAction Stop

                $Running += [PSCustomObject]@{
                    Process = $Process
                    Path = $Dir
                }
                $Index++
            }

            # Verification des processus termines, sans perdre les resultats
            $Pending = @()
            foreach ($Job in $Running) {
                if ($Job.Process.HasExited) {
                    if ($Job.Process.ExitCode -ne 0 -or (Test-Path -LiteralPath $Job.Path -ErrorAction Stop)) {
                        $Errors++
                        Write-Host "ERREUR : $($Job.Path) (code $($Job.Process.ExitCode))" -ForegroundColor Red
                    }
                    else {
                        $Done++
                        Write-Host "[$($Done + $Errors)/$Total] Supprime : $($Job.Path)" -ForegroundColor Green
                    }
                    $Job.Process.Dispose()
                }
                else {
                    $Pending += $Job
                }
            }
            $Running = $Pending

            if ($Running.Count -gt 0 -or $Index -lt $Total) {
                Start-Sleep -Milliseconds 200
            }
        }
    }
    finally {
        # Arret des processus restants en cas d'interruption
        foreach ($Job in $Running) {
            try {
                if (-not $Job.Process.HasExited) {
                    $Job.Process.Kill()
                    $Job.Process.WaitForExit()
                }
            }
            catch {
                Write-Warning "Arret a verifier : $($Job.Path) - $_"
            }
            finally {
                $Job.Process.Dispose()
            }
        }

        $Timer.Stop()
        Write-Host "`nDuree totale : $($Timer.Elapsed)" -ForegroundColor Cyan
        Write-Host "Repertoires supprimes : $Done / $Total" -ForegroundColor Green
        Write-Host "Erreurs : $Errors" -ForegroundColor Yellow
    }

    # Les fichiers eventuels a la racine ne sont pas supprimes.
    if ((Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop | Select-Object -First 1)) {
        Write-Warning "Le dossier Data contient encore des elements. Verifier avant de relancer."
    }

}
finally {
    $Lock.Dispose()
}
