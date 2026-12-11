. "$PSScriptRoot\Common.ps1"

foreach ($Store in (Get-ChildItem Cert:\LocalMachine)) {

    if ($Store.Name -eq 'REQUEST') { continue }

    $Path = "Cert:\LocalMachine\$($Store.Name)"

    Write-Host "Analyse : $Path" -ForegroundColor Cyan

    try {
        Get-ChildItem -LiteralPath $Path | ForEach-Object {
            Audit-Certificate $_ 'STORE' $Path
        }
    }
    catch {
        Add-Review 'STORE' $Path $_.Exception.Message
    }
}

Save-Report '01_Exclusions_Store.csv'
