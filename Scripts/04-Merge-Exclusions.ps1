. "$PSScriptRoot\Common.ps1"

$Files = @(
    '01_Exclusions_Store.csv'
    '02_Exclusions_Bindings.csv'
    '03_Exclusions_Systeme.csv'
)

$All = foreach ($File in $Files) {

    $Path = Join-Path $Reports $File

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Rapport manquant : $Path"
    }

    Write-Host "Import : $File"

    $Data = Import-Csv -LiteralPath $Path -Delimiter ';'

    if (-not $Data) {
        throw "Rapport vide : $Path"
    }

    foreach ($Row in $Data) {
        if ($Row.ComputerName -ne $env:COMPUTERNAME) {
            throw "Rapport provenant d'un autre serveur : $Path"
        }

        $Row
    }
}

# Exclusions et suppression des doublons
$Protected = $All | Where-Object {
    $_.Status -in 'PROTECTED','PROTECTED_PATTERN' -and
    $_.FileName
}

$Master = @($Protected | Group-Object FileName | ForEach-Object {

    $First = $_.Group[0]

    [PSCustomObject]@{
        ComputerName = $First.ComputerName
        FileName     = $First.FileName
        FullPath     = $First.FullPath
        Status       = $First.Status
        Sources      = ($_.Group.Source |
            Select-Object -Unique) -join ' | '
        References   = ($_.Group.Reference |
            Select-Object -Unique) -join ' | '
        Containers   = ($_.Group.ContainerName |
            Select-Object -Unique) -join ' | '
        Thumbprints  = ($_.Group.Thumbprint |
            Select-Object -Unique) -join ' | '
    }
})

if ($Master.Count -eq 0) {
    throw 'Aucune exclusion identifiee'
}

$Master | Export-Csv "$Reports\04_RSA_A_Conserver.csv" `
    -Delimiter ';' -Encoding UTF8 -NoTypeInformation

# Anomalies restantes
$Review = @($All | Where-Object Status -eq 'REVIEW')

$Review | Export-Csv "$Reports\04_Verifications.csv" `
    -Delimiter ';' -Encoding UTF8 -NoTypeInformation

Write-Host "`n===== RESULTAT =====" -ForegroundColor Cyan

Write-Host "Entrees collectees : $(@($All).Count)"
Write-Host "Exclusions uniques : $($Master.Count)" -ForegroundColor Green
Write-Host "Points a verifier  : $($Review.Count)" -ForegroundColor Yellow

if ($Review.Count -gt 0) {
    Write-Warning 'Examiner les anomalies avant le nettoyage.'
}

Write-Host "`nAucun fichier RSA modifie ou supprime."
