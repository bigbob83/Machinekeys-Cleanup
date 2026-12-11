. "$PSScriptRoot\Common.ps1"

# Conteneurs systeme connus
$Prefixes = [ordered]@{
    'iisConfigurationKey' =
        '6de9cb26d2b98c01ec4e9e8b34824aa2'
    'iisWasKey' =
        '76944fb33636aeddb9590521c2e8815a'
    'NetFrameworkConfigurationKey' =
        'd6d986f09a1ee04e24c949879fdb506c'
    'Microsoft Internet Information Server' =
        'c2319c42033a5ca7f44e731bfd3fa2b5'
    'WMSvc Certificate Key Container' =
        'bedbf0b4da5f8061b6444baedf4c00b1'
    'MS IIS DCOM Server' =
        '7a436fe806e483969f48a894af2fe9a1'
    'TSSecKeySet1' =
        'f686aace6942fb7f7ceb231212eef4a4'
}

foreach ($Name in $Prefixes.Keys) {

    Write-Host "Recherche : $Name" -ForegroundColor Cyan

    $Pattern = "$($Prefixes[$Name])*"

    # Protection permanente du prefixe
    Add-Result 'SYSTEM' $Name $Pattern `
        $Name '' 'PROTECTED_PATTERN'

    try {
        $Files = @(Get-ChildItem -LiteralPath $MachineKeys `
            -Filter $Pattern -File -Force -ErrorAction Stop)

        foreach ($File in $Files) {
            Add-Result 'SYSTEM' $Name $File.Name $Name

            Write-Host "  Trouve : $($File.Name)" -ForegroundColor Green
        }

        if ($Files.Count -eq 0) {
            Add-Result 'SYSTEM' $Name '' $Name '' `
                'REVIEW' 'Aucun fichier correspondant trouve'
        }
    }
    catch {
        Add-Review 'SYSTEM' $Name $_.Exception.Message
    }
}

Save-Report '03_Exclusions_Systeme.csv'
