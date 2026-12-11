. "$PSScriptRoot\Common.ps1"

# Audit des bindings IIS
$IIS = $null

try {
    $IIS = Get-IISManager

    foreach ($Site in $IIS.Sites) {
        Write-Host "Site IIS : $($Site.Name)" -ForegroundColor Cyan

        foreach ($Binding in $Site.Bindings) {

            if ($Binding.Protocol -ne 'https') { continue }

            $Ref = "$($Site.Name) / $($Binding.BindingInformation)"

            try {
                if ([int]$Binding.SslFlags -band 2) {
                    throw 'Magasin centralise CCS'
                }

                $Hash = [BitConverter]::ToString(
                    $Binding.CertificateHash).Replace('-','')

                $Store = $Binding.CertificateStoreName

                if (-not $Hash -or -not $Store) {
                    throw 'Certificat ou magasin introuvable'
                }

                $Cert = Get-Item -LiteralPath "Cert:\LocalMachine\$Store\$Hash"

                if (-not $Cert.HasPrivateKey) {
                    throw 'Certificat sans cle privee'
                }

                Audit-Certificate $Cert 'IIS' $Ref
            }
            catch {
                Add-Review 'IIS' $Ref $_.Exception.Message
            }
        }
    }
}
catch {
    Add-Review 'IIS' 'ServerManager' $_.Exception.Message
}
finally {
    if ($IIS) { $IIS.Dispose() }
}

# Audit des bindings HTTP.sys
Write-Host 'Analyse HTTP.sys' -ForegroundColor Cyan

try {
    $Output = & netsh.exe http show sslcert 2>&1
    $Code = $LASTEXITCODE
    $Text = $Output | Out-String

    $Text | Set-Content "$Logs\02_HTTPsys.log" -Encoding UTF8

    if ($Code -ne 0) {
        throw "Erreur netsh : $Code"
    }

    $Hashes = @([regex]::Matches(
        $Text,'(?im)^\s*[^:\r\n]+:\s*([0-9a-f]{40})\s*$'
    ) | ForEach-Object {
        $_.Groups[1].Value
    } | Select-Object -Unique)

    $Found = @{}

    foreach ($Store in (Get-ChildItem Cert:\LocalMachine)) {

        if ($Store.Name -eq 'REQUEST') { continue }

        $Path = "Cert:\LocalMachine\$($Store.Name)"

        try {
            foreach ($Cert in (Get-ChildItem -LiteralPath $Path)) {

                if ($Cert.Thumbprint -notin $Hashes) { continue }

                $Found[$Cert.Thumbprint] = $true

                if ($Cert.HasPrivateKey) {
                    Audit-Certificate $Cert 'HTTPSYS' $Path
                }
                else {
                    Add-Review 'HTTPSYS' $Cert.Thumbprint 'Cle privee absente'
                }
            }
        }
        catch {
            Add-Review 'HTTPSYS' $Path $_.Exception.Message
        }
    }

    foreach ($Hash in $Hashes) {
        if (-not $Found.ContainsKey($Hash)) {
            Add-Review 'HTTPSYS' $Hash 'Certificat introuvable'
        }
    }

    Write-Host "Empreintes HTTP.sys : $($Hashes.Count)"
}
catch {
    Add-Review 'HTTPSYS' 'netsh' $_.Exception.Message
}

Save-Report '02_Exclusions_Bindings.csv'
