$Root = 'D:\MachineKeys-Cleanup'
$Reports = Join-Path $Root 'Reports'
$Logs = Join-Path $Root 'Logs'
$MachineKeys = "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys"
$CngKeys = "$env:ProgramData\Microsoft\Crypto\Keys"

$ErrorActionPreference = 'Stop'

New-Item -ItemType Directory -Path $Reports,$Logs -Force |
    Out-Null

$Rows = New-Object 'System.Collections.Generic.List[object]'

function Add-Result {
    param(
        $Source,
        $Reference,
        $FileName = '',
        $Container = '',
        $Thumbprint = '',
        $Status = 'PROTECTED',
        $Message = ''
    )

    $Path = ''
    if ($FileName) {
        $Path = Join-Path $MachineKeys $FileName
    }

    $Rows.Add([PSCustomObject]@{
        ComputerName  = $env:COMPUTERNAME
        Source        = $Source
        Reference     = $Reference
        FileName      = $FileName
        FullPath      = $Path
        ContainerName = $Container
        Thumbprint    = $Thumbprint
        Status        = $Status
        Message       = $Message
    })
}

function Add-Review($Source, $Reference, $Message) {
    Add-Result $Source $Reference '' '' '' 'REVIEW' $Message
}

function Audit-Certificate($Cert, $Source, $Reference) {

    $RSA = $null
    $Container = ''

    try {
        if (-not $Cert.HasPrivateKey) { return }

        $RSA = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)

        if ($RSA -is [System.Security.Cryptography.RSACryptoServiceProvider]) {

            $Info = $RSA.CspKeyContainerInfo
            $Name = $Info.UniqueKeyContainerName
            $Container = $Info.KeyContainerName
        }
        elseif ($RSA -is [System.Security.Cryptography.RSACng]) {

            $Key = $RSA.Key
            $Name = $Key.UniqueName
            $Container = $Key.KeyName
        }
        else {
            throw 'Fournisseur RSA non reconnu ou cle non RSA'
        }

        if (-not $Name -or [IO.Path]::GetFileName($Name) -ne $Name) {
            throw 'Nom unique du conteneur invalide'
        }

        # Priorite aux fichiers MachineKeys
        if (Test-Path -LiteralPath (Join-Path $MachineKeys $Name) -PathType Leaf) {

            Add-Result $Source $Reference $Name `
                $Container $Cert.Thumbprint
        }
        elseif ($RSA -is [System.Security.Cryptography.RSACng] -and
                $Key.IsMachineKey -and
                (Test-Path -LiteralPath (Join-Path $CngKeys $Name) -PathType Leaf)) {

            Add-Result $Source $Reference '' $Container `
                $Cert.Thumbprint 'OUTSIDE_SCOPE' "CNG : $CngKeys\$Name"
        }
        elseif ($RSA -is [System.Security.Cryptography.RSACryptoServiceProvider] -and
                -not $Info.MachineKeyStore) {

            Add-Result $Source $Reference '' $Container `
                $Cert.Thumbprint 'OUTSIDE_SCOPE' 'Cle CSP utilisateur'
        }
        else {
            throw "Emplacement non confirme : $Name"
        }
    }
    catch {
        Add-Result $Source $Reference '' $Container `
            $Cert.Thumbprint 'REVIEW' `
            $_.Exception.GetBaseException().Message
    }
    finally {
        if ($RSA) { $RSA.Dispose() }
    }
}

function Get-IISManager {
    $DLL = "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
    [void][Reflection.Assembly]::LoadFrom($DLL)

    return [Microsoft.Web.Administration.ServerManager]::new()
}

function Save-Report($Name) {

    if ($Rows.Count -eq 0) {
        Add-Result 'AUDIT' $Name '' '' '' 'INFO' 'Aucun conteneur identifie'
    }

    $File = Join-Path $Reports $Name

    $Rows | Export-Csv -LiteralPath $File `
        -Delimiter ';' -Encoding UTF8 -NoTypeInformation

    Write-Host "`nRapport : $File" -ForegroundColor Cyan

    $Rows | Group-Object Status |
        Select-Object Name,Count |
        Format-Table -AutoSize
}
