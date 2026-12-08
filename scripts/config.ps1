$workdir="$PWD";
$i=0;
while ($args -and ($args.Length -gt $i)) {
    switch -regex ($args[$i]) {
        '-w|--workdir' { $i++; $workdir=$args[$i]; }
        Default {}
    }
    $i++
}

$policy=$false; $cks=$false; $installdriver=$false;
$enableopts=@(6)
$deleteopts=@(0,2,3)
$signtool="$workdir\signtool.exe";

$ca="$workdir\localhost-ca.der"
$pk="$workdir\localhost-pk.pfx"
$km="$workdir\localhost-km.pfx" # or localhost-km.der for policy

$dll         = "$workdir\fsprotector.dll"
$infpath     = "$workdir\fsprotector.inf"
$driverpath  = "$workdir\fsprotector.sys"
$config      = "$workdir\fsprotector.json"

$i=0;
while ($args -and ($args.Length -gt $i)) {
    switch -regex ($args[$i]) {
        '-w|--workdir' { $i++; $workdir=$args[$i]; }
        '--signtool' { $i++; $signtool=$args[$i]; }
        '-p|--make-policy' { $cretepolicy=$true; if($km -eq "$workdir\localhost-km.pfx"){$km="$workdir\localhost-km.der"}}
        '-c|--enable-cks' { $enablecks=$true; }
        '-f|--enable-cks-service' { $enablecksservice=$true; }
        '--enable-options' { $i++; $enableopts=$args[$i]; }
        '--delete-options' { $i++; $deleteopts=$args[$i]; }
        '--ca' { $i++; $ca=$args[$i]; }
        '--pk' { $i++; $pk=$args[$i]; }
        '--km' { $i++; $km=$args[$i]; }
        '-s|--sign' { $sign=$true; }
        '-i|--install' { $installdriver=$true; }
        '--infpath' { $i++; $infpath=$args[$i]; }
        '-v|--verbose' { $VerbosePreference="Continue" }
        Default {
            Write-Host ".\config.ps1 -p";
            Write-Host ".\config.ps1 -f";
            Write-Host ".\config.ps1 -s -i";
            Write-Host ".\config.ps1 -i";
        }
    }
    $i++
}


if ($cretepolicy) {
    $uefipk=(Get-SecureBootUEFI -Name PK).Bytes.Length
    $uefidb=(Get-SecureBootUEFI -Name DB).Bytes.Length

    Write-Host "[$(if($uefipk -gt   45){"OK"}else{"ER"})] PK bytes count $uefipk ";
    Write-Host "[$(if($uefidb -gt 5161){"OK"}else{"WR"})] DB bytes count $uefidb ";

    Import-Certificate -FilePath "$ca"   -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null

    $SiPolicyXml = "$workdir\SiPolicy.xml"
    Copy-Item "$env:SystemRoot\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml" $SiPolicyXml
    #New-CIPolicy -FilePath ".\SiPolicy-Scaned.xml" -Level RootCertificate -ScanPath C:\windows\System32\
    #Copy-Item ".\SiPolicy-Scaned.xml" $SiPolicyXml
    
    $enableopts | ForEach-Object {
        Set-RuleOption -FilePath $SiPolicyXml -Option $_
    }
    $deleteopts | ForEach-Object {
        Set-RuleOption -FilePath $SiPolicyXml -Option $_ -Delete
    }
    
    #Set-RuleOption -FilePath $SiPolicyXml -Option 0 -Delete   # Удалить Enabled:UMCI (не блокировать .exe и PowerShell)
    #Set-RuleOption -FilePath $SiPolicyXml -Option 2 -Delete   # Удалить Required:WHQL (разрешить корпоративный УЦ)
    #Set-RuleOption -FilePath $SiPolicyXml -Option 3           # Включить Audit Mode (для безопасного старта; после проверки можно удалить)
    #Set-RuleOption -FilePath $SiPolicyXml -Option 6           # Включить Unsigned System Integrity Policy
    Add-SignerRule -FilePath "$workdir\SiPolicy.xml" -CertificatePath "$km" -Kernel #-User -Update
    ConvertFrom-CIPolicy -XmlFilePath "$workdir\SiPolicy.xml" -BinaryFilePath "$workdir\SiPolicy.bin"
    Write-Host "SiPolicy.bin created"

    $pass = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($(Read-Host -Prompt "password of pk.pfx" -AsSecureString)));
    & $signtool sign /fd SHA256 /p7co 1.3.6.1.4.1.311.79.1 /p7 "$workdir\" /f "$pk" /p "$pass" "$workdir\SiPolicy.bin" #<password of localhost-pk.pfx>
    Remove-Variable pass

    mountvol Z: /S
    Move-Item "$workdir\SiPolicy.bin.p7" "Z:\EFI\Microsoft\Boot\SIPolicy.p7b" -Force
    mountvol Z: /D

    Write-Host "SiPolicy.bin.p7 moved to Z:\EFI\Microsoft\Boot\SIPolicy.p7b"
}

if($enablecks){
    $Signature = "[DllImport(`"slc.dll`", CharSet = CharSet.Unicode)]`npublic static extern int SLGetWindowsInformationDWORD(string pwszValueName, out int pdwValue);"
    $SLC = Add-Type -MemberDefinition $Signature -Name "SLC" -Namespace "Win32" -PassThru
    
    $policies=@(
        "CodeIntegrity-AllowConfigurablePolicy",
        "CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners"
    ) | ForEach-Object {
        $Value = 0
        $Result = $SLC::SLGetWindowsInformationDWORD($_, [ref]$Value)
        
        [PSCustomObject]@{
            Policy = $_
            Value  = if ($Result -eq 0) { $Value } else { "Ошибка (0x$($Result.ToString('X8')))" }
            Status = if ($Result -eq 0) { if ($Value -eq 1) { "Разрешено (Enabled)" } else { "Запрещено (Disabled)" } } else { "Не найдено" }
        }
    }

    $disabled = $policies | Where-Object Value -ne 1

    if($disabled -or ($null -eq (Get-Service -Name "ckspdrv" -ErrorAction SilentlyContinue))){
        & "$workdir\EnableCKS.exe"
    }
}

if($enablecksservice){
    Copy-Item "$workdir\ckspdrv.sys" "$env:SystemRoot\System32\drivers\"

    $pass = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($(Read-Host -Prompt "password of km.pfx" -AsSecureString)));
    #& $signtool sign /f "$km" /p $pass /fd sha256 /tr http://timestamp.digicert.com /td sha256 "$env:SystemRoot\System32\drivers\ckspdrv.sys"
    & $signtool sign /f "$km" /p $pass /fd sha256 /td sha256 "$env:SystemRoot\System32\drivers\ckspdrv.sys"
    Remove-Variable pass
    
    & $signtool  verify /pa /v "$env:SystemRoot\System32\drivers\ckspdrv.sys" 

    sc.exe create ckspdrv binpath="$env:SystemRoot\System32\drivers\ckspdrv.sys" type=kernel start=boot error=normal

    Start-Service -Name "ckspdrv" #sc.exe start ckspdrv

    Get-Service -Name "ckspdrv"
}

if($sign){
    
    Copy-Item "$dll" "$driverpath" -Force
    $pass = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($(Read-Host -Prompt "password of km.pfx" -AsSecureString)));
    & $signtool sign /fd SHA256 /ph /v /f "$km" /p "$pass" $driverpath
    if ($LASTEXITCODE -ne 0) { throw "Failed sign fsprotector.sys" }
    $bytes = [System.IO.File]::ReadAllBytes($driverpath)
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    $dllChars = [BitConverter]::ToUInt16($bytes, $peOffset + 0x5E)
    $hasForceIntegrity = ($dllChars -band 0x0080) -ne 0
    Write-Host "FORCE_INTEGRITY:" $hasForceIntegrity
    
    #if ((Test-Path $Inf2Cat) -and (Test-Path $InfPath)) {
    #    Write-Host "creating cat"
    #    & $Inf2Cat /driver:$workdir /os:10_X64 /verbose | Out-Null
    #    $CatPath = "$workdir\fsprotector.cat"
    #    if (Test-Path $CatPath) {
    #        & $SignTool sign /fd SHA256 /f "$workdir\localhost-km.pfx" /p "$pass" $CatPath
    #        & $SignTool verify /pa /c $CatPath $driverpath
    #    }
    #}
}

if($installdriver){
    Copy-Item "$config" "$env:SystemRoot\System32\drivers\"
    & rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 "$infpath"
    & fltmc load fsprotector
    & fltmc instances
}

#Get-WinEvent -LogName "Microsoft-Windows-CodeIntegrity/Operational" | Where-Object { $_.Id -eq 3099 }
#Get-WinEvent -LogName "Microsoft-Windows-CodeIntegrity/Operational" -MaxEvents 15 | Where-Object { $_.Message -like "*fsprotector*" -or $_.Id -eq 3099 } | Format-Table TimeCreated, Id, Message -Wrap

#Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; StartTime = (Get-Date).AddMinutes(-5) } -ErrorAction SilentlyContinue | Format-Table TimeCreated, Id, Message -Wrap