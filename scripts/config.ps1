function Read-HostMasked([string]$prompt){
    return ([Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($(Read-Host -Prompt $prompt -AsSecureString))));
}

function Export-DerCert([string]$pfx,[SecureString]$password,[string]$out){
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($pfx,$password,[System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)
    [System.IO.File]::WriteAllBytes($out,$cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    $cert.Dispose()
}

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

$cader="$workdir\localhost-ca.der"
$pkder="$workdir\localhost-pk.der"
$kmder="$workdir\localhost-km.der"

$pkpfx="$workdir\localhost-pk.pfx"
$kmpfx="$workdir\localhost-km.pfx"

$dll         = "$workdir\fsprotector.dll"
$infpath     = "$workdir\fsprotector.inf"
$driverpath  = "$workdir\fsprotector.sys"
$config      = "$workdir\fsprotector.json"

$timeurl     = $null

$i=0;
while ($args -and ($args.Length -gt $i)) {
    switch -regex ($args[$i]) {
        '-w|--workdir' { $i++; $workdir=$args[$i]; }
        '-p|--make-policy' { $cretepolicy=$true; }
        '-c|--enable-cks' { $enablecks=$true; }
        '-f|--enable-cks-service' { $enablecksservice=$true; }
        '-s|--sign' { $sign=$true; }
        '-i|--install' { $installdriver=$true; }
        '-t' { $timeurl="http://timestamp.digicert.com"; }
        '--enable-options' { $i++; $enableopts=$args[$i]; }
        '--delete-options' { $i++; $deleteopts=$args[$i]; }
        '--cader|--ca' { $i++; $cader=$args[$i]; }
        '--pkder' { $i++; $pkder=$args[$i]; }
        '--kmder' { $i++; $kmder=$args[$i]; }
        '--pkpfx|--pk' { $i++; $pkpfx=$args[$i]; }
        '--kmpfx|--km' { $i++; $kmpfx=$args[$i]; }
        '--infpath' { $i++; $infpath=$args[$i]; }
        '--signtool' { $i++; $signtool=$args[$i]; }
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

    Import-Certificate -FilePath "$cader"   -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null

    If(Test-Path $pkder){
        Write-Host "Existing: $pkder";
    }else{
        Write-Host "Generate: $pkder from $pkpfx"; Export-DerCert $pkpfx $(Read-Host -Prompt "password $(Split-Path -Path $pkpfx -Leaf )" -AsSecureString) $pkder;
    }

    If(Test-Path $kmder){
        Write-Host "Existing: $kmder";
    }else{
        Write-Host "Generate: $kmder from $kmpfx"; Export-DerCert $kmpfx $(Read-Host -Prompt "password $(Split-Path -Path $kmpfx -Leaf )" -AsSecureString) $kmder;
    }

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
    Add-SignerRule -FilePath "$workdir\SiPolicy.xml" -CertificatePath "$pkder" -Update
    Add-SignerRule -FilePath "$workdir\SiPolicy.xml" -CertificatePath "$kmder" -Kernel #-User -Update
    ConvertFrom-CIPolicy -XmlFilePath "$workdir\SiPolicy.xml" -BinaryFilePath "$workdir\SiPolicy.bin"
    Write-Host "SiPolicy.bin created"

    if($timeurl){
        & $signtool sign /fd SHA256 /p7co 1.3.6.1.4.1.311.79.1 /p7 "$workdir\" /f "$pkpfx" /p "$(Read-HostMasked "password $(Split-Path -Path $pkpfx -Leaf )")" /tr $timeurl /td SHA256 "$workdir\SiPolicy.bin"
    }else{
        & $signtool sign /fd SHA256 /p7co 1.3.6.1.4.1.311.79.1 /p7 "$workdir\" /f "$pkpfx" /p "$(Read-HostMasked "password $(Split-Path -Path $pkpfx -Leaf )")" "$workdir\SiPolicy.bin"
    }

    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed sign $workdir\SiPolicy.bin with exit code $LASTEXITCODE"
    }

    mountvol Z: /S
    Move-Item "$workdir\SiPolicy.bin.p7" "Z:\EFI\Microsoft\Boot\SIPolicy.p7b" -Force
    mountvol Z: /D

    Write-Host "SiPolicy.bin.p7 moved to \EFI\Microsoft\Boot\SIPolicy.p7b"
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

    Stop-Service -Name "ckspdrv"

    If(Test-Path $kmder){
        Write-Host "Existing: $kmder";
    }else{
        Write-Host "Generate: $kmder from $kmpfx"; Export-DerCert $kmpfx $(Read-Host -Prompt "password $(Split-Path -Path $kmpfx -Leaf )" -AsSecureString) $kmder;
    }

    $drivercks="$env:SystemRoot\System32\drivers\ckspdrv.sys"

    Copy-Item "$workdir\ckspdrv.sys" "$drivercks"

    if($timeurl){
        & $signtool sign /fd SHA256 /ac "$cader" /f "$kmpfx" /p $(Read-HostMasked "password $(Split-Path -Path $kmpfx -Leaf )") /tr $timeurl /td SHA256 "$drivercks"
    }else{
        & $signtool sign /fd SHA256 /ac "$cader" /f "$kmpfx" /p $(Read-HostMasked "password $(Split-Path -Path $kmpfx -Leaf )") "$drivercks"
    }
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed sign $drivercks with exit code $LASTEXITCODE"
    }

    & $signtool  verify /pa /v "$drivercks" 

    sc.exe create ckspdrv binpath="$drivercks" type=kernel start=boot error=normal

    Start-Service -Name "ckspdrv" #sc.exe start ckspdrv

    Get-Service -Name "ckspdrv"
}

if($sign){
    
    If(Test-Path $kmder){
        Write-Host "Existing: $kmder";
    }else{
        Write-Host "Generate: $kmder from $kmpfx"; Export-DerCert $kmpfx $(Read-Host -Prompt "password $(Split-Path -Path $kmpfx -Leaf )" -AsSecureString) $kmder;
    }

    Copy-Item "$dll" "$driverpath" -Force
    
    if($timeurl){
        & $signtool sign /fd SHA256 /ac "$cader" /ph /v /f "$kmpfx" /p $(Read-HostMasked "password $(Split-Path -Path $kmpfx -Leaf )") /tr http://timestamp.digicert.com /td SHA256 $driverpath
    }else{
        & $signtool sign /fd SHA256 /ac "$cader" /ph /v /f "$kmpfx" /p $(Read-HostMasked "password $(Split-Path -Path $kmpfx -Leaf )") $driverpath
    }
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed sign $drivercks with exit code $LASTEXITCODE"
    }
    $bytes = [System.IO.File]::ReadAllBytes($driverpath)
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    $dllChars = [BitConverter]::ToUInt16($bytes, $peOffset + 0x5E)
    $hasForceIntegrity = ($dllChars -band 0x0080) -ne 0
    Write-Host "FORCE_INTEGRITY:" $hasForceIntegrity
    
    #if ((Test-Path $Inf2Cat) -and (Test-Path $InfPath)) {
    #    Write-Host "creating cat"
    #    & $Inf2Cat /driver:$workdir /os:10_X64 /verbose | Out-Null
    #    $cat = "$workdir\fsprotector.cat"
    #    if (Test-Path $cat) {
    #        & $signtool sign /fd SHA256 /f "$kmpfx" /p $(Read-HostMasked "pass of $kmpfx") $cat
    #        & $signtool verify /pa /c $cat $driverpath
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