# uefi.allowAuthBypass = "TRUE"
# uefi.secureBoot.PKDefault.file0 = "/vmfs/volumes/6a995eb9-ed8685c8-9ceb-9418820b3288/test/localhost-pk.der"

# [System.IO.File]::WriteAllBytes("C:\Users\alex\Desktop\PK.bin", (Get-SecureBootUEFI -Name PK).Bytes)
# (Get-FileHash -InputStream ([System.IO.MemoryStream]::new((Get-SecureBootUEFI -Name PK).Bytes)) -Algorithm SHA256).Hash = D0E3093FAE03F0FDC8927357254047224EDA90E855026CA0293F4065752A3EB7

$SignTool    = "C:\Users\alex\Desktop\tmp\signtool.exe"
$Inf2Cat     = "C:\Users\alex\Desktop\tmp\inf2cat.exe"

$workdir     = "C:\Users\alex\Desktop\tmp"
Copy-Item "$workdir\fsprotector.dll" "$workdir\fsprotector.sys" -Force
$RawSysPath  = "$workdir\fsprotector.sys"
$InfPath     = "$WorkDir\fsprotector.inf"   
$config      = "$workdir\fsprotector.cfg"


Import-Certificate -FilePath "$workdir\localhost-ca.der"   -CertStoreLocation "Cert:\LocalMachine\Root"             | Out-Null

$pass = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($(Read-Host -Prompt "password of km.pfx" -AsSecureString)));
& $SignTool sign /fd SHA256 /ph /v /f "$workdir\localhost-km.pfx" /p "$pass" $RawSysPath
if ($LASTEXITCODE -ne 0) { throw "Ошибка подписи fsprotector.sys" }
#if ((Test-Path $Inf2Cat) -and (Test-Path $InfPath)) {
#    Write-Host "creating cat"
#    & $Inf2Cat /driver:$WorkDir /os:10_X64 /verbose | Out-Null
#    $CatPath = "$WorkDir\fsprotector.cat"
#    if (Test-Path $CatPath) {
#        & $SignTool sign /fd SHA256 /f "$workdir\localhost-km.pfx" /p "$pass" $CatPath
#        & $SignTool verify /pa /c $CatPath $RawSysPath
#    }
#}

Remove-Variable pass

$SiPolicyXml = "$workdir\SiPolicy.xml"
#Merge-CIPolicy -PolicyPaths "$env:SystemRoot\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml", $DriverXml -OutputFilePath $FinalXml | Out-Null
#Copy-Item "$env:SystemRoot\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml" $SiPolicyXml

#New-CIPolicy -FilePath "$workdir\SiPolicy-Scaned.xml" -Level RootCertificate -ScanPath C:\windows\System32\
Copy-Item "$workdir\SiPolicy-Scaned.xml" $SiPolicyXml

# Настройка опций политики:
#Set-RuleOption -FilePath $SiPolicyXml -Option 0 -Delete   # Удалить Enabled:UMCI (не блокировать .exe и PowerShell)
#Set-RuleOption -FilePath $SiPolicyXml -Option 2 -Delete   # Удалить Required:WHQL (разрешить корпоративный УЦ)
#Set-RuleOption -FilePath $SiPolicyXml -Option 3           # Включить Audit Mode (для безопасного старта; после проверки можно удалить)
#Set-RuleOption -FilePath $SiPolicyXml -Option 6 -Delete   # Включить Unsigned System Integrity Policy

Add-SignerRule -FilePath "$workdir\SiPolicy.xml" -CertificatePath "$workdir\localhost-km.der" -Kernel

ConvertFrom-CIPolicy -XmlFilePath "$workdir\SiPolicy.xml" -BinaryFilePath "$workdir\SiPolicy.bin"
Write-Host "SiPolicy.bin created"

$pass = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($(Read-Host -Prompt "password of pk.pfx" -AsSecureString)));
& $SignTool sign /fd SHA256 /p7co 1.3.6.1.4.1.311.79.1 /p7 "$workdir\" /f "$workdir\localhost-pk.pfx" /p "$pass" "$workdir\SiPolicy.bin" #<password of localhost-pk.pfx>
Remove-Variable pass

mountvol Z: /S
#Copy-Item "$WorkDir\rootCA.der" "Z:\EFI\rootCA.der" -Force
#Copy-Item $PolicyBinL "Z:\EFI\Microsoft\Boot\winsipolicy.p7b" -Force
Move-Item "$workdir\SiPolicy.bin.p7" "Z:\EFI\Microsoft\Boot\SIPolicy.p7b" -Force
mountvol Z: /D

Write-Host "SiPolicy.bin.p7 moved to Z:\EFI\Microsoft\Boot\SIPolicy.p7b"

rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 "$PWD\fsprotector.inf"

Copy-Item $config "C:\Windows\System32\drivers\"

& "$workdir\EnableCKS.exe"

# reboot

# 1. Copy the ssde.sys into System Services
cp .\ckspdrv.sys C:\Windows\System32\drivers\
# 2. Sign the copied ssde.sys with signtool
## Replace <password-of-localhost-km> field with the password you set

$pass = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($(Read-Host -Prompt "password of km.pfx" -AsSecureString)));
#signtool sign /f "localhost-km.pfx" /p 1234 /fd sha256 /tr http://timestamp.digicert.com /td sha256 "C:\Windows\System32\drivers\ckspdrv.sys"
& $SignTool sign /f "localhost-km.pfx" /p $pass /fd sha256 /tr http://timestamp.digicert.com /td sha256 "C:\Windows\System32\drivers\ckspdrv.sys"
#signtool sign /f "localhost-km.pfx" /p 1234 /fd sha256 /td sha256 "C:\Windows\System32\drivers\ckspdrv.sys"
#.\signtool.exe sign /f "localhost-km.pfx" /p 1234 /fd sha256 /td sha256 "C:\Windows\System32\drivers\ckspdrv.sys"
& $SignTool sign /f "localhost-km.pfx" /p $pass /fd sha256 /td sha256 "C:\Windows\System32\drivers\ckspdrv.sys"
Remove-Variable pass

# 3. Verify the signature
## It should not contain any errors or warnings caused by failed checks
## Make sure you followed section 2.2.2 carefully
#signtool verify /pa /v "C:\Windows\System32\drivers\ckspdrv.sys" 
.\signtool.exe verify /pa /v "C:\Windows\System32\drivers\ckspdrv.sys" 
# 4. Create Service Entry
## sc.exe create ckspdrv binpath="C:\Windows\System32\drivers\ckspdrv.sys" type=kernel start=boot error=normal
sc.exe create ckspdrv binpath="C:\Windows\System32\drivers\ckspdrv.sys" type=kernel start=boot error=normal
# 5. Start the created Service
sc.exe start ckspdrv


# rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 "$PWD\fsprotector.inf"

# rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 %cd%\fsprotector.inf
#fltmc load fsprotector
#fltmc unload fsprotector
#fltmc instances


#Get-WinEvent -LogName "Microsoft-Windows-CodeIntegrity/Operational" | Where-Object { $_.Id -eq 3099 }
#Get-WinEvent -LogName "Microsoft-Windows-CodeIntegrity/Operational" -MaxEvents 15 | Where-Object { $_.Message -like "*fsprotector*" -or $_.Id -eq 3099 } | Format-Table TimeCreated, Id, Message -Wrap

#Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; StartTime = (Get-Date).AddMinutes(-5) } -ErrorAction SilentlyContinue | Format-Table TimeCreated, Id, Message -Wrap