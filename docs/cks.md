# Windows10 - Custom Kernel Signers

[Оригинал](https://github.com/HyperSine/Windows10-CustomKernelSigners)

## 1. Что такое Custom Kernel Signers?

Мы знаем, что в Windows10 есть строгие требования к драйверу режима ядра. Одним из требований является то, что драйверы должны быть подписаны EV сертификатом, которому доверяет Microsoft. Более того, начиная с выпуска 1607, новые драйверы надо загружать на Windows Hardware Portal для получения подписи от Microsoft. Даже если драйвер использует самоподписанный сертификат, без включения режима TestSigning, Windows10 все равно отказывается его загружать, даже если сертификат был установлен в Windows Certificate Store (`certlm.msc` or `certmgr.msc`). Это означает, что в Windows10 есть независимое хранилище сертификатов для драйвера режима ядра.

__Custom Kernel Signers(CKS)__ это политика, поддерживаемая Windows10 (возможно, начиная с выпуска 1703). Полное название политики - `CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners`. Она позволяет пользователям решать, каким сертификатам в ядре доверять, а каким нет. Кстати, эта политика может потребовать включения другой политики - `CodeIntegrity-AllowConfigurablePolicy`.

Обычно __CKS__ отключается по умолчанию во всех редакциях Windows10, кроме __Windows10 China Government Edition__. 

Если ПК с Windows10 удовлетворяет следующим условиям:

1. Включена политика  `CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners`. (Возможно `CodeIntegrity-AllowConfigurablePolicy` также необходима).

2. Включена функция SecureBoot.

если у пользователя есть UEFI Platform Key, то можно добавить сертификат в хранилище сертификатов ядра, для запуска любого драйвера, подписанного сертификатом на этом ПК.

Если вы заинтересованы в других политиках, то можете поискать [тут](https://www.geoffchappell.com/notes/windows/license/install.htm) и [тут](https://learn.microsoft.com/ru-ru/windows/security/application-security/application-control/app-control-for-business/design/custom-kernel-signers).

## 2. Как включить данную опцию?

### 2.1 Требования

1. У вас должны быть права администратора.

2. Вам временно необходима Windows10 версии Enterprise или Education.

   Почему? Потому что вам надо выполнить команду `ConvertFrom-CIPolicy` в Powershell, которую нельзя выполнить в других версиях Windows 10.

3. Вы можете устанавливать UEFI Platform Key.

### 2.2 Создание сертификатов и установка Platform Key (PK)

Для работы CKS необходимо три сертификата:
1. **Root CA (`localhost-ca`)** — корневой удостоверяющий центр (устанавливается в доверенные корневые центры Windows).
2. **Kernel Mode Certificate (`localhost-km`)** — сертификат для подписи самого драйвера `.sys`, каталога `.cat` и добавления в политику WDAC (должен иметь EKU `1.3.6.1.5.5.7.3.3` — Code Signing).
3. **Platform Key (`localhost-pk`)** — сертификат для подписи бинарной политики `SIPolicy.p7b` и загрузки в переменную **PK** прошивки UEFI.

Пожалуйста, проследуйте [этой](certs.md) инструкции, чтобы создать сертификаты. После этого вы получите следующие файлы:

```
// самоподписанный корневой сертификат удостоверяющего центра
localhost-ca.der
localhost-ca.pfx

// сертификат уровня ядра, выпущенный самоподписанным корневым сертификатом удостоверяющего центра
localhost-km.der
localhost-km.pfx

// сертификат UEFI Platform Key, выпущенный самоподписанным корневым сертификатом удостоверяющего центра
localhost-pk.der
localhost-pk.pfx
```

Установку Platform Key в UEFI вам придется сделать самим, так как разные UEFI требуют разных действий. Здесь я вам покажу, как это делать в VMware.

#### 2.2.1 Если UEFI поддерживает Enroll PK
1. Подготовьте образ диска или виртуальную флешку (FAT32), положив туда `localhost-pk.der`.
2. Загрузитейсь в UEFI:
    * Перейдите в **Secure Boot Configuration**.
    * Измените **Secure Boot Mode** со `Standard Mode` на **`Custom Mode`**.
    * Выберите **Custom Secure Boot Options** $\rightarrow$ **PK Options** $\rightarrow$ **Enroll PK**.
    * Выберите **Enroll PK Using File**, укажите `localhost-pk.der` с подключенного диска и выберите **Commit Changes and Exit**.

####  2.2.2 VMware ESXi / VMware Workstation
1. Выключите виртуальную машину.
2. Скопируйте файл `localhost-pk.der` на хранилище гипервизора (например, `/vmfs/volumes/datastore1/certs/localhost-pk.der`) или в папку с ВМ.
3. Откройте конфигурационный файл виртуальной машины (`.vmx`) и добавьте строки:
    ```ini
    uefi.allowAuthBypass = "TRUE"
    uefi.secureBoot.PKDefault.file0 = "/vmfs/volumes/datastore1/certs/localhost-pk.der"
    ```
    *(Первая строка позволяет вам управлять ключами SecureBoot в UEFI.)
4. Удалите/переместите .nvram - иначе настройки не применятся.
5. Запустите ВМ и ваш PK будет установлен.


#### 2.2.3 Проверка загрузки Platform Key
```powershell
    (Get-SecureBootUEFI -Name PK).Bytes.Length # должно измениться с тем что было до (по умолчанию 45 если небыло ключей)
```

### 2.3 Создание правил сертификата подписи кода уровня ядра

Запустите Powershell от имени администратора в Windows10 версии Enterprise/Education.

1. **Импортируйте корневой сертификат в хранилище системы:**
    ```powershell
    Import-Certificate -FilePath ".\localhost-ca.der" -CertStoreLocation "Cert:\LocalMachine\Root"
    ```

2. **Создайте базовую политику WDAC** (на основе шаблона `AllowMicrosoft.xml` или сканирования `System32`):

   ```powershell
   $SiPolicyXml = ".\SiPolicy.xml"
   New-CIPolicy -FilePath $SiPolicyXml -Level RootCertificate -ScanPath C:\windows\System32\ 
   # или
   Copy-Item "$env:SystemRoot\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml" $SiPolicyXml
   
   # Настройка правил: разрешаем неподписанные WHQL драйверы, отключаем блокировку User-Mode (UMCI)
   Set-RuleOption -FilePath $SiPolicyXml -Option 0 -Delete   # Удалить Enabled:UMCI  (не блокировать .exe и PowerShell)
   Set-RuleOption -FilePath $SiPolicyXml -Option 2 -Delete   # Удалить Required:WHQL (разрешить корпоративный УЦ)
   Set-RuleOption -FilePath $SiPolicyXml -Option 3 -Delete   # Выключить Audit Mode  (для проверки стоит включить для безопасного старта; после проверки можно выключить)
   Set-RuleOption -FilePath $SiPolicyXml -Option 6           # Включить Enables:USIP (Unsigned System Integrity Policy)
   ```
   *(Отлючение таких опций как Enabled:UMCI и Required:WHQL и включение Enabled:USIP - это обязательные требование для запуска подписанной политики и драйвера, которые уже определены аналогичными настройками в сгенерированной и шаблонной политике и преведены здесь для справки, если захотите это поменять)*

   *(Сканирование C:\windows\System32\ займёт какое-то время, если не хотите ждать, можно воспользоваться стандартной C:\Windows\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml)*

   *(Дополнитьельно про Rule Option можно почитать [здесь](https://learn.microsoft.com/ru-ru/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create))*

3. Выполните `Add-SignerRule` для добавления нашего сертификата подписи кода уровня ядра в `SiPolicy.xml`.

   ```powershell
   Add-SignerRule -FilePath .\SiPolicy.xml -CertificatePath .\localhost-km.der -Kernel
   ```

4. Выполните `Add-SignerRule` для добавления нашего сертификата подписи политик в `SiPolicy.xml` (для обновления политики - необязательно с `USIP`).

   ```powershell
   Add-SignerRule -FilePath .\SiPolicy.xml -CertificatePath .\localhost-pk.der -Update
   ```

5. Выполните `ConvertFrom-CIPolicy` для сериализации `SiPolicy.xml` и получения бинарного файла `SiPolicy.bin`

   ```powershell
   ConvertFrom-CIPolicy -XmlFilePath .\SiPolicy.xml -BinaryFilePath .\SiPolicy.bin
   ```
   *(На данном этапе, наши правила созданы. Сгенерированный файл можно использовать в любых версиях Windows 10, как только он будет подписан PK сертификатом. С этого момента, нам больше не требуется Windows 10 версии Enterprise/Education.)*

6. Подпишите сертификатом Platform Key (`localhost-pk.pfx`):
   ```powershell
   .\signtool.exe sign /fd SHA256 /p7co 1.3.6.1.4.1.311.79.1 /p7 ".\" /f ".\localhost-pk.pfx" /p "<pass of pfx>" ".\SiPolicy.bin"
   ```
   *(После этого вы получите файл `SiPolicy.bin.p7` в текущей директории.)*

7. Поместите подписанную политику на системный раздел EFI **(имя с расширение файла должно быть SIPolicy.p7b)**:
   ```powershell
   mountvol Z: /S
   Copy-Item ".\SiPolicy.bin.p7" "Z:\EFI\Microsoft\Boot\SIPolicy.p7b" -Force
   mountvol Z: /D
   ```

### 2.4 Включение CustomKernelSigners

Переменная, отвечающая за состояние __CKS__, хранится в значении `ProductPolicy`, чей ключ - `HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions`.

Хотя администраторы могут изменять это значение, оно будет сброшено сразу же после изменения. Это происходит потому, что это значение является просто отображением переменной в ядре после того, как ядро инициализировано. Единственный способ изменить переменную - это вызвать `ExUpdateLicenseData`. Однако, этот API может быть вызван только в режиме ядра или косвенно путем вызова `NtQuerySystemInformation`, с помощью `SystemPolicyInformation`. К сожалению, последний способ успешно работает только тогда, когда вызов делает защищенный процесс.

Таким образом, мы можем модифицировать значение только тогда, когда ядро не завершило инициализацию. Есть ли у нас шанс? Да, в этом нам поможет Windows Setup Mode.

Есть программа, которая облегчит включение __CKS__. Код находится в папке `EnableCustomKernelSigners`, а саму программу `EnableCKS.exe` можно скачать [здесь](/bins/EnableCKS.exe) или [с репозитория разработчика](https://github.com/HyperSine/Windows10-CustomKernelSigners/releases). Конечно, вы можете написать такую программу сами.

Два раза кликните на  `EnableCKS.exe` и вы увидите

```
[+] Succeeded to open "HKLM\SYSTEM\Setup".
[+] Succeeded to set "CmdLine" value.
[+] Succeeded to set "SetupType" value.

Reboot is required. Are you ready to reboot? [y/N]
```

Введите `y` для перезагрузки. Система войдет в Setup Mode. `EnableCKS.exe` запустится автоматически и включит следующие две политики.

```
CodeIntegrity-AllowConfigurablePolicy
CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners
```

По окончанию работы, система перезагрузится еще раз и вернется в нормальный режим работы.

### 2.6 Постоянный CustomKernelSigners

Теперь Вы сможете загружать драйвера, подписанные с помощью `localhost-km.pfx`. Но подождите минутку. В течение 10 минут, __CKS__ будет сброшен до выключенного состояния, с помощью `sppsvc`, за исключением случаев, когда у вас стоит Windows10 China Government Edition. Не волнуйтесь, сброс вступает в силу только при следующем запуске системы.

Поэтому мы должны загрузить драйвер для непрерывного вызова `ExUpdateLicenseData`, чтобы сохранить __CKS__. Есть драйвер с именем `ckspdrv.sys`, который можно скачать [на этой](https://github.com/HyperSine/Windows10-CustomKernelSigners/releases) странице. Код находится в папке `CustomKernelSignersPersistent` папке.

`ckspdrv.sys` не подписан. Вы должны подписать его, с помощью `localhost-km.pfx` , чтобы его можно было загрузить в ядро.

```
signtool sign /fd sha256 /ac .\localhost-root-ca.der /f .\localhost-km.pfx /p <password of localhost-km.pfx> /tr http://sha256timestamp.ws.symantec.com/sha256/timestamp ckspdrv.sys
```
/tr http://sha256timestamp.ws.symantec.com/sha256/timestamp - оставляет метку времени (необязательно)

__Пожалуйста укажите пароль в `<password of localhost-km.pfx>` от вашего `localhost-km.pfx`.__

Затем скопируйте `ckspdrv.sys` в `c:\windows\system32\drivers` и запустите `cmd` от имени администратора:

```
sc create ckspdrv binpath=%windir%\system32\drivers\ckspdrv.sys type=kernel start=auto error=normal
sc start ckspdrv
```

Если все сделали правильно, `ckspdrv.sys` будет успешно добавлен, что также подтверждает, что наша политика применилась правильно, если нет - проверьте загружена ли политика WDAC успешно загружена при старте ядра:
```powershell
Get-WinEvent -LogName "Microsoft-Windows-CodeIntegrity/Operational" -MaxEvents 10 | Format-Table TimeCreated, Id, Message -Wrap
```
* **Событие ID `3099`** подтверждает, что политика WDAC успешно загружена при старте ядра.

Теперь вы можете загрузить любой драйвер, подписанный `localhost-km.pfx`.