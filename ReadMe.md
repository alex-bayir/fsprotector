# FsProtector — Минифильтр файловой системы Windows на Rust

**FsProtector** — это драйвер минифильтра файловой системы Windows (`WDM` / `FltMgr`), написанный на языке Rust. Драйвер позволяет гибко ограничивать доступ к файлам и директориям, а также скрывать их из листинга файловой системы на основе идентификаторов безопасности (SID) пользователей и групп.

## Основные возможности

* **Блокировка доступа (`deny`):** Перехват `IRP_MJ_CREATE` и `IRP_MJ_SET_INFORMATION` (блокировка открытия, чтения, записи, удаления, переименования и создания жестких ссылок).
* **Скрытие объектов (`hide`):** Фильтрация результатов `IRP_MJ_DIRECTORY_CONTROL` (`IRP_MN_QUERY_DIRECTORY`) — скрытые файлы и папки не отображаются в Проводнике, `cmd`, PowerShell и сторонних файловых менеджерах.
* **Гибкое разграничение по SID:** Поддержка глобального списка исключений (`bypass`) и точечных разрешений (`allow`) для конкретных пользователей или групп (включая UAC Split Token и доменные группы).
* **Поддержка масок (Wildcards):** Поддержка шаблонов `*` и `?` в путях правил.
* **Динамическое обновление правил:** Применение новой конфигурации в реальном времени без перезагрузки драйвера через коммуникационный порт `\FsProtectorPort`.

---

## Структура проекта

```text
fsprotector/
├── .cargo/config.toml        # Настройки сборки ядра (build-std, target WDM)
├── .devcontainer/            # Docker-окружение для кросс-компиляции из Linux (cargo-xwin + WDK)
├── bins/                     # Сохранённые утилиты singtool.exe, EnableCKS.exe, ckspdrv.sys
├── certs/make.sh             # Скрипт генерации цепочки сертификатов (CA, KM, PK)
├── src/
│   ├── lib.rs                # Точка входа DriverEntry, регистрация FltMgr и порта
│   ├── callbacks.rs          # Коллбэки PreCreate, PreSetInformation, Pre/PostDirectoryControl
│   ├── path_utils.rs         # Нормализация путей и сопоставление с правилами (префиксы и wildcard)
│   ├── security.rs           # Парсинг строковых SID и проверка токена субъекта (TokenUser / TokenGroups)
│   ├── parser.rs             # Потоковый no_std JSON-парсер конфигурации
│   └── state.rs              # Потокобезопасное хранение глобального состояния (ERESOURCE)
├── catgen.rs                 # Утилита генерации .cat файлов для драйвера под Linux
├── fsprotector.inf           # INF-файл установки службы минифильтра
├── fsprotector.json          # Пример файла конфигурации
├── make.sh                   # Скрипт сборки и подписи под Linux
└── configure.ps1             # Скрипт развертывания политик WDAC/CKS и установки в Windows
```

---

## Подготовка и сборка

### 1. Подготовка сертификатов и CKS (если драйвер не подписан EV-сертификатом Microsoft)
Для загрузки неподписанного Microsoft драйвера в современных версиях Windows (с включенным Secure Boot) требуется настройка **Custom Kernel Signers (CKS)** и политики **WDAC**.
* Подробная инструкция по генерации сертификатов, подписанию драйвера и настройке UEFI для общего случая и VMware вынесена в отдельный документ: **[docs/cks.md](docs/cks.md)**.

### 2. Сборка драйвера (из Linux / DevContainer)
Проект настроен для кросс-компиляции из Linux с использованием `cargo-xwin` и WDK:

```bash
# Сборка и автоматическая подпись .sys и .cat с помощью Kernel Mode сертификата
./make.sh -s certs/localhost-km.pfx
```
После выполнения артефакты (`fsprotector.sys` и `fsprotector.cat`) появятся в каталоге `target/x86_64-pc-windows-msvc/release/`.

---

## Конфигурация

При запуске драйвер считывает конфигурацию из файла:
```text
C:\Windows\System32\drivers\fsprotector.json
```
Подробное описание формата JSON, примеры правил и инструкция по обновлению конфигурации «на лету» доступны в **[docs/config.md](docs/config.md)**.

---

## Установка и запуск драйвера

Выполните следующие шаги в консоли PowerShell от имени **Администратора** на целевой машине Windows (предполагается, что CKS и WDAC уже настроены согласно [docs/cks.md](docs/cks.md)):

0. **Подпишите драйвер** (скопируйте/переименуйте `fsprotector.dll` в `fsprotector.sys` и подпишите с помощью `signtool`):
   ```
   signtool sign /fd SHA256 /ph /v /ac .\localhost-root-ca.der /f .\localhost-km.pfx /p <pass of pfx> .\fsprotector.sys
   ```

1. **Установите драйвер через INF-файл** (копирует `fsprotector.sys` в `System32\drivers\` и регистрирует службу в реестре с Altitude `370030`):
   ```powershell
   rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 ".\fsprotector.inf"
   ```

2. **Скопируйте файл конфигурации** в директорию драйверов:
   ```powershell
   Copy-Item ".\fsprotector.json" "C:\Windows\System32\drivers\fsprotector.json" -Force
   ```

3. **Загрузите минифильтр** (или перезагрузите систему, так как `StartType = 1` — запуск при старте системы):
   ```powershell
   fltmc load fsprotector
   ```

4. **Проверьте статус работы драйвера:**
   ```powershell
   fltmc instances
   ```
   В списке активных инстансов должен отобразиться `fsprotector Instance` на подключенных томах.

### Удаление драйвера
```powershell
fltmc unload fsprotector
rundll32.exe setupapi.dll,InstallHinfSection DefaultUninstall.NTamd64 132 ".\fsprotector.inf"
Remove-Item "C:\Windows\System32\drivers\fsprotector.json" -ErrorAction SilentlyContinue
```
