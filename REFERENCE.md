# Antumbra 5.1 — CoreNext Stealth-Shim (iOS 15–18)

<p align="center">
  <strong>Universal Stealth Jailbreak-Detection Bypass for Rootless Dopamine</strong><br>
  <em>Zero HookKit / ElleKit / Substrate footprint inside protected target apps</em>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/iOS-15.0%20--%2018.6.2-0A84FF?style=flat-square">
  <img alt="Jailbreak" src="https://img.shields.io/badge/Dopamine-3.x%20Rootless-5E5CE6?style=flat-square">
  <img alt="Package" src="https://img.shields.io/badge/Package-me.fedorovskyi.antumbra%205.1.4-30D158?style=flat-square">
  <img alt="Suite" src="https://img.shields.io/badge/Verified%20Suite-14%2F14%20%7C%20Promon%20SHIELD-FF9F0A?style=flat-square">
  <img alt="License" src="https://img.shields.io/badge/License-BSD--3--Clause%20%2B%20MIT-8E8E93?style=flat-square">
</p>

**[English](#english) · [Русский](#русский)**

> **Legacy 4.x (Shadow fork)**: The original Shadow-based codebase (`4.1.1`) remains archived on the [`v4-shadow`](https://github.com/HFedorovskyi/antumbra/tree/v4-shadow) branch and [`v4.1.1`](https://github.com/HFedorovskyi/antumbra/releases/tag/v4.1.1) tag.

---

## English

**Antumbra 5.0** replaces traditional tweak-injector hooking (`TweakLoader` / `ElleKit` / `HookKit`) with an in-`dyld` **Stealth-Shim + `CoreNext` engine** designed for apps that actively scan loaded Mach-O images, VM regions, `dlsym` pointers, and direct `svc #0x80` syscalls.

Instead of injecting visible Substrate tweaks into hardened targets, a lightweight shim in Dopamine's `systemhook.dylib` intercepts `dyld` vtable routines early, clears injection environment variables, skips `TweakLoader`, maps `CoreNext.dylib` privately, and conceals both binaries from `dyld`, `dladdr`, `task_info(TASK_DYLD_INFO)`, `dlsym`, and `vm_region` walks.

### Architecture

```mermaid
flowchart LR
    A["Launch target process"] --> B["systemhook Stealth-Shim<br/>(corenext_targets.txt check)"]
    B -- "JB tools / !excluded" --> C["Stock TweakLoader"]
    B -- "Matched user app" --> D["Load CoreNext.dylib & skip TweakLoader"]
    D --> E["dyld / VM / Pointer Stealth<br/>(_dyld_*, all_image_infos, dladdr, vm_region*)"]
    D --> F["Universal FS / Runtime Hooks<br/>(stat/access/lstat/open/sysctl/NSFM/canOpenURL)"]
    D --> G["SVC + DSC + HW-BP Engine<br/>(inline svc #0x80, auto-skip CRC/obfuscated, HW breakpoints)"]
```

### What Antumbra 5.1 Adds

* **Stealth Injection & Portability (`systemhook-shim/`)**
  * Early `dyld4` vtable shimming (`_dyld_image_count`, `_dyld_get_image_header`, `_dyld_get_image_vmaddr_slide`, `_dyld_get_image_name`, `dladdr`, `dlsym`) with $O(1)$ visible-index cache and dynamic `JB_RootPath` resolution.
  * Strips `DYLD_INSERT_LIBRARIES`, `DISABLE_TWEAKS`, `_SafeMode`, `_MSSafeMode` and leaves `TweakLoader.dylib` unloaded inside matched targets (and when auto-blocked by Crash-Loop Guard).
  * Built-in protection for jailbreak tools (`Dopamine`, `Sileo`, `Zebra`, `Filza`, `NewTerm`, `TrollStore`, `Geranium`) plus layered rules (`@standard:`, `@hardened:`, `@off:` / `!pattern`).
* **Two-Tier Stealth + Crash-Loop Guard (`corenext/`)**
  * **`Standard` vs `Hardened` profiles**: `Standard` keeps non-destructive stealth (`dyld4`, FS/path canonicalization, `sysctl`/`csops`/`vm_region`, `dlsym`, ObjC, GOT rebind) without `__TEXT` inline patching or HW-BP threads; `Hardened` enables the full `SVC + DSC + HW-BP + SDK adapters` engine.
  * **Automatic Crash-Loop Guard**: Tracks startup health in `$HOME/Library/Application Support/Antumbra/cn_guard.txt`; after 2 early exits (`<10s`), auto-downgrades `Hardened -> Standard`, and after 2 more early exits, auto-disables (`Off`) until reset in Settings.
  * **Universal `arm64 + arm64e` Engine**: PAC-safe pointer stripping (`ptrauth_strip`), Mach-O obfuscation/encryption classifiers, and runtime pattern fallback for `OZLivenessSDK`.
* **Native Settings Pane (`prefs/`)**
  * Standalone `AntumbraPrefs.bundle` (`arm64 + arm64e`, zero Theos/`AltList` dependency) with global toggle, default tier switch, searchable per-app `Auto` / `Standard` / `Hardened` / `Off` picker, live Crash-Loop Guard status/reset, and `Export Diagnostic Report`.
* **CoreNext Universal Bypass Engine (`corenext/`)**
  * **Filesystem & Environment Stealth**: Canonical path normalization resolving `/private/preboot`, symlinks, and `..` traversals across libc, `syscall`, `__mac_syscall`, `NSFileManager`, `NSURL`, `NSString`/`NSData`, `UIApplication canOpenURL:`, `fork`, `ptrace`, `csops`, `sysctl`/`sysctlbyname`, `statfs`/`getfsstat`/`getmntinfo`.
  * **Memory & Pointer Stealth**: Filters `CoreNext.dylib`, `systemhook.dylib`, and unowned executable regions out of `vm_region_64`, `vm_region_recurse_64`, `mach_vm_region`, `mach_vm_region_recurse`, `task_info(TASK_DYLD_INFO)`, and `dlsym`/`dladdr` lookups while leaving `dyld_shared_cache` intact.
  * **Direct Syscall & Integrity-Safe Execution**:
    * Intercepts direct `svc #0x80` syscalls and indirect DSC syscall pointers (`__DATA` slot redirection).
    * **Auto-detects CRC/obfuscated SVC binaries** (`svc #0`, `mov x16, xN`, CFF branches, stack-saved `x16` — e.g. `AkamaiBMP`/`AkamaiBAP`, `HceSdk`, `Amazon`) and skips `__TEXT` patching automatically to prevent integrity crashes.
    * **Multi-slot ARM64 Hardware Breakpoint Engine** (`Oz`/`Licel` `ios_runtime`) to intercept syscalls inside self-checksumming SDKs with zero code bytes modified.
  * **SDK Adapters**: `PureLiveSDK` / `FaceTecSDK`, `TransaktSDK` (Netcetera), `MobileProtect` (PayPal), `OZLivenessSDK`, and `Licel` (`ios_runtime`).

### Verified Coverage (iPhone 11, iOS 18.6.2, Dopamine 3.0.13)

* **5.1.4 Automatic Dopamine `ProcessBlacklist` Sync (`Дурак`, `Sparkasse`)**:
  Installs universal `antumbra-blacklist` (`/var/jb/basebin/antumbra-blacklist`) and runs it automatically in `postinst` to sync `com.rstgames.durak` (`Fool`) and `de.starfinanz.Finanzstatus` (`Sparkasse` / `BankingWhiteLabel`) into `/var/jb/basebin/config.plist` (`ProcessBlacklist`), preventing `launchdhook.dylib` from injecting `systemhook.dylib` into `ios_runtime.framework` / `BankingWhiteLabel` while preserving user entries and pruning stale app-UUID paths. Also excludes `!/Fool.app/` and `!/BankingWhiteLabel.app/` in default `antumbra_targets.default.txt`. Note: `Revolut` (post-`Dec 7` update with `ios_runtime.framework` + jailbreak path check) and `Chase` (`iXGuard` `826679`/`14946469`) remain out-of-scope for `CoreNext`-only injection without Dopamine `Hide Jailbreak`.
* **Primary Hardened Benchmark (`14 / 14` passing — `alive=True`, active UI, zero crashes)**:
  `Wise`, `Binance`, `PayPal`, `Kaspi.kz`, `bcc.kz`, `S-ID-Check`, `ZEN.COM`, `monobank`, `Дія`, `TF Bank`, `bonify`, `Profee`, `Дурак` *(Dopamine `ProcessBlacklist`)*, `Revolut`.
* **5.1.3 Hardened Regression Fix & Generalized `Promon SHIELD` (`S-pushTAN`, `Clash of Clans`, `PayPal`, `bcc.kz`)**:
  * Scoped Promon-specific skips (`dlsym` stealth bypass, `__TEXT`/DSC `systemhook` hook skipping, `vm_region` `MH_DYLINKER` skip, `__DATA` stub rebinding, and in-handler `-47` MIG passthrough) strictly to processes with a detected `Promon SHIELD` image (`core_svc_has_promon_target()` / `has_promon_shield_image()`), restoring full `5.1.1` `csops`/`necp`/`dlsym` stealth on non-Promon `Hardened` targets (`PayPal`, `bcc.kz`).
  * Restored `EXC_MASK_BREAKPOINT` only in `hw_ensure_started()` (with `mig_reply_error_t` on unhandled exceptions) so `OZLivenessSDK` (`bcc.kz`) no longer collides with stolen `EXC_BAD_ACCESS` ports, and relaxed Promon `__TEXT,__const` signature matching beyond `brk #1`.
* **5.1.2 `Promon SHIELD` Support (`S-pushTAN` & `Clash of Clans`)**:
  * Read-only `WVR0` hardware watchpoint + 5 ms slot polling detects runtime Promon `__DATA` syscall slot swaps (`_kernelrpc_mach_vm_allocate_trap+4`) without mutating slots, paired with fast in-handler MIG (`-47`: `4808`/`4801`/`4806`/`3402`/`3404`) and Mach VM trap passthrough, exception-port reply scrubbing (`3414`), and generic Promon image matching.
  * `S-pushTAN` (`de.starfinanz.pushTanApp`), `Clash of Clans` (`com.supercell.magic`), `PayPal` (`com.yourcompany.PPClient`), and `bcc.kz` (`kz.bcc.starbanking`) stay alive (`>=12s`, zero `.ips` crashes) under `CoreNext` (`tier=hardened`).
* **5.1.1 Full Installed App Sweep Baseline (`71 / 73` user apps running after settle — `97.3%`)**:
  `68` running under active `CoreNext` (`tier=hardened`, including `arm64e` `Apple Support`, `Chase`, and `Deutsche Bank`), `2` running under Dopamine `ProcessBlacklist` (`Дурак`, `Sparkasse`), `1` running unguarded (`Barcode Data Decoder`). Includes banking, 2FA, retail, crypto, transport, and social apps: `Chase`, `Deutsche Bank`, `BA-mobil`, `Pokémon TCGP`, `Uber`, `McDonald's` (Global & DE), `Amazon`, `Klarna`, `Temu`, `Post & DHL`, `OLX.kz`, `Авито`, `Zoom`, `Authy`, `Google Authenticator`, `Signal`, `Outlook`, `Mein O₂`, `Rheinbahn`, `Free2move`, `Netto plus`, `Getcontact`, `Telegram`, `GitHub`, `Stepik`, `TradingView`, `hh работа`, `YouTube`, `ChatGPT`, `Claude`, `Gemini`, `Grok`, `Microsoft Excel/Word/OneDrive`, `Dropbox`, `MEGA`, `IKEA`, `Facebook`, `Threads`, `Apple Support`.

### Install (Rootless Dopamine)

1. Download `me.fedorovskyi.antumbra_5.1.4_iphoneos-arm64.deb` from [Releases](https://github.com/HFedorovskyi/antumbra/releases).
2. Install via **Sileo**, **Zebra**, **Filza**, or SSH:
   ```sh
   dpkg -i me.fedorovskyi.antumbra_5.1.4_iphoneos-arm64.deb
   ```
3. On install, `postinst`:
   * Backs up `/var/jb/basebin/systemhook.dylib` to `/var/jb/basebin/systemhook.dylib.orig` (if not already backed up).
   * Installs universal `CoreNext.dylib`, `antumbra-systemhook.dylib` → `systemhook.dylib`, `antumbra-blacklist`, `AntumbraPrefs.bundle`, and registers CDHashes via `jbctl trustcache add`.
   * Runs `/var/jb/basebin/antumbra-blacklist` to sync `ProcessBlacklist` in `/var/jb/basebin/config.plist` for `Дурак` (`com.rstgames.durak`) and `Sparkasse` (`de.starfinanz.Finanzstatus`).
   * Creates `/var/jb/basebin/corenext_targets.txt` (if absent) targeting all user apps under `/var/containers/Bundle/Application/` while excluding `!/PlugIns/`, `!/Fool.app/`, and `!/BankingWhiteLabel.app/`. Settings writes user overrides to `JBRoot/var/mobile/Library/Preferences/me.fedorovskyi.antumbra.targets.txt`.
4. On removal (`dpkg -r me.fedorovskyi.antumbra`), `prerm` automatically restores `systemhook.dylib.orig` → `systemhook.dylib`.

> [!NOTE]
> Reboot/userspace-reboot is not required for newly launched apps once `systemhook.dylib` is updated, though killing already-running target apps ensures they launch under the new shim (respring is recommended if `Settings` is already open for `AntumbraPrefs.bundle`). If an app runs **Promon SHIELD** (e.g. `Sparkasse`), keep it in Dopamine's `ProcessBlacklist` (`/var/jb/basebin/config.plist`) or add `!/AppName.app/` to `/var/jb/basebin/corenext_targets.txt`.

### Configuration (`/var/jb/basebin/corenext_targets.txt`)

One rule per line (`#` for comments, `!pattern` or `@off:pattern` to exclude, `@standard:pattern` / `@hardened:pattern` to pin profile):

```text
/var/containers/Bundle/Application/
!/PlugIns/
# Example per-app rules:
# @standard:/SomeApp.app/
# !/BankingWhiteLabel.app/
```

### Building

Requires macOS (Xcode iOS SDK) or an iOS jailbroken device with `clang`, `ldid`, and `dpkg-deb` (or Theos on Linux):

```sh
# Pure-C unit tests (host or device)
make test

# Build CoreNext.dylib (arm64 + arm64e), antumbra-systemhook.dylib (arm64 + arm64e), AntumbraPrefs.bundle (arm64 + arm64e), and .deb
make deb
```

### Legal

* `corenext/` and Antumbra packaging/modifications: Copyright (c) 2026 **HRYHORII FEDOROVSKYI** — BSD 3-Clause ([LICENSE](LICENSE), [NOTICE](NOTICE)).
* `systemhook-shim/` and Dopamine `libjailbreak`/`litehook` dependencies: Copyright (c) 2023–2024 **Lars Fröder (opa334)** — MIT License ([NOTICE](NOTICE)).
* Ancestral `4.x` releases derive from [Shadow](https://github.com/jjolano/shadow) © 2023 **jjolano** (BSD 3-Clause).

---

## Русский

**Antumbra 5.0** заменяет классический инжект через `TweakLoader` / `ElleKit` / `HookKit` на связку **Stealth-Shim внутри `systemhook.dylib` + движок `CoreNext.dylib`**. Это решение создано для приложений, которые проверяют список загруженных Mach-O образов, регионы виртуальной памяти, адреса `dlsym` и прямые `svc #0x80` сисколлы.

Вместо загрузки заметных твиков внутрь защищённых приложений, лёгкий шим в `systemhook.dylib` на раннем этапе перехватывает таблицу `dyld`, очищает переменные среды инжекта, пропускает загрузку `TweakLoader`, подгружает `CoreNext.dylib` и скрывает оба бинарника от `dyld`, `dladdr`, `task_info(TASK_DYLD_INFO)`, `dlsym` и сканеров `vm_region`.

### Архитектура

```mermaid
flowchart LR
    A["Запуск приложения"] --> B["systemhook Stealth-Shim<br/>(проверка corenext_targets.txt)"]
    B -- "JB-утилиты / !исключения" --> C["Штатный TweakLoader"]
    B -- "Целевое приложение" --> D["Загрузка CoreNext.dylib без TweakLoader"]
    D --> E["dyld / VM / Pointer Stealth<br/>(_dyld_*, all_image_infos, dladdr, vm_region*)"]
    D --> F["Универсальные FS / Runtime хуки<br/>(stat/access/lstat/open/sysctl/NSFM/canOpenURL)"]
    D --> G["SVC + DSC + HW-BP движок<br/>(инлайн svc #0x80, авто-скип CRC/обфускации, HW брейкпоинты)"]
```

### Основные возможности Antumbra 5.1

* **Стелс-инжект и переносимость (`systemhook-shim/`)**
  * Перехват рутин `dyld4` (`_dyld_image_count`, `_dyld_get_image_header`, `_dyld_get_image_vmaddr_slide`, `_dyld_get_image_name`, `dladdr`, `dlsym`) с $O(1)$-кэшем видимых индексов и динамическим определением `JB_RootPath`.
  * Очищает `DYLD_INSERT_LIBRARIES`, `DISABLE_TWEAKS`, `_SafeMode`, `_MSSafeMode` и не загружает `TweakLoader.dylib` в целевой процесс (включая аварийный откат Crash-Loop Guard).
  * Встроенная защита от срабатывания в JB-утилитах (`Dopamine`, `Sileo`, `Zebra`, `Filza`, `NewTerm`, `TrollStore`, `Geranium`) и поддержка слоёных правил (`@standard:`, `@hardened:`, `@off:` / `!`).
* **Два профиля стелса + Crash-Loop Guard (`corenext/`)**
  * **`Standard` и `Hardened`**: `Standard` даёт неразрушающий обход без патчинга `__TEXT` и HW-BP; `Hardened` включает полный стек `SVC + DSC + HW-BP + SDK-адаптеры`.
  * **Автоматический Crash-Loop Guard**: хранит состояние в `$HOME/Library/Application Support/Antumbra/cn_guard.txt`; после 2 быстрых падений (`<10 с`) переводит приложение на `Standard`, после ещё 2 — временно выключает (`Off`) до сброса в Настройках.
  * **Universal `arm64 + arm64e` ядро**: PAC-безопасный `ptrauth_strip`, эвристики обфускации/шифрования Mach-O и runtime pattern-scan fallback для `OZLivenessSDK`.
* **Нативная панель в Настройках iOS (`prefs/`)**
  * Автономный `AntumbraPrefs.bundle` (`arm64 + arm64e`, без Theos и `AltList`): общий тумблер, профиль по умолчанию, поиск приложений и выбор `Auto` / `Standard` / `Hardened` / `Off`, статус и сброс Crash-Loop Guard, кнопка `Export Diagnostic Report`.
* **Универсальное ядро обхода (`corenext/`)**
  * **Файловая система и окружение**: канонизация путей (`/private/preboot`, симлинки, `..`), фильтрация в libc, `syscall`, `__mac_syscall`, `NSFileManager`, `NSURL`, `NSString`/`NSData`, `UIApplication canOpenURL:`, `fork`, `ptrace`, `csops`, `sysctl`/`sysctlbyname`, `statfs`/`getfsstat`/`getmntinfo`.
  * **Память и стелс указателей**: сокрытие `CoreNext.dylib`, `systemhook.dylib` и не-Mach-O исполняемых страниц в `vm_region_64`, `vm_region_recurse_64`, `mach_vm_region*`, `task_info(TASK_DYLD_INFO)` и `dlsym`/`dladdr` без поломки системных библиотек `dyld_shared_cache`.
  * **Прямые сисколлы и защита целостности**:
    * Перехват прямых `svc #0x80` и косвенных DSC-слотов в `__DATA`.
    * **Автодетект обфусцированных/CRC-защищённых SVC-бинарников** (`svc #0`, динамический `mov x16, xN`, прыжки CFF перед `svc`, стековый `x16` — `AkamaiBMP`/`AkamaiBAP`, `HceSdk`, `Amazon`) — пропускает инлайн-патчинг `__TEXT`, чтобы не триггерить самопроверку целостности.
    * **Многослотовый движок ARM64 Hardware Breakpoints** (`Oz`/`Licel` `ios_runtime`) для перехвата сисколлов без изменения ни одного байта кода SDK.
  * **Адаптеры SDK**: `PureLiveSDK` / `FaceTecSDK`, `TransaktSDK`, `MobileProtect`, `OZLivenessSDK`, `Licel` (`ios_runtime`).

### Проверенное покрытие (iPhone 11, iOS 18.6.2, Dopamine 3.0.13)

* **Обновление 5.1.4 — автосинхронизация Dopamine `ProcessBlacklist` (`Дурак`, `Sparkasse`)**:
  В пакет добавлена universal-утилита `antumbra-blacklist` (`/var/jb/basebin/antumbra-blacklist`), которая автоматически запускается в `postinst` и добавляет пути `com.rstgames.durak` (`Fool`) и `de.starfinanz.Finanzstatus` (`Sparkasse` / `BankingWhiteLabel`) в `/var/jb/basebin/config.plist` (`ProcessBlacklist`), предотвращая инъекцию `systemhook.dylib` со стороны `launchdhook.dylib` без удаления пользовательских записей и с очисткой устаревших UUID. Также в `antumbra_targets.default.txt` добавлены исключения `!/Fool.app/` и `!/BankingWhiteLabel.app/`. Примечание: актуальный `Revolut` (сборка от 7 декабря с `ios_runtime.framework` и проверкой путей джейлбрейка) и `Chase` (`iXGuard` `826679`/`14946469`) на одной только инъекции `CoreNext` без `Hide Jailbreak` в Dopamine пока не проходят.
* **Основной бенчмарк (`14 / 14` — `alive=True`, живой UI, без крашей)**:
  `Wise`, `Binance`, `PayPal`, `Kaspi.kz`, `bcc.kz`, `S-ID-Check`, `ZEN.COM`, `monobank`, `Дія`, `TF Bank`, `bonify`, `Profee`, `Дурак` *(под `ProcessBlacklist` Dopamine)*, `Revolut`.
* **Обновление 5.1.3 — исправление регрессий `5.1.2` и обобщённый `Promon SHIELD` (`S-pushTAN`, `Clash of Clans`, `PayPal`, `bcc.kz`)**:
  * Ограничил Promon-исключения (обход `dlsym` stealth, пропуск `__TEXT`/DSC-хуков в `systemhook-shim`, `MH_DYLINKER` в `vm_region`, перебинд `__DATA` и быстрый `-47` MIG passthrough) строго процессами с обнаруженным образом `Promon SHIELD` (`core_svc_has_promon_target()` / `has_promon_shield_image()`), вернув `5.1.1`-поведение `csops`/`necp`/`dlsym` всем не-Promon приложениям (`PayPal`, `bcc.kz`).
  * Вернул только `EXC_MASK_BREAKPOINT` в `hw_ensure_started()` (с корректным `mig_reply_error_t`), убрав конфликт с обработчиками `OZLivenessSDK` (`bcc.kz`), и убрал жёсткую привязку к `brk #1` в детекторе `__TEXT,__const`.
  * `S-pushTAN`, `Clash of Clans`, `PayPal` и `bcc.kz` подтверждены в работе (`>=12 с`, без `.ips`) под активным `CoreNext` (`tier=hardened`).
* **Обновление 5.1.2 для `Promon SHIELD` (`S-pushTAN` и `Clash of Clans`)**:
  * Watchpoint только на запись через `WVR0` + 5 мс опрос перехватывают рантаймовую подмену `__DATA`-слотов Promon (`_kernelrpc_mach_vm_allocate_trap+4`) без изменения байтов/слотов, вместе с быстрым in-handler пробросом MIG (`-47`: `4808`/`4801`/`4806`/`3402`/`3404`) и Mach VM-ловушек, скраббингом `3414` exception-ports ответа и обобщённым определением образа Promon.
* **Базовый свит 5.1.1 по установленным приложениям (`71 / 73` работают после старта — `97.3%`)**:
  `68` работают под активным `CoreNext` (`tier=hardened`, включая `arm64e` `Apple Support`, `Chase` и `Deutsche Bank`), `2` под `ProcessBlacklist` Dopamine (`Дурак`, `Sparkasse`), `1` без guard (`Barcode Data Decoder`). Работают банки, 2FA, ритейл, крипто, транспорт и соцсети: `Chase`, `Deutsche Bank`, `BA-mobil`, `Pokémon TCGP`, `Uber`, `McDonald's` (Global и DE), `Amazon`, `Klarna`, `Temu`, `Post & DHL`, `OLX.kz`, `Авито`, `Zoom`, `Authy`, `Google Authenticator`, `Signal`, `Outlook`, `Mein O₂`, `Rheinbahn`, `Free2move`, `Netto plus`, `Getcontact`, `Telegram`, `GitHub`, `Stepik`, `TradingView`, `hh работа`, `YouTube`, `ChatGPT`, `Claude`, `Gemini`, `Grok`, `Excel/Word/OneDrive`, `Dropbox`, `MEGA`, `IKEA`, `Facebook`, `Threads`, `Поддержка`.

### Установка (Rootless Dopamine)

1. Скачай `me.fedorovskyi.antumbra_5.1.4_iphoneos-arm64.deb` со страницы [Releases](https://github.com/HFedorovskyi/antumbra/releases).
2. Установи через **Sileo**, **Zebra**, **Filza** или по SSH:
   ```sh
   dpkg -i me.fedorovskyi.antumbra_5.1.4_iphoneos-arm64.deb
   ```
3. Скрипт `postinst`:
   * Сохраняет резервную копию `/var/jb/basebin/systemhook.dylib` → `systemhook.dylib.orig` (если бэкапа ещё нет).
   * Устанавливает universal `CoreNext.dylib`, `antumbra-systemhook.dylib` → `systemhook.dylib`, `antumbra-blacklist`, `AntumbraPrefs.bundle` и регистрирует CDHash в `jbctl trustcache add`.
   * Запускает `/var/jb/basebin/antumbra-blacklist` для синхронизации `ProcessBlacklist` в `/var/jb/basebin/config.plist` (`Дурак` и `Sparkasse`).
   * Создаёт `/var/jb/basebin/corenext_targets.txt` (если файла нет) со включением всех пользовательских приложений `/var/containers/Bundle/Application/` и исключением `!/PlugIns/`. Настройки пользователя сохраняются отдельно в `JBRoot/var/mobile/Library/Preferences/me.fedorovskyi.antumbra.targets.txt`.
4. При удалении пакета (`dpkg -r me.fedorovskyi.antumbra`) скрипт `prerm` автоматически восстанавливает оригинальный `systemhook.dylib.orig`.

### Настройка (`/var/jb/basebin/corenext_targets.txt`)

По одному правилу на строку (`#` — комментарий, `!` / `@off:` — исключение, `@standard:` / `@hardened:` — фиксация профиля):

```text
/var/containers/Bundle/Application/
!/PlugIns/
# Примеры правил для конкретных приложений:
# @standard:/SomeApp.app/
# !/BankingWhiteLabel.app/
```

### Сборка из исходников

```sh
# Юнит-тесты CoreNext (на хосте или устройстве)
make test

# Сборка CoreNext.dylib (arm64 + arm64e), antumbra-systemhook.dylib (arm64 + arm64e), AntumbraPrefs.bundle (arm64 + arm64e) и .deb
make deb
```

### Лицензия и атрибуция

* `corenext/` и пакетная обвязка Antumbra: Copyright (c) 2026 **HRYHORII FEDOROVSKYI** — BSD 3-Clause ([LICENSE](LICENSE), [NOTICE](NOTICE)).
* `systemhook-shim/` и зависимости из Dopamine (`libjailbreak`, `litehook`, заголовки): Copyright (c) 2023–2024 **Lars Fröder (opa334)** — MIT License ([NOTICE](NOTICE)).
* Прошлые релизы ветки `4.x` основаны на [Shadow](https://github.com/jjolano/shadow) © 2023 **jjolano** (BSD 3-Clause).
