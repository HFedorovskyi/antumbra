# Antumbra 5.0 — CoreNext Stealth-Shim (iOS 15–18)

<p align="center">
  <strong>Universal Stealth Jailbreak-Detection Bypass for Rootless Dopamine</strong><br>
  <em>Zero HookKit / ElleKit / Substrate footprint inside protected target apps</em>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/iOS-15.0%20--%2018.6.2-0A84FF?style=flat-square">
  <img alt="Jailbreak" src="https://img.shields.io/badge/Dopamine-3.x%20Rootless-5E5CE6?style=flat-square">
  <img alt="Package" src="https://img.shields.io/badge/Package-me.fedorovskyi.antumbra%205.0.0-30D158?style=flat-square">
  <img alt="Suite" src="https://img.shields.io/badge/Verified%20Suite-14%2F14%20%7C%2068%2F69%20Apps-FF9F0A?style=flat-square">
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

### What Antumbra 5.0 Adds

* **Stealth Injection (`systemhook-shim/`)**
  * Early `dyld4` vtable shimming (`_dyld_image_count`, `_dyld_get_image_header`, `_dyld_get_image_vmaddr_slide`, `_dyld_get_image_name`, `dladdr`, `dlsym`) with $O(1)$ visible-index cache.
  * Strips `DYLD_INSERT_LIBRARIES`, `DISABLE_TWEAKS`, `_SafeMode`, `_MSSafeMode` and leaves `TweakLoader.dylib` unloaded inside matched targets.
  * Built-in protection for jailbreak tools (`Dopamine`, `Sileo`, `Zebra`, `Filza`, `NewTerm`, `TrollStore`, `Geranium`) plus `!pattern` exclusions.
* **CoreNext Universal Bypass Engine (`corenext/`)**
  * **Filesystem & Environment Stealth**: Canonical path normalization resolving `/private/preboot`, symlinks, and `..` traversals across libc, `syscall`, `__mac_syscall`, `NSFileManager`, `NSURL`, `NSString`/`NSData`, `UIApplication canOpenURL:`, `fork`, `ptrace`, `csops`, `sysctl`/`sysctlbyname`, `statfs`/`getfsstat`/`getmntinfo`.
  * **Memory & Pointer Stealth**: Filters `CoreNext.dylib`, `systemhook.dylib`, and unowned executable regions out of `vm_region_64`, `vm_region_recurse_64`, `mach_vm_region`, `mach_vm_region_recurse`, `task_info(TASK_DYLD_INFO)`, and `dlsym`/`dladdr` lookups while leaving `dyld_shared_cache` intact.
  * **Direct Syscall & Integrity-Safe Execution**:
    * Intercepts direct `svc #0x80` syscalls and indirect DSC syscall pointers (`__DATA` slot redirection).
    * **Auto-detects CRC/obfuscated SVC binaries** (`svc #0`, `mov x16, xN`, CFF branches, stack-saved `x16` — e.g. `AkamaiBMP`/`AkamaiBAP`, `HceSdk`, `Amazon`) and skips `__TEXT` patching automatically to prevent integrity crashes.
    * **Multi-slot ARM64 Hardware Breakpoint Engine** (`Oz`/`Licel` `ios_runtime`) to intercept syscalls inside self-checksumming SDKs with zero code bytes modified.
  * **SDK Adapters**: `PureLiveSDK` / `FaceTecSDK`, `TransaktSDK` (Netcetera), `MobileProtect` (PayPal), `OZLivenessSDK`, and `Licel` (`ios_runtime`).

### Verified Coverage (iPhone 11, iOS 18.6.2, Dopamine 3.0.13)

* **Primary Hardened Benchmark (`14 / 14` passing — `alive=True`, active UI, zero crashes)**:
  `Wise`, `Binance`, `PayPal`, `Kaspi.kz`, `bcc.kz`, `S-ID-Check`, `ZEN.COM`, `monobank`, `Дія`, `TF Bank`, `bonify`, `Profee`, `Дурак`, `Revolut`.
* **Extended Real-World App Sweep (`68 / 69` installed user apps — `98.6%`)**:
  Passes banking, 2FA, retail, crypto, transport, and social apps including `Sparkasse` *(under Dopamine `ProcessBlacklist`)*, `BA-mobil`, `Pokémon TCGP`, `Uber`, `McDonald's` (Global & DE), `Amazon`, `Temu`, `Post & DHL`, `OLX.kz`, `Авито`, `Zoom`, `Authy`, `Google Authenticator`, `Signal`, `Outlook`, `Mein O₂`, `Rheinbahn`, `Free2move`, `Netto plus`, `Getcontact`, `Telegram`, `GitHub`, `Stepik`, `TradingView`, `hh работа`, `YouTube`, `ChatGPT`, `Claude`, `Gemini`, `Grok`, `Microsoft Excel/Word/OneDrive`, `Dropbox`, `MEGA`, `IKEA`, `Facebook`.
* **Known Remaining Gap (`1 / 69`)**:
  `S-pushTAN` (`Promon SHIELD` / `pushTanAppx`), which reads `dyld_shared_cache_arm64e*` from disk via an obfuscated gadget in `__TEXT,__const` and exits even on bare Dopamine without tweak injection.

### Install (Rootless Dopamine)

1. Download `me.fedorovskyi.antumbra_5.0.0_iphoneos-arm64.deb` from [Releases](https://github.com/HFedorovskyi/antumbra/releases).
2. Install via **Sileo**, **Zebra**, **Filza**, or SSH:
   ```sh
   dpkg -i me.fedorovskyi.antumbra_5.0.0_iphoneos-arm64.deb
   ```
3. On install, `postinst`:
   * Backs up `/var/jb/basebin/systemhook.dylib` to `/var/jb/basebin/systemhook.dylib.orig` (if not already backed up).
   * Installs `CoreNext.dylib`, `antumbra-systemhook.dylib` → `systemhook.dylib`, and adds both to `jbctl trustcache`.
   * Creates `/var/jb/basebin/corenext_targets.txt` (if absent) targeting all user apps under `/var/containers/Bundle/Application/` while excluding `!/PlugIns/`.
4. On removal (`dpkg -r me.fedorovskyi.antumbra`), `prerm` automatically restores `systemhook.dylib.orig` → `systemhook.dylib`.

> [!NOTE]
> Reboot/userspace-reboot is not required for newly launched apps once `systemhook.dylib` is updated, though killing already-running target apps ensures they launch under the new shim. If an app runs **Promon SHIELD** (e.g. `Sparkasse`), keep it in Dopamine's `ProcessBlacklist` (`/var/jb/basebin/config.plist`) or add `!/AppName.app/` to `/var/jb/basebin/corenext_targets.txt`.

### Configuration (`/var/jb/basebin/corenext_targets.txt`)

One substring match per line (`#` for comments, `!` prefix to exclude):

```text
/var/containers/Bundle/Application/
!/PlugIns/
# Example per-app opt-out:
# !/BankingWhiteLabel.app/
```

### Building

Requires macOS (Xcode iOS SDK) or an iOS jailbroken device with `clang`, `ldid`, and `dpkg-deb` (or Theos on Linux):

```sh
# Pure-C unit tests (host or device)
make test

# Build CoreNext.dylib (arm64), antumbra-systemhook.dylib (arm64 + arm64e), and .deb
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

### Основные возможности Antumbra 5.0

* **Стелс-инжект (`systemhook-shim/`)**
  * Перехват рутин `dyld4` (`_dyld_image_count`, `_dyld_get_image_header`, `_dyld_get_image_vmaddr_slide`, `_dyld_get_image_name`, `dladdr`, `dlsym`) с $O(1)$-кэшем видимых индексов.
  * Очищает `DYLD_INSERT_LIBRARIES`, `DISABLE_TWEAKS`, `_SafeMode`, `_MSSafeMode` и не загружает `TweakLoader.dylib` в целевой процесс.
  * Встроенная защита от срабатывания в JB-утилитах (`Dopamine`, `Sileo`, `Zebra`, `Filza`, `NewTerm`, `TrollStore`, `Geranium`) и поддержка `!исключений`.
* **Универсальное ядро обхода (`corenext/`)**
  * **Файловая система и окружение**: канонизация путей (`/private/preboot`, симлинки, `..`), фильтрация в libc, `syscall`, `__mac_syscall`, `NSFileManager`, `NSURL`, `NSString`/`NSData`, `UIApplication canOpenURL:`, `fork`, `ptrace`, `csops`, `sysctl`/`sysctlbyname`, `statfs`/`getfsstat`/`getmntinfo`.
  * **Память и стелс указателей**: сокрытие `CoreNext.dylib`, `systemhook.dylib` и не-Mach-O исполняемых страниц в `vm_region_64`, `vm_region_recurse_64`, `mach_vm_region*`, `task_info(TASK_DYLD_INFO)` и `dlsym`/`dladdr` без поломки системных библиотек `dyld_shared_cache`.
  * **Прямые сисколлы и защита целостности**:
    * Перехват прямых `svc #0x80` и косвенных DSC-слотов в `__DATA`.
    * **Автодетект обфусцированных/CRC-защищённых SVC-бинарников** (`svc #0`, динамический `mov x16, xN`, прыжки CFF перед `svc`, стековый `x16` — `AkamaiBMP`/`AkamaiBAP`, `HceSdk`, `Amazon`) — пропускает инлайн-патчинг `__TEXT`, чтобы не триггерить самопроверку целостности.
    * **Многослотовый движок ARM64 Hardware Breakpoints** (`Oz`/`Licel` `ios_runtime`) для перехвата сисколлов без изменения ни одного байта кода SDK.
  * **Адаптеры SDK**: `PureLiveSDK` / `FaceTecSDK`, `TransaktSDK`, `MobileProtect`, `OZLivenessSDK`, `Licel` (`ios_runtime`).

### Проверенное покрытие (iPhone 11, iOS 18.6.2, Dopamine 3.0.13)

* **Основной бенчмарк (`14 / 14` — `alive=True`, живой UI, без крашей)**:
  `Wise`, `Binance`, `PayPal`, `Kaspi.kz`, `bcc.kz`, `S-ID-Check`, `ZEN.COM`, `monobank`, `Дія`, `TF Bank`, `bonify`, `Profee`, `Дурак`, `Revolut`.
* **Расширенный прогон установленных приложений (`68 / 69` пользовательских приложений — `98.6%`)**:
  Работают банки, 2FA, ритейл, крипто, транспорт и соцсети: `Sparkasse` *(под `ProcessBlacklist` Dopamine)*, `BA-mobil`, `Pokémon TCGP`, `Uber`, `McDonald's` (Global и DE), `Amazon`, `Temu`, `Post & DHL`, `OLX.kz`, `Авито`, `Zoom`, `Authy`, `Google Authenticator`, `Signal`, `Outlook`, `Mein O₂`, `Rheinbahn`, `Free2move`, `Netto plus`, `Getcontact`, `Telegram`, `GitHub`, `Stepik`, `TradingView`, `hh работа`, `YouTube`, `ChatGPT`, `Claude`, `Gemini`, `Grok`, `Excel/Word/OneDrive`, `Dropbox`, `MEGA`, `IKEA`, `Facebook` и др.
* **Известное ограничение (`1 / 69`)**:
  `S-pushTAN` (`Promon SHIELD` / `pushTanAppx`), который читает `dyld_shared_cache_arm64e*` напрямую с диска через скрытый гаджет в `__TEXT,__const` и завершается даже на голом Dopamine без инжекта твиков.

### Установка (Rootless Dopamine)

1. Скачай `me.fedorovskyi.antumbra_5.0.0_iphoneos-arm64.deb` со страницы [Releases](https://github.com/HFedorovskyi/antumbra/releases).
2. Установи через **Sileo**, **Zebra**, **Filza** или по SSH:
   ```sh
   dpkg -i me.fedorovskyi.antumbra_5.0.0_iphoneos-arm64.deb
   ```
3. Скрипт `postinst`:
   * Сохраняет резервную копию `/var/jb/basebin/systemhook.dylib` → `systemhook.dylib.orig` (если бэкапа ещё нет).
   * Устанавливает `CoreNext.dylib`, заменяет `systemhook.dylib` на шим и добавляет оба файла в `jbctl trustcache`.
   * Создаёт `/var/jb/basebin/corenext_targets.txt` (если файла нет) со включением всех пользовательских приложений `/var/containers/Bundle/Application/` и исключением `!/PlugIns/`.
4. При удалении пакета (`dpkg -r me.fedorovskyi.antumbra`) скрипт `prerm` автоматически восстанавливает оригинальный `systemhook.dylib.orig`.

### Настройка (`/var/jb/basebin/corenext_targets.txt`)

По одной подстроке пути на строку (`#` — комментарий, `!` в начале — исключение):

```text
/var/containers/Bundle/Application/
!/PlugIns/
# Пример исключения конкретного приложения:
# !/BankingWhiteLabel.app/
```

### Сборка из исходников

```sh
# Юнит-тесты CoreNext (на хосте или устройстве)
make test

# Сборка CoreNext.dylib (arm64), antumbra-systemhook.dylib (arm64 + arm64e) и .deb
make deb
```

### Лицензия и атрибуция

* `corenext/` и пакетная обвязка Antumbra: Copyright (c) 2026 **HRYHORII FEDOROVSKYI** — BSD 3-Clause ([LICENSE](LICENSE), [NOTICE](NOTICE)).
* `systemhook-shim/` и зависимости из Dopamine (`libjailbreak`, `litehook`, заголовки): Copyright (c) 2023–2024 **Lars Fröder (opa334)** — MIT License ([NOTICE](NOTICE)).
* Прошлые релизы ветки `4.x` основаны на [Shadow](https://github.com/jjolano/shadow) © 2023 **jjolano** (BSD 3-Clause).
