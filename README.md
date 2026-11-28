# Pre-Evasion

Know what defenses are active on a target before choosing how to operate

Most evasion is blind. An operator picks a technique, deploys it, and finds out it failed when the EDR kills the process. Pre-Evasion runs first: it identifies every security product on the machine, tells you what detection capabilities to expect, and rates the overall risk level so you can pick the right tradecraft before you commit to anything

![Pre-Evasion output vs Windows Security Center](screenshots/tool-output.png)

## Why this exists

Existing tools (Seatbelt, SharpEDRChecker) are written in C#
That means they need the .NET runtime, which means `clr.dll` loads into the process
which means any EDR watching for managed code execution sees you before you even start

Pre-Evasion is a single `.cpp` file that compiles to a standalone PE
Pure C++, so `clr.dll` never loads into your process

## What it checks

Four enumeration methods, ordered from quietest to noisiest:

| Method       | API                                      | Noise level | What it finds                                                                |
| ------------ | ---------------------------------------- | ----------- | ---------------------------------------------------------------------------- |
| Process scan | `CreateToolhelp32Snapshot`               | Low         | Running security processes (MsMpEng.exe, CSFalconService.exe, etc.)          |
| Driver scan  | `EnumDeviceDrivers`                      | Low         | Loaded kernel drivers (csagent.sys, WdFilter.sys, SentinelMonitor.sys, etc.) |
| Service scan | `OpenSCManager` + `EnumServicesStatusEx` | Medium      | Installed security services, their state and startup type                    |
| WMI scan     | `SecurityCenter2` namespace              | Medium-High | Registered AV/AS/FW products with productState decoding                      |

The process and driver scans are essentially invisible
Task Manager calls the same APIs constantly 
The WMI scan generates ETW events that some EDRs monitor, which is why it runs last and can be skipped with `--no-wmi`

## Coverage

Detects products from: CrowdStrike, SentinelOne, Microsoft Defender (EPP and EDR), Carbon Black, Cortex XDR, Elastic, Sophos, Symantec/Broadcom, Trend Micro, Kaspersky, ESET, Cybereason, Cylance, FireEye/Trellix, Bitdefender, Huntress, Wazuh, Deep Instinct, and Sysmon

Each detection includes the product name, category (EDR/EPP/XDR/AV/MON), and current state

## Assessment

After scanning, the tool produces a one-line assessment:

```
[HIGH] CrowdStrike Falcon (EDR) + Windows Defender Antivirus (EPP)
  > CrowdStrike Falcon: kernel callbacks, user-mode hooks, cloud reputation, memory scanning [KERNEL DRIVER LOADED]
  > Windows Defender Antivirus: AMSI, real-time protection, cloud-delivered protection
```

Risk levels:
- **CRITICAL**: XDR product active (unified telemetry across endpoint, network, cloud)
- **HIGH**: EDR active (behavioral detection, kernel-level visibility)
- **MODERATE**: EPP/AV only (signature-based, limited behavioral)
- **CLEAR**: No security products detected

The "Expect" lines tell you what detection mechanisms are in play so you can plan around them

## Operational status

Detecting a product is one thing. Knowing if it's actually working is another.

The tool cross-references its findings across all methods. If CrowdStrike's service is running but `csagent.sys` isn't loaded in the kernel, the tool reports it as `DEGRADED` because the kernel-level visibility that makes CrowdStrike dangerous isn't there.

For Windows Defender, the tool queries `MSFT_MpComputerStatus` and reports each component individually:

```
[PARTIAL] Windows Defender (EPP)
  > Real-time protection: OFF
  > Behavior monitor: OFF
  > On-access protection: OFF
  > Download scanning (IOAV): OFF
  > Network inspection: OFF
  > Tamper protection: OFF
  > Signatures: 67 days old
```

Status levels per product:
- **FULL**: everything running, kernel driver loaded (where expected), definitions current
- **DEGRADED**: service running but kernel driver not loaded (user-mode only, no kernel callbacks)
- **PARTIAL**: some components disabled or definitions stale
- **DISABLED**: scanner off or engine disabled entirely

![Defender deep inspection matches Windows Security Center](screenshots/tool-output2.png)

## Usage

```
pre_evasion.exe              # Full scan, text output
pre_evasion.exe --json       # JSON output for automation / piping to other tools
pre_evasion.exe --quiet      # Assessment line only
pre_evasion.exe --no-wmi     # Skip WMI (reduces OPSEC footprint)
pre_evasion.exe --help       # Options
```

The `--json` output is structured for integration with toolchains
Pipe it to `jq`, feed it to your implant builder, or parse it in a script to auto-select payloads

## Building

### Visual Studio (Developer Command Prompt)

```
cl /EHsc /O2 /W4 pre_evasion.cpp /Fe:pre_evasion.exe ole32.lib oleaut32.lib wbemuuid.lib advapi32.lib psapi.lib
```

### MinGW

```
g++ -O2 -Wall pre_evasion.cpp -o pre_evasion.exe -lole32 -loleaut32 -lwbemuuid -ladvapi32 -lpsapi
```

### CMake

```
mkdir build && cd build
cmake ..
cmake --build . --config Release
```

## OPSEC notes

The tool runs as a standard user. All four methods (process list, drivers, services, WMI) work without elevation, so you don't need to escalate privileges just to figure out what you're up against

Not all enumeration is equal. If you are operating in a monitored environment and want to minimize your footprint:

1. `--no-wmi` skips the noisiest method. The process, driver, and service scans still give you a complete picture in most cases
2. The process scan (`CreateToolhelp32Snapshot`) is the safest call. Every user-mode application on the system uses it. No EDR alerts on it
3. The driver scan (`EnumDeviceDrivers`) is a documented PSAPI call. System information tools call it routinely. Low risk
4. The service scan (`OpenSCManager`) is normal for admin tools. Some EDRs log bulk service enumeration from non-system processes, but it is not a high-confidence signal on its own
5. The WMI scan (`root\SecurityCenter2`) generates events in the `Microsoft-Windows-WMI-Activity` ETW provider. Known offensive tools query this namespace, so behavioral rules may flag it

If you only need to know whether an EDR is present, the process scan alone (`--no-wmi` and check the output) is enough and effectively silent

## How it works

The tool does not touch the filesystem, does not write to the registry, does not create files, and does not make network connections
Every method is a read-only query through documented Windows APIs

The `productState` bitmask from WMI `SecurityCenter2` is decoded into scanner state (bits 15-8) and definition state (bits 7-0)
A scanner state of `0x10` means enabled; a definition state of `0x00` means up to date

The assessment logic deduplicates findings across all four methods
A product detected as both a running process and a loaded kernel driver appears once in the summary, with a `[KERNEL DRIVER LOADED]` annotation to flag that it has ring-0 visibility

## License

MIT. See [LICENSE](LICENSE).

Educational and authorized security testing only. Do not use against systems you do not own or have written authorization to test.
