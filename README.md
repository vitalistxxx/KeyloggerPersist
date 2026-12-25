# KeyloggerPersist

A Windows C# (.NET Framework 4.x) keylogger lab built for a university security
presentation. It demonstrates a low-level keyboard hook (`WH_KEYBOARD_LL`),
scheduled-task persistence, a local-only HTTP endpoint, and a temporary
Defender exclusion/log-channel demonstration.

> **For authorized local testing and education only.** Run it only on a machine
> you own, with explicit permission. Do not use it to monitor other people.

## Files

| File | Description |
|---|---|
| `kl_persist.cs` | Full source (single file, no external dependencies). |
| `kl_persist.exe` | Prebuilt binary (`winexe`, manifest `requireAdministrator`). |

SHA-256 of `kl_persist.exe`:

```
6E6A78A095AFF4BD492B53236334A4B41BCEB33C7E657ABB607C0664B119C749
```

## Features

- Global low-level keyboard hook (`WH_KEYBOARD_LL`) using P/Invoke.
- Captured keys are written to `keys.log` next to the executable and POSTed to
  `http://127.0.0.1:8080/log` (loopback only; no external network traffic).
- Persistence through a scheduled task named `KLPersist`
  (`ONLOGON`, `InteractiveToken`, `HighestAvailable`), which runs the exe with
  `/run`.
- Single-instance mutex; the executable lives in its own folder with its data.
- Double-clicking with no arguments shows a decoy Windows Application Error
  dialog (`0xc000007b`); after clicking OK the program continues normally.
- Renaming/moving/removing the running exe does **not** stop capture; the
  process keeps running until `/stop`, `/uninstall` or `stop.flag`.
- During capture the tool temporarily adds its folder as a Defender exclusion
  and disables the Defender Operational log channel while the exclusion is
  added/removed, then restores both to the original state on cleanup.
- Cleanup restores the exclusion list, the Defender Operational channel and the
  original hook state.

## Modes

| Invocation | Behavior |
|---|---|
| Double-click (no args) | Decoy error dialog, then installs the task and starts capturing. |
| `/install` | Silent install: creates the `KLPersist` scheduled task and starts capturing. |
| `/run` | Used by the scheduled task; captures silently without touching the task. |
| `/stop` | Writes `stop.flag`, unhooks, removes the temporary exclusion, restores the Defender channel, keeps the task. |
| `/uninstall` | Stops the running instance, deletes the `KLPersist` task, removes the exclusion, restores the Defender channel. |

## Build

Requires the .NET Framework 4.x compiler (`csc.exe`) shipped with Windows.

```powershell
$manifest = @'
<?xml version="1.0" encoding="utf-8"?>
<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">
  <assemblyIdentity version="1.0.0.0" name="KL.Persist"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">
    <security>
      <requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
'@
Set-Content -LiteralPath .\kl_persist.manifest -Value $manifest -Encoding UTF8
& 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe' /nologo /target:winexe `
  /r:System.dll /r:System.Core.dll /r:System.Management.dll /r:System.Windows.Forms.dll `
  /win32manifest:.\kl_persist.manifest /out:.\kl_persist.exe .\kl_persist.cs
Remove-Item .\kl_persist.manifest
```

## Defender note

The executable is unsigned and performs keylogging plus persistence, so its
behavior is suspicious to antivirus heuristics. The current binary in this repo
was rebuilt from `kl_persist.cs` and verified to download and scan cleanly with
Windows Defender (including Mark-of-the-Web from a browser download).

Detection of the form `Trojan:Win32/Ulthar.A!ml` is a machine-learning / cloud
verdict tied to a specific file hash. If a future build is flagged:

1. Rebuild `kl_persist.exe` from `kl_persist.cs` (the new binary has a new hash).
2. Or allow/exclude the lab folder in Windows Defender on the test machine after
   verifying the SHA-256 above.

Never disable real-time protection on a production machine.
