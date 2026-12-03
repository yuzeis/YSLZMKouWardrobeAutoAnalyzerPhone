# MuMu acceptance harness

`mumu_acceptance.py` is a fail-closed Windows/MuMu acceptance runner. It never
looks up `adb` on `PATH`: both MuMu executables and the VM index must be passed
explicitly or supplied by environment variables.

## Required environment

```powershell
$env:MUMU_MANAGER = 'C:\Tools\MuMuPlayer\nx_main\MuMuManager.exe'
$env:MUMU_ADB = 'C:\Tools\MuMuPlayer\nx_main\adb.exe'
$env:VM_INDEX = '0'
$env:MUMU_SERIAL = '127.0.0.1:16384'
$env:ANDROID_SDK_ROOT = 'C:\Android\Sdk'
$env:AAPT = 'C:\Android\Sdk\build-tools\35.0.0\aapt.exe'
```

`MUMU_SERIAL` is optional only when it exactly matches the serial derived from
`MuMuManager info`. The runner refuses to continue when no device becomes
online, when more than one online device is visible, or when an explicit serial
does not match the selected VM.

## Read-only preflight

This does not install, uninstall, launch, or stop an Android app. It also does
not launch a stopped VM unless `--launch-vm` is explicitly supplied.

```powershell
python .\scripts\mumu\mumu_acceptance.py preflight `
  --evidence-dir .\evidence\mumu-preflight
```

## Install and UI smoke

Package names and activities are always caller-supplied. No game or user
package is built into the harness.

```powershell
python .\scripts\mumu\mumu_acceptance.py install-smoke `
  --apk .\app\build\outputs\apk\debug\app-debug.apk `
  --package com.example.captureapp `
  --activity com.example.captureapp.MainActivity `
  --evidence-dir .\evidence\mumu-install
```

The run installs with `adb install -r -t`, compares the signer certificate of
the installed base APK with the input APK, records version/UID/API/device
identity, starts the launcher activity, and writes a hash manifest.

## Full VPN capture acceptance

YKAPhone ships `CaptureCtrl` as a private Android activity. The `full` and
`capture-smoke` modes require an isolated MuMu VM whose ADB shell already runs as
UID 0. The runner checks this before installing or launching the APK. Use
`preflight` or `install-smoke` with a regular ADB shell.

The CaptureCtrl API requires an API key for repeatable adb automation. Generate
one in the app's control-permissions UI and put it in `PCAPDROID_API_KEY`; the
key is passed to adb but redacted from `commands.jsonl` and all summaries. The
first VPN start can still show Android's system VPN-consent dialog. Approve it
before `--vpn-ready-timeout` expires; later runs are unattended.

```powershell
$env:PCAPDROID_API_KEY = '<local-api-key>'
python .\scripts\mumu\mumu_acceptance.py full `
  --apk .\app\build\outputs\apk\debug\app-debug.apk `
  --package com.example.captureapp `
  --capture-component com.example.captureapp/com.emanuelef.remote_capture.activities.CaptureCtrl `
  --capture-filter-package com.example.trafficapp `
  --traffic-activity com.example.trafficapp.MainActivity `
  --capture-seconds 30 `
  --min-packets 1 `
  --evidence-dir .\evidence\mumu-full
```

For an app that handles web links, `--traffic-url https://example.com/health`
can replace `--traffic-activity`. URLs containing embedded credentials are
rejected, and the full URL is redacted from command evidence.

To rerun capture without reinstalling the APK, use the same arguments with the
`capture-smoke` subcommand and omit `--apk`.

## Evidence contract

Every evidence directory must be new or empty. A successful full run contains:

- `run.json`: overall pass/fail result and selected VM/serial.
- `commands.jsonl`: argv-safe native command audit with output hashes.
- `mumu_device.json`: MuMu state, Android API/build identity, ABI, display, adb.
- `mumu_install.json`: input APK path/hash and install result.
- `mumu_input_apk.json`: manifest package/version identity read before installation.
- `mumu_package.json`: package/version/UID and installed/input signer digests.
- `mumu_ui_launch.json`: resolved component, PID, and launch result.
- `mumu_capture_session.json`: filter UID, service evidence, packet count, PCAP hash.
- `capture.pcapng`: the pulled packet capture.
- `adb.logcat.txt`: capture-app process log when available.
- `sha256sums.txt`: SHA-256 for every other evidence file.

The full run passes only when the CaptureService becomes active, stops cleanly,
the PCAP/PCAPNG structure is valid, and its packet count meets `--min-packets`.
`--min-packets` cannot be zero, and dumps are bounded to 64 MiB by default.
The default acceptance contract also requires PCAPNG with DLT_RAW/linktype 101.
An API/activity command returning exit code zero is not treated as capture proof.
