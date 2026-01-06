# SecVerseLHE – Lightweight Heuristic Engine

SecVerseLHE (Lightweight Heuristic Engine) is an optional security layer inside **SecVers Debloat**.  
Its main goal is to **mitigate info‑stealers, droppers, and script‑based attacks**, even in situations where:

- your traditional antivirus is turned off,
- the malware is very new (no signatures), or
- the attacker abuses built‑in Windows tools (LOLBins).

SecVerseLHE focuses on **behavior and context**, not on specific signatures. It is designed as a **local, lightweight and privacy‑friendly** add‑on, not a full replacement for a professional AV solution.

---

## Threat Model

SecVerseLHE tries to make the following attack patterns harder or noisier:

- Stealers or loaders launched from:
  - `Downloads`, `Temp`, roaming profile and other user‑writable folders
  - Startup / Run locations
- Droppers that:
  - unpack or decrypt payloads on disk,
  - write new executable files,
  - immediately execute secondary payloads.
- Script‑based attacks using:
  - `powershell.exe`, `cmd.exe`, `python.exe`, `node.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`
  - downloaders and LOLBins like `curl.exe`, `wget.exe`, `bitsadmin.exe`, `certutil.exe`.
- Suspicious parent → child process chains:
  - Office/PDF/Browser spawning PowerShell or script hosts,
  - game launchers or cracked tools spawning hidden shells, etc.

It is explicitly **not** a complete EDR or AV product. It does not:

- maintain a global cloud reputation database,
- guarantee 100% detection of all threats,
- provide deep memory scanning or kernel‑level protection.

---

## High‑Level Features

- **Real‑time process monitoring**  
  Every new process is checked:
  - Where is it launched from?
  - Is it signed and by whom?
  - Is it a known safe system or vendor binary?
  - Does it come from a high‑risk path?

- **Heuristic risk scoring**  
  Suspicious binaries are scored based on:
  - location (Downloads/Temp/startup),
  - signature state (unsigned / unknown signer),
  - metadata (company/product),
  - behavior patterns (via additional scanners).

- **Suspicious file scanner**  
  Potentially dangerous executables are analyzed by the **SuspiciousFileScanner**:
  - Calculates entropy (packed / encrypted / obfuscated code),
  - Extracts and evaluates strings for dropper / stealer patterns,
  - Produces a suspicion score and human‑readable reasons,
  - Presents a popup where the user can:
    - inspect the file location,
    - delete the file,
    - explicitly ignore it.

- **Interpreter / LOLBin guard**  
  Dedicated **IntercepterGuard** targets:
  - `python.exe`, `java.exe`, `node.exe`,
  - `powershell.exe`, `pwsh.exe`, `cmd.exe`,
  - `wscript.exe`, `cscript.exe`, `mshta.exe`,
  - `curl.exe`, `wget.exe`, `bitsadmin.exe`, `certutil.exe`.
  
  It inspects their command line and blocks patterns like:
  - `-enc`, `-encodedcommand`,
  - heavy obfuscation (`%00`, `\u`, `\x`),
  - hidden window + non‑system paths, and more.

- **Process genealogy checks**  
  **ProcessGenealogy** watches **who starts what**:
  - identifies suspicious parent → child chains,
  - blocks or kills both the child and, if necessary, the parent,
  - reports the blocked activity via tray notifications.

- **Trusted publisher & whitelist model**  
  To reduce false positives, SecVerseLHE:
  - Uses a curated **trusted publisher list** (OS vendors, large OEMs, major software vendors, game platforms, dev tools).
  - Validates Authenticode signatures where possible.
  - Treats some interpreters (like Java) specially, so they are not auto‑trusted just because they are signed.

- **Local, lightweight, no cloud**  
  All analysis is performed locally:
  - No online lookups.
  - No data sent to external servers.
  - No signature DB updates needed.

---

## Safety Notice

SecVerseLHE can:
- kill processes,
- quarantine or rename executables,
- optionally employ self‑protection.

Use it **at your own risk** and always in combination with:
- a proper backup strategy,
- sensible browser and download hygiene,
- (ideally) a regular antivirus or endpoint solution.
