# SecVerseLHE – How It Works (Architecture & Internals)

This page explains how SecVerseLHE operates internally: which components exist and how they interact when a suspicious process or file appears on your system.

---

## Core Components

### 1. Process Monitor

The **ProcessMonitor** is the central entry point for new processes:

```csharp
if (pid == _myPid) return;
string path = PathResolver.GetPathFromPid(pid);
if (string.IsNullOrEmpty(path)) return;
if (_heuristics.IsTrusted(path)) return;
if (riskAssessmentEnabled) SuspiciousFileScanner.StartTry(path, _ui);
if (_heuristics.IsThreat(path)) NeutralizeThreat(pid, path);
```

Processing flow:

1. Ignore the SecVerseLHE process itself.
2. Resolve the executable path for the new process.
3. Ask **Heuristics** if the binary is **trusted**:
   - if yes → allow silently.
4. Optionally send the file to **SuspiciousFileScanner** for a deeper risk assessment.
5. Ask **Heuristics** if the binary is a **threat**:
   - if yes → call `NeutralizeThreat`.

---

### 2. Enforcer (Neutralize Threats)

The **Enforcer** is responsible for **stopping** and **quarantining** malicious processes:

```csharp
public static void Neutralize(Process p, string path, UI.TrayManager ui)
{
    try
    {
        p.Kill();
        ui.ShowAlert("Enforcer Info", $"Process Killed: {p.ProcessName}");

        if (File.Exists(path))
        {
            string quarantinePath = path + ".SecVersBlocked";
            if (!File.Exists(quarantinePath))
            {
                File.Move(path, quarantinePath);
                File.SetAttributes(quarantinePath, FileAttributes.Compressed);
            }
        }
    }
    catch { }
}
```

What it does:

- Kills the offending process.
- Renames the executable to `originalname.exe.SecVersBlocked`.
- Compresses the quarantined file to make it less attractive for attackers.
- Notifies the user through the tray UI.

---

### 3. Heuristics

The **Heuristics** module decides if a binary is:

- **Trusted** (e.g. signed by a known vendor, system component).
- **Suspicious / Threat** (e.g. unsigned, in risky locations, weird metadata).

Key ideas:

- Maintains a list of **risky paths**:
  - Downloads
  - Temp folders
  - User profile sub‑directories
  - Startup / Run locations
- Maintains a **whitelist** for known safe exceptions.
- Uses metadata via `FileVersionInfo`:
  - `ProductName`
  - `CompanyName`
- Integrates with `TrustHelper` for publisher checking.
- Checks for a **valid Authenticode signature** where applicable:
  - For interpreters like Java, it deliberately does **not** auto‑trust just because they are signed.

If enough red flags are present (location + signature state + metadata), `IsThreat(path)` returns `true` and the process is neutralized.

---

### 4. TrustHelper (Trusted Publishers)

**TrustHelper** defines a large static list of **trusted publishers**:

- Operating system and platform vendors (Microsoft, Apple, etc.)
- Major hardware manufacturers (Intel, NVIDIA, AMD, Realtek, OEMs)
- Known software vendors, game platforms, developer tools
- Virtualization, cloud, and database vendors

Logic:

- Compare the certificate subject or company against the trusted list.
- Only treat a binary as “trusted” when it has:
  - a valid Authenticode signature,
  - issued to one of the known publishers.

This significantly reduces the chance that a random unsigned executable in `Downloads` is mis‑classified as safe.

---

### 5. SuspiciousFileScanner

The **SuspiciousFileScanner** performs static, local analysis of a file:

1. **Sampling**  
   Reads up to **2 MB** of the file:

   ```csharp
   data = ReadSample(filePath, 2 * 1024 * 1024);
   ```

   - If the file cannot be read → considered *not suspicious* to avoid breaking workflows.
   - If empty → also treated as not suspicious.

2. **Entropy Calculation**  

   ```csharp
   result.Entropy = CalculateEntropy(data);
   if (result.Entropy > 7.2)
   {
       result.LooksPackedOrEncrypted = true;
       result.Score += 2;
       reasons.Add("High entropy (looks packed/encrypted/obfuscated).");
   }
   ```

   - Uses Shannon entropy (0–8).
   - High entropy (> 7.2) suggests:
     - packers,
     - encryption,
     - heavy obfuscation.

3. **String Analysis**  

   - Extracts strings from the sample.
   - Computes basic statistics (count, average length).
   - Searches for **indicators of droppers / stealers / obfuscators**, e.g.:
     - patterns for writing or loading executables,
     - custom XOR / encryption loops,
     - suspicious API usage in source‑like content.

4. **Scoring and Result**  

   - Combines entropy and string indicators into:
     - `Score` (integer),
     - `IsSuspicious` (bool),
     - `LooksPackedOrEncrypted`,
     - `LooksLikeDropper`,
     - `Reasons[]` (text reasons).
   - If `IsSuspicious` is `true` and the file is not globally whitelisted:
     - Sends a tray notification,
     - Opens a popup dialog with options:
       - Open location,
       - Delete file,
       - Ignore.

5. **User Action Handling**

   - **Open location (Yes)**: opens Explorer at the file.
   - **Delete (No)**: tries to delete, then shows “File deleted” or “Delete failed”.
   - **Ignore (Cancel)**: marks as ignored; shows a small “Ignored” toast.

All UI errors are swallowed so that protection continues running.

---

### 6. IntercepterGuard (Interpreter & LOLBin Guard)

**IntercepterGuard** uses WMI to watch process creation events for specific binaries:

- `python.exe`, `pythonw.exe`
- `java.exe`, `javaw.exe`
- `node.exe`
- `cmd.exe`
- `powershell.exe`, `pwsh.exe`
- `wscript.exe`, `cscript.exe`
- `mshta.exe`
- `curl.exe`, `wget.exe`
- `bitsadmin.exe`, `certutil.exe`

For each such process, it:

1. Reads the **command line** via WMI.
2. Checks for obfuscation indicators:

   ```csharp
   return cmd.Contains(" -enc ") ||
          cmd.Contains(" -encodedcommand ") ||
          cmd.Contains("%00") ||
          cmd.Contains("\\u") ||
          cmd.Contains("\\x") ||
          cmd.Contains("--startup") ||
          (cmd.Contains(" -windowstyle hidden") && !cmd.Contains("system32"));
   ```

3. Optionally evaluates a **whitelist** of allowed scripts / parameters.
4. If classified as suspicious, it kills the process and informs the user.

This is especially useful against PowerShell and script‑based stealers.

---

### 7. ProcessGenealogy (Parent–Child Relationships)

**ProcessGenealogy** focuses on **which process spawns which**.  
It tracks suspicious parent–child combinations based on name patterns, such as:

- Office / PDF applications starting:
  - `powershell.exe`
  - `wscript.exe`
  - `cmd.exe`
- Browsers starting:
  - arbitrary unsigned binaries in temp directories,
  - command shells without user interaction.

If a parent → child chain matches a rule:

- The child is killed.
- Optionally, the parent is also killed:

  ```csharp
  try { parent.Kill(); }
  catch { }

  _ui.ShowAlert("Security Alert",
      $"Blocked suspicious activity: {parentName} tried to start {childName}.");
  ```

- A tray alert explains what was blocked.

---

### 8. BsodProtection (Optional Self‑Protection)

**BsodProtection** can mark the SecVerseLHE process as “critical” using a native `ntdll.dll` call:

```csharp
Process.EnterDebugMode();
RtlSetProcessIsCritical(enable, null, false);
```

- When enabled, terminating the protected process can lead to a system bugcheck (BSOD).
- This is an advanced feature, intended only for power users who understand the risks.
- It makes forced termination by malware more difficult, but can also impact system stability if misused.

---

## Data Flow Summary

1. New process starts → **ProcessMonitor** intercepts (`pid`, `path`).
2. **Heuristics**:
   - Trusted? → allow.
   - Non‑trusted?
     - Optionally send to **SuspiciousFileScanner**.
     - If `IsThreat` → call **Enforcer**.
3. In parallel:
   - **IntercepterGuard** inspects interpreters / LOLBins.
   - **ProcessGenealogy** inspects parent–child relationships.
4. **Enforcer**:
   - Kills process.
   - Quarantines executable.
   - Notifies user via **TrayManager**.
5. Optional:
   - **BsodProtection** makes the protection process harder to kill.

This multi‑layer approach ensures that even when one layer misses a pattern, others can still block or at least make the attack noisy and visible.