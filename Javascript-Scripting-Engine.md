# Scripting Engine Documentation

This application uses a JavaScript-based engine to perform system administration tasks. All scripts are executed securely through the global `Sys` object, which bridges the gap between the script and the Windows Operating System.

## Table of Contents

1. [Basics](#basics)
2. [Logging](#logging)
3. [Command Execution](#command-execution)
4. [Registry Operations](#registry-operations)
5. [Services & Processes](#services--processes)
6. [File System](#file-system)
7. [Network](#network)
8. [User Interaction](#user-interaction)
9. [Full Example](#full-example)

---

## Basics

*   **Language:** JavaScript (ES6 compatible).
*   **Global Object:** All system functions are accessed via `Sys`.
*   **Execution:** Scripts run sequentially. Long-running native commands (like downloads or updates) pause the script execution until finished.

---

## Logging

Send messages to the application's UI log window.

### `Sys.log(message)`
*   **message** *(string)*: The text to display.

```javascript
Sys.log("Starting optimization script...");
Sys.log("Phase 1 complete.");
```

---

## Command Execution

Run external programs, batch commands, or PowerShell scripts.

### `Sys.run(fileName, arguments)`
Runs an executable and returns the captured Standard Output (stdout).
*   **fileName** *(string)*: Path to the exe or command (e.g., "cmd", "ping").
*   **arguments** *(string)*: Arguments passed to the program.
*   **Returns**: Output string.

```javascript
// Check connection
var output = Sys.run("ping", "8.8.8.8 -n 1");
Sys.log(output);
```

### `Sys.ps(command)`
A shortcut to execute PowerShell commands silently.
*   **command** *(string)*: The PowerShell command string.
*   **Returns**: PowerShell Output string.

```javascript
// Remove candy crush bloatware
Sys.log("Removing Appx Packages...");
Sys.ps("Get-AppxPackage *candycrush* | Remove-AppxPackage");
```

---

## Registry Operations

Manipulate the Windows Registry.
**Supported Hives:** `HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC`.

### `Sys.regSet(hive, path, name, value)`
Sets or creates a registry value.
*   **value**: Can be String or Number (Integer).

```javascript
// Disable Telemetry
Sys.regSet("HKLM", "SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", "AllowTelemetry", 0);
```

### `Sys.regGet(hive, path, name)`
Reads a value. Returns `null` if not found.

```javascript
var val = Sys.regGet("HKCU", "Control Panel\\Desktop", "MenuShowDelay");
Sys.log("Current Menu Delay: " + val);
```

### `Sys.regDel(hive, path, name)`
Deletes a specific value from a key.

```javascript
Sys.regDel("HKCU", "Software\\MyBadApp", "TrackingToken");
```

---

## Services & Processes

Manage Windows Services and running applications.

### `Sys.svcStop(serviceName)`
Stops a service immediately if it is running.

```javascript
Sys.log("Stopping tracking service...");
Sys.svcStop("DiagTrack");
```

### `Sys.svcConfig(serviceName, mode)`
Configures the startup type of a service.
*   **mode**: `"Boot"`, `"System"`, `"Automatic"`, `"Manual"`, `"Disabled"`.

```javascript
// Disable the Connected User Experiences service
Sys.svcConfig("DiagTrack", "Disabled");
```

### `Sys.killProcess(processName)`
Forcefully terminates all processes with the given name (without .exe).

```javascript
Sys.killProcess("msedge");
Sys.killProcess("OneDrive");
```

---

## File System

### `Sys.fsExists(path)`
Checks if a file or directory exists. Returns `true` or `false`.

```javascript
if (Sys.fsExists("C:\\Windows\\Temp\\garbage.tmp")) {
    Sys.log("File found.");
}
```

### `Sys.fsDelete(path)`
Deletes a file or **recursively** deletes a folder.

```javascript
// Clean temp folder
Sys.fsDelete("C:\\Users\\User\\AppData\\Local\\Temp");
```

---

## Network

### `Sys.download(url, destination)`
Downloads a file from the internet to a local path.
*   *Note: This halts the script until the download is complete.*

```javascript
Sys.log("Downloading Firefox Installer...");
Sys.download("https://download.mozilla.org/?product=firefox-stub", "C:\\Temp\\ff_inst.exe");
```

---

## User Interaction

### `Sys.ask(question)`
Shows a Yes/No dialog box to the user.
*   **Returns**: `true` (Yes) or `false` (No).

```javascript
if (Sys.ask("Do you want to run the heavy debloater?")) {
    // perform actions
} else {
    Sys.log("Skipping heavy debloat.");
}
```

### `Sys.sleep(milliseconds)`
Pauses execution.

```javascript
Sys.log("Waiting for process to close...");
Sys.sleep(2000); // 2 seconds
```

---

## Full Example

Here is a comprehensive script that combines multiple features to debloat a system.

```javascript
sys.log("=== STARTING DEBLOAT SCRIPT ===");

// 1. Initial Prompt
if (!Sys.ask("This script will modify Registry and Services. Continue?")) {
    Sys.log("Aborted by user.");
    // In Jint, return finishes execution
    return;
}

// 2. Kill interfering processes
Sys.log("Closing browser instances...");
Sys.killProcess("chrome");
Sys.killProcess("msedge");

// 3. Registry Tweaks (Disable Cortana)
Sys.log("Disabling Cortana in Registry...");
Sys.regSet("HKLM", "SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search", "AllowCortana", 0);

// 4. Service Management (Disable Telemetry)
Sys.log("Configuring Telemetry Services...");
Sys.svcStop("DiagTrack");
Sys.svcConfig("DiagTrack", "Disabled");
Sys.svcConfig("dmwappushservice", "Disabled");

// 5. PowerShell Bloatware Removal
 Sys.log("Removing Bing Weather App...");
var psOutput = Sys.ps("Get-AppxPackage *bingweather* | Remove-AppxPackage");
if (psOutput) {
    Sys.log("PS Output: " + psOutput);
}

// 6. File Cleanup
var tempPath = "C:\\Windows\\Temp\\SpecificLog.log";
if (Sys.fsExists(tempPath)) {
    Sys.fsDelete(tempPath);
    Sys.log("Cleaned up temp logs.");
}

Sys.log("=== OPTIMIZATION COMPLETE ===");