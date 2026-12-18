# MalScope

**Static Malware Analysis Workbench**


> **Version:** v1 (first release)
> **Creator:** sys32
> **Contact:** 3bdullahmohmed@gmail.com

MalScope is a desktop GUI tool for **triaging suspicious files without running them**. Open a file and, in a few seconds, you get hashes, a file-type verdict, parsed executable structure, extracted strings and indicators of compromise (IOCs), and a heuristic risk score. It is built for analysts, students and incident responders who want a fast first look before moving to a sandbox or a disassembler.

It is written in pure Python using only the standard library (Tkinter for the interface), so there is nothing to install.

> **Safety:** MalScope performs **static analysis only**. It never executes, loads or emulates a sample; it just reads bytes. Even so, always handle real malware inside an isolated virtual machine.

---

## Features

| Area | What you get |
|---|---|
| **Triage dashboard** | 0-100 risk gauge with a verdict (Low risk / Suspicious / Likely malicious / Highly malicious) |
| **Hashes** | MD5, SHA-1, SHA-256, SHA-512, plus imphash for PE files |
| **File identification** | Magic-byte detection and extension-mismatch checks (e.g. `invoice.pdf.exe`) |
| **PE analysis** | Headers, sections with per-section entropy, imports, exports, resources, overlay, TLS, signature presence, .NET detection |
| **Packer heuristics** | Packer section names, high-entropy sections, writable+executable sections, odd entry points, rebuilt import tables |
| **ELF analysis** | Header, sections and dynamic imports |
| **Document triage** | PDF active content, OLE/OOXML macros, RTF embedded objects, LNK shortcuts, scripts |
| **API classification** | Imports mapped to behaviour categories and **MITRE ATT&CK** techniques, with combination alerts (e.g. injection + networking) |
| **Detection rules** | 21 built-in rules (ransomware behaviour, encoded PowerShell, reverse shells, credential theft, miners, LOLBins, ...) |
| **Known-bad hashes** | Load your own MD5 / SHA-1 / SHA-256 list for instant matches |
| **Strings** | ASCII and UTF-16 extraction, search, regex, length and "interesting only" filters, export |
| **IOC extraction** | URLs, IPv4, domains, e-mails, registry keys, file paths, Bitcoin addresses, Base64 blobs |
| **Entropy graph** | Visual entropy map with section boundaries; click to jump to the hex view |
| **Hex viewer** | Paged viewer with offset jump and text search |
| **Batch scanning** | Scan many files or a whole folder (recursive, up to 500 files) with a session history table |
| **Reports** | Export to **JSON** or a styled **HTML** report |
| **VirusTotal** | Optional hash-only lookup in your browser (the file is never uploaded) |

---

## Requirements

- Python **3.8 or newer**
- Tkinter (included with Python on Windows and macOS; on Debian/Ubuntu run `sudo apt install python3-tk`)
- *Optional:* `tkinterdnd2` for drag-and-drop (`pip install tkinterdnd2`)

---

## Usage

### GUI

```bash
python malscope.py
```

Then press **Ctrl+O** (or drag a file onto the window) to analyse a sample.

| Shortcut | Action |
|---|---|
| `Ctrl+O` | Open file(s) |
| `Ctrl+E` | Export HTML report |
| `F5` | Re-scan current file |

### Command line

```bash
python malscope.py --cli sample.bin           # human-readable summary
python malscope.py --cli sample.bin --json    # full JSON output
```

### Tips

- Click any table header to sort; right-click a row to copy it.
- Double-click a string or resource to jump to its location in the hex view.
- Use **Load Hash List** to import known-bad hashes, then **Re-scan** to apply them.

---

## Building a Windows executable

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --name MalScope --icon malsope.ico malscope.py
```

The result is written to `dist/MalScope.exe`. If you installed `tkinterdnd2`, add `--collect-all tkinterdnd2`. PyInstaller executables are sometimes flagged by antivirus software; `--onedir` is a good alternative.

---

## How the risk score works

Every finding carries points based on severity:

| Severity | Points |
|---|---|
| Critical | 25 |
| High | 15 |
| Medium | 8 |
| Low | 3 |
| Info | 0 |

The points are summed and capped at 100. The score is a **heuristic triage aid, not a verdict**. Benign software can score as "Suspicious", and well-crafted malware can score low. Always confirm with sandbox detonation and reverse engineering.

---

## Limitations (v1)

- No unpacking, disassembly, emulation or sandbox execution
- Mach-O files get only generic analysis (type, strings, entropy)
- Signature checks detect presence only; certificates are not validated
- Files larger than 256 MB are analysed up to that limit (hashes still cover the full file)

## Roadmap ideas

- YARA rule loading
- Disassembly view
- Deeper .NET and Mach-O parsing
- Certificate chain validation

---

## Disclaimer

MalScope is provided for **defensive, educational and research purposes**. You are responsible for handling any samples safely and legally. The author accepts no liability for misuse or for decisions made from the tool's output.

---

## Credits

**MalScope v1** - created by **sys32**
Contact: [3bdullahmohmed@gmail.com](mailto:3bdullahmohmed@gmail.com)
