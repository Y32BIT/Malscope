#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MalScope - Static Malware Analysis Workbench
============================================

A defensive, STATIC-analysis tool for triaging suspicious files. It never
executes, loads or emulates a sample - it only reads bytes.

Features
  * Hashes (MD5 / SHA-1 / SHA-256 / SHA-512), imphash, file-type detection
  * PE parser: headers, sections (+entropy), imports, exports, resources,
    overlay, TLS, signature presence, packer / anomaly heuristics
  * ELF parser: header, sections, dynamic imports, suspicious libc calls
  * Document triage: PDF, OLE / OOXML macros, RTF, LNK, scripts
  * API classification mapped to MITRE ATT&CK techniques
  * String extraction (ASCII + UTF-16) with filtering
  * IOC extraction (URLs, IPs, domains, e-mails, registry keys, paths, wallets)
  * Built-in detection rules + custom known-bad hash list
  * Entropy graph, hex viewer, batch / folder scanning, session history
  * Heuristic risk score and JSON / HTML report export

Usage
  GUI:  python malscope.py
  CLI:  python malscope.py --cli sample.bin [--json]

Always handle real malware inside an isolated VM.
Requires only the Python standard library (tkinter for the GUI).
Optional: `pip install tkinterdnd2` enables drag & drop.
"""
import os
import re
import sys
import json
import math
import time
import html
import queue
import struct
import hashlib
import argparse
import datetime
import threading
import collections
import webbrowser

APP_NAME = "MalScope"
APP_VERSION = "1.0"
MAX_READ = 256 * 1024 * 1024          # analyse at most the first 256 MB

SEV_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

# --------------------------------------------------------------------------
#  Knowledge base
# --------------------------------------------------------------------------
API_CATS = {
    "Process Injection": ("high", "T1055", [
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "NtCreateThreadEx", "QueueUserAPC", "NtQueueApcThread", "SetThreadContext",
        "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "RtlCreateUserThread",
        "NtWriteVirtualMemory", "NtAllocateVirtualMemory", "Wow64SetThreadContext"]),
    "Anti-Debug / Anti-Analysis": ("medium", "T1622", [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "OutputDebugString", "NtSetInformationThread", "DebugActiveProcess", "NtQuerySystemInformation"]),
    "Persistence": ("medium", "T1547", [
        "RegSetValueEx", "RegCreateKeyEx", "CreateService", "StartService", "ChangeServiceConfig",
        "SetWindowsHookEx", "RegSetKeyValue"]),
    "Networking": ("low", "T1071", [
        "InternetOpen", "InternetOpenUrl", "InternetConnect", "InternetReadFile", "HttpOpenRequest",
        "HttpSendRequest", "URLDownloadToFile", "URLDownloadToCacheFile", "WSAStartup", "socket",
        "connect", "send", "recv", "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest",
        "gethostbyname", "getaddrinfo", "WSASocket", "InternetCrackUrl", "DnsQuery"]),
    "Cryptography": ("low", "T1486", [
        "CryptEncrypt", "CryptDecrypt", "CryptAcquireContext", "CryptGenKey", "CryptImportKey",
        "CryptDeriveKey", "BCryptEncrypt", "BCryptGenerateSymmetricKey", "CryptGenRandom"]),
    "Execution": ("low", "T1059", [
        "ShellExecute", "ShellExecuteEx", "WinExec", "CreateProcess", "CreateProcessInternal",
        "CreateProcessAsUser", "system", "popen", "execve", "execl", "execv"]),
    "Surveillance / Credential": ("medium", "T1056", [
        "GetAsyncKeyState", "GetKeyState", "GetKeyboardState", "GetClipboardData", "BitBlt",
        "GetForegroundWindow", "GetWindowText", "CredEnumerate", "CryptUnprotectData",
        "LsaRetrievePrivateData", "SamIConnect", "MiniDumpWriteDump"]),
    "Privilege / Evasion": ("low", "T1134", [
        "AdjustTokenPrivileges", "LookupPrivilegeValue", "OpenProcessToken", "DuplicateTokenEx",
        "ImpersonateLoggedOnUser", "Wow64DisableWow64FsRedirection", "NtSetInformationProcess",
        "RtlAdjustPrivilege", "SetFileAttributes"]),
    "Dynamic Resolution / Memory": ("low", "T1027.007", [
        "LoadLibrary", "LoadLibraryEx", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress",
        "VirtualProtect", "VirtualProtectEx", "VirtualAlloc", "mprotect", "dlopen", "dlsym", "mmap"]),
    "File Enumeration / Destruction": ("low", "T1083", [
        "FindFirstFile", "FindNextFile", "DeleteFile", "MoveFileEx", "SHFileOperation",
        "NetShareEnum", "WNetEnumResource", "GetLogicalDrives", "GetDriveType"]),
    "Linux Tracing / Evasion": ("medium", "T1622", ["ptrace", "memfd_create", "prctl", "fork", "setuid"]),
}
API_LOOKUP = {}
for _cat, (_sev, _att, _names) in API_CATS.items():
    for _n in _names:
        API_LOOKUP[_n] = (_cat, _att)


def classify_api(name):
    if name in API_LOOKUP:
        return API_LOOKUP[name]
    if name[-1:] in ("A", "W") and name[:-1] in API_LOOKUP:
        return API_LOOKUP[name[:-1]]
    return None


PACKER_SECTIONS = ("UPX", ".aspack", ".adata", "ASPack", ".themida", ".vmp", ".mpress", ".petite",
                   ".nsp", ".enigma", ".perplex", "PEC2", "pebundle", ".boom", ".yp", "FSG!", ".maskpe",
                   ".rmnet", ".packed", "MEW", ".neolite")

# name, severity, regex, description
RULES = [
    ("Credential theft tooling", "critical", rb"(?i)mimikatz|sekurlsa|gentilkiwi|lsadump::|kerberos::ptt", "Mimikatz-style strings"),
    ("Shadow copy / backup destruction", "critical", rb"(?i)vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+(?:catalog|backup)|bcdedit[^\r\n]{0,60}recoveryenabled\s+no", "Typical ransomware pre-encryption step"),
    ("Ransom note language", "high", rb"(?i)your (?:files|data) (?:have been|are|were) (?:encrypted|locked)|decrypt(?:ion)? (?:key|tool)[^\r\n]{0,80}(?:bitcoin|btc|monero)|how to (?:recover|restore) your files", "Ransom-note phrasing"),
    ("Encoded PowerShell", "high", rb"(?i)powershell(?:\.exe)?[^\r\n]{0,120}\s-(?:e|en|enc|enco|encodedcommand)\b", "Base64-encoded PowerShell invocation"),
    ("Reverse shell pattern", "high", rb"(?i)bash\s+-i\s*>&\s*/dev/tcp/|\bnc(?:\.exe)?\s+-e\s|/bin/(?:ba)?sh\s+-i\b|socat\s+exec:", "Reverse-shell command line"),
    ("Defender / security tampering", "high", rb"(?i)DisableAntiSpyware|Set-MpPreference|DisableRealtimeMonitoring|Add-MpPreference\s+-ExclusionPath|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off", "Disables endpoint protection"),
    ("Browser / wallet data theft", "high", rb"(?i)User Data\\+Default\\+Login Data|logins\.json|key[34]\.db|wallet\.dat|Exodus\\+exodus\.wallet|\\Local Extension Settings\\", "Credential / wallet harvesting paths"),
    ("Exfiltration / C2 service", "medium", rb"(?i)discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com/raw|transfer\.sh|anonfiles|ngrok\.io", "Common drop / C2 endpoints"),
    ("Tor hidden service", "high", rb"(?i)\b[a-z2-7]{16,56}\.onion\b", ".onion address"),
    ("Run-key persistence", "medium", rb"(?i)CurrentVersion\\+Run(?:Once)?\b", "Autorun registry location"),
    ("Scheduled task creation", "medium", rb"(?i)schtasks(?:\.exe)?\s+/create", "Persistence via scheduled task"),
    ("WScript / ActiveX automation", "medium", rb"(?i)WScript\.Shell|ActiveXObject|Scripting\.FileSystemObject|MSXML2\.XMLHTTP", "Script host automation"),
    ("Base64 decoding in script", "medium", rb"(?i)FromBase64String|certutil(?:\.exe)?\s+-decode|atob\(", "Payload decoding"),
    ("Office macro auto-exec", "medium", rb"(?i)AutoOpen|Auto_Open|Document_Open|Workbook_Open|vbaProject\.bin", "Auto-executing macro"),
    ("PDF active content", "medium", rb"/JavaScript|/JS\s|/OpenAction|/Launch|/EmbeddedFile|/AA\s*<<", "PDF with scripts / launch actions"),
    ("Living-off-the-land binary", "low", rb"(?i)\b(?:mshta|regsvr32|rundll32|certutil|bitsadmin|wmic|cscript|wscript|installutil|msbuild)(?:\.exe)?\b[^\r\n]{0,40}(?:http|/s|-urlcache|/i:)", "LOLBin abuse pattern"),
    ("Shell command execution", "low", rb"(?i)cmd(?:\.exe)?\s*/c\s", "cmd.exe /c usage"),
    ("Virtualisation / sandbox checks", "low", rb"(?i)SbieDll\.dll|VBoxGuest|VBoxService|vmtoolsd|vmware|qemu-ga|sandboxie|SxIn\.dll|cuckoo", "Anti-VM / anti-sandbox strings"),
    ("LD_PRELOAD abuse", "medium", rb"LD_PRELOAD|/etc/ld\.so\.preload", "Linux userland hooking"),
    ("Cron / init persistence", "low", rb"(?i)/etc/cron|crontab\s+-|/etc/rc\.local|systemctl\s+enable", "Linux persistence"),
    ("Crypto-miner indicators", "high", rb"(?i)stratum\+tcp://|xmrig|monero|cryptonight|--donate-level", "Cryptocurrency miner"),
]

MAGICS = [
    (b"MZ", "pe", "DOS/Windows executable"),
    (b"\x7fELF", "elf", "ELF executable"),
    (b"\xfe\xed\xfa\xce", "macho", "Mach-O (32-bit BE)"), (b"\xce\xfa\xed\xfe", "macho", "Mach-O (32-bit LE)"),
    (b"\xfe\xed\xfa\xcf", "macho", "Mach-O (64-bit BE)"), (b"\xcf\xfa\xed\xfe", "macho", "Mach-O (64-bit LE)"),
    (b"\xca\xfe\xba\xbe", "macho", "Mach-O universal / Java class"),
    (b"%PDF", "pdf", "PDF document"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "OLE2 compound (legacy Office)"),
    (b"PK\x03\x04", "zip", "ZIP archive / OOXML / JAR / APK"),
    (b"Rar!", "archive", "RAR archive"), (b"7z\xbc\xaf\x27\x1c", "archive", "7-Zip archive"),
    (b"\x1f\x8b", "archive", "GZIP archive"), (b"BZh", "archive", "BZIP2 archive"),
    (b"MSCF", "archive", "Microsoft CAB"), (b"{\\rtf", "rtf", "RTF document"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk", "Windows shortcut (LNK)"),
    (b"\x89PNG", "image", "PNG image"), (b"\xff\xd8\xff", "image", "JPEG image"), (b"GIF8", "image", "GIF image"),
    (b"#!", "script", "Script with shebang"),
]

SCRIPT_EXT = {".ps1": "PowerShell script", ".vbs": "VBScript", ".vbe": "Encoded VBScript", ".js": "JavaScript",
              ".jse": "Encoded JScript", ".bat": "Batch script", ".cmd": "Batch script", ".hta": "HTML Application",
              ".wsf": "Windows Script File", ".sh": "Shell script", ".py": "Python script", ".php": "PHP script",
              ".psm1": "PowerShell module", ".jar": "Java archive", ".scr": "Screensaver executable"}

RES_TYPES = {1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING", 9: "ACCELERATOR",
             10: "RCDATA", 14: "GROUP_ICON", 16: "VERSION", 24: "MANIFEST", 23: "HTML"}
MACHINES = {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64", 0x200: "IA-64", 0x1c4: "ARMNT"}
SUBSYSTEMS = {1: "Native", 2: "Windows GUI", 3: "Windows Console", 5: "OS/2", 7: "POSIX", 9: "Windows CE",
              10: "EFI Application", 14: "Xbox"}
ELF_MACHINES = {0x03: "x86", 0x3e: "x86-64", 0x28: "ARM", 0xb7: "AArch64", 0x08: "MIPS", 0x14: "PowerPC",
                0x15: "PowerPC64", 0xf3: "RISC-V", 0x02: "SPARC", 0x2a: "SuperH"}
ELF_TYPES = {1: "Relocatable", 2: "Executable", 3: "Shared object / PIE", 4: "Core dump"}

BENIGN_DOMAIN_SUFFIX = ("microsoft.com", "w3.org", "verisign.com", "digicert.com", "mozilla.org", "apple.com",
                        "google.com", "openssl.org", "python.org", "gnu.org", "windowsupdate.com",
                        "symantec.com", "globalsign.com", "sectigo.com", "thawte.com", "godaddy.com",
                        "xmlsoap.org", "oasis-open.org", "openxmlformats.org", "schemas.openxmlformats.org")

IOC_PATTERNS = collections.OrderedDict([
    ("URL", re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\\^`{|}]{4,300}", re.I)),
    ("IPv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")),
    ("E-mail", re.compile(r"\b[A-Za-z0-9._%+-]{2,}@[A-Za-z0-9.-]+\.[A-Za-z]{2,10}\b")),
    ("Domain", re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|xyz|top|ru|cn|su|tk|cc|ws|pw|club|site|online|io|me|co|uk|de|fr|br|in|us|onion|ly|gl|to|link|click|shop|live|icu|cyou|vip)\b", re.I)),
    ("Registry key", re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR)\\[^\s\"'<>|]{3,200}", re.I)),
    ("Windows path", re.compile(r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n\x00]{1,80}\\){0,8}[^\\/:*?\"<>|\r\n\x00]{1,80}")),
    ("Unix path", re.compile(r"(?<![\w.])/(?:etc|tmp|var|usr|bin|dev|proc|root|home)/[\w./-]{2,100}")),
    ("Bitcoin address", re.compile(r"\b(?:bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{26,34})\b")),
    ("Base64 blob", re.compile(r"\b[A-Za-z0-9+/]{80,}={0,2}")),
])
INTERESTING_RE = re.compile(
    r"https?://|\b\d{1,3}(?:\.\d{1,3}){3}\b|HKEY_|HKLM\\|HKCU\\|[A-Za-z]:\\|powershell|cmd\.exe|\.onion|"
    r"password|passwd|token|secret|cookie|wallet|bitcoin|ransom|encrypt|decrypt|mutex|"
    r"VirtualAlloc|WriteProcessMemory|CreateRemoteThread|LoadLibrary|GetProcAddress|ShellExecute|WinExec|"
    r"/bin/sh|/bin/bash|User-Agent|Mozilla/", re.I)


# --------------------------------------------------------------------------
#  Core helpers
# --------------------------------------------------------------------------
def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    counts = collections.Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def block_entropy(data, max_blocks=2048):
    if not data:
        return [], 0
    bs = max(256, int(math.ceil(len(data) / max_blocks)))
    out = []
    for off in range(0, len(data), bs):
        out.append((off, round(entropy(data[off:off + bs]), 3)))
    return out, bs


def fmt_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.2f} {unit}"
        n /= 1024.0


def fmt_time(ts):
    try:
        return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return f"invalid ({ts})"


def extract_strings(data, minlen=5, limit=150000):
    out = []
    for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % minlen, data):
        out.append((m.start(), "A", m.group().decode("ascii", "replace")))
        if len(out) >= limit:
            break
    n = len(out)
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minlen, data):
        out.append((m.start(), "U", m.group().decode("utf-16le", "replace")))
        if len(out) - n >= limit:
            break
    out.sort(key=lambda t: t[0])
    return out


def extract_iocs(strings):
    text = "\n".join(s for _, _, s in strings)
    found = collections.OrderedDict()
    urls = []
    for kind, rx in IOC_PATTERNS.items():
        c = collections.Counter(m.group().rstrip(".,;)") for m in rx.finditer(text))
        if kind == "IPv4":
            c = collections.Counter({k: v for k, v in c.items()
                                     if not k.startswith(("0.", "127.", "255.")) and k.count(".") == 3
                                     and not re.fullmatch(r"[0-3]\.[0-9]\.[0-9]\.[0-9]", k)})
        elif kind == "Domain":
            c = collections.Counter({k: v for k, v in c.items()
                                     if not k.lower().endswith(BENIGN_DOMAIN_SUFFIX)
                                     and not any(k.lower() in u.lower() for u in urls)})
        elif kind == "URL":
            urls = list(c)
        elif kind == "Base64 blob":
            c = collections.Counter({k: v for k, v in c.items() if len(set(k)) > 20})
        if c:
            found[kind] = c
    out = []
    for kind, c in found.items():
        for val, cnt in c.most_common(500):
            out.append({"type": kind, "value": val, "count": cnt})
    return out


def streaming_hashes(f, keep=MAX_READ):
    hs = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256(), "sha512": hashlib.sha512()}
    buf = bytearray()
    while True:
        chunk = f.read(1 << 20)
        if not chunk:
            break
        for h in hs.values():
            h.update(chunk)
        if len(buf) < keep:
            buf += chunk[: keep - len(buf)]
    return {k: v.hexdigest() for k, v in hs.items()}, bytes(buf)


# --------------------------------------------------------------------------
#  PE parser
# --------------------------------------------------------------------------
def parse_pe(data):
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return {"error": "MZ header present but no valid PE signature (DOS/NE/LE or corrupted)"}
    pe = {"errors": []}
    machine, nsec, ts, _symptr, _nsym, optsz, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt = e_lfanew + 24
    if opt + 96 > len(data):
        return {"error": "Truncated optional header"}
    magic = struct.unpack_from("<H", data, opt)[0]
    is64 = magic == 0x20B
    ep = struct.unpack_from("<I", data, opt + 16)[0]
    if is64:
        imagebase = struct.unpack_from("<Q", data, opt + 24)[0]
        ddoff, nrva_off = opt + 112, opt + 108
    else:
        imagebase = struct.unpack_from("<I", data, opt + 28)[0]
        ddoff, nrva_off = opt + 96, opt + 92
    sect_align, file_align = struct.unpack_from("<II", data, opt + 32)
    size_of_image, size_of_headers, checksum = struct.unpack_from("<III", data, opt + 56)
    subsystem, dllchars = struct.unpack_from("<HH", data, opt + 68)
    nrva = struct.unpack_from("<I", data, nrva_off)[0]
    dd = []
    for i in range(min(nrva, 16)):
        o = ddoff + i * 8
        dd.append(struct.unpack_from("<II", data, o) if o + 8 <= len(data) else (0, 0))
    while len(dd) < 16:
        dd.append((0, 0))

    pe.update(machine=machine, ts=ts, chars=chars, is64=is64, ep=ep, imagebase=imagebase,
              subsystem=subsystem, dllchars=dllchars, checksum=checksum, size_of_image=size_of_image,
              size_of_headers=size_of_headers, dd=dd, is_dll=bool(chars & 0x2000), nsec_hdr=nsec,
              sect_align=sect_align, file_align=file_align)

    sections = []
    so = opt + optsz
    for i in range(min(nsec, 96)):
        o = so + i * 40
        if o + 40 > len(data):
            pe["errors"].append("Section table truncated")
            break
        nm, vs, va, rs, rp, _r, _l, _nr, _nl, ch = struct.unpack_from("<8sIIIIIIHHI", data, o)
        raw = data[rp:rp + rs] if rp < len(data) else b""
        sections.append({"name_raw": nm, "name": nm.rstrip(b"\0").decode("latin-1"), "va": va, "vsize": vs,
                         "roff": rp, "rsize": rs, "chars": ch,
                         "entropy": round(entropy(raw), 3) if raw else 0.0, "truncated": rp + rs > len(data)})
    pe["sections"] = sections

    def rva2off(rva):
        for s in sections:
            span = max(s["vsize"], s["rsize"])
            if s["va"] <= rva < s["va"] + span:
                return rva - s["va"] + s["roff"]
        if rva < size_of_headers:
            return rva
        return None

    def cstr(off, maxlen=260):
        if off is None or off >= len(data):
            return ""
        end = data.find(b"\0", off, off + maxlen)
        return data[off:end if end != -1 else off + maxlen].decode("latin-1")

    pe["rva2off"] = rva2off

    # ---- imports
    imports = []
    try:
        irva, isz = dd[1]
        off = rva2off(irva) if irva else None
        count = 0
        while off is not None and off + 20 <= len(data) and count < 512:
            orig, _ts, _fwd, name_rva, first = struct.unpack_from("<IIIII", data, off)
            if not (orig or name_rva or first):
                break
            dll = cstr(rva2off(name_rva))
            toff = rva2off(orig or first)
            step = 8 if is64 else 4
            n = 0
            while toff is not None and toff + step <= len(data) and n < 5000:
                val = struct.unpack_from("<Q" if is64 else "<I", data, toff)[0]
                if val == 0:
                    break
                ordflag = (1 << 63) if is64 else (1 << 31)
                if val & ordflag:
                    imports.append({"dll": dll, "func": f"ord#{val & 0xFFFF}", "hint": val & 0xFFFF})
                else:
                    hoff = rva2off(val & 0x7FFFFFFF)
                    if hoff is not None and hoff + 2 <= len(data):
                        imports.append({"dll": dll, "func": cstr(hoff + 2, 200),
                                        "hint": struct.unpack_from("<H", data, hoff)[0]})
                toff += step
                n += 1
            off += 20
            count += 1
    except (struct.error, ValueError) as e:
        pe["errors"].append(f"Import parse error: {e}")
    pe["imports"] = imports
    parts = []
    for im in imports:
        d = im["dll"].lower()
        for ext in (".dll", ".ocx", ".sys"):
            if d.endswith(ext):
                d = d[: -len(ext)]
        f = im["func"].lower() if not im["func"].startswith("ord#") else f"ord{im['hint']}"
        parts.append(f"{d}.{f}")
    pe["imphash"] = hashlib.md5(",".join(parts).encode()).hexdigest() if parts else ""

    # ---- exports
    exports = []
    try:
        erva, esz = dd[0]
        off = rva2off(erva) if erva else None
        if off is not None and off + 40 <= len(data):
            (_c, _t, _ma, _mi, _nm, base, nfunc, nnames, af, an, ao) = struct.unpack_from("<IIHHIIIIIII", data, off)
            an_o, ao_o, af_o = rva2off(an), rva2off(ao), rva2off(af)
            for i in range(min(nnames, 3000)):
                if an_o is None or ao_o is None or af_o is None:
                    break
                nrva = struct.unpack_from("<I", data, an_o + i * 4)[0]
                ordi = struct.unpack_from("<H", data, ao_o + i * 2)[0]
                frva = struct.unpack_from("<I", data, af_o + ordi * 4)[0] if ordi < nfunc else 0
                exports.append({"name": cstr(rva2off(nrva)), "ordinal": base + ordi, "rva": frva})
    except (struct.error, ValueError) as e:
        pe["errors"].append(f"Export parse error: {e}")
    pe["exports"] = exports

    # ---- resources
    resources = []
    try:
        rrva, _rsz = dd[2]
        rbase = rva2off(rrva) if rrva else None

        def walk(off, level, path):
            if len(resources) > 300 or level > 3 or off is None or off + 16 > len(data):
                return
            nn, ni = struct.unpack_from("<HH", data, off + 12)
            for i in range(min(nn + ni, 200)):
                eo = off + 16 + i * 8
                if eo + 8 > len(data):
                    break
                nameid, doff = struct.unpack_from("<II", data, eo)
                if doff & 0x80000000:
                    walk(rbase + (doff & 0x7FFFFFFF), level + 1, path + [nameid])
                else:
                    de = rbase + doff
                    if de + 16 > len(data):
                        continue
                    drva, sz, _cp, _ = struct.unpack_from("<IIII", data, de)
                    o = rva2off(drva)
                    blob = data[o:o + sz] if o is not None else b""
                    t = path[0] if path else 0
                    tname = RES_TYPES.get(t, f"type {t & 0x7FFFFFFF}")
                    resources.append({"type": tname, "id": (path[1] if len(path) > 1 else 0) & 0x7FFFFFFF,
                                      "lang": nameid & 0xFFFF, "size": sz, "offset": o or 0,
                                      "entropy": round(entropy(blob), 3) if blob else 0.0,
                                      "magic": "MZ/PE" if blob[:2] == b"MZ" else
                                               "PK/ZIP" if blob[:2] == b"PK" else
                                               "PDF" if blob[:4] == b"%PDF" else ""})

        if rbase is not None:
            walk(rbase, 0, [])
    except (struct.error, ValueError, TypeError) as e:
        pe["errors"].append(f"Resource parse error: {e}")
    pe["resources"] = resources

    end = max([s["roff"] + s["rsize"] for s in sections] + [size_of_headers])
    pe["overlay_off"] = end
    pe["overlay_size"] = max(0, len(data) - end)
    return pe


# --------------------------------------------------------------------------
#  ELF parser
# --------------------------------------------------------------------------
def parse_elf(data):
    if data[:4] != b"\x7fELF" or len(data) < 64:
        return None
    cls, endian = data[4], data[5]
    e = "<" if endian == 1 else ">"
    elf = {"errors": [], "bits": 64 if cls == 2 else 32, "endian": "little" if endian == 1 else "big"}
    try:
        if cls == 2:
            f = struct.unpack_from(e + "HHIQQQIHHHHHH", data, 16)
        else:
            f = struct.unpack_from(e + "HHIIIIIHHHHHH", data, 16)
        (etype, mach, _v, entry, phoff, shoff, _fl, _eh, _phes, phnum, shentsize, shnum, shstrndx) = f
        elf.update(type=etype, machine=mach, entry=entry, phoff=phoff, shoff=shoff, phnum=phnum, shnum=shnum)
        secs = []
        for i in range(min(shnum, 200)):
            o = shoff + i * shentsize
            if cls == 2:
                if o + 64 > len(data):
                    break
                nm, ty, fl, addr, off, sz, link, info, al, es = struct.unpack_from(e + "IIQQQQIIQQ", data, o)
            else:
                if o + 40 > len(data):
                    break
                nm, ty, fl, addr, off, sz, link, info, al, es = struct.unpack_from(e + "IIIIIIIIII", data, o)
            secs.append(dict(nm=nm, type=ty, flags=fl, addr=addr, off=off, size=sz, link=link, entsize=es))
        if 0 <= shstrndx < len(secs):
            st = secs[shstrndx]
            strtab = data[st["off"]:st["off"] + st["size"]]
        else:
            strtab = b""
        out = []
        for s in secs:
            end = strtab.find(b"\0", s["nm"])
            name = strtab[s["nm"]:end].decode("latin-1") if strtab and end != -1 else ""
            raw = data[s["off"]:s["off"] + s["size"]] if s["type"] != 8 else b""
            out.append({"name": name, "va": s["addr"], "vsize": s["size"], "roff": s["off"], "rsize": s["size"],
                        "chars": s["flags"], "type": s["type"], "link": s["link"], "entsize": s["entsize"],
                        "entropy": round(entropy(raw), 3) if raw else 0.0})
        elf["sections"] = out
        imports = []
        for s in out:
            if s["name"] == ".dynsym" and s["entsize"] and 0 <= s["link"] < len(out):
                ds = out[s["link"]]
                dstr = data[ds["roff"]:ds["roff"] + ds["rsize"]]
                for i in range(min(s["rsize"] // s["entsize"], 5000)):
                    o = s["roff"] + i * s["entsize"]
                    if cls == 2:
                        nm, _info, _oth, shndx, _val, _sz = struct.unpack_from(e + "IBBHQQ", data, o)
                    else:
                        nm, _val, _sz, _info, _oth, shndx = struct.unpack_from(e + "IIIBBH", data, o)
                    if shndx == 0 and nm:
                        end = dstr.find(b"\0", nm)
                        fn = dstr[nm:end].decode("latin-1") if end != -1 else ""
                        if fn:
                            imports.append({"dll": "(dynamic)", "func": fn, "hint": 0})
        elf["imports"] = imports
    except (struct.error, ValueError) as ex:
        elf["errors"].append(f"ELF parse error: {ex}")
        elf.setdefault("sections", [])
        elf.setdefault("imports", [])
    return elf


# --------------------------------------------------------------------------
#  Analysis engine
# --------------------------------------------------------------------------
def detect_type(data, path):
    ext = os.path.splitext(path)[1].lower()
    for magic, kind, label in MAGICS:
        if data.startswith(magic):
            if kind == "zip":
                if b"word/" in data[:200000] or b"xl/" in data[:200000] or b"ppt/" in data[:200000]:
                    return "ooxml", "Office Open XML document"
                if b"AndroidManifest.xml" in data[:300000]:
                    return "zip", "Android APK"
                if b"META-INF/MANIFEST.MF" in data[:300000]:
                    return "zip", "Java archive (JAR)"
            return kind, label
    if data[:4096].count(b"\0") == 0 and len(data) > 0:
        if ext in SCRIPT_EXT:
            return "script", SCRIPT_EXT[ext]
        low = data[:4096].lower()
        if any(k in low for k in (b"powershell", b"wscript", b"<script", b"function ", b"#!/", b"@echo off", b"eval(")):
            return "script", "Text / script"
        return "text", "Plain text"
    if ext in SCRIPT_EXT:
        return "script", SCRIPT_EXT[ext]
    return "unknown", "Unknown / raw binary"


def add_finding(res, sev, cat, title, detail=""):
    res["findings"].append({"sev": sev, "cat": cat, "title": title, "detail": detail,
                            "points": SEV_POINTS[sev]})


def sec_flags(ch):
    s = ("R" if ch & 0x40000000 else "-") + ("W" if ch & 0x80000000 else "-") + ("X" if ch & 0x20000000 else "-")
    return s


def analyze_pe_findings(res, pe, data):
    secs = pe["sections"]
    res["is_dotnet"] = bool(pe["dd"][14][0])
    # timestamp
    ts = pe["ts"]
    now = time.time()
    if ts == 0:
        add_finding(res, "low", "PE", "Zero compile timestamp", "Common in reproducible builds, but also stripped/forged malware")
    elif ts > now + 86400:
        add_finding(res, "medium", "PE", "Compile timestamp is in the future", fmt_time(ts))
    elif ts < 788918400:
        add_finding(res, "low", "PE", "Implausibly old compile timestamp (<1995)", fmt_time(ts))

    # entry point
    ep_sec = None
    for s in secs:
        if s["va"] <= pe["ep"] < s["va"] + max(s["vsize"], s["rsize"]):
            ep_sec = s
    pe["ep_section"] = ep_sec["name"] if ep_sec else None
    if pe["ep"] and ep_sec is None:
        add_finding(res, "high", "PE", "Entry point outside all sections", f"EP RVA 0x{pe['ep']:x}")
    elif ep_sec is not None:
        if not ep_sec["chars"] & 0x20000000:
            add_finding(res, "medium", "PE", "Entry point in non-executable section", ep_sec["name"])
        if ep_sec is secs[-1] and len(secs) > 2 and not pe["is_dll"]:
            add_finding(res, "medium", "PE", "Entry point in last section", f"{ep_sec['name']} (typical of packers / infectors)")

    packer = ""
    for s in secs:
        notes = []
        nm = s["name"]
        if nm and not all(32 <= ord(c) < 127 for c in nm):
            notes.append("non-printable name")
            add_finding(res, "medium", "PE", "Section with non-printable name", repr(nm))
        for p in PACKER_SECTIONS:
            if nm.lower().startswith(p.lower()):
                packer = packer or p.strip(".").upper()
                notes.append("packer section")
                add_finding(res, "high", "Packer", f"Packer-associated section '{nm}'", p)
                break
        if s["rsize"] > 1024 and s["entropy"] >= 7.2:
            notes.append("high entropy")
            add_finding(res, "high" if s["entropy"] >= 7.6 else "medium", "Entropy",
                        f"Section '{nm}' is packed/encrypted-looking", f"entropy {s['entropy']}")
        if s["chars"] & 0x20000000 and s["chars"] & 0x80000000:
            notes.append("W+X")
            add_finding(res, "medium", "PE", f"Section '{nm}' is writable and executable", "Self-modifying / unpacking code")
        if s["rsize"] == 0 and s["vsize"] > 0x10000 and s["chars"] & 0x20000000:
            notes.append("empty raw, big virtual")
            add_finding(res, "high", "Packer", f"Section '{nm}' has no raw data but large virtual size",
                        f"vsize 0x{s['vsize']:x} - runtime unpacking target")
        if s["truncated"]:
            notes.append("truncated")
        if s["vsize"] and s["rsize"] and s["vsize"] > 10 * s["rsize"] and s["vsize"] > 0x10000 and "bss" not in nm.lower():
            notes.append("vsize >> rsize")
        s["notes"] = ", ".join(notes)
    pe["packer"] = packer

    ovs = pe["overlay_size"]
    if ovs > 1024:
        ov = data[pe["overlay_off"]:pe["overlay_off"] + min(ovs, 4 << 20)]
        oe = entropy(ov)
        sig_size = pe["dd"][4][1]
        if sig_size and ovs <= sig_size + 16:
            pe["overlay_note"] = "Authenticode signature"
        else:
            pe["overlay_note"] = f"entropy {oe:.2f}"
            add_finding(res, "medium" if oe > 7 else "low", "PE", f"Overlay data appended ({fmt_size(ovs)})",
                        f"entropy {oe:.2f}" + (" - possible encrypted payload" if oe > 7 else ""))

    # imports
    imps = pe["imports"]
    funcs = {i["func"] for i in imps}
    if len(imps) <= 8 and not pe["is_dll"] and not res.get("is_dotnet"):
        has_dyn = {"LoadLibraryA", "LoadLibraryW", "GetProcAddress"} & funcs
        add_finding(res, "medium" if has_dyn else "low", "PE", f"Very few imports ({len(imps)})",
                    "Import table likely rebuilt at runtime" + (" (LoadLibrary/GetProcAddress present)" if has_dyn else ""))
    if not imps and secs and not pe["is_dll"]:
        add_finding(res, "high", "PE", "No import table", "Packed or hand-crafted binary")

    # certificates / tls / dotnet / flags
    pe["signed"] = pe["dd"][4][0] != 0 and pe["dd"][4][1] != 0
    if pe["dd"][9][0]:
        add_finding(res, "low", "PE", "TLS directory present", "TLS callbacks can run code before the entry point (anti-debug)")
    if res["is_dotnet"]:
        add_finding(res, "info", "PE", ".NET assembly (CLR header)", "Use a .NET decompiler (dnSpy / ILSpy) for deeper analysis")
    if not pe["dllchars"] & 0x40:
        add_finding(res, "low", "PE", "ASLR (DYNAMIC_BASE) not enabled")
    if not pe["dllchars"] & 0x100:
        add_finding(res, "low", "PE", "DEP/NX not enabled")
    add_finding(res, "info", "PE", "Digitally signed (Authenticode present)" if pe["signed"] else "Not digitally signed",
                "Presence of a signature does not prove validity")

    for r in pe["resources"]:
        if r["magic"] in ("MZ/PE", "PDF") or (r["size"] > 2048 and r["entropy"] > 7.3):
            sev = "high" if r["magic"] == "MZ/PE" else "medium"
            add_finding(res, sev, "Resources", f"Suspicious resource {r['type']}/{r['id']}",
                        f"{fmt_size(r['size'])}, entropy {r['entropy']}, {r['magic'] or 'high entropy blob'}")


def api_findings(res, imports):
    cats = collections.OrderedDict()
    for im in imports:
        c = classify_api(im["func"])
        if c:
            im["cat"], im["attck"] = c
            cats.setdefault(c[0], set()).add(im["func"])
        else:
            im["cat"], im["attck"] = "", ""
    for cat, names in cats.items():
        base = API_CATS[cat][0]
        sev = base
        if base == "low" and len(names) >= 5:
            sev = "medium"
        add_finding(res, sev, "API", f"{cat} APIs ({len(names)})",
                    ", ".join(sorted(names)[:10]) + (" ..." if len(names) > 10 else "") + f"  [ATT&CK {API_CATS[cat][1]}]")
    c = set(cats)
    if "Process Injection" in c and "Networking" in c:
        add_finding(res, "critical", "Behaviour", "Injection + networking capability",
                    "Typical of RATs, loaders and stealers")
    if "File Enumeration / Destruction" in c and "Cryptography" in c:
        add_finding(res, "high", "Behaviour", "File enumeration + crypto APIs", "Ransomware-like capability combination")
    if "Persistence" in c and "Networking" in c and "Execution" in c:
        add_finding(res, "medium", "Behaviour", "Persistence + networking + execution", "Dropper / backdoor-like combination")


def analyze(path, hashdb=None):
    t0 = time.time()
    st = os.stat(path)
    with open(path, "rb") as f:
        hashes, data = streaming_hashes(f)
    res = {"path": os.path.abspath(path), "name": os.path.basename(path), "size": st.st_size,
           "truncated": st.st_size > MAX_READ, "hashes": hashes, "findings": [], "headers": [], "sections": [],
           "imports": [], "exports": [], "resources": [], "strings": [], "iocs": [], "rules": [],
           "kind": "unknown", "type_label": "", "imphash": "", "packer": "", "is_dotnet": False,
           "analyzed": datetime.datetime.now().isoformat(timespec="seconds"), "tool": f"{APP_NAME} {APP_VERSION}"}
    res["entropy"] = round(entropy(data), 3)
    res["entropy_blocks"], res["entropy_block_size"] = block_entropy(data)
    if res["truncated"]:
        add_finding(res, "info", "Scope", "File larger than analysis limit", f"Only the first {fmt_size(MAX_READ)} was analysed; hashes cover the full file")
    if st.st_size == 0:
        add_finding(res, "info", "File", "File is empty")

    kind, label = detect_type(data, path)
    res["kind"], res["type_label"] = kind, label
    ext = os.path.splitext(path)[1].lower()

    if hashdb and (hashes["sha256"] in hashdb or hashes["md5"] in hashdb or hashes["sha1"] in hashdb):
        add_finding(res, "critical", "Intel", "Hash matches your known-bad list", hashes["sha256"])

    if res["entropy"] > 7.4 and kind not in ("archive", "zip", "ooxml", "image"):
        add_finding(res, "medium", "Entropy", f"Whole-file entropy is very high ({res['entropy']})", "Compressed, encrypted or packed content")

    H = res["headers"]
    if kind == "pe":
        pe = parse_pe(data)
        if pe is None or "error" in pe:
            add_finding(res, "medium", "PE", "Malformed PE", (pe or {}).get("error", ""))
        else:
            res["imports"], res["exports"], res["resources"] = pe["imports"], pe["exports"], pe["resources"]
            res["imphash"] = pe["imphash"]
            res["sections"] = [{"name": s["name"], "va": s["va"], "vsize": s["vsize"], "roff": s["roff"],
                                "rsize": s["rsize"], "entropy": s["entropy"], "flags": sec_flags(s["chars"]),
                                "notes": ""} for s in pe["sections"]]
            analyze_pe_findings(res, pe, data)
            for rs, s in zip(res["sections"], pe["sections"]):
                rs["notes"] = s.get("notes", "")
            res["packer"] = pe.get("packer", "")
            api_findings(res, res["imports"])
            tl = f"PE32{'+' if pe['is64'] else ''} {'DLL' if pe['is_dll'] else 'executable'} ({MACHINES.get(pe['machine'], hex(pe['machine']))})"
            if res["is_dotnet"]:
                tl += " [.NET]"
            res["type_label"] = tl
            dll_flags = [n for bit, n in ((0x40, "DYNAMIC_BASE"), (0x100, "NX_COMPAT"), (0x4000, "GUARD_CF"),
                                          (0x20, "HIGH_ENTROPY_VA")) if pe["dllchars"] & bit]
            dlls = ", ".join(dll_flags)
            H.extend([
                ("Format", tl), ("Machine", MACHINES.get(pe["machine"], hex(pe["machine"]))),
                ("Compile timestamp", fmt_time(pe["ts"])), ("Subsystem", SUBSYSTEMS.get(pe["subsystem"], str(pe["subsystem"]))),
                ("Entry point (RVA)", f"0x{pe['ep']:x}" + (f"  in {pe['ep_section']}" if pe.get("ep_section") else "")),
                ("Image base", f"0x{pe['imagebase']:x}"), ("Size of image", f"0x{pe['size_of_image']:x}"),
                ("Section alignment", f"0x{pe['sect_align']:x}"), ("File alignment", f"0x{pe['file_align']:x}"),
                ("Checksum", f"0x{pe['checksum']:x}"), ("DLL characteristics", dlls or "none"),
                ("Sections", str(len(pe["sections"]))), ("Imported DLLs", str(len({i['dll'] for i in pe['imports']}))),
                ("Imported functions", str(len(pe["imports"]))), ("Exported functions", str(len(pe["exports"]))),
                ("Imphash", pe["imphash"] or "n/a"), ("Signed", "yes (presence only)" if pe["signed"] else "no"),
                ("Overlay", f"{fmt_size(pe['overlay_size'])} @ 0x{pe['overlay_off']:x}" if pe["overlay_size"] else "none"),
                ("Packer indication", pe["packer"] or "none detected"),
            ])
            for e in pe["errors"]:
                add_finding(res, "low", "PE", "Parser warning", e)
    elif kind == "elf":
        elf = parse_elf(data)
        if elf:
            res["sections"] = [{"name": s["name"], "va": s["va"], "vsize": s["vsize"], "roff": s["roff"],
                                "rsize": s["rsize"], "entropy": s["entropy"],
                                "flags": ("R" if s["chars"] & 2 else "-") + ("W" if s["chars"] & 1 else "-") + ("X" if s["chars"] & 4 else "-"),
                                "notes": "W+X" if s["chars"] & 1 and s["chars"] & 4 else
                                         ("high entropy" if s["rsize"] > 1024 and s["entropy"] > 7.2 else "")}
                               for s in elf["sections"]]
            res["imports"] = elf["imports"]
            api_findings(res, res["imports"])
            res["type_label"] = f"ELF{elf['bits']} {ELF_TYPES.get(elf.get('type'), '?')} ({ELF_MACHINES.get(elf.get('machine'), hex(elf.get('machine', 0)))})"
            H.extend([("Format", res["type_label"]), ("Endianness", elf["endian"]),
                      ("Entry point", f"0x{elf.get('entry', 0):x}"), ("Program headers", str(elf.get("phnum", 0))),
                      ("Section headers", str(elf.get("shnum", 0))), ("Dynamic imports", str(len(elf["imports"])))])
            if not elf["sections"]:
                add_finding(res, "medium", "ELF", "No section headers", "Stripped / packed (e.g. UPX) ELF")
            for s in res["sections"]:
                if s["notes"] == "W+X":
                    add_finding(res, "medium", "ELF", f"Section '{s['name']}' is writable+executable")
                if s["notes"] == "high entropy":
                    add_finding(res, "medium", "Entropy", f"Section '{s['name']}' has high entropy", str(s["entropy"]))
            for e in elf["errors"]:
                add_finding(res, "low", "ELF", "Parser warning", e)
    elif kind == "macho":
        H.append(("Format", label))
        add_finding(res, "info", "File", "Mach-O binary", "Only generic string/entropy analysis is available for this format")
    elif kind == "pdf":
        H.append(("Format", label))
        for key in (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile", b"/URI", b"/AcroForm", b"/ObjStm", b"/RichMedia"):
            n = len(re.findall(re.escape(key) + rb"(?![A-Za-z])", data))
            if n:
                H.append((key.decode(), str(n)))
        if re.search(rb"/Encrypt", data):
            add_finding(res, "low", "PDF", "Encrypted PDF")
    elif kind in ("ole", "ooxml", "zip"):
        H.append(("Format", label))
        if kind == "zip" and len(data) > 8 and data[6] & 1:
            add_finding(res, "medium", "Archive", "Password-protected archive", "Often used to bypass mail scanners")
        if kind == "ooxml" and b"vbaProject.bin" in data:
            add_finding(res, "high", "Office", "OOXML document contains VBA macros", "vbaProject.bin present")
        if kind == "ole" and re.search(rb"(?i)macros|_VBA_PROJECT", data):
            add_finding(res, "high", "Office", "OLE document contains VBA macro storage")
        if kind == "ooxml" and re.search(rb"(?i)externalLink|oleObject|attachedTemplate|http", data[:2000000]) and \
                re.search(rb"(?i)attachedTemplate|oleObject", data[:2000000]):
            add_finding(res, "medium", "Office", "External template / OLE object references", "Possible remote template injection")
    elif kind == "rtf":
        H.append(("Format", label))
        add_finding(res, "medium", "Office", "RTF document", "RTF is a frequent exploit carrier (OLE objects, equation editor)")
        if re.search(rb"(?i)\\objdata|\\objemb|\\objupdate", data):
            add_finding(res, "high", "Office", "RTF embeds OLE object data")
    elif kind == "lnk":
        H.append(("Format", label))
        add_finding(res, "medium", "File", "Windows shortcut file", "LNK files are a common phishing delivery vector; inspect target arguments in strings")
    else:
        H.append(("Format", res["type_label"]))
    if ext in (".exe", ".dll", ".scr", ".sys") and kind != "pe":
        add_finding(res, "high", "File", "Extension does not match content", f"{ext} file but detected as {res['type_label']}")
    if ext in (".txt", ".pdf", ".doc", ".docx", ".jpg", ".png") and kind in ("pe", "elf"):
        add_finding(res, "critical", "File", "Executable disguised with document/image extension", f"{ext} but is {res['type_label']}")
    name_l = res["name"].lower()
    if re.search(r"\.(?:pdf|docx?|xlsx?|jpe?g|png|txt)\s*\.(?:exe|scr|bat|cmd|com|js|vbs|lnk)$", name_l):
        add_finding(res, "critical", "File", "Double extension filename", res["name"])

    H.insert(0, ("File name", res["name"]))
    H.insert(1, ("Size", f"{res['size']:,} bytes ({fmt_size(res['size'])})"))
    H.insert(2, ("Overall entropy", f"{res['entropy']} / 8.0"))

    # strings / IOCs / rules
    res["strings"] = [(o, k, s) for o, k, s in extract_strings(data, 5)]
    res["iocs"] = extract_iocs(res["strings"])
    utf16_join = "\n".join(s for _, k, s in res["strings"] if k == "U").encode("utf-8", "ignore")
    scan_blob = data if len(data) < 64 << 20 else data[: 64 << 20]
    for name, sev, rx, desc in RULES:
        m = re.search(rx, scan_blob) or (re.search(rx, utf16_join) if utf16_join else None)
        if m:
            snippet = m.group()[:80].decode("latin-1", "replace")
            res["rules"].append({"name": name, "sev": sev, "desc": desc, "match": snippet})
            add_finding(res, sev, "Rule", name, f"{desc}  -> \"{snippet}\"")
    if kind == "elf":
        pass
    types = collections.Counter(i["type"] for i in res["iocs"])
    if types.get("URL"):
        add_finding(res, "low", "IOC", f"{types['URL']} URL(s) embedded", "See IOCs tab")
    if types.get("IPv4"):
        add_finding(res, "low", "IOC", f"{types['IPv4']} IPv4 address(es) embedded", "Possible hard-coded C2")
    if types.get("Bitcoin address"):
        add_finding(res, "medium", "IOC", "Cryptocurrency wallet address(es)", "Ransomware payment / clipper indicator")

    # score
    total = sum(f["points"] for f in res["findings"])
    res["score"] = min(100, total)
    s = res["score"]
    res["verdict"] = ("Low risk" if s < 15 else "Suspicious" if s < 40 else "Likely malicious" if s < 70 else "Highly malicious")
    res["findings"].sort(key=lambda f: (SEV_ORDER.index(f["sev"]), -f["points"]))
    res["elapsed"] = round(time.time() - t0, 2)
    return res, data


def trimmed_export(res, max_strings=3000):
    out = dict(res)
    out["strings"] = [{"offset": o, "enc": k, "text": s} for o, k, s in res["strings"][:max_strings]]
    out["strings_total"] = len(res["strings"])
    out.pop("entropy_blocks", None)
    return out


def html_report(res):
    e = html.escape
    sevc = {"critical": "#d32f2f", "high": "#ef6c00", "medium": "#f9a825", "low": "#2e7d32", "info": "#607d8b"}
    rows = "".join(f"<tr><td style='color:{sevc[f['sev']]};font-weight:700'>{f['sev'].upper()}</td><td>{e(f['cat'])}</td>"
                   f"<td>{e(f['title'])}</td><td>{e(f['detail'])}</td><td>{f['points']}</td></tr>" for f in res["findings"])
    hrows = "".join(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>" for k, v in res["headers"])
    srows = "".join(f"<tr><td>{e(s['name'])}</td><td>0x{s['va']:x}</td><td>0x{s['vsize']:x}</td><td>0x{s['rsize']:x}</td>"
                    f"<td>{s['entropy']}</td><td>{s['flags']}</td><td>{e(s['notes'])}</td></tr>" for s in res["sections"])
    irows = "".join(f"<tr><td>{e(i['type'])}</td><td>{e(i['value'])}</td><td>{i['count']}</td></tr>" for i in res["iocs"][:300])
    sus = "".join(f"<tr><td>{e(i['dll'])}</td><td>{e(i['func'])}</td><td>{e(i['cat'])}</td><td>{e(i['attck'])}</td></tr>"
                  for i in res["imports"] if i.get("cat"))
    h = res["hashes"]
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{APP_NAME} report - {e(res['name'])}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:30px;color:#222}}h1{{margin-bottom:0}}table{{border-collapse:collapse;width:100%;margin:10px 0 24px}}
td,th{{border:1px solid #ddd;padding:6px 9px;text-align:left;font-size:13px;vertical-align:top;word-break:break-all}}th{{background:#f3f4f7;width:220px}}
.score{{font-size:34px;font-weight:800}}code{{background:#f3f4f7;padding:2px 5px}}</style></head><body>
<h1>{APP_NAME} static analysis report</h1><p>{e(res['analyzed'])} - {e(res['tool'])} - <i>static analysis only, sample was never executed</i></p>
<p class="score">{res['score']}/100 - {e(res['verdict'])}</p>
<h2>File</h2><table><tr><th>Name</th><td>{e(res['name'])}</td></tr><tr><th>Type</th><td>{e(res['type_label'])}</td></tr>
<tr><th>Size</th><td>{res['size']:,} bytes</td></tr><tr><th>MD5</th><td><code>{h['md5']}</code></td></tr>
<tr><th>SHA-1</th><td><code>{h['sha1']}</code></td></tr><tr><th>SHA-256</th><td><code>{h['sha256']}</code></td></tr>
<tr><th>Imphash</th><td><code>{res['imphash']}</code></td></tr></table>
<h2>Findings</h2><table><tr><th style="width:90px">Severity</th><th style="width:110px">Category</th><th>Finding</th><th>Details</th><th style="width:60px">Pts</th></tr>{rows}</table>
<h2>Headers</h2><table>{hrows}</table>
<h2>Sections</h2><table><tr><th>Name</th><th>VA</th><th>VSize</th><th>RSize</th><th>Entropy</th><th>Flags</th><th>Notes</th></tr>{srows}</table>
<h2>Suspicious APIs</h2><table><tr><th>DLL</th><th>Function</th><th>Category</th><th>ATT&amp;CK</th></tr>{sus}</table>
<h2>Indicators of compromise</h2><table><tr><th>Type</th><th>Value</th><th>Count</th></tr>{irows}</table>
<p style="color:#888;font-size:12px">The risk score is a heuristic triage aid, not a verdict. Confirm with sandbox detonation and reverse engineering.</p></body></html>"""


# --------------------------------------------------------------------------
#  CLI
# --------------------------------------------------------------------------
def run_cli(args):
    res, _ = analyze(args.cli)
    if args.json:
        print(json.dumps(trimmed_export(res), indent=2, default=str))
        return
    print(f"{APP_NAME} {APP_VERSION}  -  {res['name']}")
    print(f"Type     : {res['type_label']}")
    print(f"Size     : {res['size']:,} bytes   Entropy: {res['entropy']}")
    for k in ("md5", "sha1", "sha256"):
        print(f"{k.upper():9}: {res['hashes'][k]}")
    if res["imphash"]:
        print(f"Imphash  : {res['imphash']}")
    print(f"Score    : {res['score']}/100  ({res['verdict']})\n")
    for f in res["findings"]:
        print(f"[{f['sev'].upper():8}] {f['cat']:10} {f['title']}" + (f"  - {f['detail']}" if f["detail"] else ""))
    if res["sections"]:
        print("\nSections:")
        for s in res["sections"]:
            print(f"  {s['name']:10} vsize=0x{s['vsize']:<8x} rsize=0x{s['rsize']:<8x} ent={s['entropy']:<6} {s['flags']} {s['notes']}")
    print(f"\n{len(res['strings'])} strings, {len(res['iocs'])} IOCs, {len(res['imports'])} imports ({res['elapsed']}s)")


# --------------------------------------------------------------------------
#  GUI
# --------------------------------------------------------------------------
def run_gui(initial=None):
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    import tkinter.font as tkfont

    try:
        from tkinterdnd2 import TkinterDnD, DND_FILES
        Base, DND = TkinterDnD.Tk, True
    except Exception:
        Base, DND, DND_FILES = tk.Tk, False, None

    C = {"bg": "#16181f", "panel": "#1e212b", "panel2": "#262a37", "fg": "#e6e8ee", "dim": "#8b91a3",
         "accent": "#4cc2ff", "line": "#323746", "sel": "#2d4f6b",
         "critical": "#ff5c5c", "high": "#ff9b4a", "medium": "#f6d04d", "low": "#7bd88f", "info": "#8fa3b8"}

    class Table(ttk.Frame):
        def __init__(self, master, columns, widths, cap=20000):
            super().__init__(master)
            self.cols, self.rows, self.pred, self.cap, self.rev = columns, [], None, cap, {}
            self.on_open = None
            self.tree = ttk.Treeview(self, columns=columns, show="headings", selectmode="extended")
            for i, c in enumerate(columns):
                self.tree.heading(c, text=c, command=lambda c=c: self.sort_by(c))
                self.tree.column(c, width=widths[i], anchor="w", stretch=(i == len(columns) - 1))
            vs = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
            hs = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
            self.tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
            self.tree.grid(row=0, column=0, sticky="nsew")
            vs.grid(row=0, column=1, sticky="ns")
            hs.grid(row=1, column=0, sticky="ew")
            self.info = ttk.Label(self, text="", style="Dim.TLabel")
            self.info.grid(row=2, column=0, columnspan=2, sticky="w", padx=4)
            self.rowconfigure(0, weight=1)
            self.columnconfigure(0, weight=1)
            for sev in SEV_ORDER:
                self.tree.tag_configure(sev, foreground=C[sev])
            self.tree.tag_configure("warn", foreground=C["medium"])
            self.tree.tag_configure("bad", foreground=C["critical"])
            self.menu = tk.Menu(self, tearoff=0, bg=C["panel2"], fg=C["fg"])
            self.menu.add_command(label="Copy row(s)", command=self.copy_rows)
            self.menu.add_command(label="Copy cell", command=self.copy_cell)
            self._cx = 0
            self.tree.bind("<Button-3>", self._popup)
            self.tree.bind("<Button-2>", self._popup)
            self.tree.bind("<Control-c>", lambda e: self.copy_rows())
            self.tree.bind("<Double-1>", self._dbl)

        def set_rows(self, rows):
            self.rows = rows
            self.refresh()

        def refresh(self):
            self.tree.delete(*self.tree.get_children())
            shown = 0
            for vals, tag in self.rows:
                if self.pred and not self.pred(vals, tag):
                    continue
                self.tree.insert("", "end", values=vals, tags=(tag,) if tag else ())
                shown += 1
                if shown >= self.cap:
                    break
            matched = sum(1 for v, t in self.rows if not self.pred or self.pred(v, t)) if self.pred else len(self.rows)
            self.info.config(text=f"{len(self.rows):,} rows" + (f"  |  {matched:,} match filter" if self.pred else "") +
                             (f"  |  showing first {self.cap:,}" if matched > self.cap else ""))

        @staticmethod
        def _key(v):
            s = str(v).strip()
            try:
                return (0, float(s.replace(",", "")))
            except ValueError:
                pass
            try:
                return (0, int(s, 16)) if s.lower().startswith("0x") else (1, s.lower())
            except ValueError:
                return (1, s.lower())

        def sort_by(self, col):
            i = self.cols.index(col)
            self.rev[col] = not self.rev.get(col, True)
            self.rows.sort(key=lambda r: self._key(r[0][i]), reverse=self.rev[col])
            self.refresh()

        def _popup(self, e):
            row = self.tree.identify_row(e.y)
            if row and row not in self.tree.selection():
                self.tree.selection_set(row)
            self._cx = self.tree.identify_column(e.x)
            self.menu.tk_popup(e.x_root, e.y_root)

        def copy_rows(self):
            lines = ["\t".join(str(v) for v in self.tree.item(i, "values")) for i in self.tree.selection()]
            self.clipboard_clear()
            self.clipboard_append("\n".join(lines))

        def copy_cell(self):
            sel = self.tree.selection()
            if sel:
                idx = int(self._cx.replace("#", "") or 1) - 1
                self.clipboard_clear()
                self.clipboard_append(str(self.tree.item(sel[0], "values")[idx]))

        def _dbl(self, _e):
            sel = self.tree.selection()
            if sel and self.on_open:
                self.on_open(self.tree.item(sel[0], "values"))

    class App(Base):
        HEX_PAGE = 4096

        def __init__(self):
            super().__init__()
            self.title(f"{APP_NAME} - Static Malware Analysis Workbench")
            self.geometry("1320x820")
            self.minsize(1000, 640)
            self.configure(bg=C["bg"])
            self.res = None
            self.data = b""
            self.hexoff = 0
            self.hashdb = set()
            self.history = {}
            self.q = queue.Queue()
            self.busy = False
            self.mono = tkfont.nametofont("TkFixedFont").copy()
            self.mono.configure(size=10)
            self._style()
            self._toolbar()
            self._body()
            self._status()
            self.bind("<Control-o>", lambda e: self.open_file())
            self.bind("<Control-e>", lambda e: self.export_html())
            self.bind("<F5>", lambda e: self.rescan())
            if DND:
                self.drop_target_register(DND_FILES)
                self.dnd_bind("<<Drop>>", lambda e: self.start(list(self.tk.splitlist(e.data))))
            self.after(100, self._poll)
            if initial:
                self.after(200, lambda: self.start([initial]))

        # ---- styling
        def _style(self):
            s = ttk.Style(self)
            s.theme_use("clam")
            s.configure(".", background=C["bg"], foreground=C["fg"], fieldbackground=C["panel"], bordercolor=C["line"],
                        lightcolor=C["panel"], darkcolor=C["panel"], troughcolor=C["panel"], font=("Segoe UI", 10))
            s.configure("TFrame", background=C["bg"])
            s.configure("Card.TFrame", background=C["panel"])
            s.configure("TLabel", background=C["bg"], foreground=C["fg"])
            s.configure("Dim.TLabel", foreground=C["dim"])
            s.configure("Card.TLabel", background=C["panel"])
            s.configure("TButton", background=C["panel2"], foreground=C["fg"], padding=(10, 5), borderwidth=0)
            s.map("TButton", background=[("active", C["sel"])])
            s.configure("Accent.TButton", background="#1b6fa8", foreground="white")
            s.map("Accent.TButton", background=[("active", "#2488cc")])
            s.configure("TCheckbutton", background=C["bg"], foreground=C["fg"])
            s.map("TCheckbutton", background=[("active", C["bg"])])
            s.configure("TEntry", fieldbackground=C["panel"], foreground=C["fg"], insertcolor=C["fg"])
            s.configure("TCombobox", fieldbackground=C["panel"], foreground=C["fg"], arrowcolor=C["fg"])
            s.configure("TNotebook", background=C["bg"], borderwidth=0)
            s.configure("TNotebook.Tab", background=C["panel"], foreground=C["dim"], padding=(12, 6))
            s.map("TNotebook.Tab", background=[("selected", C["panel2"])], foreground=[("selected", C["accent"])])
            s.configure("Treeview", background=C["panel"], fieldbackground=C["panel"], foreground=C["fg"], rowheight=24, borderwidth=0)
            s.configure("Treeview.Heading", background=C["panel2"], foreground=C["accent"], relief="flat", padding=5)
            s.map("Treeview", background=[("selected", C["sel"])], foreground=[("selected", "white")])
            s.map("Treeview.Heading", background=[("active", C["sel"])])
            s.configure("Horizontal.TProgressbar", background=C["accent"], troughcolor=C["panel"])
            s.configure("TScrollbar", background=C["panel2"], arrowcolor=C["dim"])

            def fixed_map(option):
                return [e for e in s.map("Treeview", query_opt=option) if e[:2] != ("!disabled", "!selected")]
            s.map("Treeview", foreground=fixed_map("foreground") + [("selected", "white")],
                  background=fixed_map("background") + [("selected", C["sel"])])

        def _toolbar(self):
            bar = ttk.Frame(self)
            bar.pack(fill="x", padx=10, pady=(10, 4))
            ttk.Label(bar, text="MalScope", font=("Segoe UI", 16, "bold"), foreground=C["accent"]).pack(side="left", padx=(0, 16))
            for text, cmd, style in [("Open File", self.open_file, "Accent.TButton"), ("Scan Folder", self.open_folder, "TButton"),
                                     ("Re-scan", self.rescan, "TButton"), ("Load Hash List", self.load_hashes, "TButton"),
                                     ("Export JSON", self.export_json, "TButton"), ("Export HTML", self.export_html, "TButton"),
                                     ("VirusTotal (hash)", self.vt, "TButton"), ("Copy SHA-256", self.copy_sha, "TButton")]:
                ttk.Button(bar, text=text, command=cmd, style=style).pack(side="left", padx=3)

        def _body(self):
            body = ttk.Frame(self)
            body.pack(fill="both", expand=True, padx=10, pady=4)
            left = ttk.Frame(body, style="Card.TFrame", width=330)
            left.pack(side="left", fill="y", padx=(0, 8))
            left.pack_propagate(False)
            self.gauge = tk.Canvas(left, width=310, height=170, bg=C["panel"], highlightthickness=0)
            self.gauge.pack(pady=(10, 0))
            self.verdict = ttk.Label(left, text="No file loaded", style="Card.TLabel", font=("Segoe UI", 13, "bold"))
            self.verdict.pack()
            ttk.Label(left, text="Heuristic triage score", style="Card.TLabel", foreground=C["dim"]).pack(pady=(0, 6))
            self.facts = tk.Text(left, bg=C["panel"], fg=C["fg"], relief="flat", wrap="word", font=("Segoe UI", 9),
                                 padx=10, pady=6, borderwidth=0, highlightthickness=0, cursor="arrow")
            self.facts.pack(fill="both", expand=True)
            self.facts.tag_configure("k", foreground=C["accent"], font=("Segoe UI", 9, "bold"))
            self.facts.tag_configure("m", font=self.mono)
            self._draw_gauge(0)
            self._set_facts([("Drop a file here or press Ctrl+O", "")])

            self.nb = ttk.Notebook(body)
            self.nb.pack(side="left", fill="both", expand=True)

            self.t_find = Table(self.nb, ("Severity", "Category", "Finding", "Details", "Pts"), (80, 90, 300, 520, 45))
            self.nb.add(self.t_find, text="Findings")
            self.t_head = Table(self.nb, ("Field", "Value"), (220, 700))
            self.nb.add(self.t_head, text="Headers")
            self.t_sec = Table(self.nb, ("Name", "Virtual Addr", "Virtual Size", "Raw Offset", "Raw Size", "Entropy", "Flags", "Notes"),
                               (110, 100, 100, 100, 100, 70, 60, 300))
            self.nb.add(self.t_sec, text="Sections")
            self.nb.add(self._imports_tab(), text="Imports")
            self.t_exp = Table(self.nb, ("Name", "Ordinal", "RVA"), (420, 80, 120))
            self.nb.add(self.t_exp, text="Exports")
            self.t_res = Table(self.nb, ("Type", "ID", "Language", "Size", "Entropy", "Content", "File Offset"), (120, 60, 80, 100, 70, 100, 120))
            self.t_res.on_open = lambda v: self.goto_hex(int(v[6], 16))
            self.nb.add(self.t_res, text="Resources")
            self.nb.add(self._strings_tab(), text="Strings")
            self.nb.add(self._ioc_tab(), text="IOCs")
            self.nb.add(self._entropy_tab(), text="Entropy")
            self.nb.add(self._hex_tab(), text="Hex")
            self.t_hist = Table(self.nb, ("File", "Score", "Verdict", "Type", "SHA-256"), (220, 60, 130, 200, 480))
            self.t_hist.on_open = self.open_history
            self.nb.add(self.t_hist, text="Session")

        def _imports_tab(self):
            f = ttk.Frame(self.nb)
            top = ttk.Frame(f)
            top.pack(fill="x", pady=4)
            ttk.Label(top, text="Filter:").pack(side="left", padx=4)
            self.imp_q = tk.StringVar()
            ttk.Entry(top, textvariable=self.imp_q, width=30).pack(side="left")
            self.imp_sus = tk.BooleanVar()
            ttk.Checkbutton(top, text="Suspicious only", variable=self.imp_sus, command=self._imp_filter).pack(side="left", padx=10)
            self.imp_q.trace_add("write", lambda *a: self._imp_filter())
            self.t_imp = Table(f, ("DLL / Library", "Function", "Hint / Ordinal", "Category", "ATT&CK"), (160, 280, 100, 230, 90))
            self.t_imp.pack(fill="both", expand=True)
            return f

        def _imp_filter(self):
            q = self.imp_q.get().lower()
            sus = self.imp_sus.get()
            self.t_imp.pred = lambda v, t: (not sus or v[3]) and (not q or q in (v[0] + " " + v[1] + " " + v[3]).lower())
            self.t_imp.refresh()

        def _strings_tab(self):
            f = ttk.Frame(self.nb)
            top = ttk.Frame(f)
            top.pack(fill="x", pady=4)
            ttk.Label(top, text="Search:").pack(side="left", padx=4)
            self.str_q = tk.StringVar()
            ttk.Entry(top, textvariable=self.str_q, width=32).pack(side="left")
            ttk.Label(top, text="Min length:").pack(side="left", padx=(12, 2))
            self.str_min = tk.IntVar(value=5)
            ttk.Spinbox(top, from_=4, to=64, width=4, textvariable=self.str_min, command=self._str_filter).pack(side="left")
            self.str_enc = tk.StringVar(value="All")
            ttk.Combobox(top, textvariable=self.str_enc, values=("All", "ASCII", "UTF-16"), width=8, state="readonly").pack(side="left", padx=8)
            self.str_int = tk.BooleanVar()
            ttk.Checkbutton(top, text="Interesting only", variable=self.str_int, command=self._str_filter).pack(side="left", padx=4)
            self.str_rx = tk.BooleanVar()
            ttk.Checkbutton(top, text="Regex", variable=self.str_rx, command=self._str_filter).pack(side="left", padx=4)
            ttk.Button(top, text="Save strings...", command=self.save_strings).pack(side="right", padx=4)
            for v in (self.str_q, self.str_enc):
                v.trace_add("write", lambda *a: self._str_filter())
            self.str_min.trace_add("write", lambda *a: self._str_filter())
            self.t_str = Table(f, ("Offset", "Enc", "Length", "String"), (100, 50, 60, 900), cap=8000)
            self.t_str.on_open = lambda v: self.goto_hex(int(v[0], 16))
            self.t_str.pack(fill="both", expand=True)
            return f

        def _str_filter(self):
            q = self.str_q.get()
            enc = {"All": None, "ASCII": "A", "UTF-16": "U"}[self.str_enc.get()]
            try:
                mn = int(self.str_min.get())
            except (tk.TclError, ValueError):
                mn = 5
            inter = self.str_int.get()
            rx = None
            if q and self.str_rx.get():
                try:
                    rx = re.compile(q, re.I)
                except re.error:
                    rx = None
            ql = q.lower()

            def pred(v, t):
                if enc and v[1] != enc:
                    return False
                if int(v[2]) < mn:
                    return False
                if inter and t != "high":
                    return False
                if q:
                    return bool(rx.search(v[3])) if rx else ql in v[3].lower()
                return True
            self.t_str.pred = pred
            self.t_str.refresh()

        def save_strings(self):
            if not self.res:
                return
            p = filedialog.asksaveasfilename(defaultextension=".txt", initialfile=self.res["name"] + ".strings.txt")
            if p:
                with open(p, "w", encoding="utf-8", errors="replace") as f:
                    for o, k, s in self.res["strings"]:
                        f.write(f"{o:08x} {k} {s}\n")

        def _ioc_tab(self):
            f = ttk.Frame(self.nb)
            top = ttk.Frame(f)
            top.pack(fill="x", pady=4)
            ttk.Label(top, text="Type:").pack(side="left", padx=4)
            self.ioc_t = tk.StringVar(value="All")
            cb = ttk.Combobox(top, textvariable=self.ioc_t, state="readonly", width=16,
                              values=["All"] + list(IOC_PATTERNS.keys()))
            cb.pack(side="left")
            cb.bind("<<ComboboxSelected>>", lambda e: self._ioc_filter())
            ttk.Button(top, text="Copy all values", command=self.copy_iocs).pack(side="right", padx=4)
            self.t_ioc = Table(f, ("Type", "Value", "Count"), (130, 800, 60))
            self.t_ioc.pack(fill="both", expand=True)
            return f

        def _ioc_filter(self):
            t = self.ioc_t.get()
            self.t_ioc.pred = (lambda v, tag: t == "All" or v[0] == t)
            self.t_ioc.refresh()

        def copy_iocs(self):
            vals = [v[1] for v, _ in self.t_ioc.rows if not self.t_ioc.pred or self.t_ioc.pred(v, _)]
            self.clipboard_clear()
            self.clipboard_append("\n".join(vals))
            self.status.set(f"Copied {len(vals)} IOC values")

        def _entropy_tab(self):
            f = ttk.Frame(self.nb)
            self.ent_lbl = ttk.Label(f, text="Hover for offset / entropy. Click to jump to the Hex view.", style="Dim.TLabel")
            self.ent_lbl.pack(anchor="w", padx=6, pady=4)
            self.ent = tk.Canvas(f, bg=C["panel"], highlightthickness=0)
            self.ent.pack(fill="both", expand=True, padx=4, pady=4)
            self.ent.bind("<Configure>", lambda e: self.draw_entropy())
            self.ent.bind("<Motion>", self._ent_move)
            self.ent.bind("<Button-1>", self._ent_click)
            return f

        def draw_entropy(self):
            c = self.ent
            c.delete("all")
            w, h = c.winfo_width(), c.winfo_height()
            if w < 50 or h < 50:
                return
            L, R, T, B = 40, 10, 10, 24
            pw, ph = w - L - R, h - T - B
            for v in range(0, 9, 2):
                y = T + ph - ph * v / 8
                c.create_line(L, y, w - R, y, fill=C["line"])
                c.create_text(L - 6, y, text=str(v), fill=C["dim"], anchor="e", font=("Segoe UI", 8))
            r = self.res
            if not r or not r["entropy_blocks"]:
                return
            blocks, bs = r["entropy_blocks"], r["entropy_block_size"]
            total = max(1, len(self.data))
            bw = max(1.0, pw / len(blocks))
            for i, (off, e) in enumerate(blocks):
                x = L + pw * off / total
                col = C["critical"] if e >= 7.2 else C["medium"] if e >= 6.0 else C["low"] if e >= 3 else C["accent"]
                y = T + ph - ph * e / 8
                c.create_rectangle(x, y, x + bw, T + ph, fill=col, outline="")
            for s in r["sections"]:
                if s["rsize"] and s["roff"] < total:
                    x = L + pw * s["roff"] / total
                    c.create_line(x, T, x, T + ph, fill="#ffffff", dash=(2, 4))
                    c.create_text(x + 3, T + 2, text=s["name"], anchor="nw", fill=C["fg"], font=("Segoe UI", 8))
            c.create_text(L, h - 10, text="0x0", fill=C["dim"], anchor="w", font=("Segoe UI", 8))
            c.create_text(w - R, h - 10, text=f"0x{total:x}", fill=C["dim"], anchor="e", font=("Segoe UI", 8))
            self._ent_geom = (L, pw, total)

        def _ent_off(self, x):
            if not self.res or not hasattr(self, "_ent_geom"):
                return None
            L, pw, total = self._ent_geom
            return max(0, min(total - 1, int((x - L) / pw * total)))

        def _ent_move(self, e):
            off = self._ent_off(e.x)
            if off is not None and self.res:
                bs = self.res["entropy_block_size"]
                idx = min(off // bs, len(self.res["entropy_blocks"]) - 1)
                self.ent_lbl.config(text=f"offset 0x{off:x}   entropy {self.res['entropy_blocks'][idx][1]}   (block {bs} B)")

        def _ent_click(self, e):
            off = self._ent_off(e.x)
            if off is not None:
                self.goto_hex(off)

        def _hex_tab(self):
            f = ttk.Frame(self.nb)
            top = ttk.Frame(f)
            top.pack(fill="x", pady=4)
            ttk.Button(top, text="<< Prev", command=lambda: self.goto_hex(self.hexoff - self.HEX_PAGE, False)).pack(side="left", padx=4)
            ttk.Button(top, text="Next >>", command=lambda: self.goto_hex(self.hexoff + self.HEX_PAGE, False)).pack(side="left")
            ttk.Label(top, text="Go to offset (hex):").pack(side="left", padx=(16, 4))
            self.hex_go = tk.StringVar()
            e = ttk.Entry(top, textvariable=self.hex_go, width=12)
            e.pack(side="left")
            e.bind("<Return>", lambda ev: self._hex_go())
            ttk.Button(top, text="Go", command=self._hex_go).pack(side="left", padx=4)
            ttk.Label(top, text="Find (text):").pack(side="left", padx=(16, 4))
            self.hex_find = tk.StringVar()
            e2 = ttk.Entry(top, textvariable=self.hex_find, width=18)
            e2.pack(side="left")
            e2.bind("<Return>", lambda ev: self._hex_find())
            ttk.Button(top, text="Find next", command=self._hex_find).pack(side="left", padx=4)
            self.hex_lbl = ttk.Label(top, text="", style="Dim.TLabel")
            self.hex_lbl.pack(side="right", padx=6)
            self.hex = tk.Text(f, bg=C["panel"], fg=C["fg"], font=self.mono, relief="flat", wrap="none", state="disabled",
                               insertbackground=C["fg"], selectbackground=C["sel"])
            self.hex.pack(fill="both", expand=True)
            self.hex.tag_configure("off", foreground=C["accent"])
            self.hex.tag_configure("asc", foreground=C["low"])
            self.hex.tag_configure("hit", background="#5a4a12")
            return f

        def _hex_go(self):
            try:
                self.goto_hex(int(self.hex_go.get().strip(), 16))
            except ValueError:
                self.status.set("Invalid hex offset")

        def _hex_find(self):
            q = self.hex_find.get()
            if not q or not self.data:
                return
            needle = q.encode("latin-1", "ignore")
            i = self.data.find(needle, self.hexoff + 1)
            if i == -1:
                i = self.data.find(needle.lower()) if needle != needle.lower() else -1
            if i == -1:
                self.status.set("Not found")
                return
            self.goto_hex(i)
            self.status.set(f"Found at 0x{i:x}")

        def goto_hex(self, off, switch=True):
            if not self.data:
                return
            off = max(0, min(off, max(0, len(self.data) - 1)))
            off -= off % 16
            self.hexoff = off
            chunk = self.data[off:off + self.HEX_PAGE]
            self.hex.config(state="normal")
            self.hex.delete("1.0", "end")
            for i in range(0, len(chunk), 16):
                row = chunk[i:i + 16]
                hx = " ".join(f"{b:02x}" for b in row)
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
                self.hex.insert("end", f"{off + i:08x}", "off")
                self.hex.insert("end", f"  {hx:<47}  ")
                self.hex.insert("end", asc + "\n", "asc")
            self.hex.config(state="disabled")
            self.hex_lbl.config(text=f"0x{off:x} - 0x{off + len(chunk):x} of 0x{len(self.data):x}")
            if switch:
                self.nb.select(self.nb.index("end") - 2)

        # ---- status bar
        def _status(self):
            bar = ttk.Frame(self)
            bar.pack(fill="x", padx=10, pady=(0, 8))
            self.status = tk.StringVar(value="Ready. Static analysis only - samples are never executed.")
            ttk.Label(bar, textvariable=self.status, style="Dim.TLabel").pack(side="left")
            self.prog = ttk.Progressbar(bar, mode="indeterminate", length=160)
            self.prog.pack(side="right")

        # ---- gauge / facts
        def _draw_gauge(self, score):
            g = self.gauge
            g.delete("all")
            cx, cy, r = 155, 150, 120
            g.create_arc(cx - r, cy - r, cx + r, cy + r, start=0, extent=180, style="arc", width=18, outline=C["panel2"])
            col = C["low"] if score < 15 else C["medium"] if score < 40 else C["high"] if score < 70 else C["critical"]
            if score > 0:
                g.create_arc(cx - r, cy - r, cx + r, cy + r, start=180, extent=-max(2, 180 * score / 100),
                             style="arc", width=18, outline=col)
            g.create_text(cx, cy - 40, text=str(score), fill=col, font=("Segoe UI", 44, "bold"))
            g.create_text(cx, cy - 4, text="/ 100", fill=C["dim"], font=("Segoe UI", 10))
            return col

        def _set_facts(self, rows):
            t = self.facts
            t.config(state="normal")
            t.delete("1.0", "end")
            for k, v in rows:
                if v == "":
                    t.insert("end", k + "\n")
                    continue
                t.insert("end", k + "\n", "k")
                t.insert("end", str(v) + "\n\n", "m" if k in ("MD5", "SHA-1", "SHA-256", "Imphash") else "")
            t.config(state="disabled")

        # ---- actions
        def open_file(self):
            ps = filedialog.askopenfilenames(title="Select sample(s) to analyse (static only)")
            if ps:
                self.start(list(ps))

        def open_folder(self):
            d = filedialog.askdirectory(title="Scan folder (recursive, max 500 files)")
            if d:
                files = []
                for root, _, names in os.walk(d):
                    for n in names:
                        files.append(os.path.join(root, n))
                        if len(files) >= 500:
                            break
                    if len(files) >= 500:
                        break
                if files:
                    self.start(files)

        def rescan(self):
            if self.res:
                self.start([self.res["path"]])

        def load_hashes(self):
            p = filedialog.askopenfilename(title="Known-bad hash list (one MD5/SHA-1/SHA-256 per line)")
            if p:
                with open(p, "r", errors="ignore") as f:
                    self.hashdb = {l.strip().lower().split()[0] for l in f if l.strip() and not l.startswith("#")}
                self.status.set(f"Loaded {len(self.hashdb)} hashes into the known-bad list. Re-scan to apply.")

        def start(self, paths):
            if self.busy:
                messagebox.showinfo(APP_NAME, "An analysis is already running.")
                return
            paths = [p for p in paths if os.path.isfile(p)]
            if not paths:
                return
            self.busy = True
            self.prog.start(12)
            self.first = True
            self.status.set(f"Analysing {len(paths)} file(s)...")
            threading.Thread(target=self._worker, args=(paths,), daemon=True).start()

        def _worker(self, paths):
            for i, p in enumerate(paths, 1):
                try:
                    self.q.put(("msg", f"[{i}/{len(paths)}] {os.path.basename(p)}"))
                    res, data = analyze(p, self.hashdb)
                    self.q.put(("res", res, data if len(paths) == 1 else None))
                except Exception as ex:  # noqa
                    self.q.put(("err", p, f"{type(ex).__name__}: {ex}"))
            self.q.put(("done", len(paths)))

        def _poll(self):
            try:
                while True:
                    m = self.q.get_nowait()
                    if m[0] == "msg":
                        self.status.set(m[1])
                    elif m[0] == "res":
                        self._add_history(m[1])
                        if self.first:
                            self.first = False
                            self.show(m[1], m[2])
                    elif m[0] == "err":
                        self.status.set(f"Error analysing {os.path.basename(m[1])}: {m[2]}")
                    elif m[0] == "done":
                        self.busy = False
                        self.prog.stop()
                        self.status.set(f"Done - {m[1]} file(s) analysed. Double-click a Session row to view it.")
            except queue.Empty:
                pass
            self.after(100, self._poll)

        def _add_history(self, res):
            self.history[res["hashes"]["sha256"] + res["path"]] = res
            rows = [((r["name"], r["score"], r["verdict"], r["type_label"], r["hashes"]["sha256"]),
                     "critical" if r["score"] >= 70 else "high" if r["score"] >= 40 else "medium" if r["score"] >= 15 else "low")
                    for r in self.history.values()]
            self.t_hist.set_rows(rows)

        def open_history(self, vals):
            for r in self.history.values():
                if r["hashes"]["sha256"] == vals[4] and r["name"] == vals[0]:
                    try:
                        with open(r["path"], "rb") as f:
                            data = f.read(MAX_READ)
                    except OSError:
                        data = b""
                    self.show(r, data)
                    self.nb.select(0)
                    return

        def show(self, res, data=None):
            self.res = res
            if data is None:
                try:
                    with open(res["path"], "rb") as f:
                        data = f.read(MAX_READ)
                except OSError:
                    data = b""
            self.data = data
            col = self._draw_gauge(res["score"])
            self.verdict.config(text=res["verdict"], foreground=col)
            h = res["hashes"]
            facts = [("File", res["name"]), ("Type", res["type_label"]), ("Size", f"{res['size']:,} bytes"),
                     ("MD5", h["md5"]), ("SHA-1", h["sha1"]), ("SHA-256", h["sha256"])]
            if res["imphash"]:
                facts.append(("Imphash", res["imphash"]))
            facts += [("Entropy", f"{res['entropy']} / 8"),
                      ("Packer", res["packer"] or "none detected"),
                      ("Strings / IOCs", f"{len(res['strings']):,} / {len(res['iocs']):,}"),
                      ("Analysis time", f"{res['elapsed']} s")]
            self._set_facts(facts)
            self.t_find.set_rows([((f["sev"].upper(), f["cat"], f["title"], f["detail"], f["points"]), f["sev"]) for f in res["findings"]])
            self.t_head.set_rows([((k, v), None) for k, v in res["headers"]])
            self.t_sec.set_rows([((s["name"], f"0x{s['va']:x}", f"0x{s['vsize']:x}", f"0x{s['roff']:x}", f"0x{s['rsize']:x}",
                                   s["entropy"], s["flags"], s["notes"]),
                                  "bad" if s["entropy"] >= 7.2 and s["rsize"] > 1024 else "warn" if s["notes"] else None)
                                 for s in res["sections"]])
            self.t_imp.set_rows([((i["dll"], i["func"], i["hint"], i.get("cat", ""), i.get("attck", "")),
                                  "high" if i.get("cat") in ("Process Injection",) else "medium" if i.get("cat") else None)
                                 for i in res["imports"]])
            self._imp_filter()
            self.t_exp.set_rows([((e["name"], e["ordinal"], f"0x{e['rva']:x}"), None) for e in res["exports"]])
            self.t_res.set_rows([((r["type"], r["id"], r["lang"], r["size"], r["entropy"], r["magic"] or "-", f"0x{r['offset']:x}"),
                                  "bad" if r["magic"] == "MZ/PE" else "warn" if r["entropy"] > 7.3 else None) for r in res["resources"]])
            self.t_str.set_rows([((f"{o:08x}", k, len(s), s), "high" if INTERESTING_RE.search(s) else None)
                                 for o, k, s in res["strings"]])
            self._str_filter()
            self.t_ioc.set_rows([((i["type"], i["value"], i["count"]),
                                  "high" if i["type"] in ("URL", "IPv4", "Bitcoin address") else "medium" if i["type"] in ("Domain", "Registry key") else None)
                                 for i in res["iocs"]])
            self._ioc_filter()
            self.draw_entropy()
            self.goto_hex(0, switch=False)
            self.nb.select(0)
            self.title(f"{APP_NAME} - {res['name']}")
            self.status.set(f"{res['name']}: {res['verdict']} ({res['score']}/100) in {res['elapsed']}s")

        # ---- exports
        def _need(self):
            if not self.res:
                messagebox.showinfo(APP_NAME, "Analyse a file first.")
                return False
            return True

        def export_json(self):
            if self._need():
                p = filedialog.asksaveasfilename(defaultextension=".json", initialfile=self.res["name"] + ".malscope.json")
                if p:
                    with open(p, "w", encoding="utf-8") as f:
                        json.dump(trimmed_export(self.res), f, indent=2, default=str)
                    self.status.set(f"Saved {p}")

        def export_html(self):
            if self._need():
                p = filedialog.asksaveasfilename(defaultextension=".html", initialfile=self.res["name"] + ".malscope.html")
                if p:
                    with open(p, "w", encoding="utf-8") as f:
                        f.write(html_report(self.res))
                    self.status.set(f"Saved {p}")
                    if messagebox.askyesno(APP_NAME, "Report saved. Open it in your browser?"):
                        webbrowser.open("file://" + os.path.abspath(p))

        def vt(self):
            if self._need():
                if messagebox.askyesno(APP_NAME, "This opens VirusTotal in your browser and looks up the SHA-256 hash only.\n"
                                       "The file itself is NOT uploaded. Continue?"):
                    webbrowser.open("https://www.virustotal.com/gui/file/" + self.res["hashes"]["sha256"])

        def copy_sha(self):
            if self._need():
                self.clipboard_clear()
                self.clipboard_append(self.res["hashes"]["sha256"])
                self.status.set("SHA-256 copied to clipboard")

    App().mainloop()


def main():
    ap = argparse.ArgumentParser(description=f"{APP_NAME} - static malware analysis workbench")
    ap.add_argument("file", nargs="?", help="file to load in the GUI")
    ap.add_argument("--cli", metavar="FILE", help="analyse FILE and print the result (no GUI)")
    ap.add_argument("--json", action="store_true", help="with --cli: output JSON")
    args = ap.parse_args()
    if args.cli:
        run_cli(args)
    else:
        run_gui(args.file)


if __name__ == "__main__":
    main()
