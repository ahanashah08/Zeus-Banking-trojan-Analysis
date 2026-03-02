# Malware Analysis Lab – Zeus Banking Trojan

## Overview

This project documents the static and dynamic analysis of a Zeus banking trojan sample within an isolated malware analysis environment.

The lab was built to safely detonate malware, extract indicators of compromise (IOCs), and develop detection logic such as YARA rules.

This project demonstrates:
- Reverse engineering fundamentals
- Behavioral malware analysis
- IOC extraction
- Persistence analysis
- Detection rule creation

---

## Lab Environment

### Analysis Machines

- Windows FlareVM (Primary Analysis VM)
- Ubuntu (REMnux / INetSim)
- Oracle VirtualBox (Virtualization Platform)

### Tools Used

Static Analysis:
- PEStudio
- FLOSS
- CAPA
- Cutter

Dynamic Analysis:
- Procmon
- Wireshark
- VirusTotal
- Process Tree

---

## Sample Details

- Filename: `invoice_2318362983713_823931342io.pdf.exe`
- MD5: ea039a854d20d7734c5add48f1a51c34
- SHA-256: 69e966e730557fde8fd84317cdef1ece00a8bb3470c0b58f3231e170168af169

---

## Analysis Summary

### Static Analysis Findings
- Not packed
- Suspicious API imports
- Obfuscated strings
- Indicators of credential theft behavior

### Dynamic Analysis Findings
- Social engineering prompt (Fake Flash installer)
- File drop in `%TEMP%`
- Registry persistence via GoogleUpdate key
- Child process creation chain
- DLL drop (`msimg32.dll`)

---

## Extracted Indicators of Compromise (IOCs)

- File hashes
- Registry modifications
- Dropped artifacts
- Suspicious process chains
- Persistence mechanisms

---

## Example YARA Rule

```yara
rule Zeus_Invoice_Sample {
    meta:
        description = "Detection rule for invoice Zeus sample"
        author = "Ahana Shah"

    strings:
        $dropper = "InstallPlayerFlash" ascii
        $dll = "msimg32.dll" ascii
        $mz = {4D 5A}

    condition:
        $mz at 0 and ( $dropper or $dll )
}
