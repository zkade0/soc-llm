# Executables served by inv5's C2 servers (recovered 2026-11-16)

Found via Zeek `files.log` (mime `application/x-dosexec` from netmap's C2 nodes) + `http.log`; Zeek's live config
did not hash or keep files, so the two pcaps holding complete transfers were re-run through Zeek with
`policy/frameworks/files/extract-all-files` and `hash-all-files` on the Macs. Zeek's hashes match an independent
SHA-256 of each recovered file. Files kept read-only, never executed, at `~/c2_files/` on mac1 (mimikatz) and mac2
(imix). Identity confirmed from the binaries' own strings, not only the URL.

| | mimikatz | imix (Realm C2 implant) |
|---|---|---|
| identity (strings) | mimikatz 2.2.0 (x64) #19041, Sep 19 2022, Benjamin Delpy `gentilkiwi`; lsadump / DCSync modules | Rust Windows implant: `imix install`, Eldritch engine, gRPC `c2.C2/ClaimTasks`, `ReverseShell`, `ReportCredential`, `FetchAsset` |
| file type | PE32+ x86-64 console, Windows | PE32+ x86-64 console, Windows (stripped to external PDB) |
| size | 1,355,264 bytes | 6,218,240 bytes |
| SHA-256 | `61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1` | `4c0b1e3a3b9687f5a9e5a2b642574e651ac0282cab24fe0044de9016ed15508b` |
| SHA-1 | `e3b6ea8c46fa831cec6f235a5cf48b38a4ae8d69` | `fc6022d7a7cb66aec544beaf5730513a20bd6c8a` |
| MD5 | `29efd64dd3c7fe1e2b022b7ad73a1ba5` | `3188c5aa7e0b2f3949e73ef0db44998c` |
| URL | `http://10.234.234.234/mimikatz.exe` | `http://10.213.37.35/MnbtKAnd/imix-exp-windows` |
| fetched by | domain controllers 10.100.101.17 (17:45 UTC) and 10.100.119.17 (18:47) | the `.60` host of ~12 teams at 17:42 UTC, within ~20 s |
| how | `WindowsPowerShell/5.1.14393.0` user agent (Server 2016) | `WindowsPowerShell/5.1.19041.6456` (Windows 10 / Server 2019+) |

Two imix transfers were cut short (10.100.112.60 at 657,062 bytes; 10.100.123.60 at 6,018,274 bytes): their partial
files hash differently and are not the binary. Hashes not submitted to any outside service.
