<img width="1336" height="824" alt="file_00000000b11081f4968144033d7af98a" src="https://github.com/user-attachments/assets/6c20118d-e2f0-49a3-bdd3-b2d5f1d322f9" />


### Static Malware Analysis Toolkit
**Version: 0.4**

![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python)
![Platform](https://img.shields.io/badge/Platform-Linux-green?logo=linux)
![Version](https://img.shields.io/badge/Version-0.4-orange)
![Purpose](https://img.shields.io/badge/Purpose-Malware%20Analysis-red)

---

## 🔬 What is Hextopsy?

Hextopsy is a Python-based tool designed to automate the initial static information extraction process from suspicious files, particularly Windows PE executables.

Instead of manually executing several commands one by one, Hextopsy brings multiple analysis utilities together and collects their output into individual text reports.

Starting with version 0.2, Hextopsy also includes an integrated YARA rule generator that automatically creates and validates rules for identifying individual malware samples.

The objective is simple: **save time, organize information and make the initial malware triage process easier.**

Hextopsy does not attempt to replace the tools it uses. Instead, it acts as a lightweight wrapper that coordinates their execution and organizes their results.

## ⚙️ Version 0.4 — Features

Version 0.4 preserves the original command-line workflow, report names, per-tool timeouts and exact-sample YARA rules, but moves every external analysis tool into a separate disposable **rootless Podman container**. No analysis tool is executed directly on the host.

One local tools image is shared; each invocation starts a fresh container. YARA validation also uses an isolated container. The trusted Python launcher only copies and hashes raw sample bytes, builds the rule text and writes reports.

Currently, Hextopsy supports the following tools:

| Tool | Purpose |
|---|---|
| Binwalk | Identifies embedded files, signatures and interesting data within a file. |
| PECheck | Extracts and checks information about Windows PE files. |
| PEframe | Performs static analysis of Windows PE executables. |
| ExifTool | Extracts metadata and file information. |
| FLOSS | Identifies and extracts obfuscated strings. |
| Strings | Extracts readable strings from binary files. |
| YARA Generator | Automatically generates and validates YARA rules for individual malware samples. |

### 📄 Automatic report generation

Each analysis utility generates its own `.txt` report:

```text
binwalk.txt
pecheck.txt
peframe.txt
exif.txt
floss.txt
strings.txt
```

The user can specify the directory where the reports will be stored.

If no directory is provided, Hextopsy automatically uses the current working directory.

### 🧬 Automatic YARA rule generation

Hextopsy includes an integrated module responsible for generating YARA rules automatically.

After the static information extraction process, the module:

- Calculates the sample's MD5, SHA256 and SHA512 hashes.
- Retrieves the sample's file size.
- Allows the user to assign a custom name to the sample.
- Uses the original filename if no custom name is provided.
- Generates a YARA rule designed to identify the exact sample.
- Stores the generated rule in the selected output directory.
- Automatically validates the generated rule against the original sample using YARA.

The generated rule uses the file size and SHA256 hash to identify the exact sample.

### ⏱️ Execution safeguards

Hextopsy includes basic execution safeguards:

- Individual execution timeouts for each tool.
- Hard combined stdout/stderr byte limits (the report footer and UTF-8 replacement characters may increase the final encoded report size).
- Process termination when a timeout or output limit is reached.
- Partial report preservation when an execution is interrupted.
- A final summary displaying the execution status of each utility.

Possible execution statuses:

- `COMPLETED`
- `ERROR`
- `TIMEOUT`
- `OUTPUT LIMIT`
- If a required tool/image is missing, or isolation cannot be verified, Hextopsy refuses to start instead of falling back to host tools.

## 📦 Requirements and installation

- Linux (Ubuntu 24.04 LTS x86-64 is the intended target).
- Python 3.8+ on the host, Podman 4.9+ with rootless support, subordinate UID/GID mappings, ACL utilities and cgroups v2 with CPU, memory and PID controllers delegated to the user.
- Internet access for the initial image build and subsequent dependency updates only.
- Sufficient free disk space for the OCI image and rootless storage.

The host does not need Binwalk, PECheck, PEframe, ExifTool, FLOSS, Strings or YARA installed. The installer builds the Ubuntu 24.04 image, installs each analysis utility inside it and performs a live isolation check.

```bash
git clone https://github.com/5kidRo0t/Hextopsy.git
cd Hextopsy
chmod +x install.sh
./install.sh
```

**Do not run the installer or Hextopsy with sudo.** On Debian/Ubuntu the installer will request sudo only to install missing host prerequisites (`python3 podman uidmap acl fuse-overlayfs dbus-user-session`). Image building and analysis remain rootless. On other distributions, install the equivalent host packages first.

If the setup reports missing subordinate ID ranges, ask your administrator to assign unused, non-overlapping ranges (at least 65,536 IDs); do not assign arbitrary ranges on a multi-user machine. If cgroup controllers are unavailable, fix the rootless Podman/systemd user session before attempting analysis. The launcher refuses insecure configurations.

The image tag is `localhost/hextopsy-tools:0.4`. Re-run `./install.sh` to rebuild from the current Ubuntu base/security packages. PEframe DS and FLOSS are version-pinned; PECheck is pinned to an upstream commit and its source is SHA-256 verified. The base image and transitive dependencies are not fully locked to digests, so builds are not bit-for-bit reproducible. Review dependency updates before use.

## 🚀 Usage

After installation, enter the project directory and run Hextopsy against a file:

```bash
python3 hextopsy.py malware.exe
```

Hextopsy will display its banner and begin the extraction process.

You will then be asked where you want to save the generated reports.

Example:

```text
[*] Select the directory where you want to save the reports.
[*] Example: /home/user/Documents/Analysis
[*] Press ENTER to use the current directory.

Output directory:
```

Simply press ENTER to save the reports in the current working directory.

After the analysis reports have been generated, Hextopsy will start the YARA rule generation process and ask whether you want to assign a custom name to the sample.

## 📂 Example output

After processing a sample, the destination directory will contain:

```text
Analysis/
│
├── binwalk.txt
├── pecheck.txt
├── peframe.txt
├── exif.txt
├── floss.txt
├── strings.txt
└── malware.yar
```

Each report contains the output generated by its corresponding utility, along with execution status information.

The `.yar` file contains the automatically generated YARA rule for identifying the analyzed sample.

## 🛡️ Isolation architecture

```text
Host (normal user)
  ├─ Python launcher: input staging, output collection, hashing and rule text
  ├─ Private temporary staging directory (only sample; generated rule if needed)
  │    └─ read-only + noexec + nodev + nosuid mounts
  ├─ Rootless Podman / one fresh container per tool
  │    ├─ binwalk
  │    ├─ pecheck.py
  │    ├─ peframe
  │    ├─ exiftool
  │    ├─ floss
  │    ├─ strings
  │    └─ yara (validation)
  └─ Reports written by the host from bounded stdout/stderr
```

Every tool container has:

| Control | Configuration |
|---|---|
| Rootless engine / user namespace | `--userns=nomap`; UID/GID 65532, host user's ID not mapped |
| Network | `--network=none`; no published ports or host proxy environment |
| Capabilities | All dropped; no privilege escalation; Podman seccomp profile explicitly selected |
| Namespaces | Separate user, PID, mount, IPC, UTS, network and cgroup namespaces |
| Filesystem | Read-only image and sample mount; temporary memory-backed scratch with noexec/nosuid/nodev |
| Host exposure | No home, report directory, device passthrough, or runtime socket mounted |
| Resources | 2 CPUs, 2 GiB RAM, no additional swap, 128 PIDs, 256 MiB /tmp; bounded pipe output |
| Lifecycle | No image pulls at analysis time; independent runtime watchdog and named container cleanup |
| Failure policy | No host fallback; abort on isolation failures |

A single read-only snapshot of a regular input file (maximum 100 MiB) is used for all reports and YARA hashes, so every tool analyzes the same bytes. Only the staged copy is relabeled on SELinux systems. ACLs allow the relevant subordinate UIDs to traverse the temporary staging parent; other local accounts are not granted access. The original file is not mounted. The selected output directory stays outside the containers. Report writes atomically replace destination entries without following report symlinks.

Before handing off the sample, Hextopsy launches a benign verification container. The trusted guard inside every tool container checks the active restrictions again before dispatch. If the check or container cleanup fails, analysis stops. A timeout/output limit preserves the collected partial report when cleanup succeeds. Ctrl+C cancels the active run. A hard crash can leave a temporary sample copy on disk until manually cleaned; the independent Podman timeout limits container lifetime.

### Verify isolation yourself (no malware needed)

After installation, run:

```bash
python3 tests/verify_isolation.py
```

The check validates the live namespaces, UID, capabilities, Seccomp and no-new-privileges settings, actual cgroup limits and mount flags; attempts to write to the input/root filesystem and reach a reserved test IP must fail. It also checks that the host-only marker and common runtime sockets/devices are not visible. It verifies all tool executables are present and explicitly runs Strings and YARA against harmless fixtures. It then uses a second fresh production Strings container and checks that the source and staged copy remain unchanged and that the container is removed.

Expected final line:

```text
[OK] Independent production run, original unchanged and containers removed.
```

Additional host-only unit tests (no Podman required):

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

Check for leftover containers owned by Hextopsy:

```bash
podman ps -a --filter label=io.hextopsy.managed=true
```

If an interrupted analysis leaves one behind, stop the analysis, identify the individual container and remove it using `podman rm -f <container-name>`. This does not require sudo. Do not remove unrelated containers.

### Security limitations

Hextopsy does not intentionally execute samples. However, static parsers and FLOSS emulation still consume untrusted input. Containers share the Linux host kernel and are not an absolute security boundary. A vulnerable kernel, OCI runtime, image or parser may undermine isolation. No container escape resistance or zero-day protection is guaranteed.

Keep Podman, the OCI runtime, the host kernel and tools updated. Use a disposable, offline analysis VM for high-risk samples, and preferably run Hextopsy inside that VM for defense in depth. Do not run suspicious files directly on the host or open generated reports with applications that interpret active content. Treat report contents, including terminal control sequences, as untrusted data.

The installer and live verifier must succeed on your actual machine before analyzing malware. The host tests do not replace the live check.

**Hextopsy is an information-gathering tool, not a complete malware analysis solution.**

## 🧬 Future development

Hextopsy is an ongoing personal project.

Possible future improvements include:

- Additional static analysis utilities.
- Improved report organization.
- More flexible tool configuration.
- Additional file format support.
- More advanced automated information extraction.

These are potential development goals and are not necessarily implemented in the current release.

## 👨‍💻 Author

Developed by **5kidRo0t**.

Independent malware analysis enthusiast interested in reverse engineering, defensive security and malware research.

---

### ⚠️ Disclaimer

Hextopsy is intended for educational purposes, defensive security research and malware analysis.

The author is not responsible for misuse of this software.

**Analyze responsibly. Research ethically.**

---

*Hextopsy — Extracting information, one sample at a time.* 🦠
