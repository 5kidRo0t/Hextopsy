# Hextopsy - Static Malware Analysis Toolkit
# Copyright (c) 2026 5kidRo0t
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

import sys
from modules.sandbox import Sandbox, SandboxError, StagedSample, atomic_write, protect_sample, terminal_safe
from modules.yaragen import generate_rule
from pathlib import Path

TOOLS = {
    "binwalk": ["binwalk"],
    "pecheck": ["pecheck.py"],
    "peframe": ["peframe"],
    "exiftool": ["exiftool"],
    "floss": ["floss"],
    "strings": ["strings"]
}

REPORTS = {
    "binwalk": "binwalk.txt",
    "pecheck": "pecheck.txt",
    "peframe": "peframe.txt",
    "exiftool": "exif.txt",
    "floss": "floss.txt",
    "strings": "strings.txt"
}

LIMITS = {
    "binwalk": {"timeout": 120, "max_output_mb": 15},
    "pecheck": {"timeout": 120, "max_output_mb": 15},
    "peframe": {"timeout": 180, "max_output_mb": 15},
    "exiftool": {"timeout": 60, "max_output_mb": 10},
    "floss": {"timeout": 180, "max_output_mb": 25},
    "strings": {"timeout": 60, "max_output_mb": 15}
}


def generate_yara(box, staged, output_dir):
    output_file = output_dir / f"{staged.original.stem}.yar"
    print("\n[*] Starting YARA rule generation...\n")
    code = generate_rule(box, staged, output_file)
    if code == 0:
        print("\n[+] YARA rule successfully generated.")
    else:
        print("\n[!] YARA rule generation failed.")


def main():

    if len(sys.argv) != 2:
        print("Usage: python3 hextopsy.py <file>")
        sys.exit(1)

    sample = Path(sys.argv[1]).expanduser()

    if not sample.is_file():
        print(f"[!] File not found: {terminal_safe(sample)}")
        sys.exit(1)

    def show_banner():

        banner = "@@@  @@@  @@@@@@@@  @@@  @@@  @@@@@@@   @@@@@@   @@@@@@@    @@@@@@   @@@ @@@\n@@@  @@@  @@@@@@@@  @@@  @@@  @@@@@@@  @@@@@@@@  @@@@@@@@  @@@@@@@   @@@ @@@\n@@!  @@@  @@!       @@!  !@@    @@!    @@!  @@@  @@!  @@@  !@@       @@! !@@\n!@!  @!@  !@!       !@!  @!!    !@!    !@!  @!@  !@!  @!@  !@!       !@! @!!\n@!@!@!@!  @!!!:!     !@@!@!     @!!    @!@  !@!  @!@@!@!   !!@@!!     !@!@!\n!!!@!!!!  !!!!!:      @!!!      !!!    !@!  !!!  !!@!!!     !!@!!!     @!!!\n!!:  !!!  !!:        !: :!!     !!:    !!:  !!!  !!:            !:!    !!:\n:!:  !:!  :!:       :!:  !:!    :!:    :!:  !:!  :!:           !:!     :!:\n::   :::   :: ::::   ::  :::     ::    ::::: ::   ::       :::: ::      ::\n :   : :  : :: ::    :   ::      :      : :  :    :        :: : :       :\n\n"
        print(banner)
        print("                 Hextopsy | Ver. 0.4")
        print("                    by 5kidRo0t")
        print("          Static Malware Analysis Toolkit")
        print("\n" + "=" * 58 + "\n")
    show_banner()
    print(f"\n[*] Analyzing: {terminal_safe(sample.name)}\n")

    print("[*] Select the directory where you want to save the reports.")
    print("[*] Example: /home/remnux/Documents/Analysis")
    print("[*] Press ENTER to use the current directory.\n")

    destination = input("Output directory: ").strip()

    if destination:
        output_dir = Path(destination).expanduser()
    else:
        output_dir = Path.cwd()

    try:
        output_dir.mkdir(parents=True, exist_ok=True)

        if not output_dir.is_dir():
            raise NotADirectoryError(output_dir)

    except OSError as error:
        print(f"[!] Unable to use directory: {error}")
        sys.exit(1)

    print(f"\n[+] Reports saved to: {terminal_safe(output_dir.resolve())}\n")

    results = {}
    try:
        # The input and outputs must never refer to the same file.
        protect_sample(sample, [output_dir / report for report in REPORTS.values()]
                       + [output_dir / f"{sample.stem}.yar"])
        box = Sandbox()
        print("[*] Verifying rootless Podman isolation...")
        box.probe()
        print("[+] Isolation verified. No sample will be passed to host analysis tools.\n")

        with StagedSample(sample) as staged:
            for tool, command in TOOLS.items():
                output_file = output_dir / REPORTS[tool]
                timeout = LIMITS[tool]["timeout"]
                max_output = LIMITS[tool]["max_output_mb"] * 1024 * 1024
                print(f"[*] Running {tool}...")

                result = box.run(staged.input, command[0], [staged.container_path],
                                 timeout=timeout, max_output=max_output)
                report = result.stdout
                if result.stderr:
                    report += "\n\n--- STDERR ---\n" + result.stderr
                report += f"\n\n--- STATUS: {result.status} ---\n"
                report += f"--- Exit code: {result.exit_code} ---\n"
                atomic_write(output_file, report)
                results[tool] = result.status

                if result.status == "COMPLETED":
                    print(f"[+] Report generated: {terminal_safe(output_file)}")
                elif result.status == "ERROR":
                    print(f"[!] {tool} finished with errors. Exit code: {result.exit_code}")
                    print(f"[+] Report generated: {terminal_safe(output_file)}")
                else:
                    print(f"[!] {tool} interrupted: {result.status}")
                    print(f"[+] Partial results saved: {terminal_safe(output_file)}")

            generate_yara(box, staged, output_dir)

    except (SandboxError, OSError, EOFError) as error:
        print(f"[!] Analysis aborted: {terminal_safe(error)}", file=sys.stderr)
        print("[!] No host-tool fallback. Previously completed reports are retained.")
        return 2
    except KeyboardInterrupt:
        print("\n[!] Analysis cancelled.", file=sys.stderr)
        return 130

    print("\n========== HEXTOPSY SUMMARY ==========\n")
    for tool in TOOLS:
        print(f"[{results[tool]}] {tool}")

    print(f"\n[*] Reports available at: {terminal_safe(output_dir.resolve())}")
    print("\n=======================================\n")
    print("[*] Process completed.")


if __name__ == "__main__":
    raise SystemExit(main())
