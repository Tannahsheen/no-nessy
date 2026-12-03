# no-nessy

A fast, free, open-source vulnerability-scan pipeline for unauthenticated network
assessments. It chains best-in-class tools per layer instead of running one slow
monolith, then normalizes everything into a single findings set with an HTML report,
an LLM-friendly digest, and a diff against the previous run.

The goal is coverage of the obvious stuff (default creds, exposed panels, known-CVE
apps, exposed files, weak TLS) without the feed-sync tax of a traditional scanner.

## Example report

The self-contained HTML report. Findings are filterable and sortable, each one
expands to show description, CVEs, references, remediation, and raw evidence, and new
findings since the last run are flagged. The data below is fabricated on RFC 5737
documentation ranges.

![no-nessy findings table](docs/report-findings.png)

![no-nessy inventory tables](docs/report-inventory.png)

## What it does

Each stage feeds the next. Discovery and enumeration tools find and fingerprint the
attack surface; the detection tools validate findings against it.

| Stage | Tool | Job |
|-------|------|-----|
| Ports | naabu | fast port discovery |
| Service / vuln | nmap `-sV --script vuln` | version detection plus validated NSE checks (MS17-010, Heartbleed, Shellshock, and similar) |
| Web probe | httpx | live endpoints and tech detection |
| Content discovery | feroxbuster | exposed paths and files (`.git`, `.env`, backups, admin) |
| Detection | nuclei | scoped CVE / exposure / misconfig / default-login templates |
| TLS | tlsx | expired, self-signed, mismatched, untrusted certs |
| Internal SMB | netexec (`--internal`) | signing, SMBv1, null session |
| Triage | gowitness | screenshots |
| State | built-in | normalize, then diff against the previous run |

## Install

`install.sh` detects your package manager (brew on macOS, apt on Debian/Kali/Ubuntu,
pacman on Arch) and installs the whole toolchain. System packages come from the package
manager; the Go tools (naabu, httpx, nuclei, tlsx, gowitness) come from Homebrew bottles
on macOS and `go install` elsewhere, which also avoids the python `httpx` name collision
on some distros.

```bash
./install.sh        # no sudo on brew; uses sudo on apt/pacman
./run.sh --check    # verify the toolchain
```

Notes:

* Windows is not supported. Install the tools by hand, or run under WSL (apt path).
* On Arch, feroxbuster, nikto, and SecLists are AUR-only. The installer uses an AUR
  helper (`yay` or `paru`) to install `feroxbuster-bin`, `nikto`, and `seclists`; if no
  helper is present it prints the command to run. Install a helper first if you do not
  have one. (netexec is handled via pipx, see below.)
* `netexec` (for `--internal`) falls back to `pipx install netexec` when the package
  manager does not carry it.
* The feroxbuster wordlist is auto-detected across `/opt/wordlists/SecLists`,
  `/usr/share`, `/usr/local/share`, and the Homebrew prefix. Override with
  `FEROX_WORDLIST`.

## Usage

```bash
./run.sh targets.txt              # unauthenticated scan
./run.sh --internal targets.txt   # also run the netexec SMB stage
./run.sh --out runs/clientA targets.txt
```

`targets.txt` holds one IP, CIDR, or host per line. Output lands in
`runs/<timestamp>/` with all raw tool output plus the normalized artifacts.

Run `./run.sh -h` for the full option and environment reference.

## Reports

Every run produces three views of the same normalized findings:

* **`report.html`** is a single self-contained file (no server, no dependencies) for
  human triage. Severity tiles, a filterable and sortable table, a search box, a
  "NEW only" toggle, and a click-to-expand drawer on each finding with the
  description, CVEs, references, remediation, and raw evidence. Hand it to anyone.
* **`report.md`** is a compact digest built for a language model, such as an engineer
  running a test with an AI coding assistant. Point the assistant at this file. It
  front-loads a summary, scales verbosity by severity, caps evidence, and states the
  scan scope so the model does not invent patch-level conclusions the data cannot
  support.
* **`findings.jsonl`** is the machine-parseable source if you want to script against it.

Regenerate the reports for any existing run without re-scanning:

```bash
python3 report.py runs/<timestamp> [--prev runs/<older-timestamp>]
```

`report.py` owns normalization, including a structured `nmap.xml` parse that pulls the
real vuln title, CVE IDs, and VULNERABLE / LIKELY / UNKNOWN state (mapped to
high / medium / info) per host and port.

## The diff layer

Findings normalize to a stable key, and each run diffs against the previous one.
A re-scan surfaces only what changed, so you are not re-reading the same results every
week. `new-findings.jsonl` holds the delta, and the HTML and markdown reports flag new
items with a NEW badge.

## Design notes

* **nuclei is leashed.** It is scoped by tags and severity, noisy template groups are
  excluded, and it only fires at live httpx endpoints. That is why it is fast here.
* **Version-banner CVE matching is deliberately absent.** Distro backports (patched
  software that still reports an old version string) make banner matching a
  false-positive generator. The nmap NSE `vuln` scripts validate the condition instead.
* **nikto is optional, not load-bearing.** Its real value (exposed files) is covered
  better by feroxbuster and nuclei exposure templates. It is installed as a cheap
  second opinion.

## Tunables

Override with environment variables. See the header of `run.sh` for the full list.

```bash
NAABU_PORTS="-p -"            ./run.sh targets.txt   # all ports
NUCLEI_SEV="critical,high"    ./run.sh targets.txt   # quieter
FEROX_DEPTH=1                 ./run.sh targets.txt   # faster content discovery
```

## Scope and limitations

This is an unauthenticated scanner. It cannot see a missing patch that is not remotely
fingerprintable, because the host does not advertise it on the wire. A credentialed
scanner enumerates installed packages and KBs; this does not. For patch-level coverage,
add a credentialed stage (OpenSCAP or Lynis). Until then, keep "no credentialed patch
audit" in the statement of work so a missing-patch finding is a documented exclusion
rather than a surprise.

## Authorized use only

This tool is for security testing you are explicitly authorized to perform. Scanning
systems without permission is illegal in most jurisdictions. You are responsible for
staying within the scope of your engagement.
