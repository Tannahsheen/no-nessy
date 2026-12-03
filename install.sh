#!/usr/bin/env bash
# no-nessy :: installer (macOS + Linux)
# Detects brew / apt / pacman and installs the full toolchain.
# Windows is the weird kid: install the tools manually (see README).
set -euo pipefail

# --------------------------------------------------------------------------- detect PM
OS="$(uname -s)"
if   command -v brew   >/dev/null 2>&1; then PM=brew
elif command -v apt-get>/dev/null 2>&1; then PM=apt
elif command -v pacman >/dev/null 2>&1; then PM=pacman
else
  echo "[!] No supported package manager found (need brew, apt, or pacman)."
  echo "    On Windows, or an unsupported distro, install the tools manually: see README.md."
  exit 1
fi

# sudo for the linux package managers; brew must NOT run as root
SUDO=""
if [[ "$PM" != "brew" && $EUID -ne 0 ]]; then
  if command -v sudo >/dev/null 2>&1; then SUDO="sudo"
  else echo "[!] $PM needs root. Re-run as root or install sudo."; exit 1; fi
fi
if [[ "$PM" == "brew" && $EUID -eq 0 ]]; then
  echo "[!] Do not run Homebrew as root. Re-run as your normal user."; exit 1
fi

echo "[*] OS=$OS  package-manager=$PM"

# --------------------------------------------------------------------------- system pkgs
case "$PM" in
  apt)
    export DEBIAN_FRONTEND=noninteractive
    $SUDO apt-get update -y
    pm_install(){ $SUDO apt-get install -y "$1"; }
    SYS=(nmap feroxbuster nikto seclists netexec libpcap-dev golang-go jq git ca-certificates)
    ;;
  pacman)
    $SUDO pacman -Sy --noconfirm
    pm_install(){ $SUDO pacman -S --noconfirm --needed "$1"; }
    # seclists + netexec are AUR on Arch: handled separately below
    SYS=(nmap feroxbuster nikto libpcap go jq git)
    ;;
  brew)
    pm_install(){ brew install "$1"; }
    SYS=(nmap feroxbuster nikto seclists libpcap go jq git)
    ;;
esac

echo "[*] Installing system packages via $PM"
for p in "${SYS[@]}"; do
  pm_install "$p" || echo "    [!] '$p' unavailable via $PM: skipping (install manually if needed)"
done

# --------------------------------------------------------------------------- Go tools
# naabu / httpx / nuclei / tlsx / gowitness. On brew, prefer the bottle (fast, no
# cgo/libpcap pain); everywhere else build with 'go install' for predictable binary
# names: critically, this overrides the python 'httpx' that collides on some distros.
GO_TOOLS=(
  "naabu:github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  "httpx:github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "nuclei:github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  "tlsx:github.com/projectdiscovery/tlsx/cmd/tlsx@latest"
  "gowitness:github.com/sensepost/gowitness@latest"
)
GOBIN_DIR=""
command -v go >/dev/null 2>&1 && GOBIN_DIR="$(go env GOPATH)/bin" && export PATH="$PATH:$GOBIN_DIR"

echo "[*] Installing Go tools"
for entry in "${GO_TOOLS[@]}"; do
  bin="${entry%%:*}"; mod="${entry#*:}"
  if [[ "$PM" == "brew" ]] && brew install "$bin" >/dev/null 2>&1; then
    echo "    $bin (brew)"
    continue
  fi
  if [[ -z "$GOBIN_DIR" ]]; then
    echo "    [!] $bin: no 'go' available and no package: install Go, then re-run."
    continue
  fi
  echo "    $bin (go install)"
  go install -v "$mod" 2>/dev/null || { echo "    [!] go install $bin failed"; continue; }
  # symlink into /usr/local/bin so root/sudo shells resolve it too (linux)
  if [[ -x "$GOBIN_DIR/$bin" && "$PM" != "brew" ]]; then
    $SUDO ln -sf "$GOBIN_DIR/$bin" "/usr/local/bin/$bin" 2>/dev/null || true
  fi
done

# --------------------------------------------------------------------------- netexec (optional, --internal)
if ! command -v nxc >/dev/null 2>&1; then
  echo "[*] netexec (nxc) not present: attempting pipx install (needed only for --internal)"
  if ! command -v pipx >/dev/null 2>&1; then
    case "$PM" in
      brew)   brew install pipx >/dev/null 2>&1 || true ;;
      apt)    $SUDO apt-get install -y pipx >/dev/null 2>&1 || python3 -m pip install --user pipx >/dev/null 2>&1 || true ;;
      pacman) $SUDO pacman -S --noconfirm --needed python-pipx >/dev/null 2>&1 || true ;;
    esac
  fi
  if command -v pipx >/dev/null 2>&1; then
    pipx install netexec >/dev/null 2>&1 || echo "    [!] pipx install netexec failed: install manually if you need --internal"
  else
    echo "    [!] no pipx: install netexec manually if you need the --internal SMB stage"
  fi
fi

# --------------------------------------------------------------------------- seclists on Arch
if [[ "$PM" == "pacman" ]] && [[ ! -d /usr/share/seclists ]]; then
  echo "[*] SecLists is in the AUR on Arch: install with your AUR helper, e.g.:  yay -S seclists"
  echo "    (or set FEROX_WORDLIST to any wordlist you have)"
fi

# --------------------------------------------------------------------------- templates
echo "[*] Fetching nuclei templates"
nuclei -update-templates >/dev/null 2>&1 || nuclei -ut >/dev/null 2>&1 || true

# --------------------------------------------------------------------------- done
echo
echo "[+] Install complete."
if [[ -n "$GOBIN_DIR" && "$PM" != "brew" ]]; then
  echo "    If any Go tool isn't found, add this to your shell profile:"
  echo "        export PATH=\"\$PATH:$GOBIN_DIR\""
fi
echo "    Sanity check:  ./run.sh --check"
command -v httpx >/dev/null 2>&1 && echo "    httpx in use:  $(command -v httpx)   ($(httpx -version 2>&1 | head -n1))"
