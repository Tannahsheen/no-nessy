#!/usr/bin/env bash
# no-nessy :: unauthenticated vuln-scan pipeline
#
#   ./run.sh --check                   verify tooling only, then exit
#   ./run.sh targets.txt               external / unauth scan
#   ./run.sh --internal targets.txt    also run netexec SMB stage
#   ./run.sh --out myrun targets.txt   name the output dir
#
# targets.txt = one IP / CIDR / host per line.
#
# Tunables (env vars, shown with defaults):
#   NAABU_PORTS="-top-ports 1000"   NAABU_RATE=1000
#   NUCLEI_TAGS="cve,exposure,misconfig,default-login,takeover"
#   NUCLEI_SEV="critical,high,medium,low"   NUCLEI_ETAGS="fuzz,dos,intrusive"
#   NUCLEI_RL=150   NUCLEI_C=50
#   FEROX_WORDLIST=<path>   (default: auto-detected SecLists raft-medium-directories)
#   FEROX_DEPTH=2
set -uo pipefail

# ----------------------------------------------------------------------------- config
NAABU_PORTS="${NAABU_PORTS:--top-ports 1000}"
NAABU_RATE="${NAABU_RATE:-1000}"
NUCLEI_TAGS="${NUCLEI_TAGS:-cve,exposure,misconfig,default-login,takeover}"
NUCLEI_SEV="${NUCLEI_SEV:-critical,high,medium,low}"
NUCLEI_ETAGS="${NUCLEI_ETAGS:-fuzz,dos,intrusive}"
NUCLEI_RL="${NUCLEI_RL:-150}"
NUCLEI_C="${NUCLEI_C:-50}"
# If unset, resolve_wordlist() searches common SecLists locations (apt/brew/pacman).
FEROX_WORDLIST="${FEROX_WORDLIST:-}"
resolve_wordlist() {
  local rel="Discovery/Web-Content/raft-medium-directories.txt" c
  local cands=("$FEROX_WORDLIST"
               "/opt/wordlists/SecLists/$rel"
               "/usr/share/seclists/$rel"
               "/usr/local/share/seclists/$rel"
               "/opt/homebrew/share/seclists/$rel")
  command -v brew >/dev/null 2>&1 && cands+=("$(brew --prefix 2>/dev/null)/share/seclists/$rel")
  for c in "${cands[@]}"; do
    [[ -n "$c" && -f "$c" ]] && { echo "$c"; return; }
  done
  echo ""
}
FEROX_DEPTH="${FEROX_DEPTH:-2}"

REQUIRED=(naabu nmap httpx nuclei tlsx feroxbuster gowitness jq awk python3)
OPTIONAL=(nikto)

# ----------------------------------------------------------------------------- usage
usage() {
  cat <<'EOF'
no-nessy: unauthenticated vuln-scan pipeline

SYNOPSIS
    ./run.sh [--internal] [--out DIR] <targets-file>
    ./run.sh --check
    ./run.sh -h | --help

DESCRIPTION
    Runs naabu, nmap, httpx, feroxbuster, nuclei, tlsx, optionally netexec, and
    gowitness, then normalizes the findings and diffs them against the previous run.
    Preflight gates the run: if a required tool is missing it fails, else it runs.

ARGUMENTS
    <targets-file>   One IP / CIDR / host per line. Required unless --check.

OPTIONS
    --internal       Add the netexec SMB stage (signing / SMBv1 / null session).
    --out DIR        Write results to DIR instead of runs/<timestamp>/.
    --check          Verify tooling and exit (no scan).
    -h, --help       Show this help and exit.

EXAMPLES
    ./run.sh --check
    ./run.sh targets.txt
    ./run.sh --internal --out runs/clientA targets.txt
    NUCLEI_SEV="critical,high" NAABU_PORTS="-p -" ./run.sh targets.txt

ENVIRONMENT (defaults)
    NAABU_PORTS="-top-ports 1000"   NAABU_RATE=1000
    NUCLEI_TAGS="cve,exposure,misconfig,default-login,takeover"
    NUCLEI_SEV="critical,high,medium,low"   NUCLEI_ETAGS="fuzz,dos,intrusive"
    NUCLEI_RL=150   NUCLEI_C=50
    FEROX_WORDLIST=<path>   (default: auto-detected SecLists raft-medium-directories)
    FEROX_DEPTH=2

NOTE
    Unauthenticated only: no credentialed patch audit. Keep that scope limit
    in the SOW so missing-patch findings are a documented exclusion.
EOF
}

# ----------------------------------------------------------------------------- args
CHECK_ONLY=0
INTERNAL=0
OUT=""
TARGETS=""
while [[ $# -gt 0 ]]; do
  case "$1" in
  --check)
    CHECK_ONLY=1
    shift
    ;;
  --internal)
    INTERNAL=1
    shift
    ;;
  --out)
    OUT="$2"
    shift 2
    ;;
  -h | --help)
    usage
    exit 0
    ;;
  -*)
    echo "[!] unknown flag: $1" >&2
    usage
    exit 2
    ;;
  *)
    TARGETS="$1"
    shift
    ;;
  esac
done
[[ $INTERNAL -eq 1 ]] && REQUIRED+=(nxc)

# ----------------------------------------------------------------------------- preflight
preflight() {
  local missing=() t
  echo "[*] Preflight: required tools"
  for t in "${REQUIRED[@]}"; do
    if command -v "$t" >/dev/null 2>&1; then
      printf "    %-12s ok   (%s)\n" "$t" "$(command -v "$t")"
    else
      printf "    %-12s MISSING\n" "$t"
      missing+=("$t")
    fi
  done
  for t in "${OPTIONAL[@]}"; do
    command -v "$t" >/dev/null 2>&1 &&
      printf "    %-12s ok   (optional)\n" "$t" ||
      printf "    %-12s absent (optional, stage skipped)\n" "$t"
  done
  if ((${#missing[@]})); then
    echo
    echo "[!] Missing required tools: ${missing[*]}"
    echo "    Fix:  ./install.sh   (macOS/Linux; detects brew/apt/pacman)"
    return 1
  fi
  echo "[+] All required tools present."
  return 0
}

preflight || exit 1
[[ $CHECK_ONLY -eq 1 ]] && exit 0

# ----------------------------------------------------------------------------- setup
if [[ -z "$TARGETS" ]]; then
  echo "[!] no targets file given." >&2
  usage
  exit 2
fi
if [[ ! -f "$TARGETS" ]]; then
  echo "[!] targets file not found: $TARGETS" >&2
  exit 2
fi

mkdir -p runs
# newest existing run (for the diff) BEFORE we create this one
PREV="$(ls -1dt runs/*/ 2>/dev/null | head -n1 || true)"
[[ -z "$OUT" ]] && OUT="runs/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT/screens"
cp "$TARGETS" "$OUT/targets.txt"
LOG="$OUT/run.log"

stage() { echo -e "\n[*] $*" | tee -a "$LOG"; }
note() { echo "    $*" | tee -a "$LOG"; }

echo "[*] no-nessy run: $OUT   (previous: ${PREV:-none})" | tee "$LOG"

# ----------------------------------------------------------------------------- 1. ports
stage "naabu: port discovery"
naabu -list "$OUT/targets.txt" -json -o "$OUT/naabu.json" -silent \
  -rate "$NAABU_RATE" $NAABU_PORTS 2>>"$LOG" || note "naabu failed"

if [[ ! -s "$OUT/naabu.json" ]]; then
  note "no open ports found: nothing further to scan."
  touch "$OUT/findings.jsonl"
else
  jq -r '.ip // .host' "$OUT/naabu.json" | sort -u >"$OUT/hosts.txt"
  jq -r '(.ip // .host)+":"+(.port|tostring)' "$OUT/naabu.json" | sort -u >"$OUT/ipport.txt"
  PORTS="$(jq -r '.port' "$OUT/naabu.json" | sort -un | paste -sd, -)"
  note "$(wc -l <"$OUT/ipport.txt") open host:port pairs across $(wc -l <"$OUT/hosts.txt") hosts"

  # ------------------------------------------------------------------------- 2. nmap
  stage "nmap: service/version + NSE vuln category"
  nmap -sV --script vuln -Pn -p "$PORTS" -iL "$OUT/hosts.txt" \
    -oA "$OUT/nmap" --stats-every 30s >>"$LOG" 2>&1 || note "nmap failed"

  # ------------------------------------------------------------------------- 3. httpx
  stage "httpx: live web + tech detect"
  httpx -l "$OUT/ipport.txt" -json -o "$OUT/httpx.json" -silent \
    -status-code -title -tech-detect -no-color 2>>"$LOG" || note "httpx failed"
  [[ -s "$OUT/httpx.json" ]] && jq -r '.url' "$OUT/httpx.json" | sort -u >"$OUT/urls.txt" || touch "$OUT/urls.txt"
  note "$(wc -l <"$OUT/urls.txt") live web endpoints"

  if [[ -s "$OUT/urls.txt" ]]; then
    # ----------------------------------------------------------------------- 4. ferox
    WL="$(resolve_wordlist)"
    if [[ -n "$WL" ]]; then
      stage "feroxbuster: content / path discovery"
      note "wordlist: $WL"
      feroxbuster --stdin --json --output "$OUT/ferox.json" --silent \
        --depth "$FEROX_DEPTH" --wordlist "$WL" \
        <"$OUT/urls.txt" >>"$LOG" 2>&1 || note "feroxbuster failed"
    else
      stage "feroxbuster: SKIPPED (no SecLists wordlist found; set FEROX_WORDLIST)"
    fi

    # ----------------------------------------------------------------------- 5. nuclei
    stage "nuclei: scoped detection ($NUCLEI_SEV)"
    nuclei -l "$OUT/urls.txt" -jsonl -o "$OUT/nuclei.jsonl" -silent \
      -tags "$NUCLEI_TAGS" -severity "$NUCLEI_SEV" -etags "$NUCLEI_ETAGS" \
      -rl "$NUCLEI_RL" -c "$NUCLEI_C" 2>>"$LOG" || note "nuclei failed"

    # ----------------------------------------------------------------------- 7. gowitness
    stage "gowitness: triage screenshots"
    gowitness scan file -f "$OUT/urls.txt" --screenshot-path "$OUT/screens" >>"$LOG" 2>&1 ||
      gowitness file -f "$OUT/urls.txt" -P "$OUT/screens" >>"$LOG" 2>&1 ||
      note "gowitness failed (check version)"
  fi

  # ------------------------------------------------------------------------- 6. tlsx
  stage "tlsx: TLS surface"
  tlsx -l "$OUT/ipport.txt" -json -o "$OUT/tlsx.json" -silent \
    -expired -self-signed -mismatched -untrusted -revoked 2>>"$LOG" || note "tlsx failed"

  # ------------------------------------------------------------------------- 8. nxc (internal)
  if [[ $INTERNAL -eq 1 ]]; then
    stage "netexec: SMB (unauth: signing / SMBv1 / null session)"
    nxc smb "$OUT/hosts.txt" >"$OUT/nxc.txt" 2>>"$LOG" || note "nxc smb failed"
    nxc smb "$OUT/hosts.txt" --shares >>"$OUT/nxc.txt" 2>>"$LOG" || true
  fi
fi

# ----------------------------------------------------------------------------- normalize + report + diff
# report.py owns normalization (incl. a proper nmap.xml parse), the diff vs the
# previous run, and the HTML report. It writes findings.jsonl / findings.keys /
# new-findings.jsonl that the summary below reads.
stage "normalize + report + diff"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python3 "$SCRIPT_DIR/report.py" "$OUT" ${PREV:+--prev "$PREV"} 2>>"$LOG" \
  | tee -a "$LOG" || note "report.py failed (see run.log)"

# ----------------------------------------------------------------------------- summary
echo | tee -a "$LOG"
echo "============================= no-nessy summary =============================" | tee -a "$LOG"
TOTAL=$(wc -l <"$OUT/findings.jsonl" 2>/dev/null || echo 0)
NEW=$(wc -l <"$OUT/new-findings.jsonl" 2>/dev/null || echo 0)
echo "  total findings : $TOTAL" | tee -a "$LOG"
echo "  NEW since last : $NEW" | tee -a "$LOG"
if [[ -s "$OUT/findings.jsonl" ]]; then
  echo "  by severity    :" | tee -a "$LOG"
  jq -r '.severity' "$OUT/findings.jsonl" | sort | uniq -c | sort -rn |
    awk '{printf "       %6s  %s\n",$1,$2}' | tee -a "$LOG"
fi
if [[ "$NEW" -gt 0 ]]; then
  echo "  --- NEW findings ---" | tee -a "$LOG"
  jq -r '"       ["+(.severity|ascii_upcase)+"] "+.source+"  "+.name+"  @ "+.target' \
    "$OUT/new-findings.jsonl" | tee -a "$LOG"
fi
echo "============================================================================" | tee -a "$LOG"
echo "  >> open report:  $OUT/report.html"
echo "     for an LLM:    $OUT/report.md   (point Claude Code at this file)"
echo "     raw artifacts: $OUT/ (nmap.*, tlsx.json, screens/, findings.jsonl)"
echo "  NOTE: unauthenticated scan: no credentialed patch audit. Keep that scope"
echo "        limit in the SOW so missing-patch findings are an expected exclusion."
