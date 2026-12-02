#!/usr/bin/env bash
#
# recon-subenum.sh — aggregated subdomain enumeration (passive + active)
# Usage:  ./recon-subenum.sh example.com [output_dir]
#
# Only run active phases (brute force, resolution, port scans, screenshots)
# against targets you are explicitly authorized to test.
#
# Tools are all OPTIONAL — whatever isn't installed is skipped with a notice.
# Passive:  subfinder assetfinder amass findomain github-subdomains chaos gau waybackurls
# CT logs:  crt.sh (psql + JSON), certspotter
# Active:   puredns/massdns, dnsx, gotator/dnsgen (permutations), amass -active
# Validate: dnsx (resolve), httpx (live web)
# Extra:    naabu (ports), nuclei (takeovers), gowitness (screenshots), asn lookup
#
# Optional env vars for API-backed sources:
#   GITHUB_TOKEN   -> github-subdomains
#   CHAOS_KEY      -> chaos (projectdiscovery)
# Optional files (auto-detected, override via env):
#   WORDLIST       -> DNS brute wordlist      (default: seclists best-dns)
#   RESOLVERS      -> trusted DNS resolvers    (default: ./resolvers.txt)

set -uo pipefail

# ---------- args ----------
DOMAIN="${1:-}"
if [[ -z "$DOMAIN" ]]; then
  echo "Usage: $0 <domain> [output_dir]" >&2
  exit 1
fi
OUT="${2:-recon_$DOMAIN}"

# ---------- config ----------
WORDLIST="${WORDLIST:-/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt}"
RESOLVERS="${RESOLVERS:-$PWD/resolvers.txt}"
THREADS="${THREADS:-50}"

mkdir -p "$OUT"/{passive,active,ct/raw,final,web,ports,takeover,screens}
cd "$OUT" || exit 1

# ---------- helpers ----------
c_grn='\033[0;32m'; c_yel='\033[0;33m'; c_red='\033[0;31m'; c_rst='\033[0m'
log()  { echo -e "${c_grn}[+]${c_rst} $*"; }
warn() { echo -e "${c_yel}[!]${c_rst} $*"; }
err()  { echo -e "${c_red}[-]${c_rst} $*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# run a tool only if present; otherwise note it was skipped
run() { # run <binary> <description> -- <command...>
  local bin="$1" desc="$2"; shift 3
  if have "$bin"; then
    log "$desc ($bin)"
    "$@"
  else
    warn "skip: $bin not installed — $desc"
  fi
}

START=$(date +%s)
log "Target: $DOMAIN   Output: $(pwd)"
[[ -f "$WORDLIST" ]]  || warn "wordlist not found: $WORDLIST (brute force will be skipped)"
[[ -f "$RESOLVERS" ]] || warn "resolvers not found: $RESOLVERS (puredns/active resolution limited) — get fresh ones with dnsvalidator or trickest/resolvers"

# =====================================================================
# 1. PASSIVE SOURCES
# =====================================================================
log "=== Phase 1: passive enumeration ==="

run subfinder    "subfinder (all sources)"      -- subfinder -d "$DOMAIN" -all -silent -o passive/subfinder.txt
run assetfinder  "assetfinder"                  -- bash -c "assetfinder --subs-only '$DOMAIN' > passive/assetfinder.txt"
run amass        "amass passive"                -- amass enum -passive -d "$DOMAIN" -o passive/amass_passive.txt
run findomain    "findomain"                    -- findomain -t "$DOMAIN" -q -u passive/findomain.txt

# URL-history tools also leak subdomains
if have gau; then
  log "gau (URL history -> hosts)"
  gau --subs "$DOMAIN" 2>/dev/null | awk -F/ '{print $3}' | sed 's/:.*//' | sort -u > passive/gau.txt
fi
if have waybackurls; then
  log "waybackurls (URL history -> hosts)"
  waybackurls "$DOMAIN" 2>/dev/null | awk -F/ '{print $3}' | sed 's/:.*//' | sort -u > passive/wayback.txt
fi

# API-key gated sources
if have github-subdomains && [[ -n "${GITHUB_TOKEN:-}" ]]; then
  log "github-subdomains"
  github-subdomains -d "$DOMAIN" -t "$GITHUB_TOKEN" -o passive/github.txt
else
  warn "skip: github-subdomains (needs binary + GITHUB_TOKEN)"
fi
if have chaos && [[ -n "${CHAOS_KEY:-}" ]]; then
  log "chaos"
  chaos -d "$DOMAIN" -key "$CHAOS_KEY" -silent -o passive/chaos.txt
else
  warn "skip: chaos (needs binary + CHAOS_KEY)"
fi

# =====================================================================
# 2. CERTIFICATE TRANSPARENCY LOGS  (kept as its own deliverable)
# =====================================================================
log "=== Phase 2: certificate transparency logs ==="

# 2a. crt.sh JSON API
log "crt.sh JSON"
curl -s "https://crt.sh/?q=%25.$DOMAIN&output=json" -o ct/raw/crtsh.json
if [[ -s ct/raw/crtsh.json ]]; then
  jq -r '.[].name_value' ct/raw/crtsh.json 2>/dev/null \
    | sed 's/\*\.//g' | tr '[:upper:]' '[:lower:]' | sort -u > ct/crtsh_hosts.txt
fi

# 2b. crt.sh public Postgres (fallback when the web UI is down)
if have psql; then
  log "crt.sh Postgres (direct)"
  psql -t -h crt.sh -p 5432 -U guest certwatch -c \
    "SELECT DISTINCT ci.NAME_VALUE FROM certificate_identity ci WHERE ci.NAME_VALUE ILIKE '%.$DOMAIN';" \
    2>/dev/null | sed 's/^ *//; s/\*\.//g' | tr '[:upper:]' '[:lower:]' \
    | grep -i "$DOMAIN" | sort -u > ct/crtsh_pg_hosts.txt
fi

# 2c. SSLMate CertSpotter API
log "certspotter API"
curl -s "https://api.certspotter.com/v1/issuances?domain=$DOMAIN&include_subdomains=true&expand=dns_names" \
  -o ct/raw/certspotter.json
if [[ -s ct/raw/certspotter.json ]]; then
  jq -r '.[].dns_names[]?' ct/raw/certspotter.json 2>/dev/null \
    | sed 's/\*\.//g' | tr '[:upper:]' '[:lower:]' | sort -u > ct/certspotter_hosts.txt
fi

# merged CT hostname list (a deliverable on its own + feeds the master list)
cat ct/crtsh_hosts.txt ct/crtsh_pg_hosts.txt ct/certspotter_hosts.txt 2>/dev/null \
  | grep -E "(^|\.)$DOMAIN\$" | sort -u > ct/ct_hostnames.txt
log "CT hostnames: $(wc -l < ct/ct_hostnames.txt 2>/dev/null || echo 0)  -> ct/ct_hostnames.txt"

# =====================================================================
# 3. MERGE PASSIVE + CT -> candidate list
# =====================================================================
cat passive/*.txt ct/ct_hostnames.txt 2>/dev/null \
  | grep -E "(^|\.)$DOMAIN\$" | tr '[:upper:]' '[:lower:]' | sort -u > final/passive_all.txt
log "Passive+CT unique: $(wc -l < final/passive_all.txt) -> final/passive_all.txt"

# =====================================================================
# 4. ACTIVE ENUMERATION (brute force + permutations + active crawl)
# =====================================================================
log "=== Phase 4: active enumeration ==="

# 4a. DNS brute force (puredns preferred, dnsx fallback)
if [[ -f "$WORDLIST" ]]; then
  if have puredns && [[ -f "$RESOLVERS" ]]; then
    log "puredns brute force"
    puredns bruteforce "$WORDLIST" "$DOMAIN" -r "$RESOLVERS" --quiet -w active/puredns_brute.txt 2>/dev/null
  elif have dnsx; then
    log "dnsx brute force"
    dnsx -silent -d "$DOMAIN" -w "$WORDLIST" -o active/dnsx_brute.txt 2>/dev/null
  fi
fi

# 4b. permutations/alterations on what we already found, then resolve
if have gotator; then
  log "gotator permutations"
  gotator -sub final/passive_all.txt -perm "$WORDLIST" -depth 1 -numbers 5 -mindup -adv -md 2>/dev/null \
    | sort -u > active/perms.txt
elif have dnsgen; then
  log "dnsgen permutations"
  dnsgen final/passive_all.txt 2>/dev/null | sort -u > active/perms.txt
fi
if [[ -s active/perms.txt ]]; then
  if have puredns && [[ -f "$RESOLVERS" ]]; then
    puredns resolve active/perms.txt -r "$RESOLVERS" --quiet -w active/perms_resolved.txt 2>/dev/null
  elif have dnsx; then
    dnsx -silent -l active/perms.txt -o active/perms_resolved.txt 2>/dev/null
  fi
fi

# 4c. amass active (brute + resolution)
run amass "amass active" -- amass enum -active -d "$DOMAIN" -o active/amass_active.txt 2>/dev/null

# =====================================================================
# 5. MASTER MERGE + RESOLUTION
# =====================================================================
log "=== Phase 5: merge + resolve ==="
cat final/passive_all.txt active/*.txt 2>/dev/null \
  | grep -E "(^|\.)$DOMAIN\$" | tr '[:upper:]' '[:lower:]' | sort -u > final/subdomains_all.txt
log "ALL unique subdomains: $(wc -l < final/subdomains_all.txt) -> final/subdomains_all.txt"

# resolve to find which actually exist, capture A records
if have dnsx; then
  log "resolving (dnsx)"
  dnsx -silent -l final/subdomains_all.txt -a -resp -o final/subdomains_resolved.txt 2>/dev/null
  awk '{print $1}' final/subdomains_resolved.txt | sort -u > final/subdomains_live_dns.txt
  grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' final/subdomains_resolved.txt | sort -u > final/ips.txt
  log "resolvable: $(wc -l < final/subdomains_live_dns.txt)  unique IPs: $(wc -l < final/ips.txt)"
fi

# =====================================================================
# 6. EXTRA RECON DATA (the stuff people forget)
# =====================================================================
log "=== Phase 6: extra recon ==="

# 6a. live web servers + metadata (title, tech, status, server, IP)
if have httpx; then
  log "httpx (live web + fingerprint)"
  httpx -silent -l final/subdomains_all.txt \
        -title -tech-detect -status-code -web-server -ip -cname -follow-redirects \
        -o web/httpx_full.txt 2>/dev/null
  httpx -silent -l final/subdomains_all.txt -o final/subdomains_live_http.txt 2>/dev/null
  log "live web hosts: $(wc -l < final/subdomains_live_http.txt 2>/dev/null || echo 0) -> final/subdomains_live_http.txt"
fi

# 6b. port scan on resolved IPs
if have naabu; then
  log "naabu (top ports)"
  naabu -silent -l final/subdomains_live_dns.txt -top-ports 1000 -o ports/naabu.txt 2>/dev/null
fi

# 6c. subdomain takeover detection
if have nuclei; then
  log "nuclei (takeover templates)"
  nuclei -silent -l final/subdomains_live_http.txt -tags takeover -o takeover/nuclei_takeover.txt 2>/dev/null
elif have subjack; then
  log "subjack (takeover)"
  subjack -w final/subdomains_live_http.txt -t "$THREADS" -ssl -o takeover/subjack.txt 2>/dev/null
fi

# 6d. ASN / netblock context from the IPs
if have asnmap; then
  log "asnmap (ASN/netblocks)"
  asnmap -silent -f final/ips.txt -o final/asn.txt 2>/dev/null
elif have whois; then
  log "whois ASN lookup"
  while read -r ip; do
    org=$(whois "$ip" 2>/dev/null | grep -iE 'OrgName|netname|descr' | head -1)
    echo "$ip  $org"
  done < final/ips.txt > final/asn.txt
fi

# 6e. screenshots of live web
if have gowitness; then
  log "gowitness screenshots"
  gowitness scan file -f final/subdomains_live_http.txt --screenshot-path screens/ 2>/dev/null
elif have aquatone; then
  log "aquatone screenshots"
  cat final/subdomains_live_http.txt | aquatone -out screens/ 2>/dev/null
fi

# =====================================================================
# 7. SUMMARY
# =====================================================================
END=$(date +%s)
echo
log "================= DONE ($(( (END-START) )) s) ================="
cat <<EOF

Deliverables (in $(pwd)):
  final/subdomains_all.txt        all unique subdomains (passive + CT + active)
  final/subdomains_resolved.txt   resolvable subs with A records
  final/subdomains_live_http.txt  live web servers
  final/ips.txt                   unique resolved IPs
  final/asn.txt                   ASN / netblock context
  ct/ct_hostnames.txt             certificate transparency hostnames (merged)
  ct/raw/                         raw CT JSON (crt.sh, certspotter)
  web/httpx_full.txt              per-host title / tech / status / server
  ports/naabu.txt                 open ports
  takeover/                       subdomain takeover findings
  screens/                        screenshots of live hosts

Counts:
  all subdomains : $(wc -l < final/subdomains_all.txt 2>/dev/null || echo 0)
  CT hostnames   : $(wc -l < ct/ct_hostnames.txt 2>/dev/null || echo 0)
  resolvable     : $(wc -l < final/subdomains_live_dns.txt 2>/dev/null || echo 0)
  live web       : $(wc -l < final/subdomains_live_http.txt 2>/dev/null || echo 0)
  unique IPs     : $(wc -l < final/ips.txt 2>/dev/null || echo 0)
EOF
