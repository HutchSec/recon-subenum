# recon-subenum

Aggregated subdomain enumeration for a single domain. Runs every passive and active
source you have installed, pulls certificate transparency logs into their own output,
resolves and probes the results, and collects supporting recon data (live web, IPs,
ASN, open ports, takeover checks, screenshots).

Any tool that is not installed is skipped with a notice. The script never hard-fails
on a missing binary.

## Output

```
recon_<domain>/
  final/subdomains_all.txt        all unique subdomains (passive + CT + active)
  final/subdomains_resolved.txt   resolvable subdomains with A records
  final/subdomains_live_http.txt  live web servers
  final/ips.txt                   unique resolved IPs
  final/asn.txt                   ASN / netblock context
  ct/ct_hostnames.txt             merged certificate transparency hostnames
  ct/raw/                         raw CT JSON (crt.sh, certspotter)
  web/httpx_full.txt              per-host title / tech / status / server / IP
  ports/naabu.txt                 open ports
  takeover/                       subdomain takeover findings
  screens/                        screenshots of live hosts
  passive/  active/               per-tool raw output
```

## Requirements

Core: `bash`, `curl`, `jq`. Optional `psql` for the crt.sh Postgres fallback.

Enumeration tools (all optional):

| Phase    | Tools |
|----------|-------|
| Passive  | subfinder, assetfinder, amass, findomain, github-subdomains, chaos, gau, waybackurls |
| CT logs  | crt.sh (JSON + Postgres), certspotter (curl/jq only) |
| Active   | puredns/massdns, dnsx, gotator or dnsgen, amass |
| Validate | dnsx, httpx |
| Extra    | naabu, nuclei or subjack, asnmap, gowitness or aquatone |

## Install

```bash
./install.sh            # SecLists, resolvers, and ProjectDiscovery tools
```

Or manually:

```bash
sudo apt install -y seclists jq
wget -qO ~/resolvers.txt https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt
# ProjectDiscovery toolchain (subfinder, dnsx, httpx, naabu, nuclei, asnmap, chaos):
go install github.com/projectdiscovery/pdtm/cmd/pdtm@latest && pdtm -ia
```

## Usage

```bash
chmod +x recon-subenum.sh
./recon-subenum.sh example.com [output_dir]
```

## Configuration

Set via environment variable:

```bash
GITHUB_TOKEN=ghp_xxx     # enables github-subdomains
CHAOS_KEY=xxxx           # enables chaos
WORDLIST=/path/to/wordlist.txt      # default: SecLists subdomains-top1million-110000
RESOLVERS=/path/to/resolvers.txt    # default: ./resolvers.txt
THREADS=50
```

Example:

```bash
GITHUB_TOKEN=ghp_xxx RESOLVERS=~/resolvers.txt ./recon-subenum.sh example.com
```

## Authorization

Passive phases query third-party data only. Active phases (DNS brute force, resolution,
port scanning, HTTP probing, screenshots) send traffic to the target and its hosts. Run
them only against systems you are explicitly authorized to test.

## License

MIT. See [LICENSE](LICENSE).
