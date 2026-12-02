#!/usr/bin/env bash
#
# install.sh — dependencies for recon-subenum.sh
# Tested on Kali / Debian-based. Re-runnable.

set -e

echo "[+] apt packages (seclists, jq, whois, massdns)"
sudo apt update
sudo apt install -y seclists jq whois massdns curl

echo "[+] fresh resolvers -> ~/resolvers.txt"
wget -qO "$HOME/resolvers.txt" \
  https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt

if command -v go >/dev/null 2>&1; then
  echo "[+] ProjectDiscovery toolchain via pdtm"
  go install github.com/projectdiscovery/pdtm/cmd/pdtm@latest
  "$(go env GOPATH)/bin/pdtm" -ia   # installs subfinder, dnsx, httpx, naabu, nuclei, asnmap, chaos

  echo "[+] remaining Go tools"
  go install github.com/tomnomnom/assetfinder@latest
  go install github.com/tomnomnom/waybackurls@latest
  go install github.com/lc/gau/v2/cmd/gau@latest
  go install github.com/d3mondev/puredns/v2@latest
  go install github.com/Josue87/gotator@latest
  go install github.com/gwen001/github-subdomains@latest
  go install github.com/owasp-amass/amass/v4/...@master
  go install github.com/sensepost/gowitness@latest
else
  echo "[!] Go not found — install golang then re-run for subfinder/dnsx/httpx/etc:"
  echo "    sudo apt install -y golang-go"
fi

echo "[+] done. Ensure \$(go env GOPATH)/bin is on your PATH:"
echo "    export PATH=\"\$PATH:\$(go env GOPATH)/bin\""
