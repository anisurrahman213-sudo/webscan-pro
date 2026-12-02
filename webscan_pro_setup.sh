#!/bin/bash
# WebScan Pro — API Key Setup
# Saves keys to ~/.bashrc permanently

GREEN='\033[92m'
YELLOW='\033[93m'
CYAN='\033[96m'
BOLD='\033[1m'
RESET='\033[0m'

echo ""
echo -e "${BOLD}${CYAN}=================================================${RESET}"
echo -e "${BOLD}${CYAN}   WebScan Pro — API Key Setup${RESET}"
echo -e "${BOLD}${CYAN}=================================================${RESET}"
echo -e "  Keys will be saved to ${YELLOW}~/.bashrc${RESET} (permanent)"
echo ""

# Remove old entries first
sed -i '/^# WebScan Pro API Keys/,/^# END WebScan Pro/d' ~/.bashrc

declare -A KEYS
declare -A NAMES

NAMES[VT_API_KEY]="VirusTotal"
NAMES[SHODAN_API_KEY]="Shodan"
NAMES[ABUSEIPDB_KEY]="AbuseIPDB"
NAMES[URLSCAN_KEY]="URLScan.io"
NAMES[ANTHROPIC_API_KEY]="Claude AI (Anthropic)"

ORDER="VT_API_KEY SHODAN_API_KEY ABUSEIPDB_KEY URLSCAN_KEY ANTHROPIC_API_KEY"

declare -A VALUES

for VAR in $ORDER; do
    echo -e "  ${BOLD}${NAMES[$VAR]}${RESET}"
    read -s -p "  → Enter key (hidden): " val
    echo ""
    if [ -n "$val" ]; then
        VALUES[$VAR]="$val"
        echo -e "    ${GREEN}✓ Set${RESET}"
    else
        echo -e "    ${YELLOW}○ Skipped${RESET}"
    fi
    echo ""
done

# Write to ~/.bashrc
{
    echo "# WebScan Pro API Keys"
    for VAR in $ORDER; do
        if [ -n "${VALUES[$VAR]}" ]; then
            echo "export $VAR=\"${VALUES[$VAR]}\""
        fi
    done
    echo "# END WebScan Pro"
} >> ~/.bashrc

# Apply to current session
for VAR in $ORDER; do
    if [ -n "${VALUES[$VAR]}" ]; then
        export "$VAR"="${VALUES[$VAR]}"
    fi
done

echo -e "${BOLD}─────────────────────────────────────────────${RESET}"
echo -e "${BOLD}  Summary${RESET}"
echo -e "─────────────────────────────────────────────"
for VAR in $ORDER; do
    if [ -n "${VALUES[$VAR]}" ]; then
        echo -e "  ${GREEN}✓${RESET} ${NAMES[$VAR]}"
    else
        echo -e "  ${YELLOW}○${RESET} ${NAMES[$VAR]} (not set)"
    fi
done
echo ""
echo -e "  ${GREEN}✓ Keys saved to ~/.bashrc${RESET}"
echo -e "  Now run: ${CYAN}cd ~/webscan-pro && python3 webscan_pro.py https://promptseonest.com${RESET}"
echo ""
