#!/usr/bin/env bash
# What an intruder does after landing on a staff laptop: look around, find
# servers, try a few passwords. Every target here is an OpenCanary decoy, so
# each step should show up in HoneyDash as an "Internal Decoy Contact" alert.
set -u

STAFF_NET=${STAFF_NET:-10.66.10.0/24}
SERVER_NET=${SERVER_NET:-10.66.20.0/24}
# Never touch the bridge addresses, in case Docker gave the host one.
EXCLUDE=${EXCLUDE:-10.66.10.1,10.66.20.1}
PAUSE=${PAUSE:-2}

step() { printf '\n\033[1;33m==> %s\033[0m\n' "$*"; sleep "$PAUSE"; }
quiet() { "$@" >/dev/null 2>&1 || true; }

step "1/6  Where am I?"
hostname
ip -brief -4 address show | grep -v '^lo'

step "2/6  Which machines are on the staff and server networks? (ARP sweep)"
mapfile -t HOSTS < <(nmap -sn -n --exclude "$EXCLUDE" "$STAFF_NET" "$SERVER_NET" -oG - \
    | awk '/Status: Up/ {print $2}' | grep -vxF -f <(hostname -I | tr ' ' '\n' | sed '/^$/d'))
printf '  found %s\n' "${HOSTS[@]:-nothing}"
[ "${#HOSTS[@]}" -gt 0 ] || { echo "No hosts found; is the lab running?"; exit 1; }

step "3/6  What do they run? (port and version scan)"
nmap -sS -sV --version-light -n -Pn --open -p 21,22,23,80,139,443,445,1433,3306,3389,5432,6379 "${HOSTS[@]}" \
    | grep -E '^(Nmap scan report|[0-9]+/tcp)'

NAS=$(nmap -n -Pn -p 80 --open -oG - "${HOSTS[@]}" | awk '/80\/open/ {print $2; exit}')
DB=$(nmap -n -Pn -p 22 --open -oG - "${HOSTS[@]}" | awk '/22\/open/ {print $2; exit}')

if [ -n "$NAS" ]; then
    step "4/6  A NAS login page on $NAS: try the default passwords"
    curl -s -o /dev/null -w '  GET  /            -> %{http_code}\n' "http://$NAS/"
    for cred in admin:admin admin:password admin:Passw0rd!; do
        curl -s -o /dev/null -w "  POST /index.html  ${cred%%:*} / ${cred#*:} -> %{http_code}\n" \
            --data-urlencode "username=${cred%%:*}" --data-urlencode "password=${cred#*:}" \
            "http://$NAS/index.html"
    done
    for cred in anonymous:guest@ backup:backup; do
        echo "  FTP  ${cred%%:*} / ${cred#*:}"
        quiet curl -s --max-time 5 --user "$cred" "ftp://$NAS/"
    done
fi

if [ -n "$DB" ]; then
    step "5/6  A database server on $DB: SSH and MySQL logins"
    for cred in root:toor admin:admin svc_backup:Backup2026! deploy:deploy; do
        echo "  SSH   ${cred%%:*} / ${cred#*:}"
        quiet sshpass -p "${cred#*:}" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o PreferredAuthentications=password -o PubkeyAuthentication=no -o ConnectTimeout=5 \
            -o NumberOfPasswordPrompts=1 "${cred%%:*}@$DB" true
    done
    for cred in root:root root:Summer2026; do
        echo "  MySQL ${cred%%:*} / ${cred#*:}"
        quiet mariadb --connect-timeout=5 --skip-ssl -h "$DB" -u "${cred%%:*}" -p"${cred#*:}" -e 'SELECT 1'
    done

    step "6/6  An open Redis on $DB: look inside"
    printf 'INFO server\r\nCONFIG GET dir\r\nKEYS *\r\nQUIT\r\n' | nc -w 3 "$DB" 6379 | head -5
fi

printf '\n\033[1;32mDone.\033[0m Open HoneyDash: every step above should be an alert from an internal decoy.\n'
