#!/bin/bash
# WebEngine Security Audit Script
# Sprawdza logi pod kątem prób eksploitacji znalezionych podatności
# Uruchom jako: bash security_audit.sh [sciezka_do_logu_access]

LOG=${1:-/var/log/apache2/access.log}
if [ ! -f "$LOG" ]; then
    LOG=${1:-/var/log/nginx/access.log}
fi

echo "========================================"
echo " WebEngine Security Log Audit"
echo " Log: $LOG"
echo " Data: $(date)"
echo "========================================"

if [ ! -f "$LOG" ]; then
    echo "[!] Nie znaleziono pliku logu: $LOG"
    echo "    Podaj sciezke: bash security_audit.sh /sciezka/do/access.log"
    exit 1
fi

echo ""
echo "--- [1] XSS w searchaccount.php ---"
echo "Szukam payload: <script>, onerror, javascript:, alert("
grep -i "searchaccount\|search_request" "$LOG" | \
    grep -iE "(<script|onerror|javascript:|alert\(|document\.cookie|fetch\(|xmlhttprequest)" | \
    awk '{print $1, $4, $7}' | head -20

echo ""
echo "--- [2] Proby CSRF / wielokrotne zmiany hasla ---"
echo "POST na mypassword w krotkim czasie (podejrzana aktywnosc):"
grep -i "POST.*mypassword" "$LOG" | \
    awk '{print $1, $4, $6, $7}' | \
    sort | uniq -c | sort -rn | head -20

echo ""
echo "--- [3] Proby odgadniecia tokena odzyskiwania konta ---"
echo "Requesty do verifyemail z roznym ac= (brute force):"
grep -i "verifyemail.*ac=" "$LOG" | \
    awk '{print $1}' | sort | uniq -c | sort -rn | head -20

echo ""
echo "--- [4] Podejrzane User-Agenty (narzedzia hakerskie) ---"
grep -iE "(sqlmap|nikto|nmap|acunetix|burpsuite|masscan|zgrab|nuclei|dirbuster|gobuster|wfuzz|hydra|curl.*scan)" "$LOG" | \
    awk '{print $1, $12}' | sort | uniq -c | sort -rn | head -20

echo ""
echo "--- [5] Skanowanie sciezek admincp ---"
echo "Requesty do /admincp/ z zewnatrz:"
grep -i "GET.*admincp" "$LOG" | \
    awk '{print $1, $7}' | sort | uniq -c | sort -rn | head -20

echo ""
echo "--- [6] Proby SQL Injection ---"
grep -iE "(union.*select|select.*from|insert.*into|drop.*table|' or '|--$|; --)" "$LOG" | \
    awk '{print $1, $7}' | head -20

echo ""
echo "--- [7] TOP 10 IP z najwieksza liczba requestow ---"
awk '{print $1}' "$LOG" | sort | uniq -c | sort -rn | head -10

echo ""
echo "--- [8] Requesty 4xx/5xx (bledne/atakowane endpointy) ---"
awk '$9 ~ /^[45]/' "$LOG" | \
    awk '{print $9, $7}' | sort | uniq -c | sort -rn | head -20

echo ""
echo "========================================"
echo " Koniec audytu"
echo "========================================"
