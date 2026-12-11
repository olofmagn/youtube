# Recon & Enumeration Playbook

A repeatable web-recon workflow: subdomain discovery → liveness → port and
JS/path collection → secret scanning, fuzzing, and templated checks.

## Requirements

**Tools:** `subfinder`, `httpx`, `naabu`, `katana`, `gau`, `uro`, `anew`,
`jq`, `dirsearch`, `ffuf`, `nuclei`, `gf`, `Gxss`, `dalfox`, `jsleak`, `crt.sh`
[`SecretFinder`](https://github.com/m4ll0k/SecretFinder), and a Chrome/Chromium
install for screenshots.

**Inputs:** a `domains.txt` with one root domain per line.

```bash
mkdir target && cd target
# domains.txt → one apex domain per line, e.g.
#   example.com
#   example.org
```

---

## 1. Subdomain enumeration

Collect subdomains from passive sources and certificate transparency, then
merge into a single deduplicated list.

```bash
subfinder -dL domains.txt -all | anew subdomains.txt
crt.sh -l domains.txt -q | anew subdomains.txt
```

## 2. Liveness & screenshots

Probe which hosts respond over HTTP(S) and then grab screenshots for a quick
visual triage.

```bash
cat subdomains.txt | httpx -silent | anew subdomains_alive.txt
cat subdomains_alive.txt | httpx -screenshot -silent -system-chrome
```

## 3. Port scanning

Resolve live hosts to unique IPs and then scan the top 100 ports and check for potential vulnerabilities.

```bash
httpx -l subdomains_alive.txt -ip -silent \
  | sed -nE 's/.*\[([0-9.]+)\].*/\1/p' \
  | sort -u > ips.txt

naabu -l ips.txt -top-ports 100 -rate 1500 -silent -o naabu.txt

while IFS=: read -r ip port; do
  nmap -sT -sV --version-all --script "vuln,default" --script-timeout 2m \
    --open --reason -T4 -Pn -p "$port" "$ip" -oX "nmap_${ip}_${port}.xml"
done < naabu.txt

for f in nmap_*.xml; do ./nmap-parse-output/nmap-parse-output "$f" html; done > scan.html
```

## 4. JavaScript collection

Gather JS URLs from passive (`gau`) and active (`katana`) crawling and keep only
those that return `200`.

```bash
cat subdomains_alive.txt | katana -d 3 | grep -E "\.js$" | anew katana_js.txt
cat katana_js.txt | httpx -mc 200 -silent | anew jsfiles.txt
```

## 5. Path / endpoint collection

Harvest URLs and endpoints for later pattern matching and fuzzing.

```bash
cat subdomains_alive.txt | katana -d 5 | anew patternhunt.txt

# Combined pool used by the pattern-hunt and XSS
cat katana_paths.txt | anew patternhunt.txt
```

## 6. Secret scanning

Scan collected JS for hardcoded secrets, API keys, and tokens.

```bash
cat jsfiles.txt | while read -r url; do
  python3 ~/Projects/SecretFinder/SecretFinder.py -i "$url" -o cli | anew secret.txt
done

cat jsfiles.txt | jsleak -s -l -k | tee jsleak.txt
```

## 7. Content discovery / fuzzing

Brute-force directories and backup files.

```bash
dirsearch -l subdomains_alive.txt \
  -x 500,502,429,404,400 -R 5 --random-agent -F \
  -o directory.txt \
  -w onelistforallshort.txt

ffuf -w subdomains_alive.txt:SUB \
     -w backup_files_only.txt:FILE \
     -u https://SUB/FILE -ac -mc 200 -rate 50 -fs 0 -c -o output.txt
```

## 8. Nuclei

Run templated checks against JS, hosts, and open ports.

```bash
# Exposures in live JS
cat jsfiles.txt | httpx -mc 200 -silent \
  | nuclei -t ~/Projects/nuclei-templates/http/exposure/ -c 30 \
  | anew nucleifindings.txt

# CVEs across JS, hosts, and naabu ports
cat jsfiles.txt | nuclei -tags cve -s medium,high,critical | anew nucleifindings.txt
cat ips.txt     | nuclei -tags cve -s medium,high,critical | anew nucleifindings.txt
cat naabu.txt   | nuclei -tags cve -s medium,high,critical | anew nucleifindings.txt
```


## 9. Pattern hunting

Bucket the URL pool by likely vulnerability class for manual review.

```bash
cat patternhunt.txt | gf xss | anew xsshunt.txt
cat patternhunt.txt | gf rce | anew rcehunt.txt
cat patternhunt.txt | gf idor | anew idorhunt.txt
cat patternhunt.txt | gf sqli | anew sqlihunt.txt
cat patternhunt.txt | gf lfi  | anew lfihunt.txt
cat patternhunt.txt | gf redirect | anew redirecthunt.txt
cat patternhunt.txt | gf ssrf | anew ssrfhunt.txt
cat patternhunt.txt | gf ssti | anew sstihunt.txt
cat patternhunt.txt | gf debug_logic | anew debug_logichunt.txt
```

## 10. Test for XSS

Crawl, filter for XSS-prone parameters, reflect-check, and scan.

```bash
cat patternhunt.txt | gf xss | uro | dalfox pipe | anew xss_output_dalfox.txt
```

---

## Output map

| File | Contents |
|---|---|
| `subdomains.txt` | All discovered subdomains |
| `subdomains_alive.txt` | Hosts responding over HTTP(S) |
| `ips.txt` / `naabu.txt` | Unique IPs / open ports |
| `jsfiles.txt` | Live JavaScript URLs |
| `gau_paths.txt`, `katana_paths.txt`, `patternhunt.txt` | Collected URLs |
| `secret.txt`, `jsleak.txt` | Secret-scan results |
| `directory.txt`, `output.txt` | Fuzzing hits |
| `nucleifindings.txt` | Nuclei findings |
| `*hunt.txt`, `xss_output_dalfox.txt` | Pattern-matched candidates |
