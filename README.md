# IP Scanner — rozszerzony skaner IP

Aplikacja webowa (TypeScript + Vite) działająca jak rozszerzony nmap dla adresów IP/IPv6.
Wpisujesz IP lub domenę i dostajesz: geolokalizację, ASN/ISP, WHOIS/RDAP, reverse DNS, wykrywanie proxy/VPN/hostingu itd.

## Co pokazuje skaner

- **Podsumowanie celu** — najważniejsze fakty w jednej karcie na górze (IP, PTR, kraj, ASN/operator, prefix, RIR, abuse, ryzyko, otwarte porty, CVE, liczba domen na IP, pulsy OTX, peering, dane domeny).
- **BGP / routing** — RIPEstat (prefix, status routingu, widoczność RIS, origins, more/less specifics, RPKI, sąsiedzi ASN, kontakty abuse) oraz Team Cymru przez Google DoH (pochodzenie ASN, nazwa i rejestr ASN).
- **Peering** — PeeringDB (typ sieci, ruch, prefiksy, IX-y i facility wraz z prędkościami portów).
- **Reputacja / zagrożenia** — AlienVault OTX (pulsy, malware, adwersarze, tagi, walidacja Tor) oraz IPQuery (VPN/Tor/Proxy/Datacenter/Mobile, risk score).
- **Passive DNS / OSINT** — reverse IP oraz subdomeny z HackerTarget, certyfikaty z crt.sh.
- **Domena** — RDAP (rejestrator, daty, status, nameservery, DNSSEC), rekordy DNS A/AAAA/MX/TXT/NS/CAA/SOA i DMARC.
- **Linki do dalszej analizy** — Shodan, Censys, VirusTotal, AbuseIPDB, GreyNoise, URLScan, BGP.tools, PeeringDB, crt.sh, SecurityTrails, MXToolbox.
- **Klasyczne źródła geo / hosta** — ipapi.co, ip-api.com, ipwho.is, ipinfo.io, geojs.io, ipapi.is, Shodan InternetDB i inne.

Wszystko działa po stronie przeglądarki, wyłącznie na darmowych źródłach bez kluczy API i z włączonym CORS. Dane z API są escapowane przy renderowaniu (ochrona przed XSS).

## Uruchomienie

```bash
npm install
npm run dev
```

## Budowanie

```bash
npm run build
```

## Jak stworzyć repozytorium na GitHubie

1. Zaloguj się na github.com i kliknij **New repository**.
2. Nazwa np. `ip-scanner`, wybierz Public/Private, **nie** dodawaj README (mamy już).
3. W terminalu w folderze projektu:

```bash
git init
git add .
git commit -m "Initial commit: IP scanner"
git branch -M main
git remote add origin https://github.com/<twoj-login>/ip-scanner.git
git push -u origin main
```

4. (Opcjonalnie) Włącz GitHub Pages: Settings → Pages → Source: GitHub Actions lub branch `main`/`/dist` — dla Vite najlepiej użyć akcji `actions/deploy-pages`.

> Uwaga: brak `gh` CLI w tym środowisku, więc repo trzeba utworzyć ręcznie przez stronę GitHub (lub zainstalować GitHub CLI).