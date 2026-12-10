# IP Scanner — rozszerzony skaner IP

Aplikacja webowa (TypeScript + Vite) działająca jak rozszerzony nmap dla adresów IP/IPv6.
Wpisujesz IP lub domenę i dostajesz: geolokalizację, ASN/ISP, WHOIS/RDAP, reverse DNS, wykrywanie proxy/VPN/hostingu itd.

## Co pokazuje skaner

- **Podsumowanie celu** — najważniejsze fakty w jednej karcie na górze (IP, PTR, kraj, ASN/operator, prefix, RIR, abuse, ryzyko, technologie + wersje, tytuł i finalny URL strony, metody HTTP, WAF/CDN, otwarte porty, usługi, CVE/CPE, KEV, SRV, well-known, liczba domen na IP, pulsy OTX, peering, dane domeny, e-mail, TLS).
- **Attack surface — dla pentestera** — zwarta karta z portami i usługami, wersjami aplikacji, finalnym URL-em i tytułem strony, metodami HTTP, WAF/CDN, słabymi flagami cookies, brakującymi nagłówkami bezpieczeństwa, rekordami SRV/HTTPS/TLSA, plikami well-known i najważniejszymi CVE (KEV/CVSS/EPSS).
- **Aplikacje / technologie i wersje** — fingerprint z nagłówków HTTP (Server, X-Powered-By, ASP.NET, generatory CMS, CDN), cookies, CPE z Shodana, rekordów MX/SPF, weryfikacji TXT oraz HackerTarget WhatWeb. Wersje są wyciągane i grupowane, gotowe pod pentest.
- **Nagłówki HTTP / aplikacja** — pełny zestaw nagłówków odpowiedzi, banner serwera, framework, Set-Cookie, analiza flag cookies (Secure/HttpOnly/SameSite), wykrywanie WAF/CDN oraz ocena nagłówków bezpieczeństwa (CSP, HSTS, X-Frame-Options itd.).
- **Otwarte porty — interpretacja** — lista portów z nazwami usług (web, zdalny dostęp, bazy/cache, Docker/K8s, monitoring), podział na kategorie ryzyka, wykryte wersje aplikacji oraz licznik CVE.
- **CVE dopasowane do aplikacji (CPE → NVD/CIRCL)** — automatyczne mapowanie wykrytych produktów i wersji na realne CVE z NVD, z fallbackiem do wyszukiwarki CIRCL, gdy NVD nie zwróci wyników.
- **CVE — priorytetyzacja (CVSS / EPSS / KEV)** — CVSS, EPSS i oznaczenie CISA KEV (na podstawie rekordów CIRCL/CVE.org), z linkami do NVD i CVE.org.
- **End-of-Life / aktualność wersji** — weryfikacja wykrytych wersji w endoflife.date: czy cykl jest wspierany, data EOL i najnowsza łatka w cyklu.
- **AXFR / punkty wejścia** — test otwartego transferu strefy DNS oraz linki wewnętrzne i zewnętrzne z HackerTarget (pagelinks).
- **BGP / routing** — RIPEstat (prefix, status routingu, widoczność RIS, origins, more/less specifics, RPKI, sąsiedzi ASN, kontakty abuse) oraz Team Cymru przez Google DoH.
- **Peering** — PeeringDB (typ sieci, ruch, prefiksy, IX-y i facility wraz z prędkościami portów).
- **Reputacja / zagrożenia** — AlienVault OTX (pulsy, malware, adwersarze, tagi, walidacja Tor), IPQuery, DNSBL, StopForumSpam, status węzła Tor.
- **Passive DNS / OSINT** — reverse IP oraz subdomeny z HackerTarget, certyfikaty z crt.sh i certspotter.
- **Domena / e-mail / TLS** — RDAP, rekordy DNS A/AAAA/MX/TXT/NS/CAA/SOA/SRV/HTTPS/TLSA, SPF/DMARC/DKIM/MTA-STS/BIMI, dostawcy poczty i weryfikacje SaaS, certyfikat TLS (wystawca, ważność, SAN), pliki `/.well-known/*` (OpenID/OAuth, assetlinks, apple-app-site-association) i sitemap.
- **Linki do dalszej analizy** — Shodan, Censys, VirusTotal, AbuseIPDB, GreyNoise, URLScan, BGP.tools, PeeringDB, crt.sh, SecurityTrails, MXToolbox, NVD, CVE.org, CISA KEV.

Wszystko działa po stronie przeglądarki, wyłącznie na **darmowych źródłach bez żadnego klucza API** i z włączonym CORS. Dane z API są escapowane przy renderowaniu (ochrona przed XSS).

### Źródła (wszystkie bez klucza API)

Shodan InternetDB, RIPEstat, Team Cymru (DNS), ip.guide, BGPView, PeeringDB, IPQuery, AlienVault OTX (publiczny endpoint), DNSBL (Spamhaus ZEN/DBL, SpamCop, Barracuda, UCEPROTECT, PSBL, S5H, DroneBL, EFnet, SURBL, URIBL), StopForumSpam, Tor (exit list + Onionoo), HackerTarget (reverse IP, subdomeny, nagłówki HTTP, WhatWeb, pagelinks, AXFR), crt.sh, certspotter, RDAP.org, Google DoH (A/AAAA/MX/TXT/NS/CAA/SOA/SRV/HTTPS/TLSA), NVD, CIRCL CVE Search, CVE.org (MITRE CVE Services), endoflife.date, FIRST.org EPSS, Wayback Machine, ipapi.co, ipwho.is, ipinfo.io, seeip.org, ipwhois.app, freeipapi.com, iplocate.io, ipapi.is, ip2c.org.

DNSBL wyników nie traktujemy jako „czysty / zły” bezwarunkowo: karta rozróżnia brak wpisu, wpis i brak wiarygodnej odpowiedzi resolvera. SORBS pomijamy, ponieważ usługa została wyłączona w 2024 r.

> Zasada projektu: **nie używamy żadnych płatnych API ani kluczy** (także „demo"/„test"). Każde źródło działa bez rejestracji; jeśli któreś chwilowo nie odpowiada, skaner pokazuje to w karcie i korzysta z pozostałych.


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
