# IP Scanner — rozszerzony skaner IP

Aplikacja webowa (TypeScript + Vite) działająca jak rozszerzony nmap dla adresów IP/IPv6.
Wpisujesz IP lub domenę i dostajesz: geolokalizację, ASN/ISP, WHOIS/RDAP, reverse DNS, wykrywanie proxy/VPN/hostingu itd.

## Co pokazuje skaner

- **Podsumowanie celu** — najważniejsze fakty w jednej karcie na górze (IP, PTR, kraj, ASN/operator, prefix, RIR, abuse, ryzyko, indeks DNSBL i powierzchnia ataku, technologie + wersje, tytuł i finalny URL strony, metody HTTP, WAF/CDN, otwarte porty, usługi, CVE/CPE, KEV, SRV, well-known, DNSSEC, SPF lookup, MTA-STS/BIMI, liczba domen na IP, pulsy i historia HTTP OTX, ścieżki/upstreamy BGP, peering, dane domeny, e-mail, TLS).
- **Attack surface — dla pentestera** — profesjonalny raport pentesterski: podsumowanie wykonawcze (główne wektory wejścia celu), ocena powierzchni, infrastruktura, porty z komendami weryfikacji nmap/curl/nc dla usług krytycznych/wysokich, aplikacja webowa, DNS/subdomeny/TLS, sekcja „Podatności i exploity” z opisami CVE (CWE/data/EPSS), PoC wskazanymi w referencjach CVE oraz linkami do exploitów dopasowanych do wersji (Exploit-DB, GitHub PoC, Packet Storm, Rapid7/Metasploit, GitHub Advisory DB, Tenable) wraz z komendą `searchsploit <CVE>`, dalej „🎯 Kolejność działań pentestera”, metodologia/źródła i zasady bezpieczeństwa PoC (RoE), playbook per usługa (test → narzędzie → dowód), sekcja dowodów (evidence), inwentarz celu (hosty/usługi), rekomendacje naprawcze dla właściciela, flaga dostępności PoC przy każdym CVE („PoC: TAK w referencjach / brak w refs”) i legenda interpretacji CVSS/EPSS/KEV/CWE, porównanie z poprzednim skanem tego samego celu (sygnatura w localStorage przeglądarki: delta oceny, nowych/zamkniętych portów, nowych CVE/KEV, takeover, paneli, EOL/WP), rozbicie oceny powierzchni na składowe punktowe wg kategorii, nazwy cookies z odpowiedzi HTTP, SAN-y certyfikatu TLS i zakres lat archiwum Wayback, biblioteki JS/CSS z wersją w nazwie pliku (np. jquery 3.6.0) oraz wyjaśnienia znaczenia każdego brakującego nagłówka bezpieczeństwa, wiersz komend terminalowych (curl/dig/openssl/nmap pod konkretne sygnały), rozkład severity CVE, wiek publikacji każdego CVE, checklist dopasowania exploita do wersji, przyciski „📋 Kopiuj raport tekstowy” oraz „⬇ Pobierz raport (.txt/.md/.html)” u góry karty (osobny, stylowany dokument HTML z linkami), klikalne CWE (MITRE) i percentyl EPSS przy CVE, sekcja „🧪 Burp Suite” (Scope → HTTP history → Repeater/Intruder, testy Collaborator/OOB i podmiany tokenów, surowe szablony żądań CORS/metod HTTP) oraz szybkie testy: ocena powierzchni ataku, infrastruktura i ASN, porty pogrupowane po kategorii z ryzykiem i produktami, adresy web oraz panele administracyjne, aplikacja webowa (serwer, CDN/WAF, metody, ocena nagłówków, cookies, formularze, ryzyka/zależności frontendu z HTML, endpointy/API, zasoby, nagłówki H1–H3, JSON-LD, manifest, hosty skryptów, source maps, sekrety w HTML, wersje aplikacji z EOL i statusem WordPress, linki), DNS/subdomeny/TLS (NS, SPF/DMARC/DKIM, SRV, HTTPS/TLSA, wildcard, potwierdzone i podejrzane takeover, delegacje NS, well-known, robots, AXFR), podatności (CPE/CVE/KEV), OSINT/reputacja (passive DNS/URL/malware OTX, autorzy/kraje/branże, ATT&CK i referencje pulsów, wpisy DNSBL z kodami, chronologia originów BGP, operatorzy originów i flapping, originy LG) oraz lista „szybkich testów”.
- **Priorytety (dane pasywne)** — numerowana lista posortowana po severity (krytyczny → informacyjny) z konkretnym działaniem, opisem CVE (CVSS/severity/EPSS/CWE/data publikacji/tytuł), klikalnymi linkami do exploitów dla CVE/KEV/wersji aplikacji (Exploit-DB, GitHub PoC, Packet Storm, Rapid7/Metasploit, GitHub Advisory DB, Tenable — gotowe payloady dopasowane do wersji produktu + `searchsploit <CVE>`) oraz podpowiedzią Burp Suite przy każdym sygnale (Repeater/Intruder/HTTP history/Origin/cookies): potwierdzony/podejrzany takeover, AXFR, KEV/CVE, ryzykowne porty, sekrety w HTML i source maps, ryzyka frontendu w HTML (formularz z hasłem do obcego hosta, `<base href>`, iframe, `target=_blank`, autocomplete haseł), wersje po EOL i nieaktualne wtyczki/motywy WordPress, blacklisty z dekodowaniem kodów i indeks DNSBL, cookies sesyjne, CORS, ujawnienia w nagłówkach, metody HTTP, DMARC/SPF, nagłówki, wygasłe certyfikaty, MOAS/zmiany originów BGP, flapping i niezgodność LG, zagrożenia OTX, endpointy i rekonesans.
- **Aplikacje / technologie i wersje** — fingerprint z nagłówków HTTP (Server, X-Powered-By, ASP.NET, generatory CMS, CDN), cookies, CPE z Shodana, rekordów MX/SPF, weryfikacji TXT oraz HackerTarget WhatWeb. Karta pokazuje źródła wykryć, produkty z wersją do weryfikacji CVE/EOL, status EOL (endoflife.date), mapowanie CPE→NVD, wersje wtyczek/motywów WordPress z `?ver=` wraz z porównaniem do katalogu wordpress.org, produkty bez wersji, konflikty wersji, dowody fingerprintu i kolejność weryfikacji.
- **Nagłówki HTTP / aplikacja** — pełny zestaw nagłówków odpowiedzi, banner serwera, framework, Set-Cookie, analiza flag cookies (Secure/HttpOnly/SameSite/Partitioned/Priority), wykrywanie WAF/CDN, ocena A–E nagłówków bezpieczeństwa (CSP, HSTS, X-Frame-Options itd.), analiza CORS, nagłówki ujawniające wersje/hosty wewnętrzne oraz analiza HTML: meta description/keywords/robots/canonical/autor/refresh, favicon, Open Graph, nagłówki H1–H3, JSON-LD, manifest, formularze i pola (także ukryte), skrypty inline/iframe, handlery zdarzeń, komentarze, e-maile, endpointy/API, zasoby JS/CSS, hosty skryptów zewnętrznych, source maps, linki wewnętrzne i zewnętrzne. Dodatkowo wykrywa potencjalne sekrety/tokeny w HTML (zredagowane) oraz ryzyka i zależności frontendu (formularz z polem hasła wysyłający dane do obcego hosta, zewnętrzny `<base href>`, zewnętrzne iframe, `target="_blank"` bez `noopener`, preconnect/dns-prefetch do obcych hostów, `autocomplete="on"` na polach hasła) i zapisuje je jako tropy do ręcznej weryfikacji.
- **Otwarte porty — interpretacja** — lista portów z nazwami usług (web, zdalny dostęp, bazy/cache, Docker/K8s, monitoring), podział na kategorie ryzyka, procent portów o podwyższonym ryzyku, notatki, priorytet ataku z komendami weryfikacyjnymi (nmap/curl/nc/smbclient), ekspozycja administracyjna i danych, adresy web, wykryte wersje aplikacji, licznik CVE/KEV, korelacja z innymi sygnałami (panele, WAF/CDN, takeover, DNSBL, nagłówki) oraz konkretne kroki ograniczenia ekspozycji.
- **CVE dopasowane do aplikacji (CPE → NVD/CIRCL)** — automatyczne mapowanie wykrytych produktów i wersji na realne CVE z NVD, z fallbackiem do wyszukiwarki CIRCL, gdy NVD nie zwróci wyników.
- **CVE — priorytetyzacja (CVSS / EPSS / KEV)** — CVSS, EPSS i oznaczenie CISA KEV (na podstawie rekordów CIRCL/CVE.org), z linkami do NVD, CVE.org, Exploit-DB, GitHub PoC, Packet Storm, Rapid7/Metasploit, GitHub Advisory DB, Tenable CVE i DuckDuckGo PoC, PoC wskazanymi w referencjach CVE, klikalnymi CWE (MITRE) oraz wskazówką offline `searchsploit <CVE>` (Kali); przy wersjach aplikacji dodano też wyszukiwanie Shodan tej samej wersji w sieci (skala ekspozycji). W karcie technologii linki exploitów używają zapytania nazwa+wersja. Każdy priorytet ma przypis „Źródło danych” wskazujący kartę/źródło sygnału. Pozycje KEV pokazują datę obowiązkowej łatki (dueDate), datę dodania do KEV i status ransomware z rekordu CISA-ADP; nowy KEV lub wzrost oceny ≥10 pkt od poprzedniego skanu dostaje osobny priorytet krytyczny/wysoki. Karty Attack surface, Priorytety i „CVE — źródła i PoC” mają przyciski kopiowania raportu tekstowego oraz pobierania raportu jako pliku .txt/.md/.html (z zachowaniem linków i nagłówkiem „źródło + data wygenerowania”). Priorytet DNSBL zawiera klikalne linki delisty dla wykrytych list. Priorytety takeover pokazują usługę hostingową i docelowy CNAME każdego dangling hosta; sekcja DNS dopisuje liczbę dni do wygaśnięcia certyfikatu TLS, a linki do exploitów obejmują też produkty bez wykrytej wersji (z oznaczeniem „najpierw ustal wersję”). Dla wygodnego wydruku dodano style `@media print` (ukryte przyciski, karty bez rozrywania).
- **End-of-Life / aktualność wersji** — weryfikacja wykrytych wersji w endoflife.date: czy cykl jest wspierany, data EOL i najnowsza łatka w cyklu. Status jest też pokazywany w karcie technologii, Priorytetach, Podsumowaniu i Attack surface.
- **WordPress — aktualność wtyczek / motywów** — porównanie wersji wykrytych z `?ver=` w HTML z publicznym katalogiem wordpress.org (najnowsza wersja, data ostatniej aktualizacji, wersja WP testowana), oznaczenie nieaktualnych/porzuconych komponentów i linki do katalogu oraz WPScan.
- **AXFR / punkty wejścia** — test otwartego transferu strefy DNS oraz linki wewnętrzne i zewnętrzne z HackerTarget (pagelinks).
- **Subdomeny i takeover** — DNS brute popularnych nazw, nazwy z crt.sh / certspotter / HackerTarget / OTX passive DNS, wykrywanie wildcard DNS, wielopoziomowe łańcuchy CNAME, dangling CNAME, CNAME do usług hostingowych, delegacje NS, rozszerzona weryfikacja HTTP sygnatur takeover (tylko przy sygnaturze w treści — sam kod 404 nie potwierdza podatności), grupowanie po usługach, grupowanie punktów wejścia (admin, API, dev/staging, poczta, VPN itd.), komendy weryfikacji ręcznej (dig/curl) i rekomendacje.
- **BGP / routing** — RIPEstat (prefix, status routingu, widoczność RIS, origins, more/less specifics, RPKI, sąsiedzi ASN, kontakty abuse), historia routingu (zmiany originów, MOAS, zakres czasu, stan BGP, ogłaszane prefiksy ASN, chronologia okresów ogłaszania, operatorzy originów z AS-overview, porównanie originów LG z historią, dekodowanie wspólnot BGP), ścieżki z looking-glass (długość AS-path, pokrycie RRC, prepending), upstreamy AS, ostatnie zmiany BGP (~2 dni), flapping prefiksów i rozkład dzienny oraz widoczność prefiksu w probe’ach RIS, a także Team Cymru przez Google DoH.
- **Peering** — PeeringDB (typ sieci, ruch, prefiksy, IX-y i facility wraz z prędkościami portów).
- **Reputacja / zagrożenia** — AlienVault OTX dla IP i domeny (pulsy, autorzy, TLP, malware, adwersarze, kraje, branże, tagi, WHOIS, podsumowania passive DNS i URL-i, wspólna infrastruktura z passive DNS dla domeny, rozszerzone próbki malware, agregaty pulsów, aktywność miesięczna i najaktywniejsi autorzy, MITRE ATT&CK z pulsów, referencje/hosty źródłowe, historyczne skany HTTP z nagłówkami/SAN/tytułami, popularność i oznaczenia false positive), walidacja Tor, IPQuery, DNSBL (IP i domena bazowa, licznik listed/clear/unavailable, istotność wpisów, wpisy krytyczne, częstość kodów, TTL odpowiedzi, dekodowanie kodów wpisów i rekomendacje, indeks ryzyka i linki removal), StopForumSpam, status węzła Tor.
- **Shodan InternetDB** — porty pogrupowane po kategorii, statystyki ryzyka i profil hosta, ryzyko i notatki, wyjaśnienie tagów, produkty z CPE, adresy web, ekspozycja administracyjna/danych, hostnames powiązane z domeną, linki do wyszukiwań, NVD, Shodan i Censys oraz interpretacja.
- **Passive DNS / OSINT** — reverse IP oraz subdomeny z HackerTarget, certyfikaty z crt.sh i certspotter.
- **Domena / e-mail / TLS** — RDAP, rekordy DNS A/AAAA/MX/TXT/NS/CAA/SOA/SRV/HTTPS/TLSA, SPF/DMARC/DKIM/MTA-STS/BIMI, limit SPF lookup, DNSSEC, dostawcy poczty i weryfikacje SaaS, certyfikat TLS (wystawca, ważność, SAN), pliki `/.well-known/*` (OpenID/OAuth, assetlinks, apple-app-site-association) i sitemap.
- **Linki do dalszej analizy** — Shodan, Censys, VirusTotal, AbuseIPDB, GreyNoise, URLScan, BGP.tools, PeeringDB, crt.sh, SecurityTrails, MXToolbox, NVD, CVE.org, CISA KEV.

Wszystko działa po stronie przeglądarki, wyłącznie na **darmowych źródłach bez żadnego klucza API** i z włączonym CORS. Dane z API są escapowane przy renderowaniu (ochrona przed XSS).

**Szybkość:** niezależne sondy (IP, domena, BGP, CVE, EOL) startują równolegle zamiast czekać na siebie w sekwencyjnych fazach, zapytania DNS ścigają równolegle Google i Cloudflare DoH, a wyniki pośrednie są cache'owane w obrębie skanu (te same nazwy hostów i strony nie są pobierane dwukrotnie). Karty pojawiają się na stronie na żywo w miarę kończenia sond, a podsumowanie celu jest aktualizowane w trakcie skanowania.

### Źródła (wszystkie bez klucza API)

Shodan InternetDB, RIPEstat, Team Cymru (DNS), ip.guide, BGPView, PeeringDB, IPQuery, AlienVault OTX (publiczny endpoint), DNSBL (Spamhaus ZEN/DBL, SpamCop, Barracuda, UCEPROTECT, PSBL, S5H, DroneBL, EFnet, SURBL, URIBL), StopForumSpam, Tor (exit list + Onionoo), HackerTarget (reverse IP, subdomeny, nagłówki HTTP, WhatWeb, pagelinks, AXFR), crt.sh, certspotter, RDAP.org, Google DoH (A/AAAA/MX/TXT/NS/CAA/SOA/SRV/HTTPS/TLSA), NVD, CIRCL CVE Search, CVE.org (MITRE CVE Services), endoflife.date, WordPress.org Plugin/Theme API, FIRST.org EPSS, Wayback Machine, ipapi.co, ipwho.is, ipinfo.io, seeip.org, ipwhois.app, freeipapi.com, iplocate.io, ipapi.is, ip2c.org.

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
