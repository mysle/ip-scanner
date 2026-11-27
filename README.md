# IP Scanner — rozszerzony skaner IP

Aplikacja webowa (TypeScript + Vite) działająca jak rozszerzony nmap dla adresów IP/IPv6.
Wpisujesz IP i dostajesz: geolokalizację, ASN/ISP, WHOIS/RDAP, reverse DNS, wykrywanie proxy/VPN/hostingu itd.
Wszystko przez darmowe API (bez kluczy): ipapi.co, ip-api.com, ipwho.is, rdap.org, Google DoH, OpenStreetMap.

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