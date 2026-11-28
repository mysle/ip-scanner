type Card = { title: string; rows: { k: string; v: string }[] };

const $ = <T extends HTMLElement>(sel: string) => document.querySelector(sel) as T;

function isIP(s: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(s) || /^[0-9a-fA-F:]+$/.test(s) && s.includes(":");
}

async function resolveDomain(domain: string): Promise<string> {
  try {
    const d = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`).then(r => r.json());
    const a = d.Answer?.find((x: any) => x.type === 1);
    if (a) return a.data;
  } catch {}
  try {
    const d = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=AAAA`).then(r => r.json());
    const a = d.Answer?.find((x: any) => x.type === 28);
    if (a) return a.data;
  } catch {}
  return domain;
}

async function fetchJson(url: string): Promise<any> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

function renderCards(cards: Card[]) {
  const root = $("#results");
  root.innerHTML = "";
  for (const c of cards) {
    const card = document.createElement("div");
    card.className = "card";
    if (c.title === "Mapa") {
      card.innerHTML = `<h3>${c.title}</h3>` + c.rows.map(r => `<div class="map">${r.v}</div>`).join("");
    } else {
      card.innerHTML = `<h3>${c.title}</h3>` + c.rows.map(r =>
        `<div class="row"><span class="key">${r.k}</span><span class="val">${r.v}</span></div>`
      ).join("");
    }
    root.appendChild(card);
  }
}

async function scan(raw: string) {
  const status = $("#status");
  const btn = $("#scan") as HTMLButtonElement;
  const bar = $("#progress-bar") as HTMLElement;
  btn.disabled = true;
  bar.style.width = "0%";
  status.textContent = "Skanowanie…";
  const cards: Card[] = [];
  const step = (pct: number, msg: string) => { bar.style.width = pct + "%"; status.textContent = msg; };

  let target = raw.trim();
  // strip protocol/path if URL
  try { if (/^https?:\/\//i.test(target)) target = new URL(target).hostname; } catch {}
  if (!target) {
    // own IP
    try {
      const d = await fetchJson("https://ipapi.co/json/");
      target = d.ip;
    } catch { target = ""; }
  }
  if (!isIP(target)) {
    step(10, `Rozwiązywanie domeny ${target}…`);
    target = await resolveDomain(target);
  }
  step(20, `Skanowanie ${target}…`);

  const ip = target;

  // ipapi.co
  try {
    const d = await fetchJson(`https://ipapi.co/${ip}/json/`);
    cards.push({ title: "ipapi.co — geolokalizacja", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Region", v: d.region ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
      { k: "Kod pocztowy", v: d.postal ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.timezone ?? "—" },
      { k: "ASN", v: d.asn ?? "—" },
      { k: "Organizacja", v: d.org ?? "—" },
      { k: "Waluta", v: d.currency ?? "—" },
      { k: "Języki", v: d.languages ?? "—" },
    ]});
    if (d.latitude && d.longitude) {
      cards.push({ title: "Mapa", rows: [{ k: "OSM", v: `<iframe src="https://www.openstreetmap.org/export/embed.html?bbox=${d.longitude-0.5},${d.latitude-0.5},${d.longitude+0.5},${d.latitude+0.5}&layer=mapnik&marker=${d.latitude},${d.longitude}"></iframe>` }] });
    }
  } catch {}

  // ipwho.is
  try {
    const d = await fetchJson(`https://ipwho.is/${ip}`);
    if (d.success) cards.push({ title: "ipwho.is", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Typ", v: d.type ?? "—" },
      { k: "Kontynent", v: d.continent ?? "—" },
      { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Flaga", v: d.flag?.emoji ?? "—" },
      { k: "Stolica", v: d.country_capital ?? "—" },
      { k: "EU", v: String(d.is_eu) },
      { k: "ASN", v: d.connection?.asn ?? "—" },
      { k: "Org", v: d.connection?.org ?? "—" },
      { k: "ISP", v: d.connection?.isp ?? "—" },
      { k: "Domena", v: d.connection?.domain ?? "—" },
    ]});
  } catch {}

  // geojs.io
  try {
    const d = await fetchJson(`https://get.geojs.io/v1/ip/geo/${ip}.json`);
    cards.push({ title: "geojs.io", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Region", v: d.region ?? "—" },
      { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Organizacja", v: d.organization ?? d.organization_name ?? "—" },
      { k: "ASN", v: d.asn ?? "—" },
    ]});
  } catch {}

  // RDAP
  try {
    const d = await fetchJson(`https://rdap.org/ip/${ip}`);
    const rows: { k: string; v: string }[] = [];
    if (d.handle) rows.push({ k: "Handle", v: d.handle });
    if (d.name) rows.push({ k: "Nazwa", v: d.name });
    if (d.type) rows.push({ k: "Typ", v: d.type });
    if (d.startAddress) rows.push({ k: "Zakres od", v: d.startAddress });
    if (d.endAddress) rows.push({ k: "Zakres do", v: d.endAddress });
    if (d.country) rows.push({ k: "Kraj", v: d.country });
    const entities = (d.entities || []).map((e: any) => e.handle).filter(Boolean);
    if (entities.length) rows.push({ k: "Encje", v: entities.join(", ") });
    for (const ev of d.events || []) rows.push({ k: ev.eventAction, v: ev.eventDate });
    if (rows.length) cards.push({ title: "RDAP / WHOIS", rows });
  } catch {}

  // DNS records (MX, TXT, NS, CNAME) via Google DoH
  for (const t of ["MX", "TXT", "NS", "CNAME", "SOA"]) {
    try {
      const d = await fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(ip)}&type=${t}`);
      const ans = (d.Answer || []).map((a: any) => a.data).join(" | ");
      if (ans) cards.push({ title: `DNS ${t}`, rows: [{ k: t, v: ans }] });
    } catch {}
  }

  // Reverse DNS
  try {
    const ptr = ip.includes(":")
      ? ip.split(":").map(s => s.padStart(4,"0")).join("").split("").reverse().join(".") + ".ip6.arpa"
      : ip.split(".").reverse().join(".") + ".in-addr.arpa";
    const d = await fetchJson(`https://dns.google/resolve?name=${ptr}&type=PTR`);
    const answers = (d.Answer || []).map((a: any) => a.data).join(", ") || "brak";
    cards.push({ title: "Reverse DNS (PTR)", rows: [{ k: "PTR", v: answers }] });
  } catch {}

  // crt.sh — subdomeny z certyfikatów (darmowe)
  try {
    const d = await fetchJson(`https://crt.sh/?q=%25.${ip}&output=json`);
    const subs = [...new Set((d || []).map((x: any) => x.name_value).flatMap((s: string) => s.split("\\n")))].slice(0, 30);
    if (subs.length) cards.push({ title: "crt.sh — subdomeny (CT)", rows: [{ k: "Znalezione", v: String(subs.length) }, { k: "Lista", v: subs.join(", ") }] });
  } catch {}

  // ipinfo.io (darmowe bez klucza, limitowane)
  try {
    const d = await fetchJson(`https://ipinfo.io/${ip}/json`);
    cards.push({ title: "ipinfo.io", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Region", v: d.region ?? "—" },
      { k: "Kraj", v: d.country ?? "—" },
      { k: "Lokalizacja", v: d.loc ?? "—" },
      { k: "Org", v: d.org ?? "—" },
      { k: "Czas", v: d.timezone ?? "—" },
    ]});
  } catch {}

  // ip2location.io (demo key, darmowe)
  try {
    const d = await fetchJson(`https://api.ip2location.io/?ip=${ip}&key=demo`);
    cards.push({ title: "ip2location.io", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region_name ?? "—" },
      { k: "Miasto", v: d.city_name ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.time_zone ?? "—" },
      { k: "ASN", v: d.asn ?? "—" },
      { k: "Org", v: d.as ?? "—" },
    ]});
  } catch {}

  // myip.com (darmowe)
  try {
    const d = await fetchJson(`https://api.myip.com`);
    cards.push({ title: "myip.com", rows: [{ k: "Twoje IP", v: d.ip ?? "—" }, { k: "Kraj", v: d.cc ?? "—" }] });
  } catch {}

  // my-ip.io (darmowe)
  try {
    const d = await fetchJson(`https://api.my-ip.io/v2/ip.json?ip=${ip}`);
    cards.push({ title: "my-ip.io", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country?.name ?? "—"} (${d.country?.code ?? ""})` },
      { k: "Region", v: d.region?.name ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.location?.latitude}, ${d.location?.longitude}` },
      { k: "ASN", v: d.asn?.asn ?? "—" },
      { k: "Org", v: d.asn?.organization ?? "—" },
    ]});
  } catch {}

  // freegeoip.app (darmowe)
  try {
    const d = await fetchJson(`https://freegeoip.app/json/${ip}`);
    cards.push({ title: "freegeoip.app", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region_name ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.time_zone ?? "—" },
    ]});
  } catch {}

  // seeip.org (darmowe)
  try {
    const d = await fetchJson(`https://api.seeip.org/geoip/${ip}`);
    cards.push({ title: "seeip.org", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.timezone ?? "—" },
    ]});
  } catch {}

  // db-ip.com (darmowe)
  try {
    const d = await fetchJson(`https://api.db-ip.com/v2/free/${ip}`);
    cards.push({ title: "db-ip.com", rows: [
      { k: "IP", v: d.ipAddress ?? "—" },
      { k: "Kraj", v: `${d.countryName ?? "—"} (${d.countryCode ?? ""})` },
      { k: "Region", v: d.stateProv ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Kontynent", v: d.continentName ?? "—" },
      { k: "Kod pocztowy", v: d.zipCode ?? "—" },
    ]});
  } catch {}

  // ipwhois.app (darmowe)
  try {
    const d = await fetchJson(`https://ipwhois.app/json/${ip}`);
    cards.push({ title: "ipwhois.app", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "ISP", v: d.isp ?? "—" },
      { k: "Org", v: d.org ?? "—" },
      { k: "ASN", v: d.asn ?? "—" },
    ]});
  } catch {}

  // ip-api.io (darmowe)
  try {
    const d = await fetchJson(`https://ip-api.io/json/${ip}`);
    cards.push({ title: "ip-api.io", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "ASN", v: d.asn ?? "—" },
      { k: "Org", v: d.org ?? "—" },
    ]});
  } catch {}

  // iplocation.net (darmowe)
  try {
    const d = await fetchJson(`https://api.iplocation.net/?ip=${ip}`);
    cards.push({ title: "iplocation.net", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code2 ?? ""})` },
      { k: "Region", v: d.region ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "ISP", v: d.isp ?? "—" },
      { k: "Org", v: d.org ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
    ]});
  } catch {}

  // freeipapi.com (darmowe)
  try {
    const d = await fetchJson(`https://freeipapi.com/api/json/${ip}`);
    cards.push({ title: "freeipapi.com", rows: [
      { k: "IP", v: d.ipAddress ?? "—" },
      { k: "Kraj", v: `${d.countryName ?? "—"} (${d.countryCode ?? ""})` },
      { k: "Region", v: d.regionName ?? "—" },
      { k: "Miasto", v: d.cityName ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.timeZone ?? "—" },
      { k: "ASN", v: d.asn ?? "—" },
      { k: "Org", v: d.asnOrganization ?? "—" },
    ]});
  } catch {}

  // ip-api.com (darmowe, bez klucza) — nowe info o hoście
  try {
    const d = await fetchJson(`http://ip-api.com/json/${ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,mobile,proxy,hosting,query`);
    if (d.status === "success") cards.push({ title: "ip-api.com", rows: [
      { k: "IP", v: d.query ?? "—" },
      { k: "Kraj", v: `${d.country ?? "—"} (${d.countryCode ?? ""})` },
      { k: "Region", v: d.regionName ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Kod pocztowy", v: d.zip ?? "—" },
      { k: "Lat/Lon", v: `${d.lat}, ${d.lon}` },
      { k: "Strefa czasowa", v: d.timezone ?? "—" },
      { k: "ISP", v: d.isp ?? "—" },
      { k: "Org", v: d.org ?? "—" },
      { k: "ASN", v: d.as ?? "—" },
      { k: "Reverse (host)", v: d.reverse ?? "—" },
      { k: "Mobile", v: String(d.mobile) },
      { k: "Proxy", v: String(d.proxy) },
      { k: "Hosting", v: String(d.hosting) },
    ]});
  } catch {}

  // HackerTarget reverse DNS (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/reversedns/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget Reverse DNS", rows: [{ k: "Hostnames", v: txt.trim() || "brak" }] });
  } catch {}

  // HackerTarget GeoIP (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/geoip/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget GeoIP", rows: [{ k: "GeoIP", v: txt.trim() || "brak" }] });
  } catch {}

  // HackerTarget Traceroute (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/traceroute/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget Traceroute", rows: [{ k: "Trasa", v: txt.trim().slice(0, 500) || "brak" }] });
  } catch {}

  // HackerTarget Ping (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/nping/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget Ping", rows: [{ k: "Ping", v: txt.trim().slice(0, 300) || "brak" }] });
  } catch {}

  // HackerTarget HTTP Headers (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/httpheaders/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget HTTP Headers", rows: [{ k: "Nagłówki", v: txt.trim().slice(0, 500) || "brak" }] });
  } catch {}

  // HackerTarget DNS Lookup (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/dnslookup/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget DNS Lookup", rows: [{ k: "DNS", v: txt.trim().slice(0, 500) || "brak" }] });
  } catch {}

  // HackerTarget SSL Certificate (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/sslcert/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget SSL Cert", rows: [{ k: "SSL", v: txt.trim().slice(0, 500) || "brak" }] });
  } catch {}

  // HackerTarget Page Links (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/pagelinks/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget Page Links", rows: [{ k: "Linki", v: txt.trim().slice(0, 500) || "brak" }] });
  } catch {}

  // HackerTarget Host Search (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/hostsearch/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget Host Search", rows: [{ k: "Hosty", v: txt.trim().slice(0, 500) || "brak" }] });
  } catch {}

  // HackerTarget MTR (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/mtr/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget MTR", rows: [{ k: "MTR", v: txt.trim().slice(0, 500) || "brak" }] });
  } catch {}

  // seeip.org JSON (darmowe, bez klucza) — nowe info o hoście
  try {
    const d = await fetchJson(`https://api.seeip.org/json`);
    cards.push({ title: "seeip.org JSON", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.timezone ?? "—" },
    ]});
  } catch {}

  // Cloudflare trace (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://www.cloudflare.com/cdn-cgi/trace`);
    const txt = await res.text();
    cards.push({ title: "Cloudflare Trace", rows: [{ k: "Trace", v: txt.trim().slice(0, 500) || "brak" }] });
  } catch {}

  // HackerTarget Zone Transfer (darmowe, bez klucza) — nowe info o hoście
  try {
    const res = await fetch(`https://api.hackertarget.com/zone/?q=${ip}`);
    const txt = await res.text();
    cards.push({ title: "HackerTarget Zone", rows: [{ k: "Zone", v: txt.trim().slice(0, 500) || "brak" }] });
  } catch {}

  // seeip.org GeoIP (darmowe, bez klucza) — nowe info o hoście
  try {
    const d = await fetchJson(`https://api.seeip.org/geoip/${ip}`);
    cards.push({ title: "seeip.org GeoIP", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.timezone ?? "—" },
    ]});
  } catch {}

  // ipapi.co (own IP) (darmowe, bez klucza) — nowe info o hoście
  try {
    const d = await fetchJson(`https://ipapi.co/json/`);
    cards.push({ title: "ipapi.co (own IP)", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Region", v: d.region ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
      { k: "ASN", v: d.asn ?? "—" },
      { k: "Organizacja", v: d.org ?? "—" },
    ]});
  } catch {}

  // ipinfo.io (own IP) (darmowe, bez klucza) — nowe info o hoście
  try {
    const d = await fetchJson(`https://ipinfo.io/json`);
    cards.push({ title: "ipinfo.io (own IP)", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Miasto", v: d.city ?? "—" },
      { k: "Region", v: d.region ?? "—" },
      { k: "Kraj", v: d.country ?? "—" },
      { k: "Lokalizacja", v: d.loc ?? "—" },
      { k: "Org", v: d.org ?? "—" },
      { k: "Czas", v: d.timezone ?? "—" },
    ]});
  } catch {}

  // Shodan InternetDB (free, no key)
  try {
    const res = await fetch(`https://internetdb.shodan.io/${ip}`);
    if (res.status === 404) {
      cards.push({ title: "Shodan InternetDB", rows: [{ k: "Info", v: "Brak danych w Shodan dla tego IP" }] });
    } else {
      const d = await res.json();
      cards.push({ title: "Shodan InternetDB", rows: [
        { k: "Porty", v: (d.ports || []).join(", ") || "—" },
        { k: "Hostnames", v: (d.hostnames || []).join(", ") || "—" },
        { k: "Tagi", v: (d.tags || []).join(", ") || "—" },
        { k: "CVE", v: (d.vulns || []).join(", ") || "—" },
        { k: "CPE", v: (d.cpes || []).join(", ") || "—" },
      ]});
    }
  } catch {}

  renderCards(cards);
  bar.style.width = "100%";
  status.textContent = `Zakończono. Zebrano ${cards.length} kart dla ${ip}.`;
  btn.disabled = false;
}

const init = () => {
  $("#scan").addEventListener("click", () => scan(($("#ip") as HTMLInputElement).value));
  $("#ip").addEventListener("keydown", (e) => { if (e.key === "Enter") scan(($("#ip") as HTMLInputElement).value); });
};
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();