type Card = { title: string; rows: { k: string; v: string }[] };

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

function renderCards(cards: Card[]) {
  const root = $("#results");
  root.innerHTML = "";
  for (const c of cards) {
    const card = document.createElement("div");
    card.className = "card";
    card.innerHTML = `<h3>${c.title}</h3>` + c.rows.map(r =>
      `<div class="row"><span class="key">${r.k}</span><span class="val">${r.v}</span></div>`
    ).join("");
    root.appendChild(card);
  }
}

async function fetchJson(url: string): Promise<any> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

async function scan(target: string) {
  const status = $("#status");
  status.textContent = "Skanowanie…";
  $("#scan").setAttribute("disabled", "true");
  const cards: Card[] = [];

  const ip = target.trim() || "";

  // 1. ipapi.co
  try {
    const d = await fetchJson(`https://ipapi.co/${ip}/json/`);
    cards.push({
      title: "ipapi.co — geolokalizacja",
      rows: [
        { k: "IP", v: d.ip ?? "—" },
        { k: "Miasto", v: d.city ?? "—" },
        { k: "Region", v: d.region ?? "—" },
        { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
        { k: "Kontynent", v: d.continent_code ?? "—" },
        { k: "Kod pocztowy", v: d.postal ?? "—" },
        { k: "Szerokość", v: String(d.latitude ?? "—") },
        { k: "Długość", v: String(d.longitude ?? "—") },
        { k: "Strefa czasowa", v: d.timezone ?? "—" },
        { k: "ASN", v: d.asn ?? "—" },
        { k: "Organizacja", v: d.org ?? "—" },
        { k: "ISP", v: d.isp ?? d.org ?? "—" },
        { k: "Waluta", v: d.currency ?? "—" },
        { k: "Języki", v: d.languages ?? "—" },
        { k: "Populacja kraju", v: d.country_population?.toLocaleString() ?? "—" },
      ],
    });
    if (d.latitude && d.longitude) {
      const mapCard: Card = {
        title: "Mapa",
        rows: [{ k: "OpenStreetMap", v: `<iframe src="https://www.openstreetmap.org/export/embed.html?bbox=${d.longitude-0.5},${d.latitude-0.5},${d.longitude+0.5},${d.latitude+0.5}&layer=mapnik&marker=${d.latitude},${d.longitude}"></iframe>` }],
      };
      // store for later append as html
      (mapCard as any)._html = true;
      cards.push(mapCard);
    }
  } catch (e) { cards.push({ title: "ipapi.co", rows: [{ k: "błąd", v: String(e) }] }); }

  // 2. ip-api.com
  try {
    const d = await fetchJson(`https://ip-api.com/json/${ip}?fields=status,message,continent,continentCode,country,countryCode,region,regionName,city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,reverse,mobile,proxy,hosting,query`);
    if (d.status === "success") {
      cards.push({
        title: "ip-api.com — szczegóły",
        rows: [
          { k: "IP", v: d.query ?? "—" },
          { k: "Kontynent", v: `${d.continent ?? "—"} (${d.continentCode ?? ""})` },
          { k: "Kraj", v: `${d.country ?? "—"} (${d.countryCode ?? ""})` },
          { k: "Region", v: `${d.regionName ?? "—"} (${d.region ?? ""})` },
          { k: "Miasto", v: d.city ?? "—" },
          { k: "Dzielnica", v: d.district ?? "—" },
          { k: "Kod pocztowy", v: d.zip ?? "—" },
          { k: "Lat/Lon", v: `${d.lat}, ${d.lon}` },
          { k: "Strefa czasowa", v: `${d.timezone ?? "—"} (offset ${d.offset})` },
          { k: "Waluta", v: d.currency ?? "—" },
          { k: "ISP", v: d.isp ?? "—" },
          { k: "Organizacja", v: d.org ?? "—" },
          { k: "AS", v: d.as ?? "—" },
          { k: "Nazwa AS", v: d.asname ?? "—" },
          { k: "Reverse DNS", v: d.reverse ?? "—" },
          { k: "Mobile", v: String(d.mobile) },
          { k: "Proxy/VPN", v: String(d.proxy) },
          { k: "Hosting/DC", v: String(d.hosting) },
        ],
      });
    } else {
      cards.push({ title: "ip-api.com", rows: [{ k: "błąd", v: d.message ?? "unknown" }] });
    }
  } catch (e) { cards.push({ title: "ip-api.com", rows: [{ k: "błąd", v: String(e) }] }); }

  // 3. ipwho.is
  try {
    const d = await fetchJson(`https://ipwho.is/${ip}`);
    if (d.success) {
      cards.push({
        title: "ipwho.is",
        rows: [
          { k: "IP", v: d.ip ?? "—" },
          { k: "Typ", v: d.type ?? "—" },
          { k: "Kontynent", v: d.continent ?? "—" },
          { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
          { k: "Region", v: d.region ?? "—" },
          { k: "Miasto", v: d.city ?? "—" },
          { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
          { k: "Flaga", v: d.flag?.emoji ?? "—" },
          { k: "Stolica", v: d.country_capital ?? "—" },
          { k: "Populacja", v: d.country_population?.toLocaleString() ?? "—" },
          { k: "EU", v: String(d.is_eu) },
          { k: "ASN", v: d.connection?.asn ?? "—" },
          { k: "Org", v: d.connection?.org ?? "—" },
          { k: "ISP", v: d.connection?.isp ?? "—" },
          { k: "Domena", v: d.connection?.domain ?? "—" },
        ],
      });
    }
  } catch (e) { /* optional */ }

  // 4. RDAP / WHOIS
  try {
    const d = await fetchJson(`https://rdap.org/ip/${ip || ""}`.replace(/\/$/, ""));
    const rows: { k: string; v: string }[] = [];
    if (d.handle) rows.push({ k: "Handle", v: d.handle });
    if (d.name) rows.push({ k: "Nazwa", v: d.name });
    if (d.type) rows.push({ k: "Typ", v: d.type });
    if (d.startAddress) rows.push({ k: "Zakres od", v: d.startAddress });
    if (d.endAddress) rows.push({ k: "Zakres do", v: d.endAddress });
    if (d.parentHandle) rows.push({ k: "Parent", v: d.parentHandle });
    if (d.country) rows.push({ k: "Kraj", v: d.country });
    const entities = (d.entities || []).map((e: any) => e.handle || e.vcardArray?.[1]?.find((x: any) => x[0] === "fn")?.[3]).filter(Boolean);
    if (entities.length) rows.push({ k: "Encje", v: entities.join(", ") });
    // events
    for (const ev of d.events || []) {
      rows.push({ k: ev.eventAction, v: ev.eventDate });
    }
    if (rows.length) cards.push({ title: "RDAP / WHOIS", rows });
  } catch (e) { /* optional */ }

  // 5. Reverse DNS via Google DoH
  try {
    const targetIp = ip || "";
    if (targetIp) {
      const ptr = targetIp.includes(":")
        ? targetIp.split(":").reverse().map(s => s.padStart(4,"0")).join("").split("").reverse().join(".") + ".ip6.arpa"
        : targetIp.split(".").reverse().join(".") + ".in-addr.arpa";
      const d = await fetchJson(`https://dns.google/resolve?name=${ptr}&type=PTR`);
      const answers = (d.Answer || []).map((a: any) => a.data).join(", ") || "brak";
      cards.push({ title: "Reverse DNS (PTR)", rows: [{ k: "PTR", v: answers }] });
    }
  } catch (e) { /* optional */ }

  // Render, supporting html in map card
  const root = $("#results");
  root.innerHTML = "";
  for (const c of cards) {
    const card = document.createElement("div");
    card.className = "card";
    if ((c as any)._html) {
      card.innerHTML = `<h3>${c.title}</h3>` + c.rows.map(r => `<div class="row"><span class="key">${r.k}</span><div class="map">${r.v}</div></div>`).join("");
    } else {
      card.innerHTML = `<h3>${c.title}</h3>` + c.rows.map(r =>
        `<div class="row"><span class="key">${r.k}</span><span class="val">${r.v}</span></div>`
      ).join("");
    }
    root.appendChild(card);
  }

  status.textContent = `Zakończono. Zebrano ${cards.length} kart.`;
  $("#scan").removeAttribute("disabled");
}

$("#scan").addEventListener("click", () => scan(($("#ip") as HTMLInputElement).value));
$("#ip").addEventListener("keydown", (e) => { if (e.key === "Enter") scan(($("#ip") as HTMLInputElement).value); });