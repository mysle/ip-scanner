// ============================================================
// app.ts — IP OSINT / Recon tool (v3 — enhanced)
// Nowe: URLhaus, ThreatFox, BGPView, Wayback, OTX-domain
// Poprawione: summary z flagą/wiek-iem risk, kategoryzacja kart
// ============================================================

type Row = { k: string; v: string; html?: boolean };
type Card = { title: string; rows: Row[] };
type SubdomainHit = { name: string; ips: string[]; cname?: string; service?: string; dangling?: boolean };
type CveMeta = {
  id: string; cvss?: number; severity?: string; epss?: number; percentile?: number;
  title?: string; description?: string; cwe?: string; published?: string; refs?: string[];
};

type Facts = {
  ip?: string; hostname?: string; ptr?: string; country?: string; city?: string;
  asn?: string; asnName?: string; prefix?: string; rir?: string;
  abuse?: string[]; risk?: string[]; riskScore?: number;
  openPorts?: number[]; cves?: string[]; hostnames?: string[];
  reverseIpCount?: number; otxPulses?: number;
  peeringIx?: number; peeringFac?: number; peeringName?: string;
  subdomainCount?: number; domainRegistrar?: string; domainCreated?: string;
  domainExpires?: string; nameservers?: string[];
  networkCidr?: string; allocation?: string; allocationName?: string;
  dnsblListed?: string[]; spamAppears?: number; spamFrequency?: number;
  torRelay?: string;
  epssMax?: number; epssCve?: string; cveDetails?: CveMeta[];
  spfPolicy?: string; dmarcPolicy?: string; dkimSelectors?: string[]; emailSecurity?: string;
  certCount?: number; certIssuers?: string[]; certExpired?: number; certWildcard?: number;
  domainAgeDays?: number; domainExpiryDays?: number; dnsProvider?: string;
  takeoverCandidates?: string[]; commonSubdomains?: SubdomainHit[];
  entryPoints?: string[]; riskyServices?: string[]; webUrls?: string[];
  robotsDisallow?: string[]; sitemaps?: string[]; securityTxt?: string[];
  bgpOrigins?: string[]; bgpMoas?: boolean; cpes?: string[];
  abuseipdbScore?: number; abuseipdbReports?: number;
  rdapHandle?: string; rdapName?: string; rdapType?: string;
  ipRangeStart?: string; ipRangeEnd?: string;
  timezone?: string; continent?: string;
  urlhausUrls?: string[]; threatfoxIocs?: { ioc: string; malware: string }[];
  waybackUrls?: string[];
  _countryVotes?: Record<string, number>;
  _asnVotes?: Record<string, number>;
};

const $ = <T extends HTMLElement>(sel: string) => document.querySelector(sel) as T;

function isIP(s: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(s) || (/^[0-9a-fA-F:]+$/.test(s) && s.includes(":"));
}

function esc(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch] as string));
}

function flagEmoji(cc?: string): string {
  if (!cc || cc.length !== 2) return "";
  const A = 0x1F1E6; const a = "A".charCodeAt(0);
  const u = (c: string) => c.toUpperCase().charCodeAt(0) - a;
  if (u(cc[0]) < 0 || u(cc[0]) > 25 || u(cc[1]) < 0 || u(cc[1]) > 25) return "";
  return String.fromCodePoint(A + u(cc[0]), A + u(cc[1]));
}

function expandIPv6(ip: string): string | null {
  const addr = ip.split("%")[0].toLowerCase();
  if (!addr.includes("::")) {
    const g = addr.split(":");
    if (g.length !== 8) return null;
    return g.map(x => x.padStart(4, "0")).join("");
  }
  const parts = addr.split("::");
  if (parts.length !== 2) return null;
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts[1] ? parts[1].split(":") : [];
  const missing = 8 - head.length - tail.length;
  if (missing < 1) return null;
  const g = [...head, ...Array(missing).fill("0"), ...tail];
  if (g.length !== 8) return null;
  return g.map(x => x.padStart(4, "0")).join("");
}

function cymruOriginName(ip: string): string | null {
  if (ip.includes(":")) {
    const hex = expandIPv6(ip);
    return hex ? hex.split("").reverse().join(".") + ".origin6.asn.cymru.com" : null;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return ip.split(".").reverse().join(".") + ".origin.asn.cymru.com";
  return null;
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

async function fetchWithTimeout(url: string, timeoutMs = 15000): Promise<Response> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try { return await fetch(url, { signal: ctl.signal }); }
  finally { clearTimeout(timer); }
}

async function getJson(url: string): Promise<any | null> {
  try {
    const res = await fetchWithTimeout(url);
    if (!res.ok) return null;
    return await res.json();
  } catch { return null; }
}

async function getJsonWithHeaders(url: string, headers: Record<string, string>): Promise<any | null> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 15000);
  try {
    const res = await fetch(url, { signal: ctl.signal, headers });
    if (!res.ok) return null;
    return await res.json();
  } catch { return null; }
  finally { clearTimeout(timer); }
}

async function getText(url: string): Promise<string | null> {
  try {
    const res = await fetchWithTimeout(url);
    if (!res.ok) return null;
    return await res.text();
  } catch { return null; }
}

function uniq<T>(values: T[]): T[] { return Array.from(new Set(values)); }

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (true) {
      const i = next++;
      if (i >= items.length) return;
      try { results[i] = await fn(items[i], i); }
      catch { results[i] = undefined as R; }
    }
  });
  await Promise.all(workers);
  return results;
}

async function doh(name: string, type: string): Promise<any | null> {
  return getJson(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`);
}

function txtValues(response: any): string[] {
  return (response?.Answer || [])
    .filter((a: any) => Number(a.type) === 16)
    .map((a: any) => String(a.data || "").replace(/^"|"$/g, "").replace(/\\"/g, '"'))
    .filter(Boolean);
}

function daysSince(dateStr?: string): number | undefined {
  if (!dateStr) return undefined;
  const t = Date.parse(dateStr);
  if (Number.isNaN(t)) return undefined;
  return Math.max(0, Math.round((Date.now() - t) / 86400000));
}

function daysUntil(dateStr?: string): number | undefined {
  if (!dateStr) return undefined;
  const t = Date.parse(dateStr);
  if (Number.isNaN(t)) return undefined;
  return Math.round((t - Date.now()) / 86400000);
}

function findRegistrar(entities: any[] | undefined): string | undefined {
  for (const e of entities || []) {
    if ((e.roles || []).includes("registrar")) {
      const vcard = e?.vcardArray?.[1];
      const fn = Array.isArray(vcard) ? vcard.find((x: any) => Array.isArray(x) && x[0] === "fn") : null;
      if (fn?.[3]) return String(fn[3]);
    }
    const nested = findRegistrar(e.entities);
    if (nested) return nested;
  }
  return undefined;
}

// ─── Consensus ───────────────────────────────────────────────
function vote(obj: Record<string, number> | undefined, key: string): Record<string, number> {
  const o = obj || {};
  o[key] = (o[key] || 0) + 1;
  return o;
}
function voteCountry(f: Facts, c?: string) {
  if (!c || c.length > 40) return;
  f._countryVotes = vote(f._countryVotes, c.toUpperCase());
  if (!f.country) f.country = c;
}
function voteAsn(f: Facts, a?: string) {
  if (!a) return;
  const n = String(a).replace(/^AS/i, "").trim();
  if (!/^\d+$/.test(n)) return;
  f._asnVotes = vote(f._asnVotes, n);
  if (!f.asn) f.asn = `AS${n}`;
}
function consensus(votes?: Record<string, number>): { top?: string; count: number; total: number; others: Array<[string, number]> } {
  if (!votes) return { count: 0, total: 0, others: [] };
  const entries = Object.entries(votes).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((s, [, c]) => s + c, 0);
  return { top: entries[0]?.[0], count: entries[0]?.[1] || 0, total, others: entries.slice(1) };
}

// ─── Detection ───────────────────────────────────────────────
const DNS_PROVIDERS: Array<[RegExp, string]> = [
  [/cloudflare/, "Cloudflare"], [/awsdns|route53/, "AWS Route 53"],
  [/azure-dns|azure/, "Azure DNS"], [/googledomains|google/, "Google Cloud DNS"],
  [/godaddy|domaincontrol/, "GoDaddy"], [/registrar-servers|namecheap/, "Namecheap"],
  [/ovh/, "OVH"], [/hetzner/, "Hetzner"], [/digitalocean/, "DigitalOcean"],
  [/linode|akamai/, "Akamai / Linode"], [/dnsimple/, "DNSimple"], [/nsone|ns1/, "NS1"],
  [/ultradns|neustar/, "UltraDNS"], [/vercel/, "Vercel"], [/netlify/, "Netlify"],
];
function detectDnsProvider(ns: string[]): string | undefined {
  const t = ns.join(" ").toLowerCase();
  for (const [r, n] of DNS_PROVIDERS) if (r.test(t)) return n;
}
const CLOUD_PROVIDERS: Array<[RegExp, string]> = [
  [/amazon|aws|amazon data services/, "AWS (Amazon)"], [/google/, "Google Cloud"],
  [/microsoft|azure/, "Azure (Microsoft)"], [/digitalocean/, "DigitalOcean"],
  [/ovh/, "OVHcloud"], [/hetzner/, "Hetzner"], [/linode|akamai/, "Akamai / Linode"],
  [/vultr|choopa/, "Vultr"], [/contabo/, "Contabo"], [/oracle/, "Oracle Cloud"],
  [/alibaba|aliyun/, "Alibaba Cloud"], [/tencent/, "Tencent Cloud"],
  [/cloudflare/, "Cloudflare"], [/fastly/, "Fastly"], [/leaseweb/, "Leaseweb"],
  [/scaleway|online sas/, "Scaleway"], [/upcloud/, "UpCloud"], [/gcore/, "Gcore"],
  [/selectel/, "Selectel"], [/hostinger/, "Hostinger"], [/namecheap/, "Namecheap"],
  [/godaddy/, "GoDaddy"], [/ionos|1&1/, "IONOS"],
];
function detectCloudProvider(f: Facts): string | undefined {
  const t = `${f.asnName || ""} ${f.peeringName || ""}`.toLowerCase();
  for (const [r, n] of CLOUD_PROVIDERS) if (r.test(t)) return n;
}
function detectNetworkType(f: Facts): string {
  const t = `${f.asnName || ""} ${f.peeringName || ""}`.toLowerCase();
  if (/university|college|school|academic|education|research|institute|uni-|\.edu\b/.test(t)) return "Edukacja / badania";
  if (/government|gov\b|ministry|municipal|city of|state of|department|agency|public administration/.test(t)) return "Administracja publiczna";
  if (/bank|financial|insurance|fintech|payment/.test(t)) return "Finanse / bankowość";
  if (/mobile|cellular|wireless|gsm|umts|lte|5g|telecom|telekom|orange|t-mobile|vodafone|play\b|plus\b|airtel|jio|mtn|zain|etisalat|ooredoo|stc\b|mobily|claro|movistar|telefonica/.test(t)) return "Operator / mobile";
  if (/hosting|datacenter|data center|server|cloud|vps|dedicated|colocation|transit|backbone|cdn|content delivery/.test(t)) return "Hosting / datacenter";
  if (/broadband|isp\b|internet service|residential|dsl|fiber|cable|communications|networks/.test(t)) return "ISP / dostęp";
  if (/company|corp|corporation|enterprise|business|gmbh|s\.a\.|ltd|llc|inc\b/.test(t)) return "Firma / biznes";
  return "Nieokreślony";
}

const TAKEOVER_FINGERPRINTS: Array<[RegExp, string]> = [
  [/github\.io$/i, "GitHub Pages"], [/herokuapp\.com$|herokudns\.com$/i, "Heroku"],
  [/s3[.-][a-z0-9-]*\.amazonaws\.com$|s3\.amazonaws\.com$/i, "AWS S3"],
  [/cloudfront\.net$/i, "AWS CloudFront"], [/elasticbeanstalk\.com$/i, "AWS Elastic Beanstalk"],
  [/azurewebsites\.net$|cloudapp\.net$|trafficmanager\.net$|azurefd\.net$|blob\.core\.windows\.net$/i, "Azure"],
  [/netlify\.app$|netlify\.com$/i, "Netlify"], [/vercel\.app$|now\.sh$/i, "Vercel"],
  [/surge\.sh$/i, "Surge"], [/bitbucket\.io$/i, "Bitbucket"], [/wordpress\.com$/i, "WordPress.com"],
  [/ghost\.io$/i, "Ghost"], [/pantheon\.io$|pantheonsite\.io$/i, "Pantheon"],
  [/readthedocs\.io$/i, "Read the Docs"], [/statuspage\.io$/i, "Statuspage"],
  [/zendesk\.com$/i, "Zendesk"], [/freshdesk\.com$/i, "Freshdesk"], [/unbounce\.com$/i, "Unbounce"],
  [/tumblr\.com$/i, "Tumblr"], [/shopify\.com$|myshopify\.com$/i, "Shopify"],
  [/teamwork\.com$/i, "Teamwork"], [/helpscout\.net$/i, "Help Scout"],
  [/feedpress\.me$/i, "FeedPress"], [/fly\.io$/i, "Fly.io"], [/onrender\.com$|render\.com$/i, "Render"],
  [/fastly\.net$/i, "Fastly"], [/edgekey\.net$|akamaiedge\.net$/i, "Akamai"],
  [/uservoice\.com$/i, "UserVoice"], [/surveygizmo\.com$/i, "SurveyGizmo"],
  [/simplebooklet\.com$/i, "Simplebooklet"], [/smartjobboard\.com$/i, "SmartJobBoard"],
  [/thinkific\.com$/i, "Thinkific"], [/wishpond\.com$/i, "Wishpond"], [/zoho\.com$/i, "Zoho"],
  [/webflow\.io$/i, "Webflow"], [/bubbleapps\.io$/i, "Bubble"], [/gitbook\.io$/i, "GitBook"],
  [/readme\.io$/i, "ReadMe"], [/notion\.site$/i, "Notion"], [/cargo\.site$/i, "Cargo"],
  [/strikingly\.com$/i, "Strikingly"], [/jimdo\.com$/i, "Jimdo"], [/webnode\.com$/i, "Webnode"],
  [/weebly\.com$/i, "Weebly"], [/wixsite\.com$/i, "Wix"], [/squarespace\.com$/i, "Squarespace"],
  [/bigcartel\.com$/i, "Big Cartel"], [/sellfy\.com$/i, "Sellfy"], [/gumroad\.com$/i, "Gumroad"],
  [/payhip\.com$/i, "Payhip"], [/launchrock\.com$/i, "LaunchRock"], [/kickofflabs\.com$/i, "KickoffLabs"],
  [/leadpages\.net$/i, "Leadpages"], [/instapage\.com$/i, "Instapage"], [/landerapp\.com$/i, "Lander"],
  [/hubspot\.net$|hs-sites\.com$/i, "HubSpot"], [/wpengine\.com$/i, "WP Engine"],
  [/kinsta\.com$/i, "Kinsta"], [/000webhostapp\.com$/i, "000webhost"],
  [/web\.app$|firebaseapp\.com$/i, "Firebase"], [/appspot\.com$/i, "Google App Engine"],
  [/run\.app$/i, "Google Cloud Run"],
];
function takeoverService(cname: string): string | undefined {
  for (const [r, n] of TAKEOVER_FINGERPRINTS) if (r.test(cname)) return n;
}

const PORT_SERVICES: Record<number, string> = {
  20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
  67: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3", 111: "rpcbind", 123: "NTP",
  135: "MS RPC", 137: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
  389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 512: "rexec", 513: "rlogin",
  514: "rsh/syslog", 587: "SMTP-sub", 636: "LDAPS", 873: "rsync", 993: "IMAPS",
  995: "POP3S", 1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle", 2049: "NFS",
  2375: "Docker", 2376: "Docker TLS", 3000: "HTTP-alt", 3306: "MySQL", 3389: "RDP",
  5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC", 5984: "CouchDB", 6379: "Redis",
  8000: "HTTP-alt", 8080: "HTTP-alt", 8443: "HTTPS-alt", 8888: "HTTP-alt",
  9000: "HTTP-alt", 9200: "Elasticsearch", 9300: "Elasticsearch", 9443: "HTTPS-alt",
  11211: "Memcached", 27017: "MongoDB",
};

async function jinaText(url: string): Promise<string | null> {
  const raw = await getText(`https://r.jina.ai/${url}`);
  if (!raw) return null;
  if (/Warning: Target URL returned error/i.test(raw)) return null;
  const marker = raw.indexOf("Markdown Content:");
  const body = marker >= 0 ? raw.slice(marker + "Markdown Content:".length).trim() : raw.trim();
  return body || null;
}

function renderCards(cards: Card[]) {
  const root = $("#results");
  root.innerHTML = "";
  for (const c of cards) {
    const card = document.createElement("div");
    card.className = "card";
    if (c.title === "Mapa") {
      card.innerHTML = `<h3>${esc(c.title)}</h3>` + c.rows.map(r => `<div class="map">${r.v}</div>`).join("");
    } else {
      card.innerHTML = `<h3>${esc(c.title)}</h3>` + c.rows.map(r =>
        `<div class="row"><span class="key">${esc(r.k)}</span><span class="val">${r.html ? r.v : esc(r.v)}</span></div>`
      ).join("");
    }
    root.appendChild(card);
  }
}

function asnNumber(asn?: string): string { return (asn || "").replace(/^AS/i, "").trim(); }

// ─── Kategoryzacja kart (lepszy UX) ──────────────────────────
const CATEGORY_ORDER: Array<[RegExp, number]> = [
  // 1 = Threat Intel (najwyższy priorytet po summary/priorities)
  [/URLhaus|ThreatFox|AlienVault|AbuseIPDB|Shodan|Tor|DNSBL|StopForumSpam|IPQuery|ipapi\.is|ipqualityscore/, 1],
  // 2 = Podatności / ekspozycja
  [/CVE|Porty/, 2],
  // 3 = Sieć / BGP
  [/BGPView|RIPEstat|Team Cymru|PeeringDB|ip\.guide|RIPE/i, 3],
  // 4 = WHOIS / RDAP
  [/RDAP|WHOIS/i, 4],
  // 5 = Domena / DNS / E-mail / CT / Wayback
  [/Wayback|E-mail|Certyfikaty|robots|Subdomeny|Domena|DNS|security\.txt/, 5],
  // 6 = Geolokalizacja
  [/geolokalizacja|ipinfo|ipwho|ip-api|ipdata|ipgeolocation|ipapi\.co|ip2location|freegeoip|seeip|db-ip|freeipapi|ipwhois|iplocate|ip2c|Mapa|myip/i, 6],
];
function categorize(cards: Card[]): Card[] {
  return cards.slice().sort((a, b) => {
    const ra = CATEGORY_ORDER.find(([re]) => re.test(a.title))?.[1] ?? 99;
    const rb = CATEGORY_ORDER.find(([re]) => re.test(b.title))?.[1] ?? 99;
    return ra - rb;
  });
}

// ============================================================
// PHASE 1 — GEOLOKALIZACJA
// ============================================================
async function probeGeo(ip: string, facts: Facts, out: Card[]) {
  // ipapi.co
  try {
    const d = await fetchJson(`https://ipapi.co/${ip}/json/`);
    out.push({ title: "ipapi.co — geolokalizacja", rows: [
      { k: "IP", v: d.ip ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "Region", v: d.region ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
      { k: "Kod pocztowy", v: d.postal ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.timezone ?? "—" },
      { k: "ASN", v: d.asn ?? "—" }, { k: "Organizacja", v: d.org ?? "—" },
      { k: "Waluta", v: d.currency ?? "—" }, { k: "Języki", v: d.languages ?? "—" },
    ]});
    voteCountry(facts, d.country_name);
    voteAsn(facts, d.asn);
    if (d.city && !facts.city) facts.city = d.city;
    if (d.org && !facts.asnName) facts.asnName = d.org;
    if (d.timezone && !facts.timezone) facts.timezone = d.timezone;
    if (d.latitude && d.longitude) {
      out.push({ title: "Mapa", rows: [{ k: "OSM", v: `<iframe src="https://www.openstreetmap.org/export/embed.html?bbox=${d.longitude-0.5},${d.latitude-0.5},${d.longitude+0.5},${d.latitude+0.5}&layer=mapnik&marker=${d.latitude},${d.longitude}"></iframe>` }] });
    }
  } catch {}

  // ipwho.is
  try {
    const d = await fetchJson(`https://ipwho.is/${ip}`);
    if (d.success) {
      out.push({ title: "ipwho.is", rows: [
        { k: "IP", v: d.ip ?? "—" }, { k: "Typ", v: d.type ?? "—" },
        { k: "Kontynent", v: d.continent ?? "—" },
        { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
        { k: "Region", v: d.region ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
        { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
        { k: "Flaga", v: d.flag?.emoji ?? "—" }, { k: "Stolica", v: d.country_capital ?? "—" },
        { k: "EU", v: String(d.is_eu) },
        { k: "ASN", v: d.connection?.asn ?? "—" },
        { k: "Org", v: d.connection?.org ?? "—" },
        { k: "ISP", v: d.connection?.isp ?? "—" },
        { k: "Domena", v: d.connection?.domain ?? "—" },
      ]});
      voteCountry(facts, d.country);
      voteAsn(facts, d.connection?.asn);
      if (d.continent && !facts.continent) facts.continent = d.continent;
    }
  } catch {}

  // ipinfo.io
  try {
    const d = await fetchJson(`https://ipinfo.io/${ip}/json`);
    out.push({ title: "ipinfo.io", rows: [
      { k: "IP", v: d.ip ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "Region", v: d.region ?? "—" }, { k: "Kraj", v: d.country ?? "—" },
      { k: "Lokalizacja", v: d.loc ?? "—" }, { k: "Org", v: d.org ?? "—" },
      { k: "Strefa czasowa", v: d.timezone ?? "—" },
    ]});
    voteCountry(facts, d.country);
    if (d.timezone && !facts.timezone) facts.timezone = d.timezone;
    if (d.org && !facts.asnName) facts.asnName = d.org.split(" ").slice(1).join(" ");
  } catch {}

  // ip2location.io
  try {
    const d = await fetchJson(`https://api.ip2location.io/?ip=${ip}&key=demo`);
    out.push({ title: "ip2location.io", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region_name ?? "—" }, { k: "Miasto", v: d.city_name ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.time_zone ?? "—" },
      { k: "ASN", v: d.asn ?? "—" }, { k: "Org", v: d.as ?? "—" },
    ]});
    voteCountry(facts, d.country_name);
    voteAsn(facts, d.asn);
  } catch {}

  // freegeoip.app
  try {
    const d = await fetchJson(`https://freegeoip.app/json/${ip}`);
    out.push({ title: "freegeoip.app", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region_name ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.time_zone ?? "—" },
    ]});
    voteCountry(facts, d.country_name);
  } catch {}

  // seeip.org
  try {
    const d = await fetchJson(`https://api.seeip.org/geoip/${ip}`);
    out.push({ title: "seeip.org", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.timezone ?? "—" },
    ]});
    voteCountry(facts, d.country);
  } catch {}

  // db-ip.com
  try {
    const d = await fetchJson(`https://api.db-ip.com/v2/free/${ip}`);
    out.push({ title: "db-ip.com", rows: [
      { k: "IP", v: d.ipAddress ?? "—" },
      { k: "Kraj", v: `${d.countryName ?? "—"} (${d.countryCode ?? ""})` },
      { k: "Region", v: d.stateProv ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "Kontynent", v: d.continentName ?? "—" },
      { k: "Kod pocztowy", v: d.zipCode ?? "—" },
    ]});
    voteCountry(facts, d.countryName);
    if (d.continentName && !facts.continent) facts.continent = d.continentName;
  } catch {}

  // ipwhois.app
  try {
    const d = await fetchJson(`https://ipwhois.app/json/${ip}`);
    out.push({ title: "ipwhois.app", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "ISP", v: d.isp ?? "—" }, { k: "Org", v: d.org ?? "—" },
      { k: "ASN", v: d.asn ?? "—" },
    ]});
    voteCountry(facts, d.country);
    voteAsn(facts, d.asn);
  } catch {}

  // ip-api.io
  try {
    const d = await fetchJson(`https://ip-api.io/json/${ip}`);
    out.push({ title: "ip-api.io", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "ASN", v: d.asn ?? "—" }, { k: "Org", v: d.org ?? "—" },
    ]});
    voteCountry(facts, d.country_name);
    voteAsn(facts, d.asn);
  } catch {}

  // freeipapi.com
  try {
    const d = await fetchJson(`https://freeipapi.com/api/json/${ip}`);
    out.push({ title: "freeipapi.com", rows: [
      { k: "IP", v: d.ipAddress ?? "—" },
      { k: "Kraj", v: `${d.countryName ?? "—"} (${d.countryCode ?? ""})` },
      { k: "Region", v: d.regionName ?? "—" }, { k: "Miasto", v: d.cityName ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.timeZone ?? "—" },
      { k: "ASN", v: d.asn ?? "—" }, { k: "Org", v: d.asnOrganization ?? "—" },
    ]});
    voteCountry(facts, d.countryName);
    voteAsn(facts, d.asn);
  } catch {}

  // ip-api.com
  try {
    const d = await fetchJson(`http://ip-api.com/json/${ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,mobile,proxy,hosting,query`);
    if (d.status === "success") {
      out.push({ title: "ip-api.com", rows: [
        { k: "IP", v: d.query ?? "—" },
        { k: "Kraj", v: `${d.country ?? "—"} (${d.countryCode ?? ""})` },
        { k: "Region", v: d.regionName ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
        { k: "Kod pocztowy", v: d.zip ?? "—" }, { k: "Lat/Lon", v: `${d.lat}, ${d.lon}` },
        { k: "Strefa czasowa", v: d.timezone ?? "—" },
        { k: "ISP", v: d.isp ?? "—" }, { k: "Org", v: d.org ?? "—" },
        { k: "ASN", v: d.as ?? "—" }, { k: "Reverse (host)", v: d.reverse ?? "—" },
        { k: "Mobile", v: String(d.mobile) }, { k: "Proxy", v: String(d.proxy) },
        { k: "Hosting", v: String(d.hosting) },
      ]});
      voteCountry(facts, d.country);
      voteAsn(facts, d.as?.split(" ")[0]);
      if (d.reverse && !facts.ptr) facts.ptr = d.reverse;
      if (d.proxy) facts.risk = uniq([...(facts.risk || []), "Proxy"]);
      if (d.hosting) facts.risk = uniq([...(facts.risk || []), "Hosting"]);
      if (d.mobile) facts.risk = uniq([...(facts.risk || []), "Mobile"]);
    }
  } catch {}

  // iplocate.io
  try {
    const d = await fetchJson(`https://api.iplocate.io/api/lookup/${ip}`);
    out.push({ title: "iplocate.io", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.subdivision ?? d.region ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.time_zone ?? "—" },
      { k: "ASN", v: d.asn?.asn ?? d.asn ?? "—" },
      { k: "Org", v: d.asn?.name ?? d.organization ?? "—" },
      { k: "Kod pocztowy", v: d.postal_code ?? "—" },
    ]});
    voteCountry(facts, d.country);
    voteAsn(facts, d.asn?.asn ?? d.asn);
  } catch {}

  // ipgeolocation.io
  try {
    const d = await fetchJson(`https://api.ipgeolocation.io/ipgeo?ip=${ip}`);
    out.push({ title: "ipgeolocation.io", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code2 ?? ""})` },
      { k: "Region", v: d.state_prov ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.time_zone?.name ?? "—" },
      { k: "ISP", v: d.isp ?? "—" }, { k: "Org", v: d.organization ?? "—" },
      { k: "ASN", v: d.asn ?? "—" },
      { k: "Waluta", v: d.currency?.name ?? "—" },
      { k: "Języki", v: d.languages ?? "—" },
      { k: "Kod pocztowy", v: d.zipcode ?? "—" },
    ]});
    voteCountry(facts, d.country_name);
    voteAsn(facts, d.asn);
  } catch {}

  // ipdata.co
  try {
    const d = await fetchJson(`https://api.ipdata.co/${ip}?api-key=test`);
    out.push({ title: "ipdata.co", rows: [
      { k: "IP", v: d.ip ?? "—" },
      { k: "Kraj", v: `${d.country_name ?? "—"} (${d.country_code ?? ""})` },
      { k: "Region", v: d.region ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "Lat/Lon", v: `${d.latitude}, ${d.longitude}` },
      { k: "Strefa czasowa", v: d.time_zone?.name ?? "—" },
      { k: "ASN", v: d.asn?.asn ?? "—" }, { k: "Org", v: d.asn?.name ?? "—" },
      { k: "ISP", v: d.asn?.domain ?? "—" },
      { k: "Waluta", v: d.currency?.name ?? "—" },
      { k: "Języki", v: d.languages ?? "—" },
      { k: "Kod pocztowy", v: d.postal ?? "—" },
      { k: "Tor", v: String(d.threat?.is_tor) },
      { k: "Proxy", v: String(d.threat?.is_proxy) },
      { k: "Anonim", v: String(d.threat?.is_anonymous) },
      { k: "Znany atakujący", v: String(d.threat?.is_known_attacker) },
      { k: "Znany abuzer", v: String(d.threat?.is_known_abuser) },
    ]});
    voteCountry(facts, d.country_name);
    voteAsn(facts, d.asn?.asn);
    if (d.threat?.is_tor) facts.risk = uniq([...(facts.risk || []), "Tor"]);
    if (d.threat?.is_proxy) facts.risk = uniq([...(facts.risk || []), "Proxy"]);
    if (d.threat?.is_known_attacker) facts.risk = uniq([...(facts.risk || []), "Znany atakujący"]);
    if (d.threat?.is_known_abuser) facts.risk = uniq([...(facts.risk || []), "Znany abuzer"]);
  } catch {}

  // ipqualityscore
  try {
    const d = await fetchJson(`https://ipqualityscore.com/api/json/ip/test/${ip}`);
    out.push({ title: "ipqualityscore", rows: [
      { k: "IP", v: d.ip ?? "—" }, { k: "Kraj", v: `${d.country_code ?? "—"}` },
      { k: "Region", v: d.region ?? "—" }, { k: "Miasto", v: d.city ?? "—" },
      { k: "ISP", v: d.ISP ?? "—" }, { k: "Org", v: d.organization ?? "—" },
      { k: "ASN", v: d.ASN ?? "—" }, { k: "Proxy", v: String(d.proxy) },
      { k: "VPN", v: String(d.vpn) }, { k: "Tor", v: String(d.tor) },
      { k: "Bot", v: String(d.bot_status) },
      { k: "Ostatnio widziany", v: d.recent_abuse ?? "—" },
      { k: "Wynik oszustwa", v: String(d.fraud_score) },
    ]});
    if (d.proxy) facts.risk = uniq([...(facts.risk || []), "Proxy"]);
    if (d.vpn) facts.risk = uniq([...(facts.risk || []), "VPN"]);
    if (d.tor) facts.risk = uniq([...(facts.risk || []), "Tor"]);
    if (typeof d.fraud_score === "number") facts.riskScore = Math.max(facts.riskScore || 0, d.fraud_score);
    voteAsn(facts, d.ASN);
  } catch {}
}

// ─── RDAP IP + WHOIS ─────────────────────────────────────────
async function probeRdap(ip: string, facts: Facts, out: Card[]) {
  try {
    const d = await fetchJson(`https://rdap.org/ip/${ip}`);
    const rows: Row[] = [];
    if (d.handle) { rows.push({ k: "Handle", v: d.handle }); facts.rdapHandle = d.handle; }
    if (d.name) { rows.push({ k: "Nazwa", v: d.name }); facts.rdapName = d.name; }
    if (d.type) { rows.push({ k: "Typ", v: d.type }); facts.rdapType = d.type; }
    if (d.startAddress) { rows.push({ k: "Zakres od", v: d.startAddress }); facts.ipRangeStart = d.startAddress; }
    if (d.endAddress) { rows.push({ k: "Zakres do", v: d.endAddress }); facts.ipRangeEnd = d.endAddress; }
    if (d.country) { rows.push({ k: "Kraj", v: d.country }); voteCountry(facts, d.country); }
    const ents = (d.entities || []).map((e: any) => e.handle).filter(Boolean);
    if (ents.length) rows.push({ k: "Encje", v: ents.join(", ") });
    for (const ev of d.events || []) rows.push({ k: ev.eventAction, v: ev.eventDate });
    if (rows.length) out.push({ title: "RDAP / WHOIS", rows });
  } catch {}

  try {
    const d = await fetchJson(`https://stat.ripe.net/data/whois/data.json?resource=${ip}`);
    const obj = d?.data?.records?.[0] ?? [];
    const rows: Row[] = [];
    for (const r of obj) {
      const key = r.key ?? r.type ?? "info";
      const val = Array.isArray(r.value) ? r.value.join(", ") : (r.value ?? "");
      if (!val) continue;
      rows.push({ k: key, v: val });
      if (key === "netname" && !facts.rdapName) facts.rdapName = val;
      if (key === "country") voteCountry(facts, val);
      if (key === "abuse-mailbox") facts.abuse = uniq([...(facts.abuse || []), val]);
    }
    if (rows.length) out.push({ title: "RIPE Stat WHOIS", rows: rows.slice(0, 30) });
  } catch {}
}

async function probeIp2c(ip: string, facts: Facts, out: Card[]) {
  try {
    const res = await fetch(`https://ip2c.org/${ip}`);
    const txt = await res.text();
    const parts = txt.split(";");
    if (parts[0] === "1") {
      out.push({ title: "ip2c.org", rows: [
        { k: "Status", v: parts[0] }, { k: "Kod kraju (2)", v: parts[1] ?? "—" },
        { k: "Kod kraju (3)", v: parts[2] ?? "—" }, { k: "Nazwa kraju", v: parts[3] ?? "—" },
      ]});
      voteCountry(facts, parts[3]);
    }
  } catch {}
}

async function probeShodan(ip: string, facts: Facts, out: Card[]) {
  try {
    const res = await fetch(`https://internetdb.shodan.io/${ip}`);
    if (res.status === 404) {
      out.push({ title: "Shodan InternetDB", rows: [{ k: "Info", v: "Brak danych w Shodan dla tego IP" }] });
      return;
    }
    const d = await res.json();
    out.push({ title: "Shodan InternetDB", rows: [
      { k: "Porty", v: (d.ports || []).join(", ") || "—" },
      { k: "Hostnames", v: (d.hostnames || []).join(", ") || "—" },
      { k: "Tagi", v: (d.tags || []).join(", ") || "—" },
      { k: "CVE", v: (d.vulns || []).join(", ") || "—" },
      { k: "CPE", v: (d.cpes || []).join(", ") || "—" },
    ]});
    if (Array.isArray(d.ports) && d.ports.length) facts.openPorts = d.ports;
    if (Array.isArray(d.vulns) && d.vulns.length) {
      facts.cves = d.vulns;
      facts.risk = uniq([...(facts.risk || []), `CVE×${d.vulns.length}`]);
    }
    if (Array.isArray(d.hostnames) && d.hostnames.length) {
      facts.hostnames = d.hostnames;
      if (!facts.ptr) facts.ptr = d.hostnames[0];
    }
    if (Array.isArray(d.cpes) && d.cpes.length) facts.cpes = d.cpes;
  } catch {}
}

async function probeTorExit(ip: string, facts: Facts, out: Card[]) {
  try {
    const res = await fetch("https://check.torproject.org/torbulkexitlist");
    const txt = await res.text();
    const isTor = txt.split("\n").some(l => l.trim() === ip);
    if (isTor) facts.risk = uniq([...(facts.risk || []), "Tor"]);
    out.push({ title: "Tor Exit Node", rows: [{ k: "Czy to exit node Tor", v: String(isTor) }] });
  } catch {}
}

// ============================================================
// PHASE 2 — BGP / REPUTACJA / THREAT INTEL
// ============================================================
async function addRipeIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const enc = encodeURIComponent(ip);
  const prefixResp = await getJson(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${enc}`);
  if (!prefixResp || prefixResp.status !== "ok" || !prefixResp.data) return;
  const pd = prefixResp.data;
  const asns: any[] = Array.isArray(pd.asns) ? pd.asns : [];
  const prefix: string = pd.resource || "";
  if (prefix && !facts.prefix) facts.prefix = prefix;
  if (asns[0]?.asn) {
    voteAsn(facts, asns[0].asn);
    if (asns[0].holder && !facts.asnName) facts.asnName = asns[0].holder;
  }
  const rirBlock = pd.block ? `${pd.block.resource || ""} — ${pd.block.desc || pd.block.name || ""}`.trim() : "—";
  out.push({ title: "🛰️ RIPEstat — prefix / ASN", rows: [
    { k: "Prefix", v: prefix || "—" },
    { k: "Ogłoszony", v: String(pd.announced ?? "—") },
    { k: "ASN", v: asns.map((a: any) => `AS${a.asn} ${a.holder || ""}`.trim()).join(", ") || "—" },
    { k: "Blok RIR", v: rirBlock || "—" },
    { k: "Powiązane prefiksy", v: String(pd.actual_num_related ?? (pd.related_prefixes?.length || 0)) },
  ]});

  const asn = asns[0]?.asn;
  if (!asn) return;
  const [routing, asOv, neigh, abuse, rpki] = await Promise.all([
    getJson(`https://stat.ripe.net/data/routing-status/data.json?resource=${encodeURIComponent(prefix || ip)}`),
    getJson(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${asn}`),
    getJson(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS${asn}`),
    getJson(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${enc}`),
    prefix ? getJson(`https://stat.ripe.net/data/rpki-validation/data.json?resource=AS${asn}&prefix=${encodeURIComponent(prefix)}`) : Promise.resolve(null),
  ]);

  const rd = routing?.data;
  if (rd) {
    const vis4 = rd.visibility?.v4;
    const vis6 = rd.visibility?.v6;
    out.push({ title: "🛰️ RIPEstat — status routingu", rows: [
      { k: "Prefix", v: rd.resource || prefix || "—" },
      { k: "Pierwsze ogłoszenie", v: rd.first_seen ? `${rd.first_seen.prefix} / AS${rd.first_seen.origin} / ${rd.first_seen.time}` : "—" },
      { k: "Ostatnio widziany", v: rd.last_seen ? `${rd.last_seen.prefix} / AS${rd.last_seen.origin} / ${rd.last_seen.time}` : "—" },
      { k: "Widoczność v4", v: vis4 ? `${vis4.ris_peers_seeing}/${vis4.total_ris_peers} peers RIS` : "—" },
      { k: "Widoczność v6", v: vis6 ? `${vis6.ris_peers_seeing}/${vis6.total_ris_peers} peers RIS` : "—" },
      { k: "Origins", v: (rd.origins || []).map((o: any) => `AS${o.origin}`).join(", ") || "—" },
      { k: "More specifics", v: (rd.more_specifics || []).map((p: any) => `${p.prefix} (AS${p.origin})`).join(", ") || "—" },
      { k: "Less specifics", v: (rd.less_specifics || []).map((p: any) => `${p.prefix} (AS${p.origin})`).join(", ") || "—" },
    ]});
  }

  const ad = asOv?.data;
  if (ad) {
    out.push({ title: "🛰️ RIPEstat — ASN", rows: [
      { k: "ASN", v: `AS${ad.resource}` },
      { k: "Holder", v: ad.holder || "—" },
      { k: "Ogłoszony", v: String(ad.announced ?? "—") },
      { k: "Blok", v: ad.block ? `${ad.block.resource} — ${ad.block.name || ad.block.desc || ""}` : "—" },
    ]});
  }

  const nd = neigh?.data;
  if (nd) {
    const counts = nd.neighbour_counts || {};
    const tops = (nd.neighbours || []).slice()
      .sort((a: any, b: any) => (b.power || 0) - (a.power || 0) || (b.v4_peers || 0) - (a.v4_peers || 0))
      .slice(0, 10)
      .map((n: any) => `AS${n.asn} (${n.type}, ${n.v4_peers || 0} v4 peers)`);
    out.push({ title: "🛰️ RIPEstat — sąsiedzi ASN", rows: [
      { k: "Left / Right", v: `${counts.left ?? "—"} / ${counts.right ?? "—"}` },
      { k: "Unikalni", v: String(counts.unique ?? "—") },
      { k: "Niepewni", v: String(counts.uncertain ?? "—") },
      { k: "Top sąsiedzi", v: tops.join(", ") || "—" },
    ]});
  }

  const abuseContacts: string[] = abuse?.data?.abuse_contacts || [];
  if (abuseContacts.length) {
    facts.abuse = uniq([...(facts.abuse || []), ...abuseContacts]);
    out.push({ title: "🛰️ RIPEstat — kontakty abuse", rows: [
      { k: "RIR", v: abuse.data.authoritative_rir || "—" },
      { k: "E-mail", v: abuseContacts.join(", ") },
    ]});
  }

  const rk = rpki?.data;
  if (rk) {
    const roas = (rk.validating_roas || []).map((r: any) => `${r.prefix} (AS${r.origin}, max ${r.max_length ?? "—"})`);
    out.push({ title: "🛰️ RIPEstat — RPKI", rows: [
      { k: "Status", v: rk.status || "—" },
      { k: "Walidator", v: rk.validator || "—" },
      { k: "ROA", v: roas.join(", ") || "—" },
    ]});
  }
}

async function addCymruIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const qname = cymruOriginName(ip);
  if (!qname) return;
  const d = await getJson(`https://dns.google/resolve?name=${encodeURIComponent(qname)}&type=TXT`);
  const raw = (d?.Answer || []).find((a: any) => a.type === 16)?.data;
  if (!raw) return;
  const [asn, prefix, cc, rir, date] = String(raw).replace(/"/g, "").split("|").map((s: string) => s.trim());
  voteAsn(facts, asn);
  if (prefix && !facts.prefix) facts.prefix = prefix;
  if (rir && !facts.rir) facts.rir = rir.toUpperCase();
  voteCountry(facts, cc);
  out.push({ title: "🛰️ Team Cymru — pochodzenie ASN", rows: [
    { k: "ASN", v: asn ? `AS${asn}` : "—" },
    { k: "Prefix", v: prefix || "—" }, { k: "Kraj", v: cc || "—" },
    { k: "Rejestr", v: rir ? rir.toUpperCase() : "—" },
    { k: "Przydział", v: date || "—" },
  ]});
  if (!asn) return;
  const ad = await getJson(`https://dns.google/resolve?name=${encodeURIComponent(`AS${asn}.asn.cymru.com`)}&type=TXT`);
  const atxt = (ad?.Answer || []).find((a: any) => a.type === 16)?.data;
  if (!atxt) return;
  const [asn2, acc, rir2, date2, name] = String(atxt).replace(/"/g, "").split("|").map((s: string) => s.trim());
  if (name && !facts.asnName) facts.asnName = name;
  out.push({ title: "🛰️ Team Cymru — ASN", rows: [
    { k: "ASN", v: asn2 ? `AS${asn2}` : "—" },
    { k: "Nazwa", v: name || "—" }, { k: "Kraj", v: acc || "—" },
    { k: "Rejestr", v: rir2 ? rir2.toUpperCase() : "—" },
    { k: "Przydział", v: date2 || "—" },
  ]});
}

async function addIpGuideIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://ip.guide/${encodeURIComponent(ip)}`);
  if (!d) return;
  const net = d.network || {};
  const as = net.autonomous_system || {};
  const loc = d.location || {};
  const rows: Row[] = [
    { k: "Sieć CIDR", v: net.cidr || "—" },
    { k: "Zakres hostów", v: net.hosts ? `${net.hosts.start} – ${net.hosts.end}` : "—" },
    { k: "ASN", v: as.asn ? `AS${as.asn}` : "—" },
    { k: "Nazwa ASN", v: as.name || "—" },
    { k: "Organizacja", v: as.organization || "—" },
    { k: "Kraj ASN / RIR", v: [as.country, as.rir].filter(Boolean).join(" / ") || "—" },
    { k: "Lokalizacja", v: [loc.city, loc.country].filter(Boolean).join(", ") || "—" },
    { k: "Strefa czasowa", v: loc.timezone || "—" },
    { k: "Lat/Lon", v: loc.latitude !== undefined && loc.longitude !== undefined ? `${loc.latitude}, ${loc.longitude}` : "—" },
  ];
  voteAsn(facts, as.asn);
  if (!facts.asnName && as.organization) facts.asnName = as.organization;
  if (!facts.networkCidr && net.cidr) facts.networkCidr = net.cidr;
  if (!facts.rir && as.rir) facts.rir = String(as.rir).toUpperCase();
  voteCountry(facts, loc.country);
  if (!facts.city && loc.city) facts.city = loc.city;
  if (!facts.timezone && loc.timezone) facts.timezone = loc.timezone;
  out.push({ title: "🛰️ ip.guide — sieć / ASN", rows });
}

async function addRipeHierarchyIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const [ni, h] = await Promise.all([
    getJson(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`),
    getJson(`https://stat.ripe.net/data/address-space-hierarchy/data.json?resource=${encodeURIComponent(ip)}`),
  ]);
  const nd = ni?.data; const hd = h?.data;
  if (!nd && !hd) return;
  const rows: Row[] = [];
  if (nd) {
    if (nd.prefix) {
      rows.push({ k: "Prefix", v: nd.prefix });
      if (!facts.prefix) facts.prefix = nd.prefix;
      if (!facts.networkCidr) facts.networkCidr = nd.prefix;
    }
    if (Array.isArray(nd.asns) && nd.asns.length) {
      rows.push({ k: "ASN", v: nd.asns.map((a: string) => `AS${a}`).join(", ") });
      voteAsn(facts, nd.asns[0]);
    }
  }
  if (hd) {
    if (hd.rir) { rows.push({ k: "RIR", v: String(hd.rir).toUpperCase() }); if (!facts.rir) facts.rir = String(hd.rir).toUpperCase(); }
    const less = Array.isArray(hd.less_specific) ? hd.less_specific[0] : undefined;
    if (less) {
      const allocation = less.inetnum || less.resource || "";
      const name = less.netname || "";
      const descr = Array.isArray(less.descr) ? less.descr.join(" ") : (less.descr || "");
      if (allocation) rows.push({ k: "Alokacja", v: allocation });
      if (name) rows.push({ k: "Nazwa alokacji", v: name });
      if (descr) rows.push({ k: "Opis alokacji", v: String(descr).slice(0, 300) });
      if (less.country) { rows.push({ k: "Kraj alokacji", v: less.country }); voteCountry(facts, less.country); }
      if (less.org) rows.push({ k: "Organizacja", v: less.org });
      facts.allocation = allocation || facts.allocation;
      facts.allocationName = name || facts.allocationName;
    }
    const exact = Array.isArray(hd.exact) ? hd.exact : [];
    if (exact.length) rows.push({ k: "Dokładne wpisy", v: exact.slice(0, 6).map((x: any) => `${x.inetnum || x.resource || ""} ${x.netname || ""}`.trim()).join(" · ") });
    const more = Array.isArray(hd.more_specific) ? hd.more_specific : [];
    if (more.length) rows.push({ k: "More specific", v: more.slice(0, 12).map((x: any) => x.inetnum || x.resource || "").filter(Boolean).join(", ") });
  }
  if (rows.length) out.push({ title: "🛰️ RIPE — hierarchia / alokacja adresów", rows });
}

async function addRoutingHistoryIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const resource = facts.prefix || facts.networkCidr || ip;
  const d = await getJson(`https://stat.ripe.net/data/routing-history/data.json?resource=${encodeURIComponent(resource)}&max_rows=20`);
  const hd = d?.data;
  if (!hd || !Array.isArray(hd.by_origin) || !hd.by_origin.length) return;
  const byOrigin: any[] = hd.by_origin;
  const origins = uniq(byOrigin.map((o: any) => `AS${o.origin}`));
  let first = "", last = "";
  for (const origin of byOrigin) {
    for (const prefix of origin.prefixes || []) {
      for (const timeline of prefix.timelines || []) {
        if (timeline.starttime && (!first || timeline.starttime < first)) first = timeline.starttime;
        if (timeline.endtime && (!last || timeline.endtime > last)) last = timeline.endtime;
      }
    }
  }
  const top = byOrigin.slice(0, 10).map((o: any) => {
    const p = (o.prefixes || [])[0];
    return `AS${o.origin}${p?.prefix ? ` ${p.prefix}` : ""} (${(o.prefixes || []).length} pref.)`;
  });
  facts.bgpOrigins = origins;
  facts.bgpMoas = origins.length > 1;
  out.push({ title: "🛰️ RIPEstat — historia routingu BGP", rows: [
    { k: "Prefix", v: hd.resource || resource },
    { k: "Originy", v: origins.join(", ") || "—" },
    { k: "Liczba originów", v: String(origins.length) },
    { k: "MOAS (historia)", v: origins.length > 1 ? "⚠️ tak — wielu originów" : "nie" },
    { k: "Pierwsze ogłoszenie", v: first || "—" },
    { k: "Ostatnie ogłoszenie", v: last || "—" },
    { k: "Trasy (top)", v: top.join(" · ") || "—" },
  ]});
}

// NOWE: BGPView — upstreams / IX-y / RIR
async function addBgpViewIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://api.bgpview.io/ip/${encodeURIComponent(ip)}`);
  if (!d || d.status !== "ok" || !d.data) return;
  const prefixes = d.data.prefixes || [];
  if (!prefixes.length) return;
  const p = prefixes[0];
  if (p.asn?.asn) voteAsn(facts, p.asn.asn);
  if (p.asn?.description && !facts.asnName) facts.asnName = p.asn.description;
  if (p.prefix && !facts.prefix) facts.prefix = p.prefix;
  const rir = d.data.rir_allocation?.rir_name;
  if (rir && !facts.rir) facts.rir = String(rir).toUpperCase();

  const rows: Row[] = [
    { k: "Prefix", v: p.prefix || "—" },
    { k: "Nazwa prefixu", v: p.description || "—" },
    { k: "ASN", v: p.asn?.asn ? `AS${p.asn.asn} ${p.asn.name || ""} ${p.asn.description || ""}`.trim() : "—" },
    { k: "RIR", v: rir || "—" },
    { k: "Ilość prefiksów / IP", v: `${prefixes.length}` },
  ];
  if (p.asn?.asn) {
    const [up, ixs] = await Promise.all([
      getJson(`https://api.bgpview.io/asn/${p.asn.asn}/upstreams`),
      getJson(`https://api.bgpview.io/asn/${p.asn.asn}/ixs`),
    ]);
    if (up?.data?.ipv4_upstreams?.length) {
      const top = up.data.ipv4_upstreams.slice(0, 10).map((u: any) => `AS${u.asn} (${u.name || u.description || ""})`);
      rows.push({ k: "Upstreams v4", v: top.join(", ") });
    }
    if (ixs?.data?.ixs?.length) {
      const names = ixs.data.ixs.slice(0, 10).map((i: any) => i.name);
      rows.push({ k: "IX", v: names.join(", ") });
      if (facts.peeringIx === undefined) facts.peeringIx = ixs.data.ixs.length;
    }
  }
  out.push({ title: "🛰️ BGPView — prefix / upstreams / IX", rows });
}

async function addIpQueryIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://api.ipquery.io/${encodeURIComponent(ip)}`);
  if (!d) return;
  const risk = d.risk || {};
  const flags: string[] = [];
  if (risk.is_vpn) flags.push("VPN");
  if (risk.is_tor) flags.push("Tor");
  if (risk.is_proxy) flags.push("Proxy");
  if (risk.is_datacenter) flags.push("Datacenter");
  if (risk.is_mobile) flags.push("Mobile");
  if (flags.length) facts.risk = uniq([...(facts.risk || []), ...flags]);
  if (typeof risk.risk_score === "number") facts.riskScore = Math.max(facts.riskScore || 0, risk.risk_score);
  if (d.isp?.asn) voteAsn(facts, d.isp.asn);
  voteCountry(facts, d.location?.country);
  if (!facts.city && d.location?.city) facts.city = d.location.city;
  out.push({ title: "🛡️ IPQuery — ryzyko / sieć", rows: [
    { k: "ISP", v: d.isp?.isp || d.isp?.org || "—" },
    { k: "ASN", v: d.isp?.asn || "—" },
    { k: "Kraj / miasto", v: [d.location?.country, d.location?.city].filter(Boolean).join(", ") || "—" },
    { k: "VPN", v: String(!!risk.is_vpn) },
    { k: "Tor", v: String(!!risk.is_tor) },
    { k: "Proxy", v: String(!!risk.is_proxy) },
    { k: "Datacenter", v: String(!!risk.is_datacenter) },
    { k: "Mobile", v: String(!!risk.is_mobile) },
    { k: "Risk score", v: String(risk.risk_score ?? "—") },
  ]});
}

async function addOtxIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const apiKey = "3c7a438802c2a3d021c76a6f9553369efed134bdccc920d78645c4f6a4eb5c2f";
  const headers = { "X-OTX-API-KEY": apiKey, "Accept": "application/json" };
  const kind = ip.includes(":") ? "IPv6" : "IPv4";
  const base = `https://otx.alienvault.com/api/v1/indicators/${kind}/${encodeURIComponent(ip)}`;
  const d = await getJsonWithHeaders(`${base}/general`, headers);
  if (!d) return;
  const pi = d.pulse_info || {};
  const pulses: any[] = Array.isArray(pi.pulses) ? pi.pulses : [];
  const count = typeof pi.count === "number" ? pi.count : pulses.length;
  facts.otxPulses = count;
  const validation = (d.validation || []).map((v: any) => v.message || v.name).filter(Boolean);
  for (const msg of validation) if (/tor/i.test(String(msg))) facts.risk = uniq([...(facts.risk || []), "Tor"]);
  const related = pi.related?.other || {};
  const malwareFamilies = (related.malware_families || []).slice(0, 10);
  const adversaries = (related.adversary || []).slice(0, 10);
  const industries = (related.industries || []).slice(0, 10);
  const tags = new Set<string>();
  const names = pulses.slice(0, 6).map((p: any) => { (p.tags || []).forEach((t: string) => tags.add(t)); return p.name; }).filter(Boolean);
  const rows: Row[] = [
    { k: "Reputacja", v: String(d.reputation ?? "—") },
    { k: "Pulsy zagrożeń", v: String(count) },
    { k: "Walidacja", v: validation.join(", ") || "—" },
    { k: "Malware", v: malwareFamilies.join(", ") || "—" },
    { k: "Adwersarze", v: adversaries.join(", ") || "—" },
    { k: "Branże", v: industries.join(", ") || "—" },
    { k: "Tagi", v: Array.from(tags).slice(0, 20).join(", ") || "—" },
    { k: "Ostatnie pulsy", v: names.join(" · ").slice(0, 500) || "—" },
  ];
  const [passive, malware, urlList] = await Promise.all([
    getJsonWithHeaders(`${base}/passive_dns`, headers),
    getJsonWithHeaders(`${base}/malware`, headers),
    getJsonWithHeaders(`${base}/url_list`, headers),
  ]);
  if (passive && Array.isArray(passive.passive_dns) && passive.passive_dns.length) {
    const p = passive.passive_dns.slice(0, 20).map((r: any) => `${r.hostname || "?"} → ${r.address || "?"}${r.first ? ` (${String(r.first).slice(0, 10)})` : ""}`);
    rows.push({ k: "Passive DNS", v: p.join(" · ") });
  }
  if (malware && Array.isArray(malware.data) && malware.data.length) {
    const m = malware.data.slice(0, 10).map((r: any) => {
      const hash = String(r.hash || "").slice(0, 16);
      const det = Array.isArray(r.detections) ? r.detections.slice(0, 3).join("/") : "";
      return `${hash}${det ? ` [${det}]` : ""}`;
    });
    rows.push({ k: "Malware samples", v: m.join(" · ") });
  }
  if (urlList && Array.isArray(urlList.url_list) && urlList.url_list.length) {
    const u = urlList.url_list.slice(0, 10).map((r: any) => String(r.url || ""));
    rows.push({ k: "URL-e (próbka)", v: u.join(" · ") });
  }
  out.push({ title: "🛡️ AlienVault OTX — reputacja IP", rows });
}

// NOWE: OTX dla domeny
async function addOtxDomainIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const apiKey = "3c7a438802c2a3d021c76a6f9553369efed134bdccc920d78645c4f6a4eb5c2f";
  const headers = { "X-OTX-API-KEY": apiKey, "Accept": "application/json" };
  const d = await getJsonWithHeaders(`https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(hostname)}/general`, headers);
  if (!d) return;
  const pi = d.pulse_info || {};
  const pulses: any[] = Array.isArray(pi.pulses) ? pi.pulses : [];
  const count = typeof pi.count === "number" ? pi.count : pulses.length;
  if (count === 0) return;
  const names = pulses.slice(0, 5).map((p: any) => p.name).filter(Boolean);
  const tags = new Set<string>();
  pulses.slice(0, 5).forEach((p: any) => (p.tags || []).forEach((t: string) => tags.add(t)));
  out.push({ title: "🛡️ AlienVault OTX — domena", rows: [
    { k: "Reputacja", v: String(d.reputation ?? "—") },
    { k: "Pulsy", v: String(count) },
    { k: "Tagi", v: Array.from(tags).slice(0, 15).join(", ") || "—" },
    { k: "Ostatnie pulsy", v: names.join(" · ") || "—" },
  ]});
}

async function addAbuseIpdbIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const apiKey = "ebda3dfab9c1870e4b612f5a7d1994c9fe3b6ba7af387bd28e55775e2b532ab13c6ec13d5b0f9f9a";
  const d = await getJsonWithHeaders(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose=true`,
    { "Key": apiKey, "Accept": "application/json" }
  );
  if (!d || !d.data) return;
  const x = d.data;
  const score = Number(x.abuseConfidenceScore ?? 0);
  const reports = Number(x.totalReports ?? 0);
  facts.abuseipdbScore = score;
  facts.abuseipdbReports = reports;
  if (score >= 25) facts.risk = uniq([...(facts.risk || []), `AbuseIPDB ${score}%`]);
  if (reports > 0) facts.risk = uniq([...(facts.risk || []), `Abuse×${reports}`]);
  voteAsn(facts, x.asn);
  voteCountry(facts, x.countryCode);
  const rows: Row[] = [
    { k: "IP", v: x.ipAddress || "—" },
    { k: "Publiczne", v: String(x.isPublic) },
    { k: "Wersja IP", v: x.ipVersion !== undefined ? `IPv${x.ipVersion}` : "—" },
    { k: "Kraj", v: `${flagEmoji(x.countryCode)} ${x.countryCode || "—"}` },
    { k: "ISP", v: x.isp || "—" }, { k: "Domena", v: x.domain || "—" },
    { k: "Typ użytkowania", v: x.usageType || "—" },
    { k: "ASN", v: x.asn || "—" },
    { k: "Hostnames", v: (x.hostnames || []).join(", ") || "—" },
    { k: "Whitelist", v: String(x.isWhitelisted) },
    { k: "Abuse confidence", v: score >= 50 ? `🔴 ${score}%` : score >= 25 ? `🟠 ${score}%` : `🟢 ${score}%` },
    { k: "Łącznie raportów", v: String(reports) },
    { k: "Różni użytkownicy", v: String(x.numDistinctUsers ?? 0) },
    { k: "Ostatni raport", v: x.lastReportedAt || "—" },
  ];
  if (Array.isArray(x.reports) && x.reports.length) {
    const rep = x.reports.slice(0, 10).map((r: any) => {
      const cat = (r.categories || []).join("/");
      const when = String(r.reportedAt || "").slice(0, 10);
      const comment = r.comment ? ` — ${String(r.comment).slice(0, 80)}` : "";
      return `${when} [${cat}]${comment}`;
    });
    rows.push({ k: "Raporty (10)", v: rep.join(" · ") });
  }
  out.push({ title: "🛡️ AbuseIPDB — raporty nadużyć", rows });
}

async function addIpapiIsIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://api.ipapi.is/?q=${encodeURIComponent(ip)}`);
  if (!d) return;
  if (d.asn) voteAsn(facts, String(d.asn).split(" ")[0]);
  voteCountry(facts, d.country);
  if (!facts.city && d.city) facts.city = d.city;
  if (!facts.timezone && d.timezone) facts.timezone = d.timezone;
  out.push({ title: "🛡️ ipapi.is — host / firma", rows: [
    { k: "Hostname", v: d.hostname || "—" }, { k: "Firma", v: d.company || "—" },
    { k: "ASN", v: d.asn || "—" },
    { k: "Kraj / region", v: [d.country, d.region].filter(Boolean).join(", ") || "—" },
    { k: "Miasto", v: d.city || "—" }, { k: "Strefa czasowa", v: d.timezone || "—" },
    { k: "Bogon / prywatny", v: String(d.is_bogon ?? "—") },
  ]});
}

async function addReverseIpIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const txt = await getText(`https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(ip)}`);
  if (!txt) return;
  const clean = txt.trim();
  if (!clean || /error|api count exceeded|invalid/i.test(clean.slice(0, 120))) return;
  const domains = uniq(clean.split(/\r?\n/).map((s: string) => s.trim()).filter(Boolean));
  facts.reverseIpCount = domains.length;
  const shown = domains.slice(0, 60);
  out.push({ title: "🌐 HackerTarget — reverse IP", rows: [
    { k: "Domeny na IP", v: String(domains.length) },
    { k: "Lista", v: shown.join(", ") + (domains.length > shown.length ? ` … (+${domains.length - shown.length})` : "") },
  ]});
}

// NOWE: URLhaus (abuse.ch) — złośliwe URL-e hostowane na IP/domenie
async function addUrlhausIntel(ip: string, hostname: string | undefined, facts: Facts, out: Card[]): Promise<void> {
  const target = hostname || ip;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 15000);
  try {
    const body = new URLSearchParams({ host: target });
    const res = await fetch("https://urlhaus-api.abuse.ch/v1/host/", {
      method: "POST",
      body,
      signal: ctl.signal,
    });
    if (!res.ok) return;
    const d = await res.json();
    if (!d || d.query_status === "no_results" || !Array.isArray(d.urls) || !d.urls.length) {
      out.push({ title: "🦠 URLhaus (abuse.ch)", rows: [{ k: "Status", v: "✅ brak zgłoszeń URL" }] });
      return;
    }
    const urls = d.urls.slice(0, 15).map((u: any) => {
      const tags = (u.tags || []).slice(0, 3).join(",");
      return `[${u.threat || "?"}] ${u.url}${u.date_added ? ` (${String(u.date_added).slice(0, 10)})` : ""}${tags ? ` [${tags}]` : ""}`;
    });
    const blacks = d.blacklists ? Object.keys(d.blacklists) : [];
    out.push({ title: "🦠 URLhaus (abuse.ch)", rows: [
      { k: "Status", v: `🔴 ${d.urls.length} złośliwych URL` },
      { k: "URL-e (top)", v: urls.join(" · ") },
      { k: "Czarne listy URLhaus", v: blacks.join(", ") || "—" },
    ]});
    facts.risk = uniq([...(facts.risk || []), `URLhaus×${d.urls.length}`]);
    facts.urlhausUrls = (facts.urlhausUrls || []).concat(d.urls.slice(0, 20).map((u: any) => String(u.url || "")));
  } catch { /* API może być CORS-blocked — pomiń cicho */ }
  finally { clearTimeout(timer); }
}

// NOWE: ThreatFox (abuse.ch) — IOC malware dla IP/domeny
async function addThreatFoxIntel(ip: string, hostname: string | undefined, facts: Facts, out: Card[]): Promise<void> {
  const target = hostname || ip;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 15000);
  try {
    const res = await fetch("https://threatfox-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: "search_ioc", search_term: target, exact_match: true }),
      signal: ctl.signal,
    });
    if (!res.ok) return;
    const d = await res.json();
    if (!d || d.query_status === "no_results" || !Array.isArray(d.data) || !d.data.length) {
      out.push({ title: "🔬 ThreatFox (abuse.ch)", rows: [{ k: "Status", v: "✅ brak IOC" }] });
      return;
    }
    const iocs = d.data.slice(0, 12).map((i: any) => {
      const malware = i.malware_printable || i.malware || "?";
      const type = i.ioc_type || "?";
      const date = String(i.first_seen_utc || "").slice(0, 10);
      return `[${malware}] ${type} (${date})`;
    });
    out.push({ title: "🔬 ThreatFox (abuse.ch)", rows: [
      { k: "Status", v: `🔴 ${d.data.length} IOC` },
      { k: "IOC (top 12)", v: iocs.join(" · ") },
    ]});
    facts.risk = uniq([...(facts.risk || []), `ThreatFox×${d.data.length}`]);
    facts.threatfoxIocs = (facts.threatfoxIocs || []).concat(
      d.data.slice(0, 20).map((i: any) => ({ ioc: String(i.ioc || ""), malware: String(i.malware_printable || i.malware || "?") }))
    );
  } catch { /* pomiń cicho */ }
  finally { clearTimeout(timer); }
}

const DNSBL_IP_ZONES: Array<{ zone: string; name: string }> = [
  { zone: "zen.spamhaus.org", name: "Spamhaus ZEN" },
  { zone: "bl.spamcop.net", name: "SpamCop" },
  { zone: "b.barracudacentral.org", name: "Barracuda" },
  { zone: "dnsbl.sorbs.net", name: "SORBS" },
  { zone: "dnsbl-1.uceprotect.net", name: "UCEPROTECT L1" },
  { zone: "psbl.surriel.com", name: "PSBL" },
  { zone: "all.s5h.net", name: "S5H" },
  { zone: "dnsbl.dronebl.org", name: "DroneBL" },
  { zone: "rbl.efnetrbl.org", name: "EFnet RBL" },
];
const DNSBL_DOMAIN_ZONES: Array<{ zone: string; name: string }> = [
  { zone: "dbl.spamhaus.org", name: "Spamhaus DBL" },
  { zone: "multi.surbl.org", name: "SURBL" },
  { zone: "black.uribl.com", name: "URIBL" },
  { zone: "rhsbl.sorbs.net", name: "SORBS RHSBL" },
];

async function checkDnsbl(qname: string): Promise<{ listed: boolean; code?: string; blocked?: boolean }> {
  const d = await doh(qname, "A");
  if (!d) return { listed: false };
  const answers = (d.Answer || []).filter((a: any) => Number(a.type) === 1).map((a: any) => String(a.data || ""));
  if (!answers.length) return { listed: false };
  const code = answers[0];
  if (/^127\.255\.255\./.test(code)) return { listed: false, code, blocked: true };
  if (/^127\.0\.0\./.test(code)) return { listed: true, code };
  return { listed: true, code };
}

async function addDnsblIntel(ip: string, hostname: string | undefined, facts: Facts, out: Card[]): Promise<void> {
  const rows: Row[] = [];
  const listed: string[] = [];
  if (!ip.includes(":")) {
    const reversed = ip.split(".").reverse().join(".");
    const results = await mapLimit(DNSBL_IP_ZONES, 6, async (z) => ({ z, r: await checkDnsbl(`${reversed}.${z.zone}`) }));
    for (const { z, r } of results) {
      if (!r) continue;
      if (r.listed) { listed.push(z.name); rows.push({ k: z.name, v: `🔴 LISTED (${r.code || "?"})` }); }
      else if (r.blocked) rows.push({ k: z.name, v: "⚠️ niedostępne — resolver blokowany" });
      else rows.push({ k: z.name, v: "✅ czyste" });
    }
  } else {
    rows.push({ k: "IPv6", v: "pominięto — DNSBL zwykle nie obsługuje IPv6" });
  }
  if (hostname) {
    const results = await mapLimit(DNSBL_DOMAIN_ZONES, 4, async (z) => ({ z, r: await checkDnsbl(`${hostname}.${z.zone}`) }));
    for (const { z, r } of results) {
      if (!r) continue;
      if (r.listed) { listed.push(`domena: ${z.name}`); rows.push({ k: `Domena — ${z.name}`, v: `🔴 LISTED (${r.code || "?"})` }); }
      else if (r.blocked) rows.push({ k: `Domena — ${z.name}`, v: "⚠️ niedostępne" });
      else rows.push({ k: `Domena — ${z.name}`, v: "✅ czysta" });
    }
  }
  facts.dnsblListed = listed;
  if (listed.length) facts.risk = uniq([...(facts.risk || []), `Blacklist×${listed.length}`]);
  out.push({ title: "🛡️ DNSBL — blacklisty IP / domeny", rows });
}

async function addStopForumSpamIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://api.stopforumspam.org/api?ip=${encodeURIComponent(ip)}&json`);
  const x = d?.ip;
  if (!x) return;
  const appears = Number(x.appears || 0);
  const frequency = Number(x.frequency || 0);
  if (appears > 0) facts.risk = uniq([...(facts.risk || []), "Spam"]);
  facts.spamAppears = appears;
  facts.spamFrequency = frequency;
  out.push({ title: "🛡️ StopForumSpam — spam / abuse", rows: [
    { k: "Wystąpienia", v: String(appears) },
    { k: "Częstotliwość", v: String(frequency) },
    { k: "Ostatnio widziany", v: x.lastseen || "—" },
    { k: "ASN", v: x.asn ? `AS${x.asn}` : "—" },
    { k: "Kraj", v: x.country || "—" },
    { k: "Ocena", v: appears > 0 ? `🔴 IP widziane w spamie (${appears}×)` : "✅ brak zgłoszeń" },
  ]});
}

async function addTorRelayIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://onionoo.torproject.org/details?search=${encodeURIComponent(ip)}`);
  const relays: any[] = Array.isArray(d?.relays) ? d.relays : [];
  if (!relays.length) return;
  const r = relays[0];
  const flags: string[] = Array.isArray(r.flags) ? r.flags : [];
  facts.torRelay = r.nickname || r.fingerprint || "tak";
  facts.risk = uniq([...(facts.risk || []), flags.includes("Exit") ? "Tor exit" : "Tor relay"]);
  out.push({ title: "🧅 Tor — relay / exit", rows: [
    { k: "Nickname", v: r.nickname || "—" },
    { k: "Fingerprint", v: r.fingerprint || "—" },
    { k: "Flagi", v: flags.join(", ") || "—" },
    { k: "Exit", v: String(flags.includes("Exit")) },
    { k: "Kraj", v: r.country_name || r.country || "—" },
    { k: "ASN", v: r.as_name || "—" },
    { k: "Pierwszy raz", v: r.first_seen || "—" },
    { k: "Ostatnio", v: r.last_seen || "—" },
    { k: "Wersja", v: r.version || "—" },
    { k: "Consensus weight", v: String(r.consensus_weight ?? "—") },
    { k: "OR addresses", v: (r.or_addresses || []).join(", ") || "—" },
  ]});
}

function addPortIntel(facts: Facts, out: Card[]): void {
  const ports = facts.openPorts || [];
  if (!ports.length) return;
  const label = (p: number) => `${p}${PORT_SERVICES[p] ? ` ${PORT_SERVICES[p]}` : ""}`;
  const web = ports.filter(p => [80,443,3000,5000,8000,8080,8443,8888,9000,9443].includes(p));
  const remote = ports.filter(p => [22,23,3389,5900,5901].includes(p));
  const databases = ports.filter(p => [1433,1521,3306,5432,5984,6379,9200,9300,11211,27017].includes(p));
  const risky = ports.filter(p => [21,23,69,111,135,139,445,512,513,514,873,2049,2375,2376,3389,5900,6379,9200,27017].includes(p));
  const host = facts.hostname || facts.ip || "";
  const urls = web.map(p => {
    const scheme = [443,8443,9443].includes(p) ? "https" : "http";
    return `${scheme}://${host}${[80,443].includes(p) ? "" : `:${p}`}`;
  });
  facts.riskyServices = risky.map(label);
  facts.webUrls = urls;
  const webHtml = urls.map(url => `<a class="ext" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a>`).join(" · ");
  out.push({ title: "🚪 Otwarte porty — interpretacja", rows: [
    { k: "Porty", v: ports.map(label).join(", ") },
    { k: "Web", v: urls.length ? webHtml : "brak typowych portów HTTP", html: urls.length > 0 },
    { k: "Zdalny dostęp", v: remote.map(label).join(", ") || "—" },
    { k: "Bazy / cache", v: databases.map(label).join(", ") || "—" },
    { k: "Ryzykowne", v: risky.length ? `🔴 ${risky.map(label).join(", ")}` : "✅ brak" },
    { k: "Wniosek", v: risky.length ? "Sprawdź ekspozycję wymienionych usług i ich wersje" : "Brak typowo ryzykownych portów" },
  ]});
}

// ─── CVE enrichment ──────────────────────────────────────────
function parseNvdCvss(metrics: any): { score?: number; severity?: string } {
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const arr = metrics?.[key];
    if (Array.isArray(arr) && arr.length) {
      const c = arr[0]?.cvssData || {};
      if (typeof c.baseScore === "number") return { score: c.baseScore, severity: c.baseSeverity || arr[0]?.baseSeverity };
    }
  }
  return {};
}
function parseCnaCvss(metrics: any[]): { score?: number; severity?: string } {
  for (const metric of metrics || []) {
    for (const key of ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]) {
      const c = metric?.[key];
      if (c && typeof c.baseScore === "number") return { score: c.baseScore, severity: c.baseSeverity };
    }
  }
  return {};
}

async function addCveEnrichment(facts: Facts, out: Card[]): Promise<void> {
  const cves = uniq((facts.cves || []).filter(c => /^CVE-\d{4}-\d+$/i.test(c)).map(c => c.toUpperCase())).slice(0, 12);
  if (!cves.length) return;
  const epssResp = await getJson(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cves.join(","))}`);
  const epssMap = new Map<string, any>();
  for (const item of epssResp?.data || []) epssMap.set(String(item.cve).toUpperCase(), item);
  const sorted = cves.slice().sort((a, b) => Number(epssMap.get(b)?.epss || 0) - Number(epssMap.get(a)?.epss || 0));
  const detailedIds = sorted.slice(0, 4);
  const details = await mapLimit(detailedIds, 2, async (id) => {
    const nvd = await getJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`);
    const vuln = nvd?.vulnerabilities?.[0]?.cve;
    if (vuln) {
      const cvss = parseNvdCvss(vuln.metrics);
      const description = (vuln.descriptions || []).find((x: any) => x.lang === "en")?.value || "";
      const cwe = (vuln.weaknesses || []).flatMap((w: any) => w.description || []).map((x: any) => x.value).find(Boolean);
      return { id, cvss: cvss.score, severity: cvss.severity, title: description.slice(0, 220), description, cwe, published: vuln.published, refs: (vuln.references || []).map((r: any) => r.url).filter(Boolean) } as CveMeta;
    }
    const circl = await getJson(`https://cve.circl.lu/api/cve/${encodeURIComponent(id)}`);
    const cna = circl?.containers?.cna || {};
    const adp = Array.isArray(circl?.containers?.adp) ? circl.containers.adp : [];
    const metrics = [...(cna.metrics || []), ...adp.flatMap((a: any) => a.metrics || [])];
    const cvss = parseCnaCvss(metrics);
    const description = (cna.descriptions || []).find((x: any) => x.lang === "en")?.value || (cna.descriptions || [])[0]?.value || "";
    const cwe = (cna.problemTypes || []).flatMap((p: any) => p.descriptions || []).map((x: any) => x.cweId || x.description).find(Boolean);
    return { id, cvss: cvss.score, severity: cvss.severity, title: cna.title || description.slice(0, 220), description, cwe, published: circl?.cveMetadata?.datePublished, refs: (cna.references || []).map((r: any) => r.url).filter(Boolean) } as CveMeta;
  });
  const detailMap = new Map(details.filter(Boolean).map(item => [item.id.toUpperCase(), item]));
  const all: CveMeta[] = cves.map(id => {
    const epss = epssMap.get(id);
    return { ...(detailMap.get(id) || { id }), id, epss: epss ? Number(epss.epss) : undefined, percentile: epss ? Number(epss.percentile) : undefined };
  });
  all.sort((a, b) => (b.epss || 0) - (a.epss || 0));
  facts.cveDetails = all;
  const best = all.find(c => c.epss !== undefined);
  if (best?.epss !== undefined) { facts.epssMax = best.epss; facts.epssCve = best.id; }
  const rows: Row[] = [];
  if (best?.epss !== undefined) rows.push({ k: "Najwyższy EPSS", v: `${best.id} — ${(best.epss * 100).toFixed(2)}%` });
  for (const cve of all) {
    const bits: string[] = [];
    if (cve.cvss !== undefined) bits.push(`CVSS ${cve.cvss}${cve.severity ? ` ${cve.severity}` : ""}`);
    if (cve.epss !== undefined) bits.push(`EPSS ${(cve.epss * 100).toFixed(2)}%${cve.percentile !== undefined ? ` (p${(cve.percentile * 100).toFixed(1)})` : ""}`);
    if (cve.cwe) bits.push(String(cve.cwe).slice(0, 60));
    const suffix = cve.title ? ` — ${cve.title}` : "";
    rows.push({ k: cve.id, v: `${bits.join(" · ")}${suffix}`.slice(0, 600) || "—" });
  }
  out.push({ title: "🎯 CVE — priorytetyzacja (CVSS / EPSS)", rows });
}

// ─── PeeringDB ───────────────────────────────────────────────
async function addPeeringDb(asn: string, facts: Facts, out: Card[]): Promise<void> {
  const asnNum = asnNumber(asn);
  if (!asnNum) return;
  const d = await getJson(`https://www.peeringdb.com/api/net?asn=${encodeURIComponent(asnNum)}`);
  const net = d?.data?.[0];
  if (!net) return;
  facts.peeringName = net.name;
  facts.peeringIx = typeof net.ix_count === "number" ? net.ix_count : facts.peeringIx;
  facts.peeringFac = typeof net.fac_count === "number" ? net.fac_count : undefined;
  out.push({ title: "🛰️ PeeringDB — sieć", rows: [
    { k: "Nazwa", v: net.name || "—" },
    { k: "ASN", v: net.asn ? `AS${net.asn}` : "—" },
    { k: "Typ", v: net.info_type || (net.info_types || []).join(", ") || "—" },
    { k: "Ruch", v: net.info_traffic || "—" },
    { k: "Ratio", v: net.info_ratio || "—" },
    { k: "Zasięg", v: net.info_scope || "—" },
    { k: "IPv6", v: String(!!net.info_ipv6) },
    { k: "IRR AS-SET", v: net.irr_as_set || "—" },
    { k: "Prefiksy v4 / v6", v: `${net.info_prefixes4 ?? "—"} / ${net.info_prefixes6 ?? "—"}` },
    { k: "IX / facility", v: `${net.ix_count ?? "—"} / ${net.fac_count ?? "—"}` },
    { k: "Polityka", v: net.policy_general || "—" },
    { k: "WWW", v: net.website || "—" },
    { k: "Looking glass", v: net.looking_glass || "—" },
    { k: "Route server", v: net.route_server || "—" },
  ]});
  const [ix, fac] = await Promise.all([
    getJson(`https://www.peeringdb.com/api/netixlan?net_id=${encodeURIComponent(String(net.id))}`),
    getJson(`https://www.peeringdb.com/api/netfac?net_id=${encodeURIComponent(String(net.id))}`),
  ]);
  const ixs: any[] = Array.isArray(ix?.data) ? ix.data.slice() : [];
  const facs: any[] = Array.isArray(fac?.data) ? fac.data.slice() : [];
  if (ixs.length || facs.length) {
    const topIx = ixs.sort((a: any, b: any) => (b.speed || 0) - (a.speed || 0)).slice(0, 12)
      .map((i: any) => `${i.name}${i.speed ? ` (${Math.round(i.speed / 1000)} G)` : ""}${i.ipaddr4 ? `, ${i.ipaddr4}` : ""}`);
    const topFac = facs.slice(0, 12).map((f: any) => `${f.name}${f.city ? ` — ${f.city}` : ""}${f.country ? `, ${f.country}` : ""}`);
    out.push({ title: "🛰️ PeeringDB — IX / facility", rows: [
      { k: "IX (top)", v: topIx.join(" · ") || "—" },
      { k: "Facility (top)", v: topFac.join(" · ") || "—" },
    ]});
  }
}

// ============================================================
// PHASE 5 — DOMENA
// ============================================================
async function addDomainIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const rdap = await getJson(`https://rdap.org/domain/${encodeURIComponent(hostname)}`);
  if (rdap) {
    const events = new Map<string, string>();
    for (const ev of rdap.events || []) if (ev.eventAction) events.set(String(ev.eventAction), String(ev.eventDate || ""));
    const registrar = findRegistrar(rdap.entities);
    const nameservers = (rdap.nameservers || []).map((n: any) => n.ldhName).filter(Boolean);
    facts.domainRegistrar = registrar;
    facts.domainCreated = events.get("registration");
    facts.domainExpires = events.get("expiration");
    facts.nameservers = nameservers;
    facts.domainAgeDays = daysSince(facts.domainCreated);
    facts.domainExpiryDays = daysUntil(facts.domainExpires);
    facts.dnsProvider = detectDnsProvider(nameservers);
    out.push({ title: "🌐 RDAP — domena", rows: [
      { k: "Domena", v: rdap.ldhName || hostname },
      { k: "Handle", v: rdap.handle || "—" },
      { k: "Rejestrator", v: registrar || "—" },
      { k: "Utworzona", v: events.get("registration") || "—" },
      { k: "Wiek", v: facts.domainAgeDays !== undefined ? `${facts.domainAgeDays} dni` : "—" },
      { k: "Wygasa", v: events.get("expiration") || "—" },
      { k: "Ostatnia zmiana", v: events.get("last changed") || "—" },
      { k: "Status", v: (rdap.status || []).join(", ") || "—" },
      { k: "Nameservery", v: nameservers.join(", ") || "—" },
      { k: "DNS provider", v: facts.dnsProvider || "—" },
      { k: "DNSSEC", v: rdap.secureDNS ? String(!!rdap.secureDNS.delegationSigned) : "—" },
    ]});
  }
  const types = ["A", "AAAA", "MX", "TXT", "NS", "CAA", "SOA"];
  const answers = await Promise.all(types.map(t => getJson(`https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=${t}`)));
  const dnsRows: Row[] = [];
  for (let i = 0; i < types.length; i++) {
    const vals = (answers[i]?.Answer || []).map((a: any) => a.data).filter(Boolean);
    if (vals.length) dnsRows.push({ k: types[i], v: vals.join(" | ") });
  }
  if (dnsRows.length) out.push({ title: "🌐 DNS — rekordy domeny", rows: dnsRows });
  const ct = await getJson(`https://crt.sh/?q=${encodeURIComponent("%." + hostname)}&output=json`);
  if (Array.isArray(ct)) {
    const subs = uniq(ct.flatMap((x: any) => String(x.name_value || "").split(/\r?\n/)).map((s: string) => s.trim().toLowerCase()).filter(Boolean)).sort();
    facts.subdomainCount = Math.max(facts.subdomainCount || 0, subs.length);
    if (subs.length) {
      const shown = subs.slice(0, 60);
      out.push({ title: "🌐 crt.sh — subdomeny (CT)", rows: [
        { k: "Znalezione", v: String(subs.length) },
        { k: "Lista", v: shown.join(", ") + (subs.length > shown.length ? ` … (+${subs.length - shown.length})` : "") },
      ]});
    }
  }
  const ht = await getText(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(hostname)}`);
  if (ht) {
    const lines = ht.trim().split(/\r?\n/).map((s: string) => s.trim()).filter(Boolean);
    if (lines.length && !/error|api count exceeded/i.test(lines[0])) {
      const hosts = lines.slice(0, 60);
      out.push({ title: "🌐 HackerTarget — subdomeny", rows: [
        { k: "Hosty", v: String(lines.length) },
        { k: "Lista", v: hosts.join(", ") + (lines.length > hosts.length ? ` … (+${lines.length - hosts.length})` : "") },
      ]});
    }
  }
}

// NOWE: Wayback Machine — historia URL domeny
async function addWaybackIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const url = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(hostname)}/*&output=json&limit=60&collapse=urlkey&fl=original,timestamp`;
  const d = await getJson(url);
  if (!Array.isArray(d) || d.length < 2) return;
  const rows = d.slice(1);
  const urls = uniq(rows.map((r: any[]) => String(r[0] || "")).filter(Boolean));
  const stamps = rows.map((r: any[]) => String(r[1] || "")).filter(Boolean).sort();
  if (!urls.length) return;
  const fmt = (s?: string) => s && s.length >= 8 ? `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}` : "—";
  out.push({ title: "📚 Wayback Machine — historia URL", rows: [
    { k: "URL-e w archiwum", v: String(urls.length) },
    { k: "Najstarszy", v: fmt(stamps[0]) },
    { k: "Najnowszy", v: fmt(stamps[stamps.length - 1]) },
    { k: "Próbka URL", v: urls.slice(0, 25).join(" · ") },
  ]});
  facts.waybackUrls = urls.slice(0, 20);
}

async function addEmailSecurityIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const dkimSelectors = ["default","google","selector1","selector2","k1","mail","dkim","s1","s2","amazonses","mandrill","cm","zoho","protonmail"];
  const [txt, dmarcResp, bimiResp, mtaStsResp, tlsRptResp, dnskeyResp, dsResp, dkimResults] = await Promise.all([
    doh(hostname, "TXT"),
    doh(`_dmarc.${hostname}`, "TXT"),
    doh(`default._bimi.${hostname}`, "TXT"),
    doh(`_mta-sts.${hostname}`, "TXT"),
    doh(`_smtp._tls.${hostname}`, "TXT"),
    doh(hostname, "DNSKEY"),
    doh(hostname, "DS"),
    mapLimit(dkimSelectors, 6, async sel => ({ sel, response: await doh(`${sel}._domainkey.${hostname}`, "TXT") })),
  ]);
  const spf = txtValues(txt).find(v => /^v=spf1/i.test(v));
  const dmarc = txtValues(dmarcResp).find(v => /^v=DMARC1/i.test(v));
  const bimi = txtValues(bimiResp).find(v => /^v=BIMI1/i.test(v));
  const mtaSts = txtValues(mtaStsResp).find(v => /^v=STSv1/i.test(v));
  const tlsRpt = txtValues(tlsRptResp).find(v => /^v=TLSRPTv1/i.test(v));
  const dnskeys = (dnskeyResp?.Answer || []).filter((a: any) => Number(a.type) === 48);
  const dsRecords = (dsResp?.Answer || []).filter((a: any) => Number(a.type) === 43);
  const spfMechanisms = spf ? spf.split(/\s+/).slice(1) : [];
  const spfAll = spfMechanisms.find(m => /^[+\-~?]?all$/i.test(m));
  const spfPolicy = spf ? (spfAll ? spfAll.replace(/all$/i, "") || "+" : "brak all") : "brak";
  const dmarcTags = new Map<string, string>();
  if (dmarc) for (const part of dmarc.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) dmarcTags.set(part.slice(0, i).trim().toLowerCase(), part.slice(i + 1).trim());
  }
  const dmarcPolicy = dmarc ? (dmarcTags.get("p") || "brak p") : "brak";
  const foundDkim: string[] = [];
  for (const r of dkimResults) {
    if (!r) continue;
    const recs = txtValues(r.response).filter(v => /v=DKIM1|k=|p=/i.test(v));
    if (!recs.length) continue;
    const kt = recs.map(v => /(?:^|;)\s*k=([a-z0-9]+)/i.exec(v)?.[1]).find(Boolean) || "rsa?";
    foundDkim.push(`${r.sel} (${kt})`);
  }
  let score = 0;
  if (spf) score += 1;
  if (spfAll && /^[-~]/.test(spfAll)) score += 1;
  if (dmarc) score += 1;
  if (/^(reject|quarantine)$/i.test(dmarcPolicy)) score += 2; else if (/^none$/i.test(dmarcPolicy)) score += 0.5;
  if (foundDkim.length) score += 1;
  if (dsRecords.length || dnskeys.length) score += 1;
  if (mtaSts) score += 0.5;
  if (tlsRpt) score += 0.5;
  facts.spfPolicy = spfPolicy;
  facts.dmarcPolicy = dmarcPolicy;
  facts.dkimSelectors = foundDkim;
  facts.emailSecurity = `${Math.round(score * 10) / 10}/7`;
  if (!dmarc || /^(none|brak)/i.test(dmarcPolicy)) facts.risk = uniq([...(facts.risk || []), dmarc ? "DMARC none" : "DMARC brak"]);
  if (!spf) facts.risk = uniq([...(facts.risk || []), "SPF brak"]);
  if (spfAll && /^\+/.test(spfAll)) facts.risk = uniq([...(facts.risk || []), "SPF +all"]);
  out.push({ title: "📧 E-mail security — SPF / DMARC / DKIM / MTA-STS", rows: [
    { k: "SPF", v: spf ? `${spf}${spfAll ? ` · all: ${spfPolicy || "+"}` : ""}` : "❌ brak" },
    { k: "DMARC", v: dmarc ? `${dmarc}${dmarcPolicy !== "brak" ? ` · p=${dmarcPolicy}` : ""}` : "❌ brak" },
    { k: "DKIM", v: foundDkim.length ? foundDkim.join(", ") : "❌ brak wykrytych" },
    { k: "BIMI", v: bimi || "brak" },
    { k: "MTA-STS", v: mtaSts || "brak" },
    { k: "TLS-RPT", v: tlsRpt || "brak" },
    { k: "DNSSEC", v: `DS: ${dsRecords.length ? "✅" : "❌"} · DNSKEY: ${dnskeys.length ? "✅" : "❌"}` },
    { k: "Ocena", v: `${facts.emailSecurity} (SPF/DMARC/DKIM/DNSSEC/MTA-STS/TLS-RPT)` },
  ]});
}

async function addCertificateTransparency(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(hostname)}&include_subdomains=true&expand=dns_names&expand=issuer`);
  if (!Array.isArray(d) || !d.length) return;
  const issuers = new Map<string, number>();
  let earliest = "", latest = "", expired = 0, revoked = 0, wildcard = 0;
  const names: string[] = [];
  for (const cert of d) {
    const issuer = cert?.issuer?.friendly_name || cert?.issuer?.name || "nieznany";
    issuers.set(issuer, (issuers.get(issuer) || 0) + 1);
    if (cert?.not_before && (!earliest || cert.not_before < earliest)) earliest = cert.not_before;
    if (cert?.not_after && (!latest || cert.not_after > latest)) latest = cert.not_after;
    if (cert?.not_after && Date.parse(cert.not_after) < Date.now()) expired++;
    if (cert?.revoked) revoked++;
    for (const raw of cert?.dns_names || []) {
      const name = String(raw).toLowerCase();
      if (name === hostname || name.endsWith(`.${hostname}`)) names.push(name);
    }
  }
  const un = uniq(names);
  for (const n of un) if (n.startsWith("*.")) wildcard++;
  const issuerText = Array.from(issuers.entries()).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([n, c]) => `${n} (${c})`);
  facts.certCount = d.length;
  facts.certIssuers = Array.from(issuers.keys());
  facts.certExpired = expired;
  facts.certWildcard = wildcard;
  facts.subdomainCount = Math.max(facts.subdomainCount || 0, un.filter(n => !n.startsWith("*.")).length);
  out.push({ title: "📜 Certyfikaty (CT) — certspotter", rows: [
    { k: "Certyfikaty (strona 1)", v: String(d.length) },
    { k: "Wystawcy", v: issuerText.join(", ") || "—" },
    { k: "Najstarszy start", v: earliest || "—" },
    { k: "Najpóźniejszy koniec", v: latest || "—" },
    { k: "Wygasłe", v: String(expired) },
    { k: "Unieważnione", v: String(revoked) },
    { k: "Wildcard", v: String(wildcard) },
    { k: "Unikalne nazwy", v: String(un.length) },
    { k: "Nazwy (próbka)", v: un.slice(0, 50).join(", ") || "—" },
  ]});
}

const COMMON_SUBDOMAINS = [
  "www","mail","webmail","smtp","imap","pop","mx","ns1","ns2","dns",
  "vpn","remote","owa","autodiscover","exchange","portal","admin","administrator",
  "login","sso","auth","id","dashboard","console","manage","cpanel","webadmin",
  "api","api-dev","api-staging","ws","graphql","dev","test","staging","uat",
  "qa","demo","beta","sandbox","git","gitlab","github","bitbucket","jenkins",
  "ci","cd","build","jira","confluence","wiki","docs","grafana","kibana",
  "prometheus","monitor","status","backup","db","mysql","postgres","mssql",
  "redis","mongo","ftp","sftp","ssh","s3","cdn","static","assets","media",
  "files","download","crm","erp","intranet","extranet","support","help","shop",
  "store","blog","forum","m","mobile","app","ldap","radius","proxy","gw",
  "gateway","firewall","devops","registry","docker","k8s","vault","sonar","nexus",
];
const ENTRY_POINT_GROUPS: Array<{ label: string; names: string[] }> = [
  { label: "Panele / logowanie", names: ["admin","administrator","console","dashboard","manage","portal","login","sso","auth","id","panel","cpanel","webadmin"] },
  { label: "Zdalny dostęp", names: ["vpn","remote","owa","exchange","autodiscover","ssh","rdp","citrix"] },
  { label: "DevOps / CI", names: ["git","gitlab","github","bitbucket","jenkins","ci","cd","build","jira","confluence","wiki","sonar","nexus","registry","docker","k8s","vault"] },
  { label: "Środowiska nieprodukcyjne", names: ["dev","test","staging","uat","qa","demo","beta","sandbox","api-dev","api-staging"] },
  { label: "Bazy / backup", names: ["db","mysql","postgres","mssql","redis","mongo","backup","ftp","sftp","s3"] },
  { label: "API / aplikacje", names: ["api","ws","graphql","app","apps","mobile","m"] },
  { label: "Monitoring", names: ["grafana","kibana","prometheus","monitor","status"] },
  { label: "Poczta", names: ["mail","webmail","smtp","imap","pop","mx"] },
];

async function probeSubdomain(hostname: string, sub: string): Promise<SubdomainHit | null> {
  const fqdn = `${sub}.${hostname}`;
  const d = await doh(fqdn, "A");
  if (!d) return null;
  const answers: any[] = Array.isArray(d.Answer) ? d.Answer : [];
  const cname = answers.find((a: any) => Number(a.type) === 5)?.data?.replace(/\.$/, "");
  const ips = answers.filter((a: any) => Number(a.type) === 1 || Number(a.type) === 28).map((a: any) => String(a.data));
  if (!cname && !ips.length) return null;
  let dangling = false; let service: string | undefined;
  if (cname) {
    service = takeoverService(cname);
    if (!ips.length) {
      const t = await doh(cname, "A");
      const ta = (t?.Answer || []).filter((a: any) => Number(a.type) === 1 || Number(a.type) === 28);
      dangling = ta.length === 0;
    }
  }
  return { name: fqdn, ips, cname, service, dangling };
}

async function addCommonSubdomains(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const found = (await mapLimit(COMMON_SUBDOMAINS, 10, sub => probeSubdomain(hostname, sub))).filter(Boolean) as SubdomainHit[];
  if (!found.length) return;
  found.sort((a, b) => a.name.localeCompare(b.name));
  facts.commonSubdomains = found;
  facts.subdomainCount = Math.max(facts.subdomainCount || 0, found.length);
  const shown = found.slice(0, 70).map(h => `${h.name} → ${h.ips.length ? h.ips.join("/") : h.cname || "?"}`);
  out.push({ title: "🔎 Subdomeny — DNS brute (common)", rows: [
    { k: "Znalezione", v: String(found.length) },
    { k: "Lista", v: shown.join(", ") + (found.length > shown.length ? ` … (+${found.length - shown.length})` : "") },
    { k: "CNAME", v: found.filter(h => h.cname).map(h => `${h.name} → ${h.cname}`).join(", ") || "—" },
  ]});
  const dangling = found.filter(h => h.dangling);
  const serviceCnames = found.filter(h => h.service && !h.dangling);
  facts.takeoverCandidates = dangling.map(h => h.name);
  if (dangling.length) facts.risk = uniq([...(facts.risk || []), `Takeover×${dangling.length}`]);
  const rows: Row[] = [];
  if (dangling.length) rows.push({ k: "Takeover (dangling CNAME)", v: `🔴 ${dangling.map(h => `${h.name} → ${h.cname}`).join(", ")}` });
  if (serviceCnames.length) rows.push({ k: "CNAME do usług hostingowych", v: serviceCnames.map(h => `${h.name} → ${h.cname} (${h.service})`).join(", ") });
  const ep: string[] = [];
  for (const g of ENTRY_POINT_GROUPS) {
    const hits = found.filter(h => g.names.includes(h.name.split(".")[0]));
    if (!hits.length) continue;
    const ns = hits.map(h => h.name);
    ep.push(...ns);
    rows.push({ k: g.label, v: ns.join(", ") });
  }
  facts.entryPoints = uniq(ep);
  if (rows.length) out.push({ title: "⚠️ Subdomeny — takeover / punkty wejścia", rows });
}

async function addRobotsSecurityTxt(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const [robots, security] = await Promise.all([
    jinaText(`https://${hostname}/robots.txt`),
    jinaText(`https://${hostname}/.well-known/security.txt`),
  ]);
  const rows: Row[] = [];
  if (robots && !/<html|<!doctype/i.test(robots.slice(0, 200))) {
    const lines = robots.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const disallow = lines.filter(l => /^disallow:/i.test(l)).map(l => l.replace(/^disallow:\s*/i, "")).filter(Boolean);
    const allow = lines.filter(l => /^allow:/i.test(l)).map(l => l.replace(/^allow:\s*/i, "")).filter(Boolean);
    const sitemaps = lines.filter(l => /^sitemap:/i.test(l)).map(l => l.replace(/^sitemap:\s*/i, "")).filter(Boolean);
    facts.robotsDisallow = disallow;
    facts.sitemaps = sitemaps;
    rows.push({ k: "robots.txt", v: `znaleziony (${lines.length} linii)` });
    if (disallow.length) rows.push({ k: "Disallow", v: disallow.slice(0, 40).join(", ") });
    if (allow.length) rows.push({ k: "Allow", v: allow.slice(0, 15).join(", ") });
    if (sitemaps.length) rows.push({ k: "Sitemap", v: sitemaps.slice(0, 10).join(", ") });
  }
  if (security && !/<html|<!doctype/i.test(security.slice(0, 200))) {
    const lines = security.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const getValues = (key: string) => lines.filter(l => new RegExp(`^${key}:`, "i").test(l)).map(l => l.replace(new RegExp(`^${key}:\\s*`, "i"), ""));
    const contacts = getValues("Contact");
    const expires = getValues("Expires");
    const policy = getValues("Policy");
    facts.securityTxt = contacts;
    rows.push({ k: "security.txt", v: "znaleziony" });
    if (contacts.length) rows.push({ k: "Contact", v: contacts.join(", ") });
    if (expires.length) rows.push({ k: "Expires", v: expires.join(", ") });
    if (policy.length) rows.push({ k: "Policy", v: policy.join(", ") });
  }
  if (rows.length) out.push({ title: "🤖 robots.txt / security.txt", rows });
}

// ============================================================
// SUMMARY / PRIORITIES / LINKS
// ============================================================
function buildSummary(f: Facts): Card | null {
  const rows: Row[] = [];
  const add = (k: string, v: unknown) => { if (v === undefined || v === null || v === "") return; rows.push({ k, v: String(v) }); };

  add("IP", f.ip);
  add("Domena / host", f.hostname);
  add("PTR", f.ptr);

  // Kraj z flagą + konsensusem
  const cv = consensus(f._countryVotes);
  if (cv.top) {
    let s = `${flagEmoji(cv.top)} ${cv.top} (${cv.count}/${cv.total})`;
    const others = cv.others.filter(([, c]) => c >= 2);
    if (others.length) s += ` — inne: ${others.slice(0, 2).map(([k, c]) => `${k}(${c})`).join(", ")}`;
    add("Kraj", s);
  }
  add("Kontynent", f.continent);
  add("Miasto", f.city);
  add("Strefa czasowa", f.timezone);

  // ASN z konsensusem
  const av = consensus(f._asnVotes);
  if (av.top) {
    let s = `AS${av.top} (${av.count}/${av.total})`;
    const others = av.others.filter(([, c]) => c >= 2);
    if (others.length) s += ` — inne: ${others.slice(0, 2).map(([k, c]) => `AS${k}(${c})`).join(", ")}`;
    add("ASN", s);
  }
  add("Operator", f.asnName || f.peeringName);
  add("Prefix", f.prefix || f.networkCidr);
  add("RIR", f.rir);
  add("Typ sieci", detectNetworkType(f));
  add("Cloud provider", detectCloudProvider(f));
  add("Zakres IP", f.ipRangeStart && f.ipRangeEnd ? `${f.ipRangeStart} – ${f.ipRangeEnd}` : undefined);
  add("Abuse", (f.abuse || []).join(", "));

  // Risk score z wizualizacją
  const riskBits: string[] = [...(f.risk || [])];
  if (f.riskScore !== undefined) {
    const n = Math.min(10, Math.max(0, Math.round(f.riskScore / 10)));
    const bar = "█".repeat(n) + "░".repeat(10 - n);
    riskBits.push(`${f.riskScore}/100 ${bar}`);
  }
  add("Ryzyko", riskBits.join(" · "));

  add("AbuseIPDB", f.abuseipdbScore !== undefined ? `${f.abuseipdbScore}% · ${f.abuseipdbReports ?? 0} raportów` : undefined);
  add("Blacklisty", f.dnsblListed?.length ? `🔴 ${f.dnsblListed.length} (${f.dnsblListed.slice(0, 3).join(", ")}${f.dnsblListed.length > 3 ? "…" : ""})` : "✅ brak");
  add("Malware URL (URLhaus)", f.urlhausUrls?.length ? `🔴 ${f.urlhausUrls.length}` : undefined);
  add("IOC (ThreatFox)", f.threatfoxIocs?.length ? `🔴 ${f.threatfoxIocs.length}` : undefined);
  add("Otwarte porty", (f.openPorts || []).join(", "));
  add("CVE", (f.cves || []).slice(0, 20).join(", "));
  add("CPE", (f.cpes || []).slice(0, 5).join(", "));
  add("Domeny na IP", f.reverseIpCount);
  add("Pulsy OTX", f.otxPulses);
  add("PeeringDB IX / facility", f.peeringIx !== undefined || f.peeringFac !== undefined ? `${f.peeringIx ?? "—"} / ${f.peeringFac ?? "—"}` : undefined);
  add("Subdomeny", f.subdomainCount);
  add("Rejestrator", f.domainRegistrar);
  add("Wiek domeny", f.domainAgeDays !== undefined ? `${f.domainAgeDays} dni` : undefined);
  add("Wygasa", f.domainExpiryDays !== undefined ? `${f.domainExpires} (za ${f.domainExpiryDays} dni)` : f.domainExpires);
  add("DNS provider", f.dnsProvider);
  add("Nameservery", (f.nameservers || []).join(", "));
  add("E-mail security", f.emailSecurity);
  add("Certyfikaty CT", f.certCount);
  add("Wayback URL-e", f.waybackUrls?.length);
  return rows.length ? { title: "🎯 Podsumowanie celu", rows } : null;
}

function buildPriorities(f: Facts): Card | null {
  const rows: Row[] = [];
  const add = (k: string, v: string) => rows.push({ k, v });

  // KRYTYCZNE
  if (f.urlhausUrls?.length) add("🔴 Malware hosting (URLhaus)", `${f.urlhausUrls.length} złośliwych URL na tym hoście — sprawdź ${f.urlhausUrls.slice(0, 3).join(", ")}`);
  if (f.threatfoxIocs?.length) add("🔴 IOC malware (ThreatFox)", `${f.threatfoxIocs.length} IOC: ${f.threatfoxIocs.slice(0, 3).map(i => i.malware).join(", ")}`);
  if (f.takeoverCandidates?.length) add("🔴 Subdomain takeover", `Kandydaci: ${f.takeoverCandidates.join(", ")}`);
  if (f.cves?.length) add("🔴 Podatności", `${f.cves.length} CVE${f.epssMax !== undefined ? `, max EPSS ${(f.epssMax * 100).toFixed(2)}%${f.epssCve ? ` (${f.epssCve})` : ""}` : ""} — zweryfikuj wersje usług`);
  if (f.riskyServices?.length) add("🔴 Ekspozycja usług", `Sprawdź: ${f.riskyServices.join(", ")}`);
  if (f.dnsblListed?.length) add("🔴 Blacklisty", f.dnsblListed.join(", "));
  if (f.abuseipdbScore !== undefined && f.abuseipdbScore >= 25) add("🔴 AbuseIPDB", `${f.abuseipdbScore}% — IP zgłaszane za nadużycia (${f.abuseipdbReports ?? 0} raportów)`);

  // ŚREDNIE
  if (f.spamAppears && f.spamAppears > 0) add("🟠 StopForumSpam", `${f.spamAppears}× zgłoszeń spam`);
  if (f.dmarcPolicy && /^(none|brak)/i.test(f.dmarcPolicy)) add("🟠 E-mail", `DMARC: ${f.dmarcPolicy} — możliwy spoofing domeny`);
  if (f.spfPolicy && /^\+/.test(f.spfPolicy)) add("🟠 E-mail", "SPF +all — polityka permisywna");
  if (f.domainAgeDays !== undefined && f.domainAgeDays < 30) add("🟠 Młoda domena", `Wiek: ${f.domainAgeDays} dni — możliwy phishing`);
  if (f.domainExpiryDays !== undefined && f.domainExpiryDays < 30 && f.domainExpiryDays >= 0) add("🟠 Domena wygasa", `Za ${f.domainExpiryDays} dni — ryzyko przejęcia`);

  // INFO
  if (f.entryPoints?.length) add("🟡 Punkty wejścia", f.entryPoints.slice(0, 25).join(", "));
  if (f.bgpMoas) add("🟡 BGP", `MOAS — wielu originów w historii (${(f.bgpOrigins || []).join(", ")})`);
  if (f.torRelay) add("🟡 Tor", `Relay/exit: ${f.torRelay}`);
  if (f.certExpired && f.certExpired > 0) add("🟡 Certyfikaty", `${f.certExpired} wygasłych certów w CT (mogą być historyczne)`);
  if (f.risk?.length) add("Charakterystyka", f.risk.join(", "));
  if (f.commonSubdomains?.length) add("Rekonesans", `${f.commonSubdomains.length} dodatkowych subdomen do sprawdzenia`);
  if (f.waybackUrls?.length) add("Rekonesans", `${f.waybackUrls.length} historycznych URL w Wayback — potencjalnie zapomniane assety`);

  return rows.length ? { title: "🧭 Priorytety pentestu (dane pasywne)", rows } : null;
}

function buildLinks(f: Facts): Card {
  const links: string[] = [];
  const add = (label: string, url: string) => links.push(`<a class="ext" href="${url}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`);
  if (f.ip) {
    const ip = encodeURIComponent(f.ip);
    add("Shodan", `https://www.shodan.io/host/${ip}`);
    add("Censys", `https://search.censys.io/hosts/${ip}`);
    add("VirusTotal", `https://www.virustotal.com/gui/ip-address/${ip}`);
    add("AbuseIPDB", `https://www.abuseipdb.com/check/${ip}`);
    add("AlienVault OTX", `https://otx.alienvault.com/indicator/ip/${ip}`);
    add("GreyNoise", `https://viz.greynoise.io/ip/${ip}`);
    add("URLhaus", `https://urlhaus.abuse.ch/browse.php?search=${ip}`);
    add("ThreatFox", `https://threatfox.abuse.ch/browse.php?search=ioc:${ip}`);
    add("URLScan IP", `https://urlscan.io/ip/${ip}`);
    add("RIPEstat", `https://stat.ripe.net/${ip}`);
  }
  const asn = asnNumber(f.asn);
  if (asn) {
    add("BGP.tools ASN", `https://bgp.tools/as/${encodeURIComponent(asn)}`);
    add("PeeringDB", `https://www.peeringdb.com/asn/${encodeURIComponent(asn)}`);
  }
  if (f.prefix) add("BGP.tools prefix", `https://bgp.tools/prefix/${encodeURIComponent(f.prefix)}`);
  if (f.hostname) {
    const h = encodeURIComponent(f.hostname);
    add("crt.sh", `https://crt.sh/?q=${h}`);
    add("SecurityTrails", `https://securitytrails.com/domain/${h}/dns`);
    add("URLScan domena", `https://urlscan.io/domain/${h}`);
    add("MXToolbox", `https://mxtoolbox.com/SuperTool.aspx?action=dns%3a${h}`);
    add("Wayback", `https://web.archive.org/web/*/${h}/*`);
  }
  return { title: "🔗 Dalsza analiza (linki zewnętrzne)", rows: [{ k: "Otwórz", v: links.join(" · "), html: true }] };
}

// ============================================================
// SCAN — wielofazowy pipeline
// ============================================================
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
  try { if (/^https?:\/\//i.test(target)) target = new URL(target).hostname; } catch {}
  if (!target) {
    try { const d = await fetchJson("https://ipapi.co/json/"); target = d.ip; } catch { target = ""; }
  }
  let hostname = "";
  if (target && !isIP(target)) {
    hostname = target.toLowerCase();
    step(5, `Rozwiązywanie domeny ${target}…`);
    target = await resolveDomain(target);
  }
  const ip = target;
  if (!ip) { status.textContent = "Nie udało się ustalić IP."; btn.disabled = false; return; }
  const facts: Facts = { ip, hostname: hostname || undefined, risk: [] };
  step(10, `Skanowanie ${ip}…`);

  // PHASE 1 — Geolokalizacja + RDAP
  await Promise.allSettled([
    probeGeo(ip, facts, cards),
    probeRdap(ip, facts, cards),
    probeIp2c(ip, facts, cards),
  ]);

  step(30, "BGP, reputacja, threat intel…");

  // PHASE 2 — BGP + reputacja + threat intel + Shodan + Tor + URLhaus/ThreatFox
  await Promise.allSettled([
    addRipeIntel(ip, facts, cards),
    addCymruIntel(ip, facts, cards),
    addIpGuideIntel(ip, facts, cards),
    addRipeHierarchyIntel(ip, facts, cards),
    addRoutingHistoryIntel(ip, facts, cards),
    addBgpViewIntel(ip, facts, cards),
    addIpQueryIntel(ip, facts, cards),
    addOtxIntel(ip, facts, cards),
    addAbuseIpdbIntel(ip, facts, cards),
    addIpapiIsIntel(ip, facts, cards),
    addReverseIpIntel(ip, facts, cards),
    addUrlhausIntel(ip, hostname || undefined, facts, cards),
    addThreatFoxIntel(ip, hostname || undefined, facts, cards),
    addDnsblIntel(ip, hostname || undefined, facts, cards),
    addStopForumSpamIntel(ip, facts, cards),
    addTorRelayIntel(ip, facts, cards),
    probeShodan(ip, facts, cards),
    probeTorExit(ip, facts, cards),
  ]);

  step(60, "Analiza portów i podatności…");

  // PHASE 3 — Porty
  if (facts.openPorts?.length) addPortIntel(facts, cards);

  // PHASE 4 — CVE
  if (facts.cves?.length) {
    step(70, "Wzbogacanie CVE (CVSS / EPSS)…");
    await addCveEnrichment(facts, cards).catch(() => {});
  }

  // PHASE 5 — Domena (DNS/CT/subdomeny/email/robots/OTX/Wayback)
  if (hostname) {
    step(80, "Analiza domeny, DNS, CT, subdomen, Wayback…");
    await Promise.allSettled([
      addDomainIntel(hostname, facts, cards),
      addEmailSecurityIntel(hostname, facts, cards),
      addCertificateTransparency(hostname, facts, cards),
      addCommonSubdomains(hostname, facts, cards),
      addRobotsSecurityTxt(hostname, facts, cards),
      addOtxDomainIntel(hostname, facts, cards),
      addWaybackIntel(hostname, facts, cards),
    ]);
  }

  // PHASE 6 — PeeringDB
  if (facts.asn) {
    step(92, "PeeringDB — obecność w IX / facility…");
    await addPeeringDb(facts.asn, facts, cards).catch(() => {});
  }

  // PHASE 7 — Kategoryzacja + Podsumowanie + Priorytety
  step(96, "Podsumowanie…");
  const summary = buildSummary(facts);
  const priorities = buildPriorities(facts);
  const sorted = categorize(cards);
  const finalCards: Card[] = [];
  if (summary) finalCards.push(summary);
  if (priorities) finalCards.push(priorities);
  finalCards.push(...sorted);
  finalCards.push(buildLinks(facts));

  renderCards(finalCards);
  bar.style.width = "100%";
  status.textContent = `Zakończono. Zebrano ${finalCards.length} kart dla ${ip}.`;
  btn.disabled = false;
}

// ============================================================
// INIT
// ============================================================
function init() {
  const input = $("#ip") as HTMLInputElement | null;
  const btn = $("#scan") as HTMLButtonElement | null;
  if (!input || !btn) {
    console.warn("Brak #ip lub #scan w DOM — pomijam bind.");
    return;
  }
  btn.addEventListener("click", () => scan(input.value));
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); scan(input.value); }
  });
  const params = new URLSearchParams(location.search);
  const q = params.get("q");
  if (q) { input.value = q; setTimeout(() => scan(q), 50); }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
