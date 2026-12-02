// ============================================================
// app.ts — IP OSINT / Recon (v4)
// Konsensus geo/ASN, pełniejsze mapowanie pól, czytelny UX
// ============================================================

type Row = { k: string; v: string; html?: boolean };
type Card = { title: string; rows: Row[] };
type SubdomainHit = { name: string; ips: string[]; cname?: string; service?: string; dangling?: boolean };
type CveMeta = {
  id: string; cvss?: number; severity?: string; epss?: number; percentile?: number;
  title?: string; description?: string; cwe?: string; published?: string; refs?: string[];
};

type Facts = {
  ip?: string; hostname?: string; ptr?: string;
  country?: string; countryCode?: string; city?: string; region?: string;
  lat?: number; lon?: number; postal?: string;
  asn?: string; asnName?: string; prefix?: string; rir?: string; isp?: string;
  abuse?: string[]; risk?: string[]; riskScore?: number;
  openPorts?: number[]; cves?: string[]; hostnames?: string[];
  reverseIpCount?: number; otxPulses?: number; otxReputation?: number;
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
  org?: string; usageType?: string;
  _countryVotes?: Record<string, number>;
  _asnVotes?: Record<string, number>;
  _cityVotes?: Record<string, number>;
  _geoSources?: number;
};

const CONFIG = {
  OTX_KEY: "",          // AlienVault OTX
  ABUSEIPDB_KEY: "",    // AbuseIPDB
  TIMEOUT_MS: 12000,
  CVE_LIMIT: 12,
  CVE_DETAIL_LIMIT: 4,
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
  const A = 0x1F1E6;
  const a = "A".charCodeAt(0);
  const u = (c: string) => c.toUpperCase().charCodeAt(0) - a;
  if (u(cc[0]) < 0 || u(cc[0]) > 25 || u(cc[1]) < 0 || u(cc[1]) > 25) return "";
  return String.fromCodePoint(A + u(cc[0]), A + u(cc[1]));
}

const ISO2_TO_NAME: Record<string, string> = {
  AD:"Andorra",AE:"United Arab Emirates",AF:"Afghanistan",AL:"Albania",AM:"Armenia",AO:"Angola",
  AR:"Argentina",AT:"Austria",AU:"Australia",AZ:"Azerbaijan",BA:"Bosnia and Herzegovina",BD:"Bangladesh",
  BE:"Belgium",BG:"Bulgaria",BH:"Bahrain",BR:"Brazil",BY:"Belarus",CA:"Canada",CH:"Switzerland",
  CL:"Chile",CN:"China",CO:"Colombia",CY:"Cyprus",CZ:"Czechia",DE:"Germany",DK:"Denmark",DZ:"Algeria",
  EE:"Estonia",EG:"Egypt",ES:"Spain",FI:"Finland",FR:"France",GB:"United Kingdom",GE:"Georgia",
  GR:"Greece",HK:"Hong Kong",HR:"Croatia",HU:"Hungary",ID:"Indonesia",IE:"Ireland",IL:"Israel",
  IN:"India",IQ:"Iraq",IR:"Iran",IS:"Iceland",IT:"Italy",JP:"Japan",KE:"Kenya",KR:"South Korea",
  KW:"Kuwait",KZ:"Kazakhstan",LB:"Lebanon",LT:"Lithuania",LU:"Luxembourg",LV:"Latvia",MA:"Morocco",
  MD:"Moldova",MX:"Mexico",MY:"Malaysia",NG:"Nigeria",NL:"Netherlands",NO:"Norway",NZ:"New Zealand",
  PH:"Philippines",PK:"Pakistan",PL:"Poland",PT:"Portugal",QA:"Qatar",RO:"Romania",RS:"Serbia",
  RU:"Russia",SA:"Saudi Arabia",SE:"Sweden",SG:"Singapore",SI:"Slovenia",SK:"Slovakia",TH:"Thailand",
  TR:"Turkey",TW:"Taiwan",UA:"Ukraine",US:"United States",UZ:"Uzbekistan",VN:"Vietnam",ZA:"South Africa",
};

const NAME_TO_ISO2: Record<string, string> = Object.fromEntries(
  Object.entries(ISO2_TO_NAME).map(([cc, n]) => [n.toUpperCase(), cc])
);
NAME_TO_ISO2["UNITED STATES OF AMERICA"] = "US";
NAME_TO_ISO2["USA"] = "US";
NAME_TO_ISO2["UK"] = "GB";
NAME_TO_ISO2["GREAT BRITAIN"] = "GB";
NAME_TO_ISO2["CZECH REPUBLIC"] = "CZ";
NAME_TO_ISO2["POLSKA"] = "PL";
NAME_TO_ISO2["NIEMCY"] = "DE";
NAME_TO_ISO2["ROSJA"] = "RU";
NAME_TO_ISO2["THE NETHERLANDS"] = "NL";
NAME_TO_ISO2["HOLLAND"] = "NL";
NAME_TO_ISO2["SOUTH KOREA"] = "KR";
NAME_TO_ISO2["REPUBLIC OF KOREA"] = "KR";
NAME_TO_ISO2["VIET NAM"] = "VN";
NAME_TO_ISO2["RUSSIAN FEDERATION"] = "RU";
NAME_TO_ISO2["KOREA, REPUBLIC OF"] = "KR";

function countryCodeOf(raw?: unknown): string | undefined {
  if (raw == null) return undefined;
  const s = String(raw).trim();
  if (!s || s === "—" || s === "-" || s.toLowerCase() === "unknown") return undefined;
  if (/^[A-Za-z]{2}$/.test(s)) return s.toUpperCase();
  if (/^[A-Za-z]{3}$/.test(s)) {
    const map3: Record<string, string> = {
      POL:"PL", DEU:"DE", USA:"US", GBR:"GB", FRA:"FR", NLD:"NL", RUS:"RU", UKR:"UA",
      CZE:"CZ", SVK:"SK", AUT:"AT", CHE:"CH", ITA:"IT", ESP:"ES", SWE:"SE", NOR:"NO",
      FIN:"FI", DNK:"DK", BEL:"BE", IRL:"IE", PRT:"PT", HUN:"HU", ROU:"RO", BGR:"BG",
      GRC:"GR", TUR:"TR", CHN:"CN", JPN:"JP", KOR:"KR", IND:"IN", BRA:"BR", CAN:"CA",
      AUS:"AU", NZL:"NZ", SGP:"SG", HKG:"HK", ARE:"AE", SAU:"SA", ISR:"IL", ZAF:"ZA",
    };
    return map3[s.toUpperCase()];
  }
  return NAME_TO_ISO2[s.toUpperCase()];
}

function countryLabel(code?: string, name?: string): string {
  const cc = countryCodeOf(code) || countryCodeOf(name);
  const nm = name || (cc ? ISO2_TO_NAME[cc] : undefined) || code || "";
  if (!cc && !nm) return "";
  return `${flagEmoji(cc)} ${nm}${cc ? ` (${cc})` : ""}`.trim();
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

function uniq<T>(values: T[]): T[] { return Array.from(new Set(values)); }

function asNum(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim() && !Number.isNaN(Number(v))) return Number(v);
  return undefined;
}

function asStr(v: unknown): string | undefined {
  if (v == null) return undefined;
  const s = String(v).trim();
  return s && s !== "—" && s !== "null" && s !== "undefined" ? s : undefined;
}

function extractAsn(raw: unknown): string | undefined {
  if (raw == null) return undefined;
  const m = String(raw).match(/(?:AS)?\s*(\d{1,10})\b/i);
  return m ? m[1] : undefined;
}

function first<T>(...vals: T[]): T | undefined {
  for (const v of vals) {
    if (v === undefined || v === null) continue;
    if (typeof v === "string" && !v.trim()) continue;
    return v;
  }
  return undefined;
}

async function fetchWithTimeout(url: string, timeoutMs = CONFIG.TIMEOUT_MS, init?: RequestInit): Promise<Response> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try { return await fetch(url, { ...init, signal: ctl.signal }); }
  finally { clearTimeout(timer); }
}

async function getJson(url: string, init?: RequestInit): Promise<any | null> {
  try {
    const res = await fetchWithTimeout(url, CONFIG.TIMEOUT_MS, init);
    if (!res.ok) return null;
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("json") || ct.includes("javascript") || !ct) return await res.json();
    const txt = await res.text();
    try { return JSON.parse(txt); } catch { return null; }
  } catch { return null; }
}

async function getJsonWithHeaders(url: string, headers: Record<string, string>): Promise<any | null> {
  return getJson(url, { headers });
}

async function getText(url: string): Promise<string | null> {
  try {
    const res = await fetchWithTimeout(url);
    if (!res.ok) return null;
    return await res.text();
  } catch { return null; }
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length || 1)) }, async () => {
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

function vote(obj: Record<string, number> | undefined, key: string): Record<string, number> {
  const o = obj || {};
  o[key] = (o[key] || 0) + 1;
  return o;
}

function voteCountry(f: Facts, codeOrName?: unknown, name?: unknown) {
  const cc = countryCodeOf(codeOrName) || countryCodeOf(name);
  if (!cc) return;
  f._countryVotes = vote(f._countryVotes, cc);
  if (!f.countryCode) f.countryCode = cc;
  const nm = asStr(name) || ISO2_TO_NAME[cc];
  if (nm && !f.country) f.country = nm;
}

function voteAsn(f: Facts, a?: unknown) {
  const n = extractAsn(a);
  if (!n) return;
  f._asnVotes = vote(f._asnVotes, n);
  if (!f.asn) f.asn = `AS${n}`;
}

function voteCity(f: Facts, city?: unknown) {
  const c = asStr(city);
  if (!c || c.length > 80) return;
  f._cityVotes = vote(f._cityVotes, c);
  if (!f.city) f.city = c;
}

function consensus(votes?: Record<string, number>): { top?: string; count: number; total: number; others: Array<[string, number]> } {
  if (!votes) return { count: 0, total: 0, others: [] };
  const entries = Object.entries(votes).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const total = entries.reduce((s, [, c]) => s + c, 0);
  return { top: entries[0]?.[0], count: entries[0]?.[1] || 0, total, others: entries.slice(1) };
}

function applyConsensus(f: Facts) {
  const cv = consensus(f._countryVotes);
  if (cv.top) {
    f.countryCode = cv.top;
    f.country = ISO2_TO_NAME[cv.top] || f.country;
  }
  const av = consensus(f._asnVotes);
  if (av.top) f.asn = `AS${av.top}`;
  const city = consensus(f._cityVotes);
  if (city.top) f.city = city.top;
}

function addRisk(f: Facts, ...flags: (string | undefined)[]) {
  const extra = flags.filter((x): x is string => !!x);
  if (!extra.length) return;
  f.risk = uniq([...(f.risk || []), ...extra]);
}

function setIfEmpty<K extends keyof Facts>(f: Facts, key: K, val: Facts[K]) {
  if (f[key] == null || f[key] === "") f[key] = val;
}

async function resolveDomain(domain: string): Promise<string> {
  const a = await doh(domain, "A");
  const recA = a?.Answer?.find((x: any) => Number(x.type) === 1);
  if (recA?.data) return String(recA.data);
  const aaaa = await doh(domain, "AAAA");
  const rec6 = aaaa?.Answer?.find((x: any) => Number(x.type) === 28);
  if (rec6?.data) return String(rec6.data);
  return domain;
}

async function resolvePtr(ip: string): Promise<string | undefined> {
  let q = "";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) q = `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  else {
    const hex = expandIPv6(ip);
    if (!hex) return undefined;
    q = `${hex.split("").reverse().join(".")}.ip6.arpa`;
  }
  const d = await doh(q, "PTR");
  const ptr = d?.Answer?.find((x: any) => Number(x.type) === 12)?.data;
  return ptr ? String(ptr).replace(/\.$/, "") : undefined;
}

const DNS_PROVIDERS: Array<[RegExp, string]> = [
  [/cloudflare/, "Cloudflare"], [/awsdns|route53/, "AWS Route 53"],
  [/azure-dns|azure/, "Azure DNS"], [/googledomains|google/, "Google Cloud DNS"],
  [/godaddy|domaincontrol/, "GoDaddy"], [/registrar-servers|namecheap/, "Namecheap"],
  [/ovh/, "OVH"], [/hetzner/, "Hetzner"], [/digitalocean/, "DigitalOcean"],
  [/linode|akamai/, "Akamai / Linode"], [/dnsimple/, "DNSimple"], [/nsone|\bns1\b/, "NS1"],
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
  const t = `${f.asnName || ""} ${f.peeringName || ""} ${f.org || ""} ${f.isp || ""}`.toLowerCase();
  for (const [r, n] of CLOUD_PROVIDERS) if (r.test(t)) return n;
}

function detectNetworkType(f: Facts): string {
  const t = `${f.asnName || ""} ${f.peeringName || ""} ${f.org || ""} ${f.usageType || ""}`.toLowerCase();
  if (/university|college|school|academic|education|research|institute|uni-|\.edu\b/.test(t)) return "Edukacja / badania";
  if (/government|gov\b|ministry|municipal|city of|state of|department|agency|public administration/.test(t)) return "Administracja publiczna";
  if (/bank|financial|insurance|fintech|payment/.test(t)) return "Finanse / bankowość";
  if (/mobile|cellular|wireless|gsm|umts|lte|5g|telecom|telekom|orange|t-mobile|vodafone|play\b|plus\b/.test(t)) return "Operator / mobile";
  if (/hosting|datacenter|data center|server|cloud|vps|dedicated|colocation|transit|backbone|cdn/.test(t)) return "Hosting / datacenter";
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
  [/fly\.io$/i, "Fly.io"], [/onrender\.com$|render\.com$/i, "Render"],
  [/fastly\.net$/i, "Fastly"], [/edgekey\.net$|akamaiedge\.net$/i, "Akamai"],
  [/webflow\.io$/i, "Webflow"], [/web\.app$|firebaseapp\.com$/i, "Firebase"],
  [/appspot\.com$/i, "Google App Engine"], [/run\.app$/i, "Google Cloud Run"],
  [/hubspot\.net$|hs-sites\.com$/i, "HubSpot"], [/wpengine\.com$/i, "WP Engine"],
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

function dash(v: unknown): string {
  const s = asStr(v);
  return s ?? "—";
}

function ingestGeo(f: Facts, g: {
  city?: unknown; region?: unknown; countryCode?: unknown; countryName?: unknown;
  lat?: unknown; lon?: unknown; timezone?: unknown; postal?: unknown; continent?: unknown;
  asn?: unknown; org?: unknown; isp?: unknown;
}) {
  f._geoSources = (f._geoSources || 0) + 1;
  voteCountry(f, g.countryCode, g.countryName);
  voteCity(f, g.city);
  voteAsn(f, g.asn);
  setIfEmpty(f, "region", asStr(g.region));
  setIfEmpty(f, "timezone", asStr(g.timezone));
  setIfEmpty(f, "postal", asStr(g.postal));
  setIfEmpty(f, "continent", asStr(g.continent));
  const lat = asNum(g.lat), lon = asNum(g.lon);
  if (f.lat == null && lat != null && lon != null) { f.lat = lat; f.lon = lon; }
  const org = asStr(g.org);
  if (org) { setIfEmpty(f, "org", org); setIfEmpty(f, "asnName", org.replace(/^AS\d+\s+/, "")); }
  setIfEmpty(f, "isp", asStr(g.isp));
}

const CATEGORY_ORDER: Array<[RegExp, number]> = [
  [/URLhaus|ThreatFox|AlienVault|AbuseIPDB|Shodan|Tor|DNSBL|StopForumSpam|IPQuery|ipapi\.is|ipqualityscore|ryzyko/i, 1],
  [/CVE|Porty/i, 2],
  [/BGPView|RIPEstat|Team Cymru|PeeringDB|ip\.guide|RIPE|BGP/i, 3],
  [/RDAP|WHOIS/i, 4],
  [/Wayback|E-mail|Certyfikaty|robots|Subdomeny|Domena|DNS|security\.txt/i, 5],
  [/geolokalizacja|ipinfo|ipwho|ip-api|ipdata|ipgeolocation|ipapi\.co|ip2location|freegeoip|seeip|db-ip|freeipapi|ipwhois|iplocate|ip2c|Mapa|myip|Źródła geo/i, 6],
];

function categorize(cards: Card[]): Card[] {
  return cards.slice().sort((a, b) => {
    const ra = CATEGORY_ORDER.find(([re]) => re.test(a.title))?.[1] ?? 99;
    const rb = CATEGORY_ORDER.find(([re]) => re.test(b.title))?.[1] ?? 99;
    return ra - rb || a.title.localeCompare(b.title);
  });
}

// ============================================================
// GEO — równolegle, jeden widok konsensusu + źródła
// ============================================================
async function probeGeo(ip: string, facts: Facts, out: Card[]) {
  const sourceRows: Card[] = [];
  const enc = encodeURIComponent(ip);

  const jobs: Array<Promise<void>> = [
    (async () => {
      const d = await getJson(`https://ipapi.co/${enc}/json/`);
      if (!d || d.error) return;
      ingestGeo(facts, {
        city: d.city, region: d.region, countryCode: d.country_code, countryName: d.country_name,
        lat: d.latitude, lon: d.longitude, timezone: d.timezone, postal: d.postal,
        continent: d.continent_code, asn: d.asn, org: d.org,
      });
      sourceRows.push({ title: "ipapi.co — geolokalizacja", rows: [
        { k: "IP", v: dash(d.ip) }, { k: "Miasto", v: dash(d.city) },
        { k: "Region", v: dash(d.region) },
        { k: "Kraj", v: countryLabel(d.country_code, d.country_name) || "—" },
        { k: "Kod pocztowy", v: dash(d.postal) },
        { k: "Lat/Lon", v: `${dash(d.latitude)}, ${dash(d.longitude)}` },
        { k: "Strefa czasowa", v: dash(d.timezone) },
        { k: "ASN", v: dash(d.asn) }, { k: "Organizacja", v: dash(d.org) },
        { k: "Waluta", v: dash(d.currency) }, { k: "Języki", v: dash(d.languages) },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://ipwho.is/${enc}`);
      if (!d?.success) return;
      ingestGeo(facts, {
        city: d.city, region: d.region, countryCode: d.country_code, countryName: d.country,
        lat: d.latitude, lon: d.longitude, timezone: d.timezone?.id || d.timezone,
        continent: d.continent, asn: d.connection?.asn, org: d.connection?.org, isp: d.connection?.isp,
      });
      sourceRows.push({ title: "ipwho.is", rows: [
        { k: "IP", v: dash(d.ip) }, { k: "Typ", v: dash(d.type) },
        { k: "Kontynent", v: dash(d.continent) },
        { k: "Kraj", v: countryLabel(d.country_code, d.country) || "—" },
        { k: "Region", v: dash(d.region) }, { k: "Miasto", v: dash(d.city) },
        { k: "Lat/Lon", v: `${dash(d.latitude)}, ${dash(d.longitude)}` },
        { k: "Flaga", v: dash(d.flag?.emoji) }, { k: "EU", v: String(d.is_eu) },
        { k: "ASN", v: dash(d.connection?.asn) },
        { k: "Org", v: dash(d.connection?.org) },
        { k: "ISP", v: dash(d.connection?.isp) },
        { k: "Domena", v: dash(d.connection?.domain) },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://ipinfo.io/${enc}/json`);
      if (!d?.ip && !d?.city && !d?.org) return;
      const [lat, lon] = String(d.loc || "").split(",").map((x: string) => Number(x));
      const asn = extractAsn(d.org);
      ingestGeo(facts, {
        city: d.city, region: d.region, countryCode: d.country, countryName: d.country,
        lat, lon, timezone: d.timezone, postal: d.postal, asn, org: d.org, isp: d.org,
      });
      sourceRows.push({ title: "ipinfo.io", rows: [
        { k: "IP", v: dash(d.ip) }, { k: "Miasto", v: dash(d.city) },
        { k: "Region", v: dash(d.region) }, { k: "Kraj", v: countryLabel(d.country) || "—" },
        { k: "Lokalizacja", v: dash(d.loc) }, { k: "Org", v: dash(d.org) },
        { k: "Hostname", v: dash(d.hostname) },
        { k: "Strefa czasowa", v: dash(d.timezone) },
      ]});
      if (d.hostname) setIfEmpty(facts, "ptr", asStr(d.hostname));
    })(),
    (async () => {
      const d = await getJson(`https://api.ip2location.io/?ip=${enc}&key=demo`);
      if (!d || d.error) return;
      ingestGeo(facts, {
        city: d.city_name, region: d.region_name, countryCode: d.country_code, countryName: d.country_name,
        lat: d.latitude, lon: d.longitude, timezone: d.time_zone, postal: d.zip_code,
        asn: d.asn, org: d.as,
      });
      sourceRows.push({ title: "ip2location.io", rows: [
        { k: "IP", v: dash(d.ip) },
        { k: "Kraj", v: countryLabel(d.country_code, d.country_name) || "—" },
        { k: "Region", v: dash(d.region_name) }, { k: "Miasto", v: dash(d.city_name) },
        { k: "Lat/Lon", v: `${dash(d.latitude)}, ${dash(d.longitude)}` },
        { k: "ASN", v: dash(d.asn) }, { k: "Org", v: dash(d.as) },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://freegeoip.app/json/${enc}`);
      if (!d) return;
      ingestGeo(facts, {
        city: d.city, region: d.region_name, countryCode: d.country_code, countryName: d.country_name,
        lat: d.latitude, lon: d.longitude, timezone: d.time_zone, postal: d.zip_code,
      });
      sourceRows.push({ title: "freegeoip.app", rows: [
        { k: "IP", v: dash(d.ip) },
        { k: "Kraj", v: countryLabel(d.country_code, d.country_name) || "—" },
        { k: "Region", v: dash(d.region_name) }, { k: "Miasto", v: dash(d.city) },
        { k: "Lat/Lon", v: `${dash(d.latitude)}, ${dash(d.longitude)}` },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://api.seeip.org/geoip/${enc}`);
      if (!d) return;
      ingestGeo(facts, {
        city: d.city, region: d.region, countryCode: d.country_code, countryName: d.country,
        lat: d.latitude, lon: d.longitude, timezone: d.timezone, asn: d.asn, org: d.organization,
      });
      sourceRows.push({ title: "seeip.org", rows: [
        { k: "IP", v: dash(d.ip) },
        { k: "Kraj", v: countryLabel(d.country_code, d.country) || "—" },
        { k: "Region", v: dash(d.region) }, { k: "Miasto", v: dash(d.city) },
        { k: "Lat/Lon", v: `${dash(d.latitude)}, ${dash(d.longitude)}` },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://api.db-ip.com/v2/free/${enc}`);
      if (!d) return;
      ingestGeo(facts, {
        city: d.city, region: d.stateProv, countryCode: d.countryCode, countryName: d.countryName,
        continent: d.continentName, postal: d.zipCode,
      });
      sourceRows.push({ title: "db-ip.com", rows: [
        { k: "IP", v: dash(d.ipAddress) },
        { k: "Kraj", v: countryLabel(d.countryCode, d.countryName) || "—" },
        { k: "Region", v: dash(d.stateProv) }, { k: "Miasto", v: dash(d.city) },
        { k: "Kontynent", v: dash(d.continentName) },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://ipwhois.app/json/${enc}`);
      if (!d || d.success === false) return;
      ingestGeo(facts, {
        city: d.city, region: d.region, countryCode: d.country_code, countryName: d.country,
        lat: d.latitude, lon: d.longitude, timezone: d.timezone, asn: d.asn, org: d.org, isp: d.isp,
      });
      sourceRows.push({ title: "ipwhois.app", rows: [
        { k: "IP", v: dash(d.ip) },
        { k: "Kraj", v: countryLabel(d.country_code, d.country) || "—" },
        { k: "Miasto", v: dash(d.city) }, { k: "ISP", v: dash(d.isp) },
        { k: "Org", v: dash(d.org) }, { k: "ASN", v: dash(d.asn) },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://ip-api.io/json/${enc}`);
      if (!d) return;
      ingestGeo(facts, {
        city: d.city, region: d.region, countryCode: d.country_code, countryName: d.country_name,
        lat: d.latitude, lon: d.longitude, asn: d.asn, org: d.org,
      });
      sourceRows.push({ title: "ip-api.io", rows: [
        { k: "IP", v: dash(d.ip) },
        { k: "Kraj", v: countryLabel(d.country_code, d.country_name) || "—" },
        { k: "Miasto", v: dash(d.city) }, { k: "ASN", v: dash(d.asn) }, { k: "Org", v: dash(d.org) },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://freeipapi.com/api/json/${enc}`);
      if (!d) return;
      ingestGeo(facts, {
        city: d.cityName, region: d.regionName, countryCode: d.countryCode, countryName: d.countryName,
        lat: d.latitude, lon: d.longitude, timezone: d.timeZone, asn: d.asn, org: d.asnOrganization,
      });
      sourceRows.push({ title: "freeipapi.com", rows: [
        { k: "IP", v: dash(d.ipAddress) },
        { k: "Kraj", v: countryLabel(d.countryCode, d.countryName) || "—" },
        { k: "Miasto", v: dash(d.cityName) }, { k: "ASN", v: dash(d.asn) },
        { k: "Org", v: dash(d.asnOrganization) },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://ip-api.com/json/${enc}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query`);
      if (!d || d.status !== "success") return;
      ingestGeo(facts, {
        city: d.city, region: d.regionName, countryCode: d.countryCode, countryName: d.country,
        lat: d.lat, lon: d.lon, timezone: d.timezone, postal: d.zip,
        asn: d.as, org: d.asname || d.org, isp: d.isp,
      });
      if (d.reverse) setIfEmpty(facts, "ptr", asStr(d.reverse));
      if (d.proxy) addRisk(facts, "Proxy");
      if (d.hosting) addRisk(facts, "Hosting");
      if (d.mobile) addRisk(facts, "Mobile");
      sourceRows.push({ title: "ip-api.com", rows: [
        { k: "IP", v: dash(d.query) },
        { k: "Kraj", v: countryLabel(d.countryCode, d.country) || "—" },
        { k: "Miasto", v: dash(d.city) }, { k: "ISP", v: dash(d.isp) },
        { k: "Org", v: dash(d.org) }, { k: "ASN", v: dash(d.as) },
        { k: "Reverse", v: dash(d.reverse) },
        { k: "Mobile / Proxy / Hosting", v: `${d.mobile} / ${d.proxy} / ${d.hosting}` },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://api.iplocate.io/api/lookup/${enc}`);
      if (!d) return;
      ingestGeo(facts, {
        city: d.city, region: d.subdivision || d.region, countryCode: d.country_code, countryName: d.country,
        lat: d.latitude, lon: d.longitude, timezone: d.time_zone, postal: d.postal_code,
        asn: d.asn?.asn ?? d.asn, org: d.asn?.name ?? d.organization,
      });
      sourceRows.push({ title: "iplocate.io", rows: [
        { k: "IP", v: dash(d.ip) },
        { k: "Kraj", v: countryLabel(d.country_code, d.country) || "—" },
        { k: "Miasto", v: dash(d.city) },
        { k: "ASN", v: dash(d.asn?.asn ?? d.asn) },
        { k: "Org", v: dash(d.asn?.name ?? d.organization) },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://api.ipgeolocation.io/ipgeo?ip=${enc}`);
      if (!d || d.message) return;
      ingestGeo(facts, {
        city: d.city, region: d.state_prov, countryCode: d.country_code2, countryName: d.country_name,
        lat: d.latitude, lon: d.longitude, timezone: d.time_zone?.name, postal: d.zipcode,
        continent: d.continent_name, asn: d.asn, org: d.organization, isp: d.isp,
      });
      sourceRows.push({ title: "ipgeolocation.io", rows: [
        { k: "IP", v: dash(d.ip) },
        { k: "Kraj", v: countryLabel(d.country_code2, d.country_name) || "—" },
        { k: "Miasto", v: dash(d.city) }, { k: "ISP", v: dash(d.isp) },
        { k: "Org", v: dash(d.organization) }, { k: "ASN", v: dash(d.asn) },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://api.ipdata.co/${enc}?api-key=test`);
      if (!d || d.message) return;
      ingestGeo(facts, {
        city: d.city, region: d.region, countryCode: d.country_code, countryName: d.country_name,
        lat: d.latitude, lon: d.longitude, timezone: d.time_zone?.name, postal: d.postal,
        continent: d.continent_name, asn: d.asn?.asn, org: d.asn?.name, isp: d.asn?.domain,
      });
      if (d.threat?.is_tor) addRisk(facts, "Tor");
      if (d.threat?.is_proxy) addRisk(facts, "Proxy");
      if (d.threat?.is_known_attacker) addRisk(facts, "Znany atakujący");
      if (d.threat?.is_known_abuser) addRisk(facts, "Znany abuzer");
      sourceRows.push({ title: "ipdata.co", rows: [
        { k: "IP", v: dash(d.ip) },
        { k: "Kraj", v: countryLabel(d.country_code, d.country_name) || "—" },
        { k: "Miasto", v: dash(d.city) },
        { k: "ASN", v: dash(d.asn?.asn) }, { k: "Org", v: dash(d.asn?.name) },
        { k: "Tor / Proxy / Anonim", v: `${d.threat?.is_tor} / ${d.threat?.is_proxy} / ${d.threat?.is_anonymous}` },
        { k: "Znany atakujący / abuzer", v: `${d.threat?.is_known_attacker} / ${d.threat?.is_known_abuser}` },
      ]});
    })(),
    (async () => {
      const d = await getJson(`https://ipqualityscore.com/api/json/ip/test/${enc}`);
      if (!d || d.success === false) return;
      ingestGeo(facts, {
        city: d.city, region: d.region, countryCode: d.country_code, countryName: d.country_code,
        asn: d.ASN, org: d.organization, isp: d.ISP,
      });
      if (d.proxy) addRisk(facts, "Proxy");
      if (d.vpn) addRisk(facts, "VPN");
      if (d.tor) addRisk(facts, "Tor");
      if (d.bot_status) addRisk(facts, "Bot");
      if (typeof d.fraud_score === "number") facts.riskScore = Math.max(facts.riskScore || 0, d.fraud_score);
      sourceRows.push({ title: "ipqualityscore", rows: [
        { k: "IP", v: dash(d.ip) }, { k: "Kraj", v: dash(d.country_code) },
        { k: "ISP", v: dash(d.ISP) }, { k: "Org", v: dash(d.organization) },
        { k: "ASN", v: dash(d.ASN) },
        { k: "Proxy / VPN / Tor / Bot", v: `${d.proxy} / ${d.vpn} / ${d.tor} / ${d.bot_status}` },
        { k: "Wynik oszustwa", v: String(d.fraud_score ?? "—") },
      ]});
    })(),
  ];

  await Promise.allSettled(jobs);

  const cv = consensus(facts._countryVotes);
  const av = consensus(facts._asnVotes);
  const city = consensus(facts._cityVotes);
  out.push({ title: "🌍 Geolokalizacja — konsensus", rows: [
    { k: "Źródła OK", v: String(facts._geoSources || 0) },
    { k: "Kraj", v: cv.top ? `${countryLabel(cv.top)} (${cv.count}/${cv.total})` : "—" },
    { k: "Inne kraje", v: cv.others.filter(([, c]) => c >= 1).slice(0, 4).map(([k, c]) => `${k}(${c})`).join(", ") || "—" },
    { k: "Miasto", v: city.top ? `${city.top} (${city.count}/${city.total})` : dash(facts.city) },
    { k: "Region", v: dash(facts.region) },
    { k: "Kontynent", v: dash(facts.continent) },
    { k: "Lat/Lon", v: facts.lat != null && facts.lon != null ? `${facts.lat}, ${facts.lon}` : "—" },
    { k: "Strefa czasowa", v: dash(facts.timezone) },
    { k: "Kod pocztowy", v: dash(facts.postal) },
    { k: "ASN (głosy)", v: av.top ? `AS${av.top} (${av.count}/${av.total})` : "—" },
    { k: "Org / ISP", v: [facts.asnName || facts.org, facts.isp].filter(Boolean).join(" · ") || "—" },
  ]});

  if (facts.lat != null && facts.lon != null) {
    const lat = facts.lat, lon = facts.lon;
    out.push({ title: "Mapa", rows: [{ k: "OSM", v: `<iframe src="https://www.openstreetmap.org/export/embed.html?bbox=${lon-0.5},${lat-0.5},${lon+0.5},${lat+0.5}&layer=mapnik&marker=${lat},${lon}"></iframe>` }] });
  }
  out.push(...sourceRows);
}

async function probeRdap(ip: string, facts: Facts, out: Card[]) {
  const d = await getJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`);
  if (d) {
    const rows: Row[] = [];
    if (d.handle) { rows.push({ k: "Handle", v: d.handle }); facts.rdapHandle = d.handle; }
    if (d.name) { rows.push({ k: "Nazwa", v: d.name }); facts.rdapName = d.name; }
    if (d.type) { rows.push({ k: "Typ", v: d.type }); facts.rdapType = d.type; }
    if (d.startAddress) { rows.push({ k: "Zakres od", v: d.startAddress }); facts.ipRangeStart = d.startAddress; }
    if (d.endAddress) { rows.push({ k: "Zakres do", v: d.endAddress }); facts.ipRangeEnd = d.endAddress; }
    if (d.country) { rows.push({ k: "Kraj", v: countryLabel(d.country) || d.country }); voteCountry(facts, d.country); }
    const cidr = Array.isArray(d.cidr0_cidrs) ? d.cidr0_cidrs.map((c: any) => `${c.v4prefix || c.v6prefix}/${c.length}`).join(", ") : "";
    if (cidr) { rows.push({ k: "CIDR", v: cidr }); setIfEmpty(facts, "networkCidr", cidr.split(",")[0].trim()); }
    const ents = (d.entities || []).map((e: any) => {
      const roles = (e.roles || []).join("/");
      return `${e.handle || "?"}${roles ? ` [${roles}]` : ""}`;
    }).filter(Boolean);
    if (ents.length) rows.push({ k: "Encje", v: ents.join(", ") });
    for (const ev of d.events || []) if (ev.eventAction) rows.push({ k: ev.eventAction, v: String(ev.eventDate || "") });
    const remarks = (d.remarks || []).flatMap((r: any) => r.description || []).filter(Boolean);
    if (remarks.length) rows.push({ k: "Uwagi", v: remarks.slice(0, 5).join(" · ") });
    if (rows.length) out.push({ title: "RDAP / WHOIS", rows });
  }

  const ripe = await getJson(`https://stat.ripe.net/data/whois/data.json?resource=${encodeURIComponent(ip)}`);
  const records: any[] = ripe?.data?.records || [];
  const rows: Row[] = [];
  for (const block of records) {
    for (const r of block || []) {
      const key = r.key ?? r.type ?? "info";
      const val = Array.isArray(r.value) ? r.value.join(", ") : (r.value ?? "");
      if (!val) continue;
      rows.push({ k: String(key), v: String(val) });
      if (key === "netname") setIfEmpty(facts, "rdapName", String(val));
      if (key === "country") voteCountry(facts, val);
      if (String(key).toLowerCase().includes("abuse")) facts.abuse = uniq([...(facts.abuse || []), String(val)]);
    }
  }
  if (rows.length) out.push({ title: "RIPE Stat WHOIS", rows: rows.slice(0, 40) });
}

async function probeIp2c(ip: string, facts: Facts, out: Card[]) {
  const txt = await getText(`https://ip2c.org/${encodeURIComponent(ip)}`);
  if (!txt) return;
  const parts = txt.split(";");
  if (parts[0] !== "1") return;
  voteCountry(facts, parts[1], parts[3]);
  out.push({ title: "ip2c.org", rows: [
    { k: "Kod (2)", v: dash(parts[1]) }, { k: "Kod (3)", v: dash(parts[2]) },
    { k: "Nazwa kraju", v: dash(parts[3]) },
  ]});
}

async function probeShodan(ip: string, facts: Facts, out: Card[]) {
  try {
    const res = await fetchWithTimeout(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`);
    if (res.status === 404) {
      out.push({ title: "Shodan InternetDB", rows: [{ k: "Info", v: "Brak danych w Shodan dla tego IP" }] });
      return;
    }
    if (!res.ok) return;
    const d = await res.json();
    const ports = Array.isArray(d.ports) ? d.ports.map(Number).filter(Number.isFinite).sort((a: number, b: number) => a - b) : [];
    const vulns = Array.isArray(d.vulns) ? uniq(d.vulns.map((x: any) => String(x).toUpperCase())) : [];
    const hosts = Array.isArray(d.hostnames) ? d.hostnames.map(String) : [];
    const cpes = Array.isArray(d.cpes) ? d.cpes.map(String) : [];
    out.push({ title: "Shodan InternetDB", rows: [
      { k: "Porty", v: ports.join(", ") || "—" },
      { k: "Hostnames", v: hosts.join(", ") || "—" },
      { k: "Tagi", v: (d.tags || []).join(", ") || "—" },
      { k: "CVE", v: vulns.join(", ") || "—" },
      { k: "CPE", v: cpes.join(", ") || "—" },
    ]});
    if (ports.length) facts.openPorts = uniq([...(facts.openPorts || []), ...ports]).sort((a, b) => a - b);
    if (vulns.length) {
      facts.cves = uniq([...(facts.cves || []), ...vulns]);
      addRisk(facts, `CVE×${facts.cves.length}`);
    }
    if (hosts.length) {
      facts.hostnames = uniq([...(facts.hostnames || []), ...hosts]);
      setIfEmpty(facts, "ptr", hosts[0]);
    }
    if (cpes.length) facts.cpes = uniq([...(facts.cpes || []), ...cpes]);
  } catch {}
}

async function probeTorExit(ip: string, facts: Facts, out: Card[]) {
  const txt = await getText("https://check.torproject.org/torbulkexitlist");
  if (!txt) return;
  const isTor = txt.split(/\r?\n/).some(l => l.trim() === ip);
  if (isTor) addRisk(facts, "Tor");
  out.push({ title: "Tor Exit Node", rows: [{ k: "Czy to exit node Tor", v: isTor ? "🔴 tak" : "✅ nie" }] });
}

async function addRipeIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const enc = encodeURIComponent(ip);
  const prefixResp = await getJson(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${enc}`);
  if (!prefixResp || prefixResp.status !== "ok" || !prefixResp.data) return;
  const pd = prefixResp.data;
  const asns: any[] = Array.isArray(pd.asns) ? pd.asns : [];
  const prefix: string = pd.resource || "";
  if (prefix) setIfEmpty(facts, "prefix", prefix);
  if (asns[0]?.asn) {
    voteAsn(facts, asns[0].asn);
    if (asns[0].holder) setIfEmpty(facts, "asnName", asns[0].holder);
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
    if (ad.holder) setIfEmpty(facts, "asnName", ad.holder);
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
  const d = await doh(qname, "TXT");
  const raw = (d?.Answer || []).find((a: any) => Number(a.type) === 16)?.data;
  if (!raw) return;
  const [asn, prefix, cc, rir, date] = String(raw).replace(/"/g, "").split("|").map((s: string) => s.trim());
  voteAsn(facts, asn);
  if (prefix) setIfEmpty(facts, "prefix", prefix);
  if (rir) setIfEmpty(facts, "rir", rir.toUpperCase());
  voteCountry(facts, cc);
  out.push({ title: "🛰️ Team Cymru — pochodzenie ASN", rows: [
    { k: "ASN", v: asn ? `AS${asn}` : "—" },
    { k: "Prefix", v: prefix || "—" }, { k: "Kraj", v: countryLabel(cc) || cc || "—" },
    { k: "Rejestr", v: rir ? rir.toUpperCase() : "—" },
    { k: "Przydział", v: date || "—" },
  ]});
  if (!asn) return;
  const ad = await doh(`AS${asn}.asn.cymru.com`, "TXT");
  const atxt = (ad?.Answer || []).find((a: any) => Number(a.type) === 16)?.data;
  if (!atxt) return;
  const [asn2, acc, rir2, date2, name] = String(atxt).replace(/"/g, "").split("|").map((s: string) => s.trim());
  if (name) setIfEmpty(facts, "asnName", name);
  out.push({ title: "🛰️ Team Cymru — ASN", rows: [
    { k: "ASN", v: asn2 ? `AS${asn2}` : "—" },
    { k: "Nazwa", v: name || "—" }, { k: "Kraj", v: countryLabel(acc) || acc || "—" },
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
  voteAsn(facts, as.asn);
  if (as.organization) setIfEmpty(facts, "asnName", as.organization);
  if (net.cidr) setIfEmpty(facts, "networkCidr", net.cidr);
  if (as.rir) setIfEmpty(facts, "rir", String(as.rir).toUpperCase());
  voteCountry(facts, as.country || loc.country, loc.country);
  voteCity(facts, loc.city);
  if (loc.timezone) setIfEmpty(facts, "timezone", loc.timezone);
  const lat = asNum(loc.latitude), lon = asNum(loc.longitude);
  if (facts.lat == null && lat != null && lon != null) { facts.lat = lat; facts.lon = lon; }
  out.push({ title: "🛰️ ip.guide — sieć / ASN", rows: [
    { k: "Sieć CIDR", v: net.cidr || "—" },
    { k: "Zakres hostów", v: net.hosts ? `${net.hosts.start} – ${net.hosts.end}` : "—" },
    { k: "ASN", v: as.asn ? `AS${as.asn}` : "—" },
    { k: "Nazwa ASN", v: as.name || "—" },
    { k: "Organizacja", v: as.organization || "—" },
    { k: "Kraj ASN / RIR", v: [as.country, as.rir].filter(Boolean).join(" / ") || "—" },
    { k: "Lokalizacja", v: [loc.city, loc.country].filter(Boolean).join(", ") || "—" },
    { k: "Strefa czasowa", v: loc.timezone || "—" },
    { k: "Lat/Lon", v: lat != null && lon != null ? `${lat}, ${lon}` : "—" },
  ]});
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
      setIfEmpty(facts, "prefix", nd.prefix);
      setIfEmpty(facts, "networkCidr", nd.prefix);
    }
    if (Array.isArray(nd.asns) && nd.asns.length) {
      rows.push({ k: "ASN", v: nd.asns.map((a: string) => `AS${a}`).join(", ") });
      voteAsn(facts, nd.asns[0]);
    }
  }
  if (hd) {
    if (hd.rir) { rows.push({ k: "RIR", v: String(hd.rir).toUpperCase() }); setIfEmpty(facts, "rir", String(hd.rir).toUpperCase()); }
    const less = Array.isArray(hd.less_specific) ? hd.less_specific[0] : undefined;
    if (less) {
      const allocation = less.inetnum || less.resource || "";
      const name = less.netname || "";
      const descr = Array.isArray(less.descr) ? less.descr.join(" ") : (less.descr || "");
      if (allocation) rows.push({ k: "Alokacja", v: allocation });
      if (name) rows.push({ k: "Nazwa alokacji", v: name });
      if (descr) rows.push({ k: "Opis alokacji", v: String(descr).slice(0, 300) });
      if (less.country) { rows.push({ k: "Kraj alokacji", v: String(less.country) }); voteCountry(facts, less.country); }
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
  let firstSeen = "", last = "";
  for (const origin of byOrigin) {
    for (const prefix of origin.prefixes || []) {
      for (const timeline of prefix.timelines || []) {
        if (timeline.starttime && (!firstSeen || timeline.starttime < firstSeen)) firstSeen = timeline.starttime;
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
    { k: "Pierwsze ogłoszenie", v: firstSeen || "—" },
    { k: "Ostatnie ogłoszenie", v: last || "—" },
    { k: "Trasy (top)", v: top.join(" · ") || "—" },
  ]});
}

async function addBgpViewIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://api.bgpview.io/ip/${encodeURIComponent(ip)}`);
  if (!d || d.status !== "ok" || !d.data) return;
  const prefixes = d.data.prefixes || [];
  if (!prefixes.length) return;
  const p = prefixes[0];
  if (p.asn?.asn) voteAsn(facts, p.asn.asn);
  if (p.asn?.description) setIfEmpty(facts, "asnName", p.asn.description);
  if (p.prefix) setIfEmpty(facts, "prefix", p.prefix);
  const rir = d.data.rir_allocation?.rir_name;
  if (rir) setIfEmpty(facts, "rir", String(rir).toUpperCase());
  const rows: Row[] = [
    { k: "Prefix", v: p.prefix || "—" },
    { k: "Nazwa prefixu", v: p.description || "—" },
    { k: "ASN", v: p.asn?.asn ? `AS${p.asn.asn} ${p.asn.name || ""} ${p.asn.description || ""}`.trim() : "—" },
    { k: "RIR", v: rir || "—" },
    { k: "Alokacja RIR", v: d.data.rir_allocation ? `${d.data.rir_allocation.prefix || ""} ${d.data.rir_allocation.date_allocated || ""}`.trim() : "—" },
    { k: "Ilość prefiksów / IP", v: `${prefixes.length}` },
  ];
  if (p.asn?.asn) {
    const [up, ixs] = await Promise.all([
      getJson(`https://api.bgpview.io/asn/${p.asn.asn}/upstreams`),
      getJson(`https://api.bgpview.io/asn/${p.asn.asn}/ixs`),
    ]);
    const v4 = up?.data?.ipv4_upstreams || [];
    const v6 = up?.data?.ipv6_upstreams || [];
    if (v4.length) rows.push({ k: "Upstreams v4", v: v4.slice(0, 10).map((u: any) => `AS${u.asn} (${u.name || u.description || ""})`).join(", ") });
    if (v6.length) rows.push({ k: "Upstreams v6", v: v6.slice(0, 8).map((u: any) => `AS${u.asn} (${u.name || u.description || ""})`).join(", ") });
    const ixList = ixs?.data || ixs?.data?.ixs || [];
    const list = Array.isArray(ixList) ? ixList : (ixs?.data?.ixs || []);
    if (list.length) {
      rows.push({ k: "IX", v: list.slice(0, 12).map((i: any) => i.name).filter(Boolean).join(", ") });
      if (facts.peeringIx === undefined) facts.peeringIx = list.length;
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
  if (flags.length) addRisk(facts, ...flags);
  if (typeof risk.risk_score === "number") facts.riskScore = Math.max(facts.riskScore || 0, risk.risk_score);
  if (d.isp?.asn) voteAsn(facts, d.isp.asn);
  voteCountry(facts, d.location?.country_code, d.location?.country);
  voteCity(facts, d.location?.city);
  out.push({ title: "🛡️ IPQuery — ryzyko / sieć", rows: [
    { k: "ISP", v: d.isp?.isp || d.isp?.org || "—" },
    { k: "ASN", v: dash(d.isp?.asn) },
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
  if (!CONFIG.OTX_KEY) return;
  const headers = { "X-OTX-API-KEY": CONFIG.OTX_KEY, "Accept": "application/json" };
  const kind = ip.includes(":") ? "IPv6" : "IPv4";
  const base = `https://otx.alienvault.com/api/v1/indicators/${kind}/${encodeURIComponent(ip)}`;
  const d = await getJsonWithHeaders(`${base}/general`, headers);
  if (!d) return;
  const pi = d.pulse_info || {};
  const pulses: any[] = Array.isArray(pi.pulses) ? pi.pulses : [];
  const count = typeof pi.count === "number" ? pi.count : pulses.length;
  facts.otxPulses = count;
  if (typeof d.reputation === "number") facts.otxReputation = d.reputation;
  const validation = (d.validation || []).map((v: any) => v.message || v.name).filter(Boolean);
  for (const msg of validation) if (/tor/i.test(String(msg))) addRisk(facts, "Tor");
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
    rows.push({ k: "URL-e (próbka)", v: urlList.url_list.slice(0, 10).map((r: any) => String(r.url || "")).join(" · ") });
  }
  out.push({ title: "🛡️ AlienVault OTX — reputacja IP", rows });
}

async function addOtxDomainIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  if (!CONFIG.OTX_KEY) return;
  const headers = { "X-OTX-API-KEY": CONFIG.OTX_KEY, "Accept": "application/json" };
  const d = await getJsonWithHeaders(`https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(hostname)}/general`, headers);
  if (!d) return;
  const pi = d.pulse_info || {};
  const pulses: any[] = Array.isArray(pi.pulses) ? pi.pulses : [];
  const count = typeof pi.count === "number" ? pi.count : pulses.length;
  facts.otxPulses = Math.max(facts.otxPulses || 0, count);
  const names = pulses.slice(0, 5).map((p: any) => p.name).filter(Boolean);
  const tags = new Set<string>();
  pulses.slice(0, 8).forEach((p: any) => (p.tags || []).forEach((t: string) => tags.add(t)));
  out.push({ title: "🛡️ AlienVault OTX — domena", rows: [
    { k: "Reputacja", v: String(d.reputation ?? "—") },
    { k: "Pulsy", v: String(count) },
    { k: "Tagi", v: Array.from(tags).slice(0, 15).join(", ") || "—" },
    { k: "Ostatnie pulsy", v: names.join(" · ") || "—" },
  ]});
}

async function addAbuseIpdbIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  if (!CONFIG.ABUSEIPDB_KEY) return;
  const d = await getJsonWithHeaders(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose=true`,
    { "Key": CONFIG.ABUSEIPDB_KEY, "Accept": "application/json" }
  );
  if (!d?.data) return;
  const x = d.data;
  const score = Number(x.abuseConfidenceScore ?? 0);
  const reports = Number(x.totalReports ?? 0);
  facts.abuseipdbScore = score;
  facts.abuseipdbReports = reports;
  if (x.usageType) facts.usageType = String(x.usageType);
  if (score >= 25) addRisk(facts, `AbuseIPDB ${score}%`);
  if (reports > 0) addRisk(facts, `Abuse×${reports}`);
  voteAsn(facts, x.asn);
  voteCountry(facts, x.countryCode);
  if (Array.isArray(x.hostnames) && x.hostnames.length) {
    facts.hostnames = uniq([...(facts.hostnames || []), ...x.hostnames.map(String)]);
    setIfEmpty(facts, "ptr", String(x.hostnames[0]));
  }
  const rows: Row[] = [
    { k: "IP", v: x.ipAddress || "—" },
    { k: "Publiczne", v: String(x.isPublic) },
    { k: "Wersja IP", v: x.ipVersion !== undefined ? `IPv${x.ipVersion}` : "—" },
    { k: "Kraj", v: countryLabel(x.countryCode) || "—" },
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
  voteCountry(facts, d.country_code || d.country, d.country);
  voteCity(facts, d.city);
  if (d.timezone) setIfEmpty(facts, "timezone", String(d.timezone));
  if (d.hostname) setIfEmpty(facts, "ptr", String(d.hostname));
  if (d.is_bogon) addRisk(facts, "Bogon");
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

async function addUrlhausIntel(ip: string, hostname: string | undefined, facts: Facts, out: Card[]): Promise<void> {
  const target = hostname || ip;
  try {
    const res = await fetchWithTimeout("https://urlhaus-api.abuse.ch/v1/host/", {
      method: "POST",
      body: new URLSearchParams({ host: target }),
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
    addRisk(facts, `URLhaus×${d.urls.length}`);
    facts.urlhausUrls = uniq([...(facts.urlhausUrls || []), ...d.urls.slice(0, 20).map((u: any) => String(u.url || "")).filter(Boolean)]);
  } catch {}
}

async function addThreatFoxIntel(ip: string, hostname: string | undefined, facts: Facts, out: Card[]): Promise<void> {
  const target = hostname || ip;
  try {
    const res = await fetchWithTimeout("https://threatfox-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: "search_ioc", search_term: target, exact_match: true }),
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
    addRisk(facts, `ThreatFox×${d.data.length}`);
    facts.threatfoxIocs = [...(facts.threatfoxIocs || []), ...d.data.slice(0, 20).map((i: any) => ({
      ioc: String(i.ioc || ""), malware: String(i.malware_printable || i.malware || "?"),
    }))];
  } catch {}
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
  if (listed.length) addRisk(facts, `Blacklist×${listed.length}`);
  out.push({ title: "🛡️ DNSBL — blacklisty IP / domeny", rows });
}

async function addStopForumSpamIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://api.stopforumspam.org/api?ip=${encodeURIComponent(ip)}&json`);
  const x = d?.ip;
  if (!x) return;
  const appears = Number(x.appears || 0);
  const frequency = Number(x.frequency || 0);
  if (appears > 0) addRisk(facts, "Spam");
  facts.spamAppears = appears;
  facts.spamFrequency = frequency;
  if (x.asn) voteAsn(facts, x.asn);
  voteCountry(facts, x.country);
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
  addRisk(facts, flags.includes("Exit") ? "Tor exit" : "Tor relay");
  out.push({ title: "🧅 Tor — relay / exit", rows: [
    { k: "Nickname", v: r.nickname || "—" },
    { k: "Fingerprint", v: r.fingerprint || "—" },
    { k: "Flagi", v: flags.join(", ") || "—" },
    { k: "Exit", v: String(flags.includes("Exit")) },
    { k: "Kraj", v: r.country_name || r.country || "—" },
    { k: "ASN", v: r.as || r.as_name || "—" },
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
  const web = ports.filter(p => [80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9000, 9443].includes(p));
  const remote = ports.filter(p => [22, 23, 3389, 5900, 5901].includes(p));
  const databases = ports.filter(p => [1433, 1521, 3306, 5432, 5984, 6379, 9200, 9300, 11211, 27017].includes(p));
  const risky = ports.filter(p => [21, 23, 69, 111, 135, 139, 445, 512, 513, 514, 873, 2049, 2375, 2376, 3389, 5900, 6379, 9200, 27017].includes(p));
  const host = facts.hostname || facts.ip || "";
  const urls = web.map(p => {
    const scheme = [443, 8443, 9443].includes(p) ? "https" : "http";
    return `${scheme}://${host}${[80, 443].includes(p) ? "" : `:${p}`}`;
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
  const cves = uniq((facts.cves || []).filter(c => /^CVE-\d{4}-\d+$/i.test(c)).map(c => c.toUpperCase())).slice(0, CONFIG.CVE_LIMIT);
  if (!cves.length) return;
  const epssResp = await getJson(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cves.join(","))}`);
  const epssMap = new Map<string, any>();
  for (const item of epssResp?.data || []) epssMap.set(String(item.cve).toUpperCase(), item);
  const sorted = cves.slice().sort((a, b) => Number(epssMap.get(b)?.epss || 0) - Number(epssMap.get(a)?.epss || 0));
  const detailedIds = sorted.slice(0, CONFIG.CVE_DETAIL_LIMIT);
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

async function addPeeringDb(asn: string, facts: Facts, out: Card[]): Promise<void> {
  const asnNum = asnNumber(asn);
  if (!asnNum) return;
  const d = await getJson(`https://www.peeringdb.com/api/net?asn=${encodeURIComponent(asnNum)}`);
  const net = d?.data?.[0];
  if (!net) return;
  facts.peeringName = net.name;
  facts.peeringIx = typeof net.ix_count === "number" ? net.ix_count : facts.peeringIx;
  facts.peeringFac = typeof net.fac_count === "number" ? net.fac_count : undefined;
  if (net.name) setIfEmpty(facts, "asnName", net.name);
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

async function addDomainIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const rdap = await getJson(`https://rdap.org/domain/${encodeURIComponent(hostname)}`);
  if (rdap) {
    const events = new Map<string, string>();
    for (const ev of rdap.events || []) if (ev.eventAction) events.set(String(ev.eventAction).toLowerCase(), String(ev.eventDate || ""));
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
  const answers = await Promise.all(types.map(t => doh(hostname, t)));
  const dnsRows: Row[] = [];
  for (let i = 0; i < types.length; i++) {
    const vals = (answers[i]?.Answer || []).map((a: any) => a.data).filter(Boolean);
    if (vals.length) dnsRows.push({ k: types[i], v: vals.join(" | ") });
    if (types[i] === "NS" && vals.length && !facts.nameservers?.length) {
      facts.nameservers = vals.map((v: string) => String(v).replace(/\.$/, ""));
      facts.dnsProvider = detectDnsProvider(facts.nameservers);
    }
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
      facts.subdomainCount = Math.max(facts.subdomainCount || 0, lines.length);
      out.push({ title: "🌐 HackerTarget — subdomeny", rows: [
        { k: "Hosty", v: String(lines.length) },
        { k: "Lista", v: hosts.join(", ") + (lines.length > hosts.length ? ` … (+${lines.length - hosts.length})` : "") },
      ]});
    }
  }
}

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
  const dkimSelectors = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2", "amazonses", "mandrill", "cm", "zoho", "protonmail"];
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
  if (!dmarc || /^(none|brak)/i.test(dmarcPolicy)) addRisk(facts, dmarc ? "DMARC none" : "DMARC brak");
  if (!spf) addRisk(facts, "SPF brak");
  if (spfAll && /^\+/.test(spfAll)) addRisk(facts, "SPF +all");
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
  "www", "mail", "webmail", "smtp", "imap", "pop", "mx", "ns1", "ns2", "dns",
  "vpn", "remote", "owa", "autodiscover", "exchange", "portal", "admin", "administrator",
  "login", "sso", "auth", "id", "dashboard", "console", "manage", "cpanel", "webadmin",
  "api", "api-dev", "api-staging", "ws", "graphql", "dev", "test", "staging", "uat",
  "qa", "demo", "beta", "sandbox", "git", "gitlab", "github", "bitbucket", "jenkins",
  "ci", "cd", "build", "jira", "confluence", "wiki", "docs", "grafana", "kibana",
  "prometheus", "monitor", "status", "backup", "db", "mysql", "postgres", "mssql",
  "redis", "mongo", "ftp", "sftp", "ssh", "s3", "cdn", "static", "assets", "media",
  "files", "download", "crm", "erp", "intranet", "extranet", "support", "help", "shop",
  "store", "blog", "forum", "m", "mobile", "app", "ldap", "radius", "proxy", "gw",
  "gateway", "firewall", "devops", "registry", "docker", "k8s", "vault", "sonar", "nexus",
];

const ENTRY_POINT_GROUPS: Array<{ label: string; names: string[] }> = [
  { label: "Panele / logowanie", names: ["admin", "administrator", "console", "dashboard", "manage", "portal", "login", "sso", "auth", "id", "panel", "cpanel", "webadmin"] },
  { label: "Zdalny dostęp", names: ["vpn", "remote", "owa", "exchange", "autodiscover", "ssh", "rdp", "citrix"] },
  { label: "DevOps / CI", names: ["git", "gitlab", "github", "bitbucket", "jenkins", "ci", "cd", "build", "jira", "confluence", "wiki", "sonar", "nexus", "registry", "docker", "k8s", "vault"] },
  { label: "Środowiska nieprodukcyjne", names: ["dev", "test", "staging", "uat", "qa", "demo", "beta", "sandbox", "api-dev", "api-staging"] },
  { label: "Bazy / backup", names: ["db", "mysql", "postgres", "mssql", "redis", "mongo", "backup", "ftp", "sftp", "s3"] },
  { label: "API / aplikacje", names: ["api", "ws", "graphql", "app", "apps", "mobile", "m"] },
  { label: "Monitoring", names: ["grafana", "kibana", "prometheus", "monitor", "status"] },
  { label: "Poczta", names: ["mail", "webmail", "smtp", "imap", "pop", "mx"] },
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
  if (dangling.length) addRisk(facts, `Takeover×${dangling.length}`);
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

function buildSummary(f: Facts): Card | null {
  const rows: Row[] = [];
  const add = (k: string, v: unknown) => { if (v === undefined || v === null || v === "") return; rows.push({ k, v: String(v) }); };
  add("IP", f.ip);
  add("Domena / host", f.hostname);
  add("PTR", f.ptr);
  const cv = consensus(f._countryVotes);
  if (cv.top) {
    let s = `${countryLabel(cv.top)} (${cv.count}/${cv.total})`;
    const others = cv.others.filter(([, c]) => c >= 2);
    if (others.length) s += ` — inne: ${others.slice(0, 2).map(([k, c]) => `${k}(${c})`).join(", ")}`;
    add("Kraj", s);
  } else add("Kraj", countryLabel(f.countryCode, f.country) || f.country);
  add("Kontynent", f.continent);
  add("Miasto", f.city);
  add("Region", f.region);
  add("Lat/Lon", f.lat != null && f.lon != null ? `${f.lat}, ${f.lon}` : undefined);
  add("Strefa czasowa", f.timezone);
  const av = consensus(f._asnVotes);
  if (av.top) {
    let s = `AS${av.top} (${av.count}/${av.total})`;
    const others = av.others.filter(([, c]) => c >= 2);
    if (others.length) s += ` — inne: ${others.slice(0, 2).map(([k, c]) => `AS${k}(${c})`).join(", ")}`;
    add("ASN", s);
  } else add("ASN", f.asn);
  add("Operator", f.asnName || f.peeringName || f.org);
  add("ISP", f.isp && f.isp !== f.asnName ? f.isp : undefined);
  add("Prefix", f.prefix || f.networkCidr);
  add("RIR", f.rir);
  add("Typ sieci", detectNetworkType(f));
  add("Cloud provider", detectCloudProvider(f));
  add("Zakres IP", f.ipRangeStart && f.ipRangeEnd ? `${f.ipRangeStart} – ${f.ipRangeEnd}` : undefined);
  add("Abuse", (f.abuse || []).join(", "));
  const riskBits: string[] = [...(f.risk || [])];
  if (f.riskScore !== undefined) {
    const n = Math.min(10, Math.max(0, Math.round(f.riskScore / 10)));
    riskBits.push(`${f.riskScore}/100 ${"█".repeat(n)}${"░".repeat(10 - n)}`);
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
  add("Źródła geo", f._geoSources);
  return rows.length ? { title: "🎯 Podsumowanie celu", rows } : null;
}

function buildPriorities(f: Facts): Card | null {
  const rows: Row[] = [];
  const add = (k: string, v: string) => rows.push({ k, v });
  if (f.urlhausUrls?.length) add("🔴 Malware hosting (URLhaus)", `${f.urlhausUrls.length} złośliwych URL — ${f.urlhausUrls.slice(0, 3).join(", ")}`);
  if (f.threatfoxIocs?.length) add("🔴 IOC malware (ThreatFox)", `${f.threatfoxIocs.length} IOC: ${f.threatfoxIocs.slice(0, 3).map(i => i.malware).join(", ")}`);
  if (f.takeoverCandidates?.length) add("🔴 Subdomain takeover", `Kandydaci: ${f.takeoverCandidates.join(", ")}`);
  if (f.cves?.length) add("🔴 Podatności", `${f.cves.length} CVE${f.epssMax !== undefined ? `, max EPSS ${(f.epssMax * 100).toFixed(2)}%${f.epssCve ? ` (${f.epssCve})` : ""}` : ""}`);
  if (f.riskyServices?.length) add("🔴 Ekspozycja usług", `Sprawdź: ${f.riskyServices.join(", ")}`);
  if (f.dnsblListed?.length) add("🔴 Blacklisty", f.dnsblListed.join(", "));
  if (f.abuseipdbScore !== undefined && f.abuseipdbScore >= 25) add("🔴 AbuseIPDB", `${f.abuseipdbScore}% — ${f.abuseipdbReports ?? 0} raportów`);
  if (f.spamAppears && f.spamAppears > 0) add("🟠 StopForumSpam", `${f.spamAppears}× zgłoszeń spam`);
  if (f.dmarcPolicy && /^(none|brak)/i.test(f.dmarcPolicy)) add("🟠 E-mail", `DMARC: ${f.dmarcPolicy}`);
  if (f.spfPolicy && /^\+/.test(f.spfPolicy)) add("🟠 E-mail", "SPF +all — polityka permisywna");
  if (f.domainAgeDays !== undefined && f.domainAgeDays < 30) add("🟠 Młoda domena", `Wiek: ${f.domainAgeDays} dni`);
  if (f.domainExpiryDays !== undefined && f.domainExpiryDays < 30 && f.domainExpiryDays >= 0) add("🟠 Domena wygasa", `Za ${f.domainExpiryDays} dni`);
  if (f.entryPoints?.length) add("🟡 Punkty wejścia", f.entryPoints.slice(0, 25).join(", "));
  if (f.bgpMoas) add("🟡 BGP", `MOAS — ${(f.bgpOrigins || []).join(", ")}`);
  if (f.torRelay) add("🟡 Tor", `Relay/exit: ${f.torRelay}`);
  if (f.certExpired && f.certExpired > 0) add("🟡 Certyfikaty", `${f.certExpired} wygasłych w CT`);
  if (f.risk?.length) add("Charakterystyka", f.risk.join(", "));
  if (f.commonSubdomains?.length) add("Rekonesans", `${f.commonSubdomains.length} common subdomen`);
  if (f.waybackUrls?.length) add("Rekonesans", `${f.waybackUrls.length} historycznych URL w Wayback`);
  return rows.length ? { title: "🧭 Priorytety (dane pasywne)", rows } : null;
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
    const d = await getJson("https://ipapi.co/json/");
    target = d?.ip || "";
  }
  let hostname = "";
  if (target && !isIP(target)) {
    hostname = target.toLowerCase().replace(/\.$/, "");
    step(5, `Rozwiązywanie domeny ${target}…`);
    target = await resolveDomain(target);
  }
  const ip = target;
  if (!ip || !isIP(ip)) { status.textContent = "Nie udało się ustalić IP."; btn.disabled = false; return; }
  const facts: Facts = { ip, hostname: hostname || undefined, risk: [] };

  step(8, "PTR…");
  const ptr = await resolvePtr(ip).catch(() => undefined);
  if (ptr) facts.ptr = ptr;

  step(10, `Skanowanie ${ip}…`);
  await Promise.allSettled([
    probeGeo(ip, facts, cards),
    probeRdap(ip, facts, cards),
    probeIp2c(ip, facts, cards),
  ]);

  step(30, "BGP, reputacja, threat intel…");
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
  if (facts.openPorts?.length) addPortIntel(facts, cards);
  if (facts.cves?.length) {
    step(70, "Wzbogacanie CVE (CVSS / EPSS)…");
    await addCveEnrichment(facts, cards).catch(() => {});
  }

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

  applyConsensus(facts);

  if (facts.asn) {
    step(92, "PeeringDB…");
    await addPeeringDb(facts.asn, facts, cards).catch(() => {});
  }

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
  status.textContent = `Zakończono. ${finalCards.length} kart · geo ${facts._geoSources || 0} źródeł · ${ip}`;
  btn.disabled = false;
}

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

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
else init();
