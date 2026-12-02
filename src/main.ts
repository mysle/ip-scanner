// ============================================================
// app.ts — IP OSINT / Recon tool (v4 — full rewrite)
// Cel: maksymalna ilość KLUCZOWYCH danych z każdego źródła,
// walidacja odpowiedzi (żadnych "undefined [object Object]"),
// konsensus między źródłami, werdykt ryzyka i priorytety.
// ============================================================

type RowCls = "bad" | "warn" | "good";
type Row = { k: string; v: string; html?: boolean; cls?: RowCls };
type Card = { title: string; rows: Row[]; cat?: string };
type SrcStat = { name: string; ok: boolean; ms: number };
type SubdomainHit = { name: string; ips: string[]; cname?: string; service?: string; dangling?: boolean };
type CveMeta = {
  id: string; cvss?: number; severity?: string; epss?: number; percentile?: number;
  title?: string; description?: string; cwe?: string; published?: string; refs?: string[];
  risk?: number;
};

type Facts = {
  ip?: string; hostname?: string; ptr?: string; country?: string; city?: string;
  asn?: string; asnName?: string; prefix?: string; rir?: string;
  abuse?: string[]; risk?: string[]; riskScore?: number; verdict?: string;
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
  abuseipdbScore?: number; abuseipdbReports?: number; abuseipdbCats?: string[];
  rdapHandle?: string; rdapName?: string; rdapType?: string;
  ipRangeStart?: string; ipRangeEnd?: string;
  timezone?: string; continent?: string;
  urlhausUrls?: string[]; threatfoxIocs?: { ioc: string; malware: string }[];
  waybackUrls?: string[]; waybackInteresting?: string[];
  greynoise?: { noise: boolean; riot: boolean; classification?: string; name?: string; actor?: string; lastSeen?: string };
  _countryVotes?: Record<string, number>;
  _asnVotes?: Record<string, number>;
  _src?: SrcStat[];
};

// ─── DOM / podstawowe ────────────────────────────────────────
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

// ─── Bezpieczne ekstraktory (NIGDY nie zwracają śmieci) ─────
function asObj(v: unknown): Record<string, any> {
  return v && typeof v === "object" && !Array.isArray(v) ? v as Record<string, any> : {};
}
function asArr(v: unknown): any[] { return Array.isArray(v) ? v : []; }
function str(v: unknown, max = 500): string {
  if (v === undefined || v === null) return "";
  const s = typeof v === "string" ? v : (typeof v === "number" || typeof v === "boolean" ? String(v) : "");
  return s.slice(0, max);
}
function num(v: unknown): number | undefined {
  const n = typeof v === "string" ? Number(v) : (typeof v === "number" ? v : NaN);
  return Number.isFinite(n) ? n : undefined;
}
function pick(d: any, path: string[]): any {
  let cur = d;
  for (const p of path) { if (!cur || typeof cur !== "object") return undefined; cur = cur[p]; }
  return cur;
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
  for (const type of ["A", "AAAA"]) {
    try {
      const d = asObj(await fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${type}`));
      const a = asArr(d.Answer).find((x: any) => Number(x.type) === (type === "A" ? 1 : 28));
      if (a && str(a.data)) return str(a.data);
    } catch {}
  }
  return domain;
}

async function fetchJson(url: string): Promise<any> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${res.status}`);
  return res.json();
}

async function fetchWithTimeout(url: string, timeoutMs = 15000): Promise<Response> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try { return await fetch(url, { signal: ctl.signal }); }
  finally { clearTimeout(timer); }
}

// Rejestr źródeł: każde wywołanie getJson* liczy się do statystyk
function srcPush(facts: Facts | null, name: string, ok: boolean, ms: number) {
  if (!facts) return;
  facts._src = facts._src || [];
  facts._src.push({ name, ok, ms: Math.round(ms) });
}
async function getJson(url: string, facts: Facts | null = null, name = ""): Promise<any | null> {
  const t0 = performance.now();
  try {
    const res = await fetchWithTimeout(url);
    if (!res.ok) { srcPush(facts, name || url, false, performance.now() - t0); return null; }
    const j = await res.json();
    srcPush(facts, name || url, true, performance.now() - t0);
    return j;
  } catch { srcPush(facts, name || url, false, performance.now() - t0); return null; }
}
async function getJsonWithHeaders(url: string, headers: Record<string, string>, facts: Facts | null = null, name = ""): Promise<any | null> {
  const t0 = performance.now();
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 15000);
  try {
    const res = await fetch(url, { signal: ctl.signal, headers });
    if (!res.ok) { srcPush(facts, name || url, false, performance.now() - t0); return null; }
    const j = await res.json();
    srcPush(facts, name || url, true, performance.now() - t0);
    return j;
  } catch { srcPush(facts, name || url, false, performance.now() - t0); return null; }
  finally { clearTimeout(timer); }
}
async function getText(url: string, facts: Facts | null = null, name = ""): Promise<string | null> {
  const t0 = performance.now();
  try {
    const res = await fetchWithTimeout(url);
    if (!res.ok) { srcPush(facts, name || url, false, performance.now() - t0); return null; }
    const t = await res.text();
    srcPush(facts, name || url, true, performance.now() - t0);
    return t;
  } catch { srcPush(facts, name || url, false, performance.now() - t0); return null; }
}
async function postJson(url: string, body: string, headers: Record<string, string> = {}, facts: Facts | null = null, name = ""): Promise<any | null> {
  const t0 = performance.now();
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 15000);
  try {
    const res = await fetch(url, { method: "POST", body, headers, signal: ctl.signal });
    if (!res.ok) { srcPush(facts, name || url, false, performance.now() - t0); return null; }
    const j = await res.json();
    srcPush(facts, name || url, true, performance.now() - t0);
    return j;
  } catch { srcPush(facts, name || url, false, performance.now() - t0); return null; }
  finally { clearTimeout(timer); }
}

function uniq<T>(values: T[]): T[] { return Array.from(new Set(values)); }
function compact(parts: Array<string | undefined | null>, sep = ", "): string {
  return parts.filter((p): p is string => !!p && p !== "—").join(sep) || "—";
}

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
  return asArr(asObj(response).Answer)
    .filter((a: any) => Number(a.type) === 16)
    .map((a: any) => str(a.data).replace(/^"|"$/g, "").replace(/\\"/g, '"'))
    .filter(Boolean);
}

function answersOfType(response: any, type: number): any[] {
  return asArr(asObj(response).Answer).filter((a: any) => Number(a.type) === type);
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
    if (asArr(asObj(e).roles).includes("registrar")) {
      const vcard = asObj(e)?.vcardArray?.[1];
      const fn = Array.isArray(vcard) ? vcard.find((x: any) => Array.isArray(x) && x[0] === "fn") : null;
      const v = fn?.[3];
      if (typeof v === "string" && v) return v;
    }
    const nested = findRegistrar(asArr(asObj(e).entities));
    if (nested) return nested;
  }
  return undefined;
}

// ─── Konsensus ───────────────────────────────────────────────
function vote(obj: Record<string, number> | undefined, key: string): Record<string, number> {
  const o = obj || {};
  o[key] = (o[key] || 0) + 1;
  return o;
}
function voteCountry(f: Facts, c?: unknown) {
  const s = str(c, 40);
  if (!s) return;
  f._countryVotes = vote(f._countryVotes, s.toUpperCase());
  if (!f.country) f.country = s;
}
function voteAsn(f: Facts, a?: unknown) {
  const n = str(a).replace(/^AS/i, "").trim().split(" ")[0];
  if (!/^\d+$/.test(n)) return;
  f._asnVotes = vote(f._asnVotes, n);
  if (!f.asn) f.asn = `AS${n}`;
}
function consensus(votes?: Record<string, number>): { top?: string; count: number; total: number; pct: number; others: Array<[string, number]> } {
  if (!votes) return { count: 0, total: 0, pct: 0, others: [] };
  const entries = Object.entries(votes).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((s, [, c]) => s + c, 0);
  const top = entries[0];
  return { top: top?.[0], count: top?.[1] || 0, total, pct: total ? Math.round(((top?.[1] || 0) / total) * 100) : 0, others: entries.slice(1) };
}

// ─── Detekcja ────────────────────────────────────────────────
const DNS_PROVIDERS: Array<[RegExp, string]> = [
  [/cloudflare/, "Cloudflare"], [/awsdns|route53/, "AWS Route 53"],
  [/azure-dns|trafficmanager|azure/, "Azure DNS"], [/googledomains|googledns|google/, "Google Cloud DNS"],
  [/godaddy|domaincontrol/, "GoDaddy"], [/registrar-servers|namecheap/, "Namecheap"],
  [/ovh/, "OVH"], [/hetzner/, "Hetzner"], [/digitalocean/, "DigitalOcean"],
  [/linode|akamai/, "Akamai / Linode"], [/dnsimple/, "DNSimple"], [/nsone|ns1/, "NS1"],
  [/ultradns|neustar/, "UltraDNS"], [/vercel/, "Vercel"], [/netlify/, "Netlify"],
  [/zoneedit|zonedit/, "Zoneedit"], [/dns\.cn|dnspod/, "DNSPod"], [/ns\.de/, "DENIC"],
];
function detectDnsProvider(ns: string[]): string | undefined {
  const t = ns.join(" ").toLowerCase();
  for (const [r, n] of DNS_PROVIDERS) if (r.test(t)) return n;
}
const CLOUD_PROVIDERS: Array<[RegExp, string]> = [
  [/amazon|aws|amazon data services|amzn/, "AWS (Amazon)"], [/google/, "Google Cloud"],
  [/microsoft|azure/, "Azure (Microsoft)"], [/digitalocean/, "DigitalOcean"],
  [/ovh/, "OVHcloud"], [/hetzner/, "Hetzner"], [/linode|akamai/, "Akamai / Linode"],
  [/vultr|choopa/, "Vultr"], [/contabo/, "Contabo"], [/oracle/, "Oracle Cloud"],
  [/alibaba|aliyun/, "Alibaba Cloud"], [/tencent/, "Tencent Cloud"],
  [/cloudflare/, "Cloudflare"], [/fastly/, "Fastly"], [/leaseweb/, "Leaseweb"],
  [/scaleway|online sas/, "Scaleway"], [/upcloud/, "UpCloud"], [/gcore/, "Gcore"],
  [/selectel/, "Selectel"], [/hostinger/, "Hostinger"], [/namecheap/, "Namecheap"],
  [/godaddy/, "GoDaddy"], [/ionos|1&1/, "IONOS"], [/hetzner/, "Hetzner"],
  [/m247|tdc|via\/digitalocean/, "M247"], [/datapacket/, "Datapacket"],
];
function detectCloudProvider(f: Facts): string | undefined {
  const t = `${f.asnName || ""} ${f.peeringName || ""} ${f.rdapName || ""}`.toLowerCase();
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
  [/s3[.-][a-z0-9-]*\.amazonaws\.com$|s3\.amazonaws\.com$|s3-website/i, "AWS S3"],
  [/cloudfront\.net$/i, "AWS CloudFront"], [/elasticbeanstalk\.com$/i, "AWS Elastic Beanstalk"],
  [/azurewebsites\.net$|cloudapp\.net$|trafficmanager\.net$|azurefd\.net$|blob\.core\.windows\.net$|azure-api\.net$/i, "Azure"],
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
  [/run\.app$/i, "Google Cloud Run"], [/deno\.dev$|deno\.land$/i, "Deno Deploy"],
  [/workers\.dev$/i, "Cloudflare Workers"], [/pages\.dev$/i, "Cloudflare Pages"],
  [/gitlab\.io$/i, "GitLab Pages"], [/sourcehut\.io$/i, "sourcehut"],
  [/wpcomstaging\.com$/i, "WordPress.com staging"],
];
function takeoverService(cname: string): string | undefined {
  for (const [r, n] of TAKEOVER_FINGERPRINTS) if (r.test(cname)) return n;
}

const PORT_SERVICES: Record<number, string> = {
  20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
  67: "DHCP", 68: "DHCP-client", 69: "TFTP", 80: "HTTP", 110: "POP3", 111: "rpcbind",
  119: "NNTP", 123: "NTP", 135: "MS RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS/SMB",
  143: "IMAP", 161: "SNMP", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
  465: "SMTPS", 500: "IKE/IPsec", 512: "rexec", 513: "rlogin", 514: "rsh/syslog",
  587: "SMTP-sub", 631: "IPP (drukarki)", 636: "LDAPS", 873: "rsync", 902: "VMware",
  989: "FTPS-data", 990: "FTPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
  1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 2049: "NFS",
  2375: "Docker (bez TLS!)", 2376: "Docker TLS", 2379: "etcd", 3000: "Grafana/HTTP-alt",
  3128: "Squid proxy", 3260: "iSCSI", 3306: "MySQL", 3389: "RDP",
  4444: "Metasploit/alt", 4848: "GlassFish", 5000: "Docker registry/UPnP", 5001: "SSLSphinx",
  5432: "PostgreSQL", 5601: "Kibana", 5672: "RabbitMQ", 5900: "VNC", 5984: "CouchDB",
  5985: "WinRM HTTP", 5986: "WinRM HTTPS", 6379: "Redis", 6443: "Kubernetes API",
  7001: "WebLogic", 8000: "HTTP-alt", 8008: "HTTP-alt", 8080: "HTTP-alt", 8081: "HTTP-alt",
  8443: "HTTPS-alt", 8888: "HTTP-alt", 9000: "HTTP-alt/Portainer", 9042: "Cassandra",
  9090: "Prometheus/Cockpit", 9091: "Prometheus push", 9200: "Elasticsearch",
  9300: "Elasticsearch transport", 9418: "Git daemon", 9443: "HTTPS-alt",
  11211: "Memcached", 15672: "RabbitMQ mgmt", 27017: "MongoDB", 27018: "MongoDB",
  50000: "SAP", 50070: "Hadoop",
};
const ABUSEIPDB_CATS: Record<number, string> = {
  1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack",
  5: "FTP Brute-Force", 6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP",
  9: "Open Proxy", 10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
  13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
  17: "Spoofing", 18: "Brute Force", 19: "Bad Web Bot", 20: "Exploited Host",
  21: "Web App Attack", 22: "SSH", 23: "IoT Targeted",
};

function jinaText(url: string): Promise<string | null> {
  return getText(`https://r.jina.ai/${url}`).then(raw => {
    if (!raw) return null;
    if (/Warning: Target URL returned error/i.test(raw)) return null;
    const marker = raw.indexOf("Markdown Content:");
    const body = (marker >= 0 ? raw.slice(marker + "Markdown Content:".length) : raw).trim();
    return body || null;
  });
}

// ─── Render ──────────────────────────────────────────────────
function rowHtml(r: Row): string {
  const cls = r.cls ? ` class="${r.cls}"` : "";
  return `<div class="row${cls}"><span class="key">${esc(r.k)}</span><span class="val">${r.html ? r.v : esc(r.v)}</span></div>`;
}
function renderCards(cards: Card[]) {
  const root = $("#results");
  root.innerHTML = "";
  for (const c of cards) {
    const card = document.createElement("div");
    card.className = "card";
    const badge = c.cat ? `<span class="badge">${esc(c.cat)}</span>` : "";
    const inner = c.rows.map(rowHtml).join("");
    card.innerHTML = `<h3>${esc(c.title)}${badge}</h3>` + inner;
    root.appendChild(card);
  }
}
function asnNumber(asn?: string): string { return (asn || "").replace(/^AS/i, "").trim(); }

// ─── Kategoryzacja kart ──────────────────────────────────────
function categorize(cards: Card[]): Card[] {
  const CAT: Array<[RegExp, string, number]> = [
    [/URLhaus|ThreatFox|AlienVault|AbuseIPDB|Shodan|Tor|DNSBL|StopForumSpam|IPQuery|ipapi\.is|ipqualityscore|GreyNoise/, "Threat Intel", 1],
    [/CVE|Porty/, "Podatności", 2],
    [/BGPView|RIPEstat|Team Cymru|PeeringDB|ip\.guide|RIPE —/, "Sieć / BGP", 3],
    [/RDAP|WHOIS/, "WHOIS / RDAP", 4],
    [/Wayback|E-mail|Certyfikaty|robots|Subdomeny|Domena|DNS|security\.txt/, "Domena / DNS", 5],
    [/geolokalizacja|ipinfo|ipwho|ip-api|ipdata|ipgeolocation|ipapi\.co|ip2location|freegeoip|seeip|db-ip|freeipapi|ipwhois|iplocate|ip2c|myip/, "Geolokalizacja", 6],
  ];
  const info = cards.map(c => ({ c, m: CAT.find(([re]) => re.test(c.title)) }));
  for (const { c, m } of info) c.cat = m ? m[1] : "Info";
  return info
    .sort((a, b) => (a.m?.[2] ?? 99) - (b.m?.[2] ?? 99))
    .map(x => x.c);
}

// ============================================================
// PHASE 1 — GEOLOKALIZACJA + RDAP
// ============================================================
async function probeGeo(ip: string, facts: Facts, out: Card[]) {
  // ipapi.co
  {
    const d = asObj(await getJson(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, facts, "ipapi.co"));
    if (Object.keys(d).length && !d.error) {
      out.push({ title: "ipapi.co — geolokalizacja", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Region", v: str(d.region) || "—" },
        { k: "Kraj", v: `${str(d.country_name) || "—"} (${str(d.country_code)})` },
        { k: "Kod pocztowy", v: str(d.postal) || "—" },
        { k: "Lat/Lon", v: num(d.latitude) !== undefined ? `${d.latitude}, ${d.longitude}` : "—" },
        { k: "Strefa czasowa", v: str(d.timezone) || "—" },
        { k: "ASN", v: str(d.asn) || "—" },
        { k: "Organizacja", v: str(d.org) || "—" },
        { k: "Waluta", v: str(d.currency) || "—" },
        { k: "Języki", v: str(d.languages) || "—" },
        { k: "Wersja IP", v: str(d.version) || "—" },
      ]});
      voteCountry(facts, d.country_name);
      voteAsn(facts, d.asn);
      if (!facts.city && str(d.city)) facts.city = str(d.city);
      if (!facts.asnName && str(d.org)) facts.asnName = str(d.org);
      if (!facts.timezone && str(d.timezone)) facts.timezone = str(d.timezone);
      if (num(d.latitude) !== undefined && num(d.longitude) !== undefined) {
        out.push({ title: "Mapa", cat: "Geo", rows: [{ k: "OSM", v: `<iframe src="https://www.openstreetmap.org/export/embed.html?bbox=${d.longitude-0.5},${d.latitude-0.5},${d.longitude+0.5},${d.latitude+0.5}&layer=mapnik&marker=${d.latitude},${d.longitude}"></iframe>` }] });
      }
    }
  }

  // ipwho.is
  {
    const d = asObj(await getJson(`https://ipwho.is/${encodeURIComponent(ip)}`, facts, "ipwho.is"));
    if (d.success !== false && str(d.ip)) {
      const conn = asObj(d.connection);
      out.push({ title: "ipwho.is", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Typ", v: str(d.type) || "—" },
        { k: "Kontynent", v: str(d.continent) || "—" },
        { k: "Kraj", v: `${str(d.country) || "—"} (${str(d.country_code)})` },
        { k: "Region", v: str(d.region) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Lat/Lon", v: num(d.latitude) !== undefined ? `${d.latitude}, ${d.longitude}` : "—" },
        { k: "Stolica", v: str(d.country_capital) || "—" },
        { k: "EU", v: String(d.is_eu ?? "—") },
        { k: "ASN", v: str(conn.asn) || "—" },
        { k: "Org", v: str(conn.org) || "—" },
        { k: "ISP", v: str(conn.isp) || "—" },
        { k: "Domena", v: str(conn.domain) || "—" },
        { k: "Reverse", v: str(d.hostname) || "—" },
      ]});
      voteCountry(facts, d.country);
      voteAsn(facts, conn.asn);
      if (!facts.continent && str(d.continent)) facts.continent = str(d.continent);
      if (!facts.ptr && str(d.hostname)) facts.ptr = str(d.hostname);
    }
  }

  // ipinfo.io
  {
    const d = asObj(await getJson(`https://ipinfo.io/${encodeURIComponent(ip)}/json`, facts, "ipinfo.io"));
    if (str(d.ip)) {
      out.push({ title: "ipinfo.io", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Region", v: str(d.region) || "—" },
        { k: "Kraj", v: str(d.country) || "—" },
        { k: "Lokalizacja", v: str(d.loc) || "—" },
        { k: "Org", v: str(d.org) || "—" },
        { k: "Strefa czasowa", v: str(d.timezone) || "—" },
        { k: "Hostname", v: str(d.hostname) || "—" },
      ]});
      voteCountry(facts, d.country);
      if (!facts.timezone && str(d.timezone)) facts.timezone = str(d.timezone);
      if (!facts.ptr && str(d.hostname)) facts.ptr = str(d.hostname);
      const orgParts = str(d.org).split(" ");
      if (orgParts.length > 1 && !facts.asnName) facts.asnName = orgParts.slice(1).join(" ");
      voteAsn(facts, orgParts[0]);
    }
  }

  // ip2location.io (demo)
  {
    const d = asObj(await getJson(`https://api.ip2location.io/?ip=${encodeURIComponent(ip)}&key=demo`, facts, "ip2location.io"));
    if (str(d.ip)) {
      out.push({ title: "ip2location.io", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Kraj", v: `${str(d.country_name) || "—"} (${str(d.country_code)})` },
        { k: "Region", v: str(d.region_name) || "—" },
        { k: "Miasto", v: str(d.city_name) || "—" },
        { k: "Lat/Lon", v: num(d.latitude) !== undefined ? `${d.latitude}, ${d.longitude}` : "—" },
        { k: "Strefa czasowa", v: str(d.time_zone) || "—" },
        { k: "ASN", v: str(d.asn) || "—" },
        { k: "Org", v: str(d.as) || "—" },
      ]});
      voteCountry(facts, d.country_name);
      voteAsn(facts, d.asn);
    }
  }

  // freegeoip.app
  {
    const d = asObj(await getJson(`https://freegeoip.app/json/${encodeURIComponent(ip)}`, facts, "freegeoip.app"));
    if (str(d.ip)) {
      out.push({ title: "freegeoip.app", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Kraj", v: `${str(d.country_name) || "—"} (${str(d.country_code)})` },
        { k: "Region", v: str(d.region_name) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Lat/Lon", v: num(d.latitude) !== undefined ? `${d.latitude}, ${d.longitude}` : "—" },
        { k: "Strefa czasowa", v: str(d.time_zone) || "—" },
      ]});
      voteCountry(facts, d.country_name);
    }
  }

  // seeip.org
  {
    const d = asObj(await getJson(`https://api.seeip.org/geoip/${encodeURIComponent(ip)}`, facts, "seeip.org"));
    if (str(d.ip)) {
      out.push({ title: "seeip.org", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Kraj", v: `${str(d.country) || "—"} (${str(d.country_code)})` },
        { k: "Region", v: str(d.region) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Lat/Lon", v: num(d.latitude) !== undefined ? `${d.latitude}, ${d.longitude}` : "—" },
        { k: "Strefa czasowa", v: str(d.timezone) || "—" },
      ]});
      voteCountry(facts, d.country);
    }
  }

  // db-ip.com
  {
    const d = asObj(await getJson(`https://api.db-ip.com/v2/free/${encodeURIComponent(ip)}`, facts, "db-ip.com"));
    if (str(d.ipAddress)) {
      out.push({ title: "db-ip.com", rows: [
        { k: "IP", v: str(d.ipAddress) || "—" },
        { k: "Kraj", v: `${str(d.countryName) || "—"} (${str(d.countryCode)})` },
        { k: "Region", v: str(d.stateProv) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Kontynent", v: str(d.continentName) || "—" },
        { k: "Kod pocztowy", v: str(d.zipCode) || "—" },
      ]});
      voteCountry(facts, d.countryName);
      if (!facts.continent && str(d.continentName)) facts.continent = str(d.continentName);
    }
  }

  // ipwhois.app
  {
    const d = asObj(await getJson(`https://ipwhois.app/json/${encodeURIComponent(ip)}`, facts, "ipwhois.app"));
    if (str(d.ip)) {
      out.push({ title: "ipwhois.app", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Kraj", v: `${str(d.country) || "—"} (${str(d.country_code)})` },
        { k: "Region", v: str(d.region) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "ISP", v: str(d.isp) || "—" },
        { k: "Org", v: str(d.org) || "—" },
        { k: "ASN", v: str(d.asn) || "—" },
      ]});
      voteCountry(facts, d.country);
      voteAsn(facts, d.asn);
    }
  }

  // ip-api.io
  {
    const d = asObj(await getJson(`https://ip-api.io/json/${encodeURIComponent(ip)}`, facts, "ip-api.io"));
    if (str(d.ip)) {
      out.push({ title: "ip-api.io", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Kraj", v: `${str(d.country_name) || "—"} (${str(d.country_code)})` },
        { k: "Region", v: str(d.region) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Lat/Lon", v: num(d.latitude) !== undefined ? `${d.latitude}, ${d.longitude}` : "—" },
        { k: "ASN", v: str(d.asn) || "—" },
        { k: "Org", v: str(d.org) || "—" },
        { k: "Reverse", v: str(d.hostname) || "—" },
      ]});
      voteCountry(facts, d.country_name);
      voteAsn(facts, d.asn);
      if (!facts.ptr && str(d.hostname)) facts.ptr = str(d.hostname);
    }
  }

  // freeipapi.com
  {
    const d = asObj(await getJson(`https://freeipapi.com/api/json/${encodeURIComponent(ip)}`, facts, "freeipapi.com"));
    if (str(d.ipAddress)) {
      out.push({ title: "freeipapi.com", rows: [
        { k: "IP", v: str(d.ipAddress) || "—" },
        { k: "Kraj", v: `${str(d.countryName) || "—"} (${str(d.countryCode)})` },
        { k: "Region", v: str(d.regionName) || "—" },
        { k: "Miasto", v: str(d.cityName) || "—" },
        { k: "Lat/Lon", v: num(d.latitude) !== undefined ? `${d.latitude}, ${d.longitude}` : "—" },
        { k: "Strefa czasowa", v: str(d.timeZone) || "—" },
        { k: "ASN", v: str(d.asn) || "—" },
        { k: "Org", v: str(d.asnOrganization) || "—" },
      ]});
      voteCountry(facts, d.countryName);
      voteAsn(facts, d.asn);
    }
  }

  // ip-api.com (UWAGA: endpoint free działa tylko po HTTP — na stronach HTTPS będzie zablokowany)
  {
    const d = asObj(await getJson(`https://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,mobile,proxy,hosting,query`, facts, "ip-api.com"));
    if (d.status === "success") {
      out.push({ title: "ip-api.com", rows: [
        { k: "IP", v: str(d.query) || "—" },
        { k: "Kraj", v: `${str(d.country) || "—"} (${str(d.countryCode)})` },
        { k: "Region", v: str(d.regionName) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Kod pocztowy", v: str(d.zip) || "—" },
        { k: "Lat/Lon", v: num(d.lat) !== undefined ? `${d.lat}, ${d.lon}` : "—" },
        { k: "Strefa czasowa", v: str(d.timezone) || "—" },
        { k: "ISP", v: str(d.isp) || "—" },
        { k: "Org", v: str(d.org) || "—" },
        { k: "ASN", v: str(d.as) || "—" },
        { k: "Reverse (host)", v: str(d.reverse) || "—" },
        { k: "Mobile", v: String(d.mobile ?? "—") },
        { k: "Proxy", v: String(d.proxy ?? "—"), cls: d.proxy ? "bad" : undefined },
        { k: "Hosting", v: String(d.hosting ?? "—") },
      ]});
      voteCountry(facts, d.country);
      voteAsn(facts, str(d.as).split(" ")[0]);
      if (!facts.ptr && str(d.reverse)) facts.ptr = str(d.reverse);
      if (d.proxy) facts.risk = uniq([...(facts.risk || []), "Proxy"]);
      if (d.hosting) facts.risk = uniq([...(facts.risk || []), "Hosting"]);
      if (d.mobile) facts.risk = uniq([...(facts.risk || []), "Mobile"]);
    }
  }

  // iplocate.io
  {
    const d = asObj(await getJson(`https://api.iplocate.io/api/lookup/${encodeURIComponent(ip)}`, facts, "iplocate.io"));
    if (str(d.ip)) {
      const asnObj = asObj(d.asn);
      out.push({ title: "iplocate.io", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Kraj", v: `${str(d.country) || "—"} (${str(d.country_code)})` },
        { k: "Region", v: str(d.subdivision) || str(d.region) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Lat/Lon", v: num(d.latitude) !== undefined ? `${d.latitude}, ${d.longitude}` : "—" },
        { k: "Strefa czasowa", v: str(d.time_zone) || "—" },
        { k: "ASN", v: str(asnObj.asn) || str(d.asn) || "—" },
        { k: "Org", v: str(asnObj.name) || str(d.organization) || "—" },
        { k: "Kod pocztowy", v: str(d.postal_code) || "—" },
      ]});
      voteCountry(facts, d.country);
      voteAsn(facts, asnObj.asn ?? d.asn);
    }
  }

  // ipgeolocation.io
  {
    const d = asObj(await getJson(`https://api.ipgeolocation.io/ipgeo?ip=${encodeURIComponent(ip)}`, facts, "ipgeolocation.io"));
    if (str(d.ip)) {
      const tz = asObj(d.time_zone);
      out.push({ title: "ipgeolocation.io", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Kraj", v: `${str(d.country_name) || "—"} (${str(d.country_code2)})` },
        { k: "Region", v: str(d.state_prov) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Lat/Lon", v: num(d.latitude) !== undefined ? `${d.latitude}, ${d.longitude}` : "—" },
        { k: "Strefa czasowa", v: str(tz.name) || "—" },
        { k: "ISP", v: str(d.isp) || "—" },
        { k: "Org", v: str(d.organization) || "—" },
        { k: "ASN", v: str(d.asn) || "—" },
        { k: "Waluta", v: str(asObj(d.currency).name) || "—" },
        { k: "Kod pocztowy", v: str(d.zipcode) || "—" },
      ]});
      voteCountry(facts, d.country_name);
      voteAsn(facts, d.asn);
    }
  }

  // ipdata.co (test key)
  {
    const d = asObj(await getJson(`https://api.ipdata.co/${encodeURIComponent(ip)}?api-key=test`, facts, "ipdata.co"));
    if (str(d.ip)) {
      const asn = asObj(d.asn);
      const threat = asObj(d.threat);
      out.push({ title: "ipdata.co", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Kraj", v: `${str(d.country_name) || "—"} (${str(d.country_code)})` },
        { k: "Region", v: str(d.region) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "Lat/Lon", v: num(d.latitude) !== undefined ? `${d.latitude}, ${d.longitude}` : "—" },
        { k: "Strefa czasowa", v: str(asObj(d.time_zone).name) || "—" },
        { k: "ASN", v: str(asn.asn) || "—" },
        { k: "Org", v: str(asn.name) || "—" },
        { k: "Tor", v: String(!!threat.is_tor), cls: threat.is_tor ? "bad" : undefined },
        { k: "Proxy", v: String(!!threat.is_proxy), cls: threat.is_proxy ? "bad" : undefined },
        { k: "Anonim", v: String(!!threat.is_anonymous) },
        { k: "Znany atakujący", v: String(!!threat.is_known_attacker), cls: threat.is_known_attacker ? "bad" : undefined },
        { k: "Znany abuzer", v: String(!!threat.is_known_abuser), cls: threat.is_known_abuser ? "bad" : undefined },
      ]});
      voteCountry(facts, d.country_name);
      voteAsn(facts, asn.asn);
      if (threat.is_tor) facts.risk = uniq([...(facts.risk || []), "Tor"]);
      if (threat.is_proxy) facts.risk = uniq([...(facts.risk || []), "Proxy"]);
      if (threat.is_known_attacker) facts.risk = uniq([...(facts.risk || []), "Znany atakujący"]);
      if (threat.is_known_abuser) facts.risk = uniq([...(facts.risk || []), "Znany abuzer"]);
    }
  }

  // ipqualityscore (test key)
  {
    const d = asObj(await getJson(`https://ipqualityscore.com/api/json/ip/test/${encodeURIComponent(ip)}`, facts, "ipqualityscore"));
    if (str(d.ip)) {
      out.push({ title: "ipqualityscore", rows: [
        { k: "IP", v: str(d.ip) || "—" },
        { k: "Kraj", v: str(d.country_code) || "—" },
        { k: "Region", v: str(d.region) || "—" },
        { k: "Miasto", v: str(d.city) || "—" },
        { k: "ISP", v: str(d.ISP) || "—" },
        { k: "Org", v: str(d.organization) || "—" },
        { k: "ASN", v: str(d.ASN) || "—" },
        { k: "Proxy", v: String(!!d.proxy), cls: d.proxy ? "bad" : undefined },
        { k: "VPN", v: String(!!d.vpn), cls: d.vpn ? "warn" : undefined },
        { k: "Tor", v: String(!!d.tor), cls: d.tor ? "bad" : undefined },
        { k: "Bot", v: String(!!d.bot_status) },
        { k: "Recent abuse", v: String(d.recent_abuse ?? "—") },
        { k: "Fraud score", v: String(d.fraud_score ?? "—") },
      ]});
      if (d.proxy) facts.risk = uniq([...(facts.risk || []), "Proxy"]);
      if (d.vpn) facts.risk = uniq([...(facts.risk || []), "VPN"]);
      if (d.tor) facts.risk = uniq([...(facts.risk || []), "Tor"]);
      const fs = num(d.fraud_score);
      if (fs !== undefined) facts.riskScore = Math.max(facts.riskScore || 0, fs);
      voteAsn(facts, d.ASN);
    }
  }
}

// ─── RDAP IP + WHOIS ─────────────────────────────────────────
async function probeRdap(ip: string, facts: Facts, out: Card[]) {
  {
    const d = asObj(await getJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`, facts, "rdap.org"));
    if (Object.keys(d).length) {
      const rows: Row[] = [];
      const remarks = asArr(d.remarks).map((r: any) => asArr(r.description).join(" ")).filter(Boolean);
      if (str(d.handle)) { rows.push({ k: "Handle", v: str(d.handle) }); facts.rdapHandle = str(d.handle); }
      if (str(d.name)) { rows.push({ k: "Nazwa", v: str(d.name) }); facts.rdapName = str(d.name); }
      if (str(d.type)) { rows.push({ k: "Typ", v: str(d.type) }); facts.rdapType = str(d.type); }
      if (str(d.startAddress)) { rows.push({ k: "Zakres od", v: str(d.startAddress) }); facts.ipRangeStart = str(d.startAddress); }
      if (str(d.endAddress)) { rows.push({ k: "Zakres do", v: str(d.endAddress) }); facts.ipRangeEnd = str(d.endAddress); }
      if (str(d.country)) { rows.push({ k: "Kraj", v: str(d.country) }); voteCountry(facts, d.country); }
      if (remarks.length) rows.push({ k: "Uwagi", v: remarks.slice(0, 3).join(" | ").slice(0, 400) });
      const ents = asArr(d.entities).map((e: any) => str(asObj(e).handle)).filter(Boolean);
      if (ents.length) rows.push({ k: "Encje", v: ents.join(", ") });
      for (const ev of asArr(d.events)) {
        if (str(asObj(ev).eventAction)) rows.push({ k: str(ev.eventAction), v: str(ev.eventDate) || "—" });
      }
      if (rows.length) out.push({ title: "RDAP / WHOIS", rows });
    }
  }
  {
    const d = asObj(await getJson(`https://stat.ripe.net/data/whois/data.json?resource=${encodeURIComponent(ip)}`, facts, "RIPEstat WHOIS"));
    const records = asArr(asObj(asObj(d.data).records)[0]);
    const rows: Row[] = [];
    for (const r of records) {
      const ro = asObj(r);
      const key = str(ro.key) || str(ro.type) || "info";
      const val = Array.isArray(ro.value) ? ro.value.map(x => str(x)).join(", ") : str(ro.value);
      if (!val) continue;
      rows.push({ k: key, v: val.slice(0, 300) });
      if (key === "netname" && !facts.rdapName) facts.rdapName = val;
      if (key === "country") voteCountry(facts, val);
      if (key === "abuse-mailbox") facts.abuse = uniq([...(facts.abuse || []), val]);
      if (key === "org-name" && !facts.asnName) facts.asnName = val;
      if (key === "descr" && !facts.allocationName) facts.allocationName = val;
    }
    if (rows.length) out.push({ title: "RIPE Stat WHOIS", rows: rows.slice(0, 30) });
  }
  // PTR przez Google DoH (niezależnie od geo)
  {
    const ptrResp = await doh(ip, "PTR");
    const ptrs = answersOfType(ptrResp, 12).map((a: any) => str(a.data).replace(/\.$/, "")).filter(Boolean);
    if (ptrs.length && !facts.ptr) facts.ptr = ptrs[0];
  }
}

async function probeIp2c(ip: string, facts: Facts, out: Card[]) {
  try {
    const res = await fetchWithTimeout(`https://ip2c.org/${encodeURIComponent(ip)}`);
    const t0 = performance.now();
    if (!res.ok) { srcPush(facts, "ip2c.org", false, performance.now() - t0); return; }
    const txt = await res.text();
    srcPush(facts, "ip2c.org", true, performance.now() - t0);
    const parts = txt.split(";");
    if (parts[0] === "1" && str(parts[3])) {
      out.push({ title: "ip2c.org", rows: [
        { k: "Kod kraju (2)", v: str(parts[1]) || "—" },
        { k: "Kod kraju (3)", v: str(parts[2]) || "—" },
        { k: "Nazwa kraju", v: str(parts[3]) || "—" },
      ]});
      voteCountry(facts, parts[3]);
    }
  } catch { srcPush(facts, "ip2c.org", false, 0); }
}

async function probeShodan(ip: string, facts: Facts, out: Card[]) {
  try {
    const t0 = performance.now();
    const res = await fetchWithTimeout(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`);
    if (res.status === 404) {
      srcPush(facts, "Shodan InternetDB", true, performance.now() - t0);
      out.push({ title: "Shodan InternetDB", rows: [{ k: "Info", v: "Brak danych w Shodan dla tego IP" }] });
      return;
    }
    if (!res.ok) { srcPush(facts, "Shodan InternetDB", false, performance.now() - t0); return; }
    const d = asObj(await res.json());
    srcPush(facts, "Shodan InternetDB", true, performance.now() - t0);
    out.push({ title: "Shodan InternetDB", rows: [
      { k: "Porty", v: asArr(d.ports).join(", ") || "—" },
      { k: "Hostnames", v: asArr(d.hostnames).join(", ") || "—" },
      { k: "Tagi", v: asArr(d.tags).join(", ") || "—" },
      { k: "CVE", v: asArr(d.vulns).join(", ") || "—", cls: asArr(d.vulns).length ? "bad" : undefined },
      { k: "CPE", v: asArr(d.cpes).join(", ") || "—" },
    ]});
    const ports = asArr(d.ports).map(num).filter((n): n is number => n !== undefined);
    if (ports.length) facts.openPorts = ports;
    const vulns = asArr(d.vulns).map(String).filter(Boolean);
    if (vulns.length) {
      facts.cves = uniq([...(facts.cves || []), ...vulns]);
      facts.risk = uniq([...(facts.risk || []), `CVE×${vulns.length}`]);
    }
    const hostnames = asArr(d.hostnames).map(String).filter(Boolean);
    if (hostnames.length) {
      facts.hostnames = uniq([...(facts.hostnames || []), ...hostnames]);
      if (!facts.ptr) facts.ptr = hostnames[0];
    }
    const cpes = asArr(d.cpes).map(String).filter(Boolean);
    if (cpes.length) facts.cpes = uniq([...(facts.cpes || []), ...cpes]);
  } catch { srcPush(facts, "Shodan InternetDB", false, 0); }
}

async function probeTorExit(ip: string, facts: Facts, out: Card[]) {
  const txt = await getText("https://check.torproject.org/torbulkexitlist", facts, "Tor exit list");
  if (!txt) return;
  const isTor = txt.split("\n").some(l => l.trim() === ip);
  if (isTor) facts.risk = uniq([...(facts.risk || []), "Tor exit"]);
  out.push({ title: "Tor Exit Node", rows: [{ k: "Czy to exit node Tor", v: isTor ? "TAK" : "nie", cls: isTor ? "bad" : "good" }] });
}

// ============================================================
// PHASE 2 — BGP / REPUTACJA / THREAT INTEL
// ============================================================
async function addRipeIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const enc = encodeURIComponent(ip);
  const prefixResp = asObj(await getJson(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${enc}`, facts, "RIPEstat prefix-overview"));
  const pd = asObj(prefixResp.data);
  if (!Object.keys(pd).length) return;
  const asns: any[] = asArr(pd.asns);
  const prefix = str(pd.resource);
  if (prefix && !facts.prefix) facts.prefix = prefix;
  if (asns[0] && num(asns[0].asn) !== undefined) {
    voteAsn(facts, asns[0].asn);
    if (!facts.asnName && str(asns[0].holder)) facts.asnName = str(asns[0].holder);
  }
  const block = asObj(pd.block);
  const rirBlock = `${str(block.resource)} ${str(block.desc) || str(block.name)}`.trim();
  out.push({ title: "🛰️ RIPEstat — prefix / ASN", rows: [
    { k: "Prefix", v: prefix || "—" },
    { k: "Ogłoszony", v: String(pd.announced ?? "—") },
    { k: "ASN", v: asns.map((a: any) => `AS${num(a.asn) ?? "?"} ${str(a.holder)}`.trim()).join(", ") || "—" },
    { k: "Blok RIR", v: rirBlock || "—" },
    { k: "Powiązane prefiksy", v: String(pd.actual_num_related ?? asArr(pd.related_prefixes).length) },
  ]});

  const asn = num(asns[0]?.asn);
  if (asn === undefined) return;
  const [routing, asOv, neigh, abuse, rpki] = await Promise.all([
    getJson(`https://stat.ripe.net/data/routing-status/data.json?resource=${encodeURIComponent(prefix || ip)}`, facts, "RIPEstat routing-status"),
    getJson(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${asn}`, facts, "RIPEstat as-overview"),
    getJson(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS${asn}`, facts, "RIPEstat asn-neighbours"),
    getJson(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${enc}`, facts, "RIPEstat abuse-contact"),
    prefix ? getJson(`https://stat.ripe.net/data/rpki-validation/data.json?resource=AS${asn}&prefix=${encodeURIComponent(prefix)}`, facts, "RIPEstat rpki") : Promise.resolve(null),
  ]);

  const rd = asObj(asObj(routing).data);
  if (Object.keys(rd).length) {
    const vis4 = asObj(rd.visibility?.v4);
    const vis6 = asObj(rd.visibility?.v6);
    const firstSeen = asObj(rd.first_seen);
    const lastSeen = asObj(rd.last_seen);
    out.push({ title: "🛰️ RIPEstat — status routingu", rows: [
      { k: "Prefix", v: str(rd.resource) || prefix || "—" },
      { k: "Pierwsze ogłoszenie", v: firstSeen.prefix ? `${str(firstSeen.prefix)} / AS${num(firstSeen.origin) ?? "?"} / ${str(firstSeen.time)}` : "—" },
      { k: "Ostatnio widziany", v: lastSeen.prefix ? `${str(lastSeen.prefix)} / AS${num(lastSeen.origin) ?? "?"} / ${str(lastSeen.time)}` : "—" },
      { k: "Widoczność v4", v: num(vis4.ris_peers_seeing) !== undefined ? `${vis4.ris_peers_seeing}/${vis4.total_ris_peers} peers RIS` : "—" },
      { k: "Widoczność v6", v: num(vis6.ris_peers_seeing) !== undefined ? `${vis6.ris_peers_seeing}/${vis6.total_ris_peers} peers RIS` : "—" },
      { k: "Origins", v: asArr(rd.origins).map((o: any) => `AS${num(asObj(o).origin) ?? "?"}`).join(", ") || "—" },
      { k: "More specifics", v: asArr(rd.more_specifics).map((p: any) => `${str(asObj(p).prefix)} (AS${num(asObj(p).origin) ?? "?"})`).join(", ") || "—" },
      { k: "Less specifics", v: asArr(rd.less_specifics).map((p: any) => `${str(asObj(p).prefix)} (AS${num(asObj(p).origin) ?? "?"})`).join(", ") || "—" },
    ]});
  }

  const ad = asObj(asObj(asOv).data);
  if (Object.keys(ad).length) {
    const blk = asObj(ad.block);
    if (!facts.asnName && str(ad.holder)) facts.asnName = str(ad.holder);
    out.push({ title: "🛰️ RIPEstat — ASN", rows: [
      { k: "ASN", v: `AS${num(ad.resource) ?? asn}` },
      { k: "Holder", v: str(ad.holder) || "—" },
      { k: "Ogłoszony", v: String(ad.announced ?? "—") },
      { k: "Blok", v: blk.resource ? `${str(blk.resource)} — ${str(blk.name) || str(blk.desc)}` : "—" },
    ]});
  }

  const nd = asObj(asObj(neigh).data);
  if (Object.keys(nd).length) {
    const counts = asObj(nd.neighbour_counts);
    const tops = asArr(nd.neighbours).slice()
      .sort((a: any, b: any) => (num(b.power) || 0) - (num(a.power) || 0) || (num(b.v4_peers) || 0) - (num(a.v4_peers) || 0))
      .slice(0, 10)
      .map((n: any) => `AS${num(asObj(n).asn) ?? "?"} (${str(n.type)}, ${num(n.v4_peers) ?? 0} v4 peers)`);
    out.push({ title: "🛰️ RIPEstat — sąsiedzi ASN", rows: [
      { k: "Left / Right", v: `${counts.left ?? "—"} / ${counts.right ?? "—"}` },
      { k: "Unikalni", v: String(counts.unique ?? "—") },
      { k: "Niepewni", v: String(counts.uncertain ?? "—") },
      { k: "Top sąsiedzi", v: tops.join(", ") || "—" },
    ]});
  }

  const abuseContacts: string[] = asArr(asObj(asObj(asObj(abuse).data)).abuse_contacts).map(String).filter(Boolean);
  if (abuseContacts.length) {
    facts.abuse = uniq([...(facts.abuse || []), ...abuseContacts]);
    out.push({ title: "🛰️ RIPEstat — kontakty abuse", rows: [
      { k: "RIR", v: str(asObj(asObj(abuse).data).authoritative_rir) || "—" },
      { k: "E-mail", v: abuseContacts.join(", ") },
    ]});
  }

  const rk = asObj(asObj(rpki).data);
  if (Object.keys(rk).length) {
    const roas = asArr(rk.validating_roas).map((r: any) => `${str(asObj(r).prefix)} (AS${num(asObj(r).origin) ?? "?"}, max ${str(asObj(r).max_length) || "—"})`);
    const status = str(rk.status);
    out.push({ title: "🛰️ RIPEstat — RPKI", rows: [
      { k: "Status", v: status || "—", cls: status === "invalid" ? "bad" : status === "valid" ? "good" : undefined },
      { k: "Walidator", v: str(rk.validator) || "—" },
      { k: "ROA", v: roas.join(", ") || "—" },
    ]});
  }
}

async function addCymruIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const qname = cymruOriginName(ip);
  if (!qname) return;
  const d = await getJson(`https://dns.google/resolve?name=${encodeURIComponent(qname)}&type=TXT`, facts, "Team Cymru origin");
  const raw = asArr(asObj(d).Answer).find((a: any) => a.type === 16)?.data;
  if (!raw) return;
  const [asn, prefix, cc, rir, date] = String(raw).replace(/"/g, "").split("|").map((s: string) => s.trim());
  voteAsn(facts, asn);
  if (prefix && !facts.prefix) facts.prefix = prefix;
  if (rir && !facts.rir) facts.rir = rir.toUpperCase();
  voteCountry(facts, cc);
  out.push({ title: "🛰️ Team Cymru — pochodzenie ASN", rows: [
    { k: "ASN", v: /^\d+$/.test(asn) ? `AS${asn}` : asn || "—" },
    { k: "Prefix", v: prefix || "—" },
    { k: "Kraj", v: cc || "—" },
    { k: "Rejestr", v: rir ? rir.toUpperCase() : "—" },
    { k: "Przydział", v: date || "—" },
  ]});
  if (!/^\d+$/.test(asn)) return;
  const ad = await getJson(`https://dns.google/resolve?name=${encodeURIComponent(`AS${asn}.asn.cymru.com`)}&type=TXT`, facts, "Team Cymru ASN");
  const atxt = asArr(asObj(ad).Answer).find((a: any) => a.type === 16)?.data;
  if (!atxt) return;
  const [asn2, acc, rir2, date2, name] = String(atxt).replace(/"/g, "").split("|").map((s: string) => s.trim());
  if (name && !facts.asnName) facts.asnName = name;
  out.push({ title: "🛰️ Team Cymru — ASN", rows: [
    { k: "ASN", v: asn2 ? `AS${asn2}` : "—" },
    { k: "Nazwa", v: name || "—" },
    { k: "Kraj", v: acc || "—" },
    { k: "Rejestr", v: rir2 ? rir2.toUpperCase() : "—" },
    { k: "Przydział", v: date2 || "—" },
  ]});
}

async function addIpGuideIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = asObj(await getJson(`https://ip.guide/${encodeURIComponent(ip)}`, facts, "ip.guide"));
  if (!Object.keys(d).length) return;
  const net = asObj(d.network);
  const as = asObj(net.autonomous_system);
  const loc = asObj(d.location);
  voteAsn(facts, as.asn);
  if (!facts.asnName && str(as.organization)) facts.asnName = str(as.organization);
  if (!facts.networkCidr && str(net.cidr)) facts.networkCidr = str(net.cidr);
  if (!facts.rir && str(as.rir)) facts.rir = str(as.rir).toUpperCase();
  voteCountry(facts, loc.country);
  if (!facts.city && str(loc.city)) facts.city = str(loc.city);
  if (!facts.timezone && str(loc.timezone)) facts.timezone = str(loc.timezone);
  out.push({ title: "🛰️ ip.guide — sieć / ASN", rows: [
    { k: "Sieć CIDR", v: str(net.cidr) || "—" },
    { k: "Zakres hostów", v: net.hosts ? `${str(asObj(net.hosts).start)} – ${str(asObj(net.hosts).end)}` : "—" },
    { k: "ASN", v: num(as.asn) !== undefined ? `AS${as.asn}` : "—" },
    { k: "Nazwa ASN", v: str(as.name) || "—" },
    { k: "Organizacja", v: str(as.organization) || "—" },
    { k: "Kraj ASN / RIR", v: [str(as.country), str(as.rir)].filter(Boolean).join(" / ") || "—" },
    { k: "Lokalizacja", v: [str(loc.city), str(loc.country)].filter(Boolean).join(", ") || "—" },
    { k: "Strefa czasowa", v: str(loc.timezone) || "—" },
    { k: "Lat/Lon", v: num(loc.latitude) !== undefined ? `${loc.latitude}, ${loc.longitude}` : "—" },
  ]});
}

async function addRipeHierarchyIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const [ni, h] = await Promise.all([
    getJson(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`, facts, "RIPEstat network-info"),
    getJson(`https://stat.ripe.net/data/address-space-hierarchy/data.json?resource=${encodeURIComponent(ip)}`, facts, "RIPEstat hierarchy"),
  ]);
  const nd = asObj(asObj(ni).data);
  const hd = asObj(asObj(h).data);
  if (!Object.keys(nd).length && !Object.keys(hd).length) return;
  const rows: Row[] = [];
  if (Object.keys(nd).length) {
    if (str(nd.prefix)) {
      rows.push({ k: "Prefix", v: str(nd.prefix) });
      if (!facts.prefix) facts.prefix = str(nd.prefix);
      if (!facts.networkCidr) facts.networkCidr = str(nd.prefix);
    }
    const asns = asArr(nd.asns).map(String).filter(Boolean);
    if (asns.length) {
      rows.push({ k: "ASN", v: asns.map(a => `AS${a}`).join(", ") });
      voteAsn(facts, asns[0]);
    }
  }
  if (Object.keys(hd).length) {
    if (hd.rir) { rows.push({ k: "RIR", v: String(hd.rir).toUpperCase() }); if (!facts.rir) facts.rir = String(hd.rir).toUpperCase(); }
    const less = asArr(hd.less_specific)[0];
    if (less && typeof less === "object") {
      const lo = asObj(less);
      const allocation = str(lo.inetnum) || str(lo.resource);
      const name = str(lo.netname);
      const descr = asArr(lo.descr).join(" ") || str(lo.descr);
      if (allocation) rows.push({ k: "Alokacja", v: allocation });
      if (name) rows.push({ k: "Nazwa alokacji", v: name });
      if (descr) rows.push({ k: "Opis alokacji", v: descr.slice(0, 300) });
      if (str(lo.country)) { rows.push({ k: "Kraj alokacji", v: str(lo.country) }); voteCountry(facts, lo.country); }
      if (str(lo.org)) rows.push({ k: "Organizacja", v: str(lo.org) });
      if (allocation && !facts.allocation) facts.allocation = allocation;
      if (name && !facts.allocationName) facts.allocationName = name;
    }
    const exact = asArr(hd.exact).slice(0, 6).map((x: any) => `${str(asObj(x).inetnum) || str(asObj(x).resource)} ${str(asObj(x).netname)}`.trim()).filter(Boolean);
    if (exact.length) rows.push({ k: "Dokładne wpisy", v: exact.join(" · ") });
    const more = asArr(hd.more_specific).slice(0, 12).map((x: any) => str(asObj(x).inetnum) || str(asObj(x).resource)).filter(Boolean);
    if (more.length) rows.push({ k: "More specific", v: more.join(", ") });
  }
  if (rows.length) out.push({ title: "🛰️ RIPE — hierarchia / alokacja adresów", rows });
}

async function addRoutingHistoryIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const resource = facts.prefix || facts.networkCidr || ip;
  const d = asObj(await getJson(`https://stat.ripe.net/data/routing-history/data.json?resource=${encodeURIComponent(resource)}&max_rows=20`, facts, "RIPEstat routing-history"));
  const hd = asObj(d.data);
  const byOrigin: any[] = asArr(hd.by_origin);
  if (!byOrigin.length) return;
  const origins = uniq(byOrigin.map((o: any) => `AS${num(asObj(o).origin) ?? "?"}`));
  let first = "", last = "";
  for (const origin of byOrigin) {
    for (const prefix of asArr(asObj(origin).prefixes)) {
      for (const timeline of asArr(asObj(prefix).timelines)) {
        const tl = asObj(timeline);
        if (str(tl.starttime) && (!first || str(tl.starttime) < first)) first = str(tl.starttime);
        if (str(tl.endtime) && (!last || str(tl.endtime) > last)) last = str(tl.endtime);
      }
    }
  }
  const top = byOrigin.slice(0, 10).map((o: any) => {
    const oo = asObj(o);
    const p = asArr(oo.prefixes)[0];
    return `AS${num(oo.origin) ?? "?"}${p ? ` ${str(asObj(p).prefix)}` : ""} (${asArr(oo.prefixes).length} pref.)`;
  });
  facts.bgpOrigins = origins;
  facts.bgpMoas = origins.length > 1;
  out.push({ title: "🛰️ RIPEstat — historia routingu BGP", rows: [
    { k: "Prefix", v: str(hd.resource) || resource },
    { k: "Originy", v: origins.join(", ") || "—" },
    { k: "Liczba originów", v: String(origins.length) },
    { k: "MOAS (historia)", v: origins.length > 1 ? "⚠️ tak — wielu originów" : "nie", cls: origins.length > 1 ? "warn" : undefined },
    { k: "Pierwsze ogłoszenie", v: first || "—" },
    { k: "Ostatnie ogłoszenie", v: last || "—" },
    { k: "Trasy (top)", v: top.join(" · ") || "—" },
  ]});
}

async function addBgpViewIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = asObj(await getJson(`https://api.bgpview.io/ip/${encodeURIComponent(ip)}`, facts, "BGPView ip"));
  const data = asObj(d.data);
  if (d.status !== "ok" || !Object.keys(data).length) return;
  const prefixes = asArr(data.prefixes);
  if (!prefixes.length) return;
  const p = asObj(prefixes[0]);
  const pasn = asObj(p.asn);
  if (num(pasn.asn) !== undefined) voteAsn(facts, pasn.asn);
  if (str(pasn.description) && !facts.asnName) facts.asnName = str(pasn.description);
  if (str(p.prefix) && !facts.prefix) facts.prefix = str(p.prefix);
  const rir = str(asObj(data.rir_allocation).rir_name);
  if (rir && !facts.rir) facts.rir = rir.toUpperCase();

  const rows: Row[] = [
    { k: "Prefix", v: str(p.prefix) || "—" },
    { k: "Nazwa prefixu", v: str(p.description) || "—" },
    { k: "ASN", v: num(pasn.asn) !== undefined ? `AS${pasn.asn} ${str(pasn.name)} ${str(pasn.description)}`.trim() : "—" },
    { k: "RIR", v: rir || "—" },
    { k: "Ilość prefiksów", v: String(prefixes.length) },
  ];
  const asn = num(pasn.asn);
  if (asn !== undefined) {
    const [up, ixs, downs] = await Promise.all([
      getJson(`https://api.bgpview.io/asn/${asn}/upstreams`, facts, "BGPView upstreams"),
      getJson(`https://api.bgpview.io/asn/${asn}/ixs`, facts, "BGPView ixs"),
      getJson(`https://api.bgpview.io/asn/${asn}/downstreams`, facts, "BGPView downstreams"),
    ]);
    const ups = asArr(asObj(asObj(up).data).ipv4_upstreams);
    if (ups.length) {
      rows.push({ k: "Upstreams v4", v: ups.slice(0, 10).map((u: any) => `AS${num(asObj(u).asn) ?? "?"} (${str(asObj(u).name) || str(asObj(u).description)})`).join(", ") });
    }
    const downs = asArr(asObj(asObj(downs).data).ipv4_downstreams);
    if (downs.length) {
      rows.push({ k: "Downstreams v4", v: downs.slice(0, 10).map((u: any) => `AS${num(asObj(u).asn) ?? "?"} (${str(asObj(u).name) || str(asObj(u).description)})`).join(", ") });
    }
    const ixList = asArr(asObj(asObj(ixs).data).ixs);
    if (ixList.length) {
      rows.push({ k: "IX", v: ixList.slice(0, 10).map((i: any) => str(asObj(i).name)).filter(Boolean).join(", ") });
      if (facts.peeringIx === undefined) facts.peeringIx = ixList.length;
    }
  }
  out.push({ title: "🛰️ BGPView — prefix / upstreams / IX", rows });
}

async function addIpQueryIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = asObj(await getJson(`https://api.ipquery.io/${encodeURIComponent(ip)}`, facts, "ipquery.io"));
  if (!Object.keys(d).length) return;
  const risk = asObj(d.risk);
  const flags: string[] = [];
  if (risk.is_vpn) flags.push("VPN");
  if (risk.is_tor) flags.push("Tor");
  if (risk.is_proxy) flags.push("Proxy");
  if (risk.is_datacenter) flags.push("Datacenter");
  if (risk.is_mobile) flags.push("Mobile");
  if (flags.length) facts.risk = uniq([...(facts.risk || []), ...flags]);
  const rs = num(risk.risk_score);
  if (rs !== undefined) facts.riskScore = Math.max(facts.riskScore || 0, rs);
  const isp = asObj(d.isp);
  voteAsn(facts, isp.asn);
  const loc = asObj(d.location);
  voteCountry(facts, loc.country);
  if (!facts.city && str(loc.city)) facts.city = str(loc.city);
  if (!facts.ptr && str(d.hostname)) facts.ptr = str(d.hostname);
  out.push({ title: "🛡️ IPQuery — ryzyko / sieć", rows: [
    { k: "ISP", v: str(isp.isp) || str(isp.org) || "—" },
    { k: "ASN", v: str(isp.asn) || "—" },
    { k: "Kraj / miasto", v: [str(loc.country), str(loc.city)].filter(Boolean).join(", ") || "—" },
    { k: "VPN", v: String(!!risk.is_vpn), cls: risk.is_vpn ? "warn" : undefined },
    { k: "Tor", v: String(!!risk.is_tor), cls: risk.is_tor ? "bad" : undefined },
    { k: "Proxy", v: String(!!risk.is_proxy), cls: risk.is_proxy ? "bad" : undefined },
    { k: "Datacenter", v: String(!!risk.is_datacenter) },
    { k: "Mobile", v: String(!!risk.is_mobile) },
    { k: "Risk score", v: rs !== undefined ? String(rs) : "—" },
  ]});
}

const OTX_KEY = "3c7a438802c2a3d021c76a6f9553369efed134bdccc920d78645c4f6a4eb5c2f";
const ABUSEIPDB_KEY = "ebda3dfab9c1870e4b612f5a7d1994c9fe3b6ba7af387bd28e55775e2b532ab13c6ec13d5b0f9f9a";

async function addOtxIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const headers = { "X-OTX-API-KEY": OTX_KEY, "Accept": "application/json" };
  const kind = ip.includes(":") ? "IPv6" : "IPv4";
  const base = `https://otx.alienvault.com/api/v1/indicators/${kind}/${encodeURIComponent(ip)}`;
  const d = asObj(await getJsonWithHeaders(`${base}/general`, headers, facts, "OTX general"));
  if (!Object.keys(d).length) return;
  const pi = asObj(d.pulse_info);
  const pulses: any[] = asArr(pi.pulses);
  const count = num(pi.count) ?? pulses.length;
  facts.otxPulses = count;
  const validation = asArr(d.validation).map((v: any) => str(asObj(v).message) || str(asObj(v).name)).filter(Boolean);
  for (const msg of validation) if (/tor/i.test(msg)) facts.risk = uniq([...(facts.risk || []), "Tor"]);
  if (count >= 5) facts.risk = uniq([...(facts.risk || []), `OTX×${count}`]);
  const related = asObj(pi.related);
  const other = asObj(related.other);
  const malwareFamilies = asArr(other.malware_families).slice(0, 10).map(String);
  const adversaries = asArr(other.adversary).slice(0, 10).map(String);
  const industries = asArr(other.industries).slice(0, 10).map(String);
  const tags = new Set<string>();
  const names = pulses.slice(0, 6).map((p: any) => { asArr(asObj(p).tags).forEach((t: any) => tags.add(str(t))); return str(asObj(p).name); }).filter(Boolean);
  const rows: Row[] = [
    { k: "Reputacja", v: String(d.reputation ?? "—") },
    { k: "Pulsy zagrożeń", v: String(count), cls: count >= 5 ? "bad" : count > 0 ? "warn" : "good" },
    { k: "Walidacja", v: validation.join(", ") || "—" },
    { k: "Malware", v: malwareFamilies.join(", ") || "—", cls: malwareFamilies.length ? "bad" : undefined },
    { k: "Adwersarze", v: adversaries.join(", ") || "—" },
    { k: "Branże", v: industries.join(", ") || "—" },
    { k: "Tagi", v: Array.from(tags).slice(0, 20).join(", ") || "—" },
    { k: "Ostatnie pulsy", v: names.join(" · ").slice(0, 500) || "—" },
  ];
  const [passive, malware, urlList] = await Promise.all([
    getJsonWithHeaders(`${base}/passive_dns`, headers, facts, "OTX passive DNS"),
    getJsonWithHeaders(`${base}/malware`, headers, facts, "OTX malware"),
    getJsonWithHeaders(`${base}/url_list`, headers, facts, "OTX url_list"),
  ]);
  const pdns = asArr(asObj(passive).passive_dns);
  if (pdns.length) {
    rows.push({ k: "Passive DNS", v: pdns.slice(0, 20).map((r: any) => `${str(asObj(r).hostname) || "?"} → ${str(asObj(r).address) || "?"}${str(asObj(r).first) ? ` (${str(asObj(r).first).slice(0, 10)})` : ""}`).join(" · ") });
  }
  const mw = asArr(asObj(malware).data);
  if (mw.length) {
    rows.push({ k: "Malware samples", v: mw.slice(0, 10).map((r: any) => {
      const hash = str(asObj(r).hash).slice(0, 16);
      const det = asArr(asObj(r).detections).slice(0, 3).join("/");
      return `${hash}${det ? ` [${det}]` : ""}`;
    }).join(" · ") });
  }
  const urls = asArr(asObj(urlList).url_list);
  if (urls.length) {
    rows.push({ k: "URL-e (próbka)", v: urls.slice(0, 10).map((r: any) => str(asObj(r).url)).filter(Boolean).join(" · ") });
  }
  out.push({ title: "🛡️ AlienVault OTX — reputacja IP", rows });
}

async function addOtxDomainIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const headers = { "X-OTX-API-KEY": OTX_KEY, "Accept": "application/json" };
  const d = asObj(await getJsonWithHeaders(`https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(hostname)}/general`, headers, facts, "OTX domain"));
  if (!Object.keys(d).length) return;
  const pi = asObj(d.pulse_info);
  const pulses: any[] = asArr(pi.pulses);
  const count = num(pi.count) ?? pulses.length;
  if (count === 0) return;
  const names = pulses.slice(0, 5).map((p: any) => str(asObj(p).name)).filter(Boolean);
  const tags = new Set<string>();
  pulses.slice(0, 5).forEach((p: any) => asArr(asObj(p).tags).forEach((t: any) => tags.add(str(t))));
  out.push({ title: "🛡️ AlienVault OTX — domena", rows: [
    { k: "Reputacja", v: String(d.reputation ?? "—") },
    { k: "Pulsy", v: String(count), cls: count >= 5 ? "bad" : count > 0 ? "warn" : undefined },
    { k: "Tagi", v: Array.from(tags).slice(0, 15).join(", ") || "—" },
    { k: "Ostatnie pulsy", v: names.join(" · ") || "—" },
  ]});
}

async function addAbuseIpdbIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = asObj(await getJsonWithHeaders(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose=true`,
    { "Key": ABUSEIPDB_KEY, "Accept": "application/json" }, facts, "AbuseIPDB"
  ));
  const x = asObj(d.data);
  if (!Object.keys(x).length) return;
  const score = num(x.abuseConfidenceScore) ?? 0;
  const reports = num(x.totalReports) ?? 0;
  facts.abuseipdbScore = score;
  facts.abuseipdbReports = reports;
  if (score >= 25) facts.risk = uniq([...(facts.risk || []), `AbuseIPDB ${score}%`]);
  if (reports > 0) facts.risk = uniq([...(facts.risk || []), `Abuse×${reports}`]);
  voteAsn(facts, x.asn);
  voteCountry(facts, x.countryCode);
  const reportsArr = asArr(x.reports);
  const catCounts = new Map<number, number>();
  for (const r of reportsArr) for (const c of asArr(asObj(r).categories)) {
    const cn = num(c);
    if (cn !== undefined) catCounts.set(cn, (catCounts.get(cn) || 0) + 1);
  }
  const catNames = Array.from(catCounts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 8)
    .map(([c, n]) => `${ABUSEIPDB_CATS[c] || `cat ${c}`}×${n}`);
  facts.abuseipdbCats = catNames;
  const rows: Row[] = [
    { k: "IP", v: str(x.ipAddress) || "—" },
    { k: "Publiczne", v: String(x.isPublic ?? "—") },
    { k: "Wersja IP", v: x.ipVersion !== undefined ? `IPv${x.ipVersion}` : "—" },
    { k: "Kraj", v: `${flagEmoji(str(x.countryCode))} ${str(x.countryCode) || "—"}` },
    { k: "ISP", v: str(x.isp) || "—" },
    { k: "Domena", v: str(x.domain) || "—" },
    { k: "Typ użytkowania", v: str(x.usageType) || "—" },
    { k: "ASN", v: str(x.asn) || "—" },
    { k: "Hostnames", v: asArr(x.hostnames).join(", ") || "—" },
    { k: "Whitelist", v: String(x.isWhitelisted ?? "—") },
    { k: "Abuse confidence", v: score >= 50 ? `🔴 ${score}%` : score >= 25 ? `🟠 ${score}%` : `🟢 ${score}%`, cls: score >= 50 ? "bad" : score >= 25 ? "warn" : "good" },
    { k: "Łącznie raportów", v: String(reports) },
    { k: "Różni użytkownicy", v: String(x.numDistinctUsers ?? 0) },
    { k: "Ostatni raport", v: str(x.lastReportedAt) || "—" },
  ];
  if (catNames.length) rows.push({ k: "Kategorie raportów", v: catNames.join(", ") });
  if (reportsArr.length) {
    rows.push({ k: "Raporty (10)", v: reportsArr.slice(0, 10).map((r: any) => {
      const cat = asArr(asObj(r).categories).map(c => ABUSEIPDB_CATS[num(c) ?? -1] || String(c)).join("/");
      const when = str(asObj(r).reportedAt).slice(0, 10);
      const comment = str(asObj(r).comment).slice(0, 80);
      return `${when} [${cat}]${comment ? ` — ${comment}` : ""}`;
    }).join(" · ") });
  }
  out.push({ title: "🛡️ AbuseIPDB — raporty nadużyć", rows });
}

async function addIpapiIsIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = asObj(await getJson(`https://api.ipapi.is/?q=${encodeURIComponent(ip)}`, facts, "ipapi.is"));
  if (!Object.keys(d).length) return;
  voteAsn(facts, str(d.asn).split(" ")[0]);
  voteCountry(facts, d.country);
  if (!facts.city && str(d.city)) facts.city = str(d.city);
  if (!facts.timezone && str(d.timezone)) facts.timezone = str(d.timezone);
  if (!facts.ptr && str(d.hostname)) facts.ptr = str(d.hostname);
  const dc = asObj(d.datacenter);
  out.push({ title: "🛡️ ipapi.is — host / firma", rows: [
    { k: "Hostname", v: str(d.hostname) || "—" },
    { k: "Firma", v: str(d.company) || "—" },
    { k: "ASN", v: str(d.asn) || "—" },
    { k: "Kraj / region", v: [str(d.country), str(d.region)].filter(Boolean).join(", ") || "—" },
    { k: "Miasto", v: str(d.city) || "—" },
    { k: "Strefa czasowa", v: str(d.timezone) || "—" },
    { k: "Bogon / prywatny", v: String(d.is_bogon ?? "—"), cls: d.is_bogon ? "warn" : undefined },
    { k: "Datacenter", v: dc.datacenter ? `${str(dc.datacenter)} (${str(dc.region)})` : "—" },
  ]});
  if (str(dc.datacenter)) facts.risk = uniq([...(facts.risk || []), "Datacenter"]);
}

async function addReverseIpIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const txt = await getText(`https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(ip)}`, facts, "HackerTarget reverse IP");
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

async function addGreyNoiseIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = asObj(await getJson(`https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`, facts, "GreyNoise"));
  if (!Object.keys(d).length) return;
  const noise = !!d.noise;
  const riot = !!d.riot;
  const classification = str(d.classification);
  facts.greynoise = {
    noise, riot, classification,
    name: str(d.name), actor: str(d.actor), lastSeen: str(d.last_seen),
  };
  if (noise && classification.toLowerCase() === "malicious") facts.risk = uniq([...(facts.risk || []), "GreyNoise: malicious"]);
  else if (noise) facts.risk = uniq([...(facts.risk || []), "GreyNoise: noise"]);
  const cls: RowCls | undefined = classification.toLowerCase() === "malicious" ? "bad" : noise ? "warn" : "good";
  out.push({ title: "🛡️ GreyNoise — klasyfikacja ruchu", rows: [
    { k: "Noise", v: String(noise) },
    { k: "RIOT (znany serwis)", v: String(riot) },
    { k: "Klasyfikacja", v: classification || "—", cls },
    { k: "Nazwa", v: str(d.name) || "—" },
    { k: "Aktor", v: str(d.actor) || "—" },
    { k: "Ostatnio widziany", v: str(d.last_seen) || "—" },
    { k: "Link viz", v: `<a class="ext" href="https://viz.greynoise.io/ip/${encodeURIComponent(ip)}" target="_blank" rel="noopener noreferrer">viz.greynoise.io</a>`, html: true },
  ]});
}

async function addUrlhausIntel(ip: string, hostname: string | undefined, facts: Facts, out: Card[]): Promise<void> {
  const targets = uniq([hostname, ip].filter(Boolean) as string[]);
  let total = 0;
  const allUrls: string[] = [];
  const blacks = new Set<string>();
  for (const target of targets) {
    const d = asObj(await postJson("https://urlhaus-api.abuse.ch/v1/host/", new URLSearchParams({ host: target }).toString(), {}, facts, "URLhaus"));
    if (!Object.keys(d).length) return;
    if (d.query_status === "no_results" || !asArr(d.urls).length) continue;
    total += asArr(d.urls).length;
    allUrls.push(...asArr(d.urls).slice(0, 15).map((u: any) => `[${str(asObj(u).threat) || "?"}] ${str(asObj(u).url)}${str(asObj(u).date_added) ? ` (${str(asObj(u).date_added).slice(0, 10)})` : ""}`));
    for (const b of Object.keys(asObj(d.blacklists))) blacks.add(b);
  }
  if (!total) {
    out.push({ title: "🦠 URLhaus (abuse.ch)", rows: [{ k: "Status", v: "✅ brak zgłoszeń URL", cls: "good" }] });
    return;
  }
  out.push({ title: "🦠 URLhaus (abuse.ch)", rows: [
    { k: "Status", v: `🔴 ${total} złośliwych URL`, cls: "bad" },
    { k: "URL-e (top)", v: allUrls.slice(0, 15).join(" · ") },
    { k: "Czarne listy URLhaus", v: Array.from(blacks).join(", ") || "—" },
  ]});
  facts.risk = uniq([...(facts.risk || []), `URLhaus×${total}`]);
  facts.urlhausUrls = (facts.urlhausUrls || []).concat(allUrls.slice(0, 20));
}

async function addThreatFoxIntel(ip: string, hostname: string | undefined, facts: Facts, out: Card[]): Promise<void> {
  const targets = uniq([hostname, ip].filter(Boolean) as string[]);
  const iocs: any[] = [];
  for (const target of targets) {
    const d = asObj(await postJson("https://threatfox-api.abuse.ch/api/v1/",
      JSON.stringify({ query: "search_ioc", search_term: target, exact_match: true }),
      { "Content-Type": "application/json" }, facts, "ThreatFox"));
    if (!Object.keys(d).length) return;
    if (d.query_status === "no_results" || !asArr(d.data).length) continue;
    iocs.push(...asArr(d.data));
  }
  if (!iocs.length) {
    out.push({ title: "🔬 ThreatFox (abuse.ch)", rows: [{ k: "Status", v: "✅ brak IOC", cls: "good" }] });
    return;
  }
  out.push({ title: "🔬 ThreatFox (abuse.ch)", rows: [
    { k: "Status", v: `🔴 ${iocs.length} IOC`, cls: "bad" },
    { k: "IOC (top 12)", v: iocs.slice(0, 12).map((i: any) => {
      const io = asObj(i);
      return `[${str(io.malware_printable) || str(io.malware) || "?"}] ${str(io.ioc_type) || "?"} (${str(io.first_seen_utc).slice(0, 10)})`;
    }).join(" · ") },
  ]});
  facts.risk = uniq([...(facts.risk || []), `ThreatFox×${iocs.length}`]);
  facts.threatfoxIocs = (facts.threatfoxIocs || []).concat(
    iocs.slice(0, 20).map((i: any) => ({ ioc: str(asObj(i).ioc), malware: str(asObj(i).malware_printable) || str(asObj(i).malware) || "?" }))
  );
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
  const answers = answersOfType(d, 1).map((a: any) => str(a.data));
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
    const results = await mapLimit(DNSBL_IP_ZONES, 6, async z => ({ z, r: await checkDnsbl(`${reversed}.${z.zone}`) }));
    for (const { z, r } of results) {
      if (!r) continue;
      if (r.listed) { listed.push(z.name); rows.push({ k: z.name, v: `🔴 LISTED (${r.code || "?"})`, cls: "bad" }); }
      else if (r.blocked) rows.push({ k: z.name, v: "⚠️ niedostępne — resolver blokowany" });
      else rows.push({ k: z.name, v: "✅ czyste", cls: "good" });
    }
  } else {
    rows.push({ k: "IPv6", v: "pominięto — DNSBL zwykle nie obsługuje IPv6" });
  }
  if (hostname) {
    const results = await mapLimit(DNSBL_DOMAIN_ZONES, 4, async z => ({ z, r: await checkDnsbl(`${hostname}.${z.zone}`) }));
    for (const { z, r } of results) {
      if (!r) continue;
      if (r.listed) { listed.push(`domena: ${z.name}`); rows.push({ k: `Domena — ${z.name}`, v: `🔴 LISTED (${r.code || "?"})`, cls: "bad" }); }
      else if (r.blocked) rows.push({ k: `Domena — ${z.name}`, v: "⚠️ niedostępne" });
      else rows.push({ k: `Domena — ${z.name}`, v: "✅ czysta", cls: "good" });
    }
  }
  facts.dnsblListed = listed;
  if (listed.length) facts.risk = uniq([...(facts.risk || []), `Blacklist×${listed.length}`]);
  out.push({ title: "🛡️ DNSBL — blacklisty IP / domeny", rows });
}

async function addStopForumSpamIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = asObj(await getJson(`https://api.stopforumspam.org/api?ip=${encodeURIComponent(ip)}&json`, facts, "StopForumSpam"));
  const x = asObj(d.ip);
  if (!Object.keys(x).length) return;
  const appears = num(x.appears) ?? 0;
  const frequency = num(x.frequency) ?? 0;
  if (appears > 0) facts.risk = uniq([...(facts.risk || []), "Spam"]);
  facts.spamAppears = appears;
  facts.spamFrequency = frequency;
  out.push({ title: "🛡️ StopForumSpam — spam / abuse", rows: [
    { k: "Wystąpienia", v: String(appears) },
    { k: "Częstotliwość", v: String(frequency) },
    { k: "Ostatnio widziany", v: str(x.lastseen) || "—" },
    { k: "ASN", v: x.asn ? `AS${x.asn}` : "—" },
    { k: "Kraj", v: str(x.country) || "—" },
    { k: "Ocena", v: appears > 0 ? `🔴 IP widziane w spamie (${appears}×)` : "✅ brak zgłoszeń", cls: appears > 0 ? "bad" : "good" },
  ]});
}

async function addTorRelayIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = asObj(await getJson(`https://onionoo.torproject.org/details?search=${encodeURIComponent(ip)}`, facts, "Onionoo"));
  const relays: any[] = asArr(d.relays);
  if (!relays.length) return;
  const r = asObj(relays[0]);
  const flags: string[] = asArr(r.flags).map(String);
  facts.torRelay = str(r.nickname) || str(r.fingerprint) || "tak";
  facts.risk = uniq([...(facts.risk || []), flags.includes("Exit") ? "Tor exit" : "Tor relay"]);
  out.push({ title: "🧅 Tor — relay / exit", rows: [
    { k: "Nickname", v: str(r.nickname) || "—" },
    { k: "Fingerprint", v: str(r.fingerprint) || "—" },
    { k: "Flagi", v: flags.join(", ") || "—" },
    { k: "Exit", v: String(flags.includes("Exit")), cls: flags.includes("Exit") ? "bad" : undefined },
    { k: "Kraj", v: str(r.country_name) || str(r.country) || "—" },
    { k: "ASN", v: str(r.as_name) || "—" },
    { k: "Pierwszy raz", v: str(r.first_seen) || "—" },
    { k: "Ostatnio", v: str(r.last_seen) || "—" },
    { k: "Wersja", v: str(r.version) || "—" },
    { k: "Consensus weight", v: String(r.consensus_weight ?? "—") },
    { k: "OR addresses", v: asArr(r.or_addresses).join(", ") || "—" },
  ]});
}

// ============================================================
// PHASE 3 — PORTY
// ============================================================
function addPortIntel(facts: Facts, out: Card[]): void {
  const ports = facts.openPorts || [];
  if (!ports.length) return;
  const label = (p: number) => `${p}${PORT_SERVICES[p] ? ` ${PORT_SERVICES[p]}` : ""}`;
  const web = ports.filter(p => [80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443].includes(p));
  const remote = ports.filter(p => [22, 23, 3389, 5900, 5901, 5985, 5986].includes(p));
  const databases = ports.filter(p => [1433, 1521, 3306, 5432, 5984, 6379, 9200, 9300, 11211, 27017, 27018, 9042].includes(p));
  const risky = ports.filter(p => [21, 23, 69, 111, 135, 139, 445, 512, 513, 514, 873, 2049, 2375, 3389, 5900, 6379, 9200, 27017, 50070, 7001].includes(p));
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
    { k: "Zdalny dostęp", v: remote.map(label).join(", ") || "—", cls: remote.length ? "warn" : undefined },
    { k: "Bazy / cache", v: databases.map(label).join(", ") || "—", cls: databases.length ? "warn" : undefined },
    { k: "Ryzykowne", v: risky.length ? `🔴 ${risky.map(label).join(", ")}` : "✅ brak", cls: risky.length ? "bad" : "good" },
    { k: "Wniosek", v: risky.length ? "Sprawdź ekspozycję wymienionych usług i ich wersje" : "Brak typowo ryzykownych portów" },
  ]});
}

// ─── CVE enrichment ──────────────────────────────────────────
function parseNvdCvss(metrics: any): { score?: number; severity?: string } {
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const arr = asArr(asObj(metrics)[key]);
    if (arr.length) {
      const c = asObj(asObj(arr[0]).cvssData);
      const s = num(c.baseScore);
      if (s !== undefined) return { score: s, severity: str(c.baseSeverity) || str(asObj(arr[0]).baseSeverity) };
    }
  }
  return {};
}
function parseCnaCvss(metrics: any[]): { score?: number; severity?: string } {
  for (const metric of metrics || []) {
    for (const key of ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]) {
      const c = asObj(asObj(metric)[key]);
      const s = num(c.baseScore);
      if (s !== undefined) return { score: s, severity: str(c.baseSeverity) };
    }
  }
  return {};
}
function cveRisk(cvss?: number, epss?: number): number {
  const c = cvss !== undefined ? cvss / 10 : 0;
  const e = epss !== undefined ? epss : 0;
  return Math.round((0.4 * c + 0.6 * e) * 100) / 100;
}

async function addCveEnrichment(facts: Facts, out: Card[]): Promise<void> {
  const cves = uniq((facts.cves || []).filter(c => /^CVE-\d{4}-\d+$/i.test(c)).map(c => c.toUpperCase())).slice(0, 12);
  if (!cves.length) return;
  const epssResp = asObj(await getJson(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cves.join(","))}`, facts, "FIRST EPSS"));
  const epssMap = new Map<string, any>();
  for (const item of asArr(epssResp.data)) epssMap.set(String(asObj(item).cve).toUpperCase(), item);
  const sorted = cves.slice().sort((a, b) => (num(epssMap.get(b)?.epss) || 0) - (num(epssMap.get(a)?.epss) || 0));
  const detailedIds = sorted.slice(0, 4);
  const details = await mapLimit(detailedIds, 2, async (id) => {
    const nvd = asObj(await getJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`, facts, "NVD"));
    const vuln = asObj(asArr(asObj(nvd.vulnerabilities)[0]).cve);
    if (Object.keys(vuln).length) {
      const cvss = parseNvdCvss(vuln.metrics);
      const description = asArr(vuln.descriptions).find((x: any) => str(asObj(x).lang) === "en");
      const desc = str(asObj(description).value, 2000);
      const cwe = asArr(vuln.weaknesses).flatMap((w: any) => asArr(asObj(w).description)).map((x: any) => str(asObj(x).value)).find(Boolean);
      return {
        id, cvss: cvss.score, severity: cvss.severity, title: desc.slice(0, 220), description: desc,
        cwe, published: str(vuln.published),
        refs: asArr(vuln.references).map((r: any) => str(asObj(r).url)).filter(Boolean),
      } as CveMeta;
    }
    const circl = asObj(await getJson(`https://cve.circl.lu/api/cve/${encodeURIComponent(id)}`, facts, "CVE CIRCL"));
    const cna = asObj(asObj(circl.containers).cna);
    if (!Object.keys(cna).length) return { id } as CveMeta;
    const adp = asArr(asObj(circl.containers).adp);
    const metrics = [...asArr(cna.metrics), ...adp.flatMap((a: any) => asArr(asObj(a).metrics))];
    const cvss = parseCnaCvss(metrics);
    const descs = asArr(cna.descriptions);
    const description = str(asObj(descs.find((x: any) => str(asObj(x).lang) === "en")).value, 2000) || str(asObj(descs[0]).value, 2000);
    const cwe = asArr(cna.problemTypes).flatMap((p: any) => asArr(asObj(p).descriptions)).map((x: any) => str(asObj(x).cweId) || str(asObj(x).description)).find(Boolean);
    return {
      id, cvss: cvss.score, severity: cvss.severity,
      title: str(cna.title) || description.slice(0, 220), description, cwe,
      published: str(asObj(circl.cveMetadata).datePublished),
      refs: asArr(cna.references).map((r: any) => str(asObj(r).url)).filter(Boolean),
    } as CveMeta;
  });
  const detailMap = new Map(details.filter(Boolean).map(item => [item.id.toUpperCase(), item]));
  const all: CveMeta[] = cves.map(id => {
    const epss = epssMap.get(id);
    const ep = epss ? num(asObj(epss).epss) : undefined;
    const base = detailMap.get(id) || { id };
    return { ...base, id, epss: ep, percentile: epss ? num(asObj(epss).percentile) : undefined, risk: cveRisk(base.cvss, ep) };
  });
  all.sort((a, b) => (b.risk || 0) - (a.risk || 0));
  facts.cveDetails = all;
  const best = all.find(c => c.epss !== undefined);
  if (best?.epss !== undefined) { facts.epssMax = best.epss; facts.epssCve = best.id; }
  const rows: Row[] = [];
  if (best?.epss !== undefined) rows.push({ k: "Najwyższy EPSS", v: `${best.id} — ${(best.epss * 100).toFixed(2)}%`, cls: "bad" });
  for (const cve of all) {
    const bits: string[] = [];
    if (cve.cvss !== undefined) bits.push(`CVSS ${cve.cvss}${cve.severity ? ` ${cve.severity}` : ""}`);
    if (cve.epss !== undefined) bits.push(`EPSS ${(cve.epss * 100).toFixed(2)}%${cve.percentile !== undefined ? ` (p${(cve.percentile * 100).toFixed(1)})` : ""}`);
    if (cve.cwe) bits.push(String(cve.cwe).slice(0, 60));
    bits.push(`risk ${(cve.risk! * 100).toFixed(0)}%`);
    const suffix = cve.title ? ` — ${cve.title}` : "";
    rows.push({
      k: cve.id,
      v: `${bits.join(" · ")}${suffix}`.slice(0, 600) || "—",
      cls: (cve.cvss ?? 0) >= 7 || (cve.epss ?? 0) >= 0.2 ? "bad" : (cve.cvss ?? 0) >= 4 || (cve.epss ?? 0) >= 0.05 ? "warn" : undefined,
    });
  }
  out.push({ title: "🎯 CVE — priorytetyzacja (CVSS / EPSS / risk)", rows });
}

// ─── PeeringDB ───────────────────────────────────────────────
async function addPeeringDb(asn: string, facts: Facts, out: Card[]): Promise<void> {
  const asnNum = asnNumber(asn);
  if (!/^\d+$/.test(asnNum)) return;
  const d = asObj(await getJson(`https://www.peeringdb.com/api/net?asn=${encodeURIComponent(asnNum)}`, facts, "PeeringDB net"));
  const net = asObj(asArr(d.data)[0]);
  if (!Object.keys(net).length) return;
  facts.peeringName = str(net.name);
  const ixCount = num(net.ix_count);
  const facCount = num(net.fac_count);
  facts.peeringIx = ixCount !== undefined ? ixCount : facts.peeringIx;
  facts.peeringFac = facCount !== undefined ? facCount : facts.peeringFac;
  out.push({ title: "🛰️ PeeringDB — sieć", rows: [
    { k: "Nazwa", v: str(net.name) || "—" },
    { k: "ASN", v: net.asn ? `AS${net.asn}` : "—" },
    { k: "Typ", v: str(net.info_type) || asArr(net.info_types).join(", ") || "—" },
    { k: "Ruch", v: str(net.info_traffic) || "—" },
    { k: "Ratio", v: str(net.info_ratio) || "—" },
    { k: "Zasięg", v: str(net.info_scope) || "—" },
    { k: "IPv6", v: String(!!net.info_ipv6) },
    { k: "IRR AS-SET", v: str(net.irr_as_set) || "—" },
    { k: "Prefiksy v4 / v6", v: `${net.info_prefixes4 ?? "—"} / ${net.info_prefixes6 ?? "—"}` },
    { k: "IX / facility", v: `${net.ix_count ?? "—"} / ${net.fac_count ?? "—"}` },
    { k: "Polityka", v: str(net.policy_general) || "—" },
    { k: "WWW", v: str(net.website) || "—" },
    { k: "Looking glass", v: str(net.looking_glass) || "—" },
    { k: "Route server", v: str(net.route_server) || "—" },
  ]});
  const [ix, fac] = await Promise.all([
    getJson(`https://www.peeringdb.com/api/netixlan?net_id=${encodeURIComponent(String(net.id))}`, facts, "PeeringDB netixlan"),
    getJson(`https://www.peeringdb.com/api/netfac?net_id=${encodeURIComponent(String(net.id))}`, facts, "PeeringDB netfac"),
  ]);
  const ixs: any[] = asArr(asObj(ix).data);
  const facs: any[] = asArr(asObj(fac).data);
  if (ixs.length || facs.length) {
    const topIx = ixs.slice().sort((a: any, b: any) => (num(b.speed) || 0) - (num(a.speed) || 0)).slice(0, 12)
      .map((i: any) => `${str(asObj(i).name)}${num(asObj(i).speed) ? ` (${Math.round(num(asObj(i).speed)! / 1000)} G)` : ""}${str(asObj(i).ipaddr4) ? `, ${str(asObj(i).ipaddr4)}` : ""}`);
    const topFac = facs.slice(0, 12).map((f: any) => `${str(asObj(f).name)}${str(asObj(f).city) ? ` — ${str(asObj(f).city)}` : ""}${str(asObj(f).country) ? `, ${str(asObj(f).country)}` : ""}`);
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
  const rdap = asObj(await getJson(`https://rdap.org/domain/${encodeURIComponent(hostname)}`, facts, "RDAP domain"));
  if (Object.keys(rdap).length) {
    const events = new Map<string, string>();
    for (const ev of asArr(rdap.events)) {
      const eo = asObj(ev);
      if (str(eo.eventAction)) events.set(str(eo.eventAction), str(eo.eventDate));
    }
    const registrar = findRegistrar(asArr(rdap.entities));
    const nameservers = asArr(rdap.nameservers).map((n: any) => str(asObj(n).ldhName)).filter(Boolean);
    facts.domainRegistrar = registrar;
    facts.domainCreated = events.get("registration");
    facts.domainExpires = events.get("expiration");
    facts.nameservers = nameservers;
    facts.domainAgeDays = daysSince(facts.domainCreated);
    facts.domainExpiryDays = daysUntil(facts.domainExpires);
    facts.dnsProvider = detectDnsProvider(nameservers);
    const statuses = asArr(rdap.status).map(String);
    out.push({ title: "🌐 RDAP — domena", rows: [
      { k: "Domena", v: str(rdap.ldhName) || hostname },
      { k: "Handle", v: str(rdap.handle) || "—" },
      { k: "Rejestrator", v: registrar || "—" },
      { k: "Utworzona", v: events.get("registration") || "—" },
      { k: "Wiek", v: facts.domainAgeDays !== undefined ? `${facts.domainAgeDays} dni` : "—", cls: facts.domainAgeDays !== undefined && facts.domainAgeDays < 30 ? "warn" : undefined },
      { k: "Wygasa", v: events.get("expiration") || "—" },
      { k: "Ostatnia zmiana", v: events.get("last changed") || "—" },
      { k: "Status", v: statuses.join(", ") || "—" },
      { k: "Nameservery", v: nameservers.join(", ") || "—" },
      { k: "DNS provider", v: facts.dnsProvider || "—" },
      { k: "DNSSEC", v: rdap.secureDNS !== undefined ? String(!!asObj(rdap.secureDNS).delegationSigned) : "—" },
    ]});
  }
  const types = ["A", "AAAA", "MX", "TXT", "NS", "CAA", "SOA"];
  const answers = await Promise.all(types.map(t => getJson(`https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=${t}`, facts, `DNS ${t}`)));
  const dnsRows: Row[] = [];
  for (let i = 0; i < types.length; i++) {
    const vals = asArr(asObj(answers[i]).Answer).map((a: any) => str(asObj(a).data)).filter(Boolean);
    if (vals.length) dnsRows.push({ k: types[i], v: vals.join(" | ") });
  }
  if (dnsRows.length) out.push({ title: "🌐 DNS — rekordy domeny", rows: dnsRows });
  const ct = await getJson(`https://crt.sh/?q=${encodeURIComponent("%." + hostname)}&output=json`, facts, "crt.sh");
  const ctArr = asArr(ct);
  if (ctArr.length) {
    const subs = uniq(ctArr.flatMap((x: any) => str(asObj(x).name_value).split(/\r?\n/)).map((s: string) => s.trim().toLowerCase()).filter(Boolean)).sort();
    facts.subdomainCount = Math.max(facts.subdomainCount || 0, subs.length);
    if (subs.length) {
      const shown = subs.slice(0, 60);
      out.push({ title: "🌐 crt.sh — subdomeny (CT)", rows: [
        { k: "Znalezione", v: String(subs.length) },
        { k: "Lista", v: shown.join(", ") + (subs.length > shown.length ? ` … (+${subs.length - shown.length})` : "") },
      ]});
    }
  }
  const ht = await getText(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(hostname)}`, facts, "HackerTarget hostsearch");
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

const WAYBACK_INTERESTING = [/admin/i, /login|logon|signin/i, /config|\.env|\.git|\.svn|\.hg|\.bzr/i, /backup|\.bak|\.old|\.sql|\.dump|\.tar|\.zip/i, /wp-admin|wp-login|xmlrpc/i, /phpmyadmin|pma\//i, /api\/v|swagger|openapi|graphql/i, /\.php|\.asp|\.jsp/i, /debug|test|dev|staging|uat/i, /jenkins|jira|confluence|gitlab|grafana|kibana/i, /dashboard|panel|cpanel|webmin/i];
async function addWaybackIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(hostname)}/*&output=json&limit=200&collapse=urlkey&fl=original,timestamp,statuscode,mimetype`, facts, "Wayback CDX");
  const rows = asArr(d).slice(1);
  if (!rows.length) return;
  const urls = uniq(rows.map((r: any) => str(asArr(r)[0])).filter(Boolean));
  const interesting = uniq(urls.filter(u => WAYBACK_INTERESTING.some(re => re.test(u))));
  const stamps = rows.map((r: any) => str(asArr(r)[1])).filter(Boolean).sort();
  const codes = new Map<string, number>();
  for (const r of rows) {
    const c = str(asArr(r)[2]);
    if (c) codes.set(c, (codes.get(c) || 0) + 1);
  }
  const topCodes = Array.from(codes.entries()).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([c, n]) => `${c}×${n}`);
  const fmt = (s?: string) => s && s.length >= 8 ? `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}` : "—";
  facts.waybackUrls = urls.slice(0, 20);
  facts.waybackInteresting = interesting.slice(0, 20);
  const rowsOut: Row[] = [
    { k: "URL-e w archiwum", v: String(urls.length) },
    { k: "Najstarszy / najnowszy", v: `${fmt(stamps[0])} → ${fmt(stamps[stamps.length - 1])}` },
    { k: "Kody HTTP", v: topCodes.join(", ") || "—" },
  ];
  if (interesting.length) rowsOut.push({ k: "🔴 Ciekawe ścieżki", v: interesting.slice(0, 25).join(" · "), cls: "warn" });
  rowsOut.push({ k: "Próbka URL", v: urls.slice(0, 25).join(" · ") });
  out.push({ title: "📚 Wayback Machine — historia URL", rows: rowsOut });
}

async function addEmailSecurityIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const dkimSelectors = ["default","google","selector1","selector2","k1","mail","dkim","s1","s2","amazonses","mandrill","cm","zoho","protonmail","20230601","20240701","sig1","s2048","s1024","mxvault","dkim1","dkim2","selector"];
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
  const dnskeys = answersOfType(dnskeyResp, 48);
  const dsRecords = answersOfType(dsResp, 43);
  const spfMechanisms = spf ? spf.split(/\s+/).slice(1) : [];
  const spfAll = spfMechanisms.find(m => /^[+\-~?]?all$/i.test(m));
  const spfPolicy = spf ? (spfAll ? spfAll.replace(/all$/i, "") || "+" : "brak all") : "brak";
  const spfIncludeCount = spfMechanisms.filter(m => /^include:/i.test(m)).length;
  const dmarcTags = new Map<string, string>();
  if (dmarc) for (const part of dmarc.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) dmarcTags.set(part.slice(0, i).trim().toLowerCase(), part.slice(i + 1).trim());
  }
  const dmarcPolicy = dmarc ? (dmarcTags.get("p") || "brak p") : "brak";
  const dmarcSub = dmarcTags.get("sp");
  const dmarcRua = dmarcTags.get("rua");
  const dmarcRuf = dmarcTags.get("ruf");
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
    { k: "SPF", v: spf ? `${spf}${spfAll ? ` · all: ${spfPolicy || "+"}` : ""}${spfIncludeCount ? ` · include×${spfIncludeCount}` : ""}` : "❌ brak", cls: spf ? (spfAll && /^\+/.test(spfAll) ? "bad" : "good") : "warn" },
    { k: "DMARC", v: dmarc ? `${dmarc}${dmarcPolicy !== "brak" ? ` · p=${dmarcPolicy}` : ""}` : "❌ brak", cls: dmarc && /^(reject|quarantine)$/i.test(dmarcPolicy) ? "good" : dmarc ? "warn" : "warn" },
    { k: "DMARC sp/rua/ruf", v: [dmarcSub && `sp=${dmarcSub}`, dmarcRua && `rua=${dmarcRua}`, dmarcRuf && `ruf=${dmarcRuf}`].filter(Boolean).join(" · ") || "—" },
    { k: "DKIM", v: foundDkim.length ? foundDkim.join(", ") : "❌ brak wykrytych", cls: foundDkim.length ? "good" : "warn" },
    { k: "BIMI", v: bimi || "brak" },
    { k: "MTA-STS", v: mtaSts || "brak" },
    { k: "TLS-RPT", v: tlsRpt || "brak" },
    { k: "DNSSEC", v: `DS: ${dsRecords.length ? "✅" : "❌"} · DNSKEY: ${dnskeys.length ? "✅" : "❌"}` },
    { k: "Ocena", v: `${facts.emailSecurity} (SPF/DMARC/DKIM/DNSSEC/MTA-STS/TLS-RPT)` },
  ]});
}

async function addCertificateTransparency(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(hostname)}&include_subdomains=true&expand=dns_names&expand=issuer`, facts, "Cert Spotter");
  const arr = asArr(d);
  if (!arr.length) return;
  const issuers = new Map<string, number>();
  let earliest = "", latest = "", expired = 0, revoked = 0, wildcard = 0;
  const names: string[] = [];
  for (const cert of arr) {
    const co = asObj(cert);
    const issuer = str(asObj(co.issuer).friendly_name) || str(asObj(co.issuer).name) || "nieznany";
    issuers.set(issuer, (issuers.get(issuer) || 0) + 1);
    const nb = str(co.not_before), na = str(co.not_after);
    if (nb && (!earliest || nb < earliest)) earliest = nb;
    if (na && (!latest || na > latest)) latest = na;
    if (na && Date.parse(na) < Date.now()) expired++;
    if (co.revoked) revoked++;
    for (const raw of asArr(co.dns_names)) {
      const name = String(raw).toLowerCase();
      if (name === hostname || name.endsWith(`.${hostname}`)) names.push(name);
    }
  }
  const un = uniq(names);
  for (const n of un) if (n.startsWith("*.")) wildcard++;
  const issuerText = Array.from(issuers.entries()).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([n, c]) => `${n} (${c})`);
  facts.certCount = arr.length;
  facts.certIssuers = Array.from(issuers.keys());
  facts.certExpired = expired;
  facts.certWildcard = wildcard;
  facts.subdomainCount = Math.max(facts.subdomainCount || 0, un.filter(n => !n.startsWith("*.")).length);
  out.push({ title: "📜 Certyfikaty (CT) — certspotter", rows: [
    { k: "Certyfikaty (strona 1)", v: String(arr.length) },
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
  "www","mail","webmail","smtp","imap","pop","pop3","mx","mx1","mx2","ns1","ns2","ns3","dns","dns1","dns2",
  "vpn","remote","owa","autodiscover","exchange","portal","admin","administrator","admin2","root",
  "login","logon","sso","auth","id","dashboard","console","manage","cpanel","webadmin","panel","account","accounts",
  "api","api-dev","api-staging","api2","ws","graphql","dev","test","testing","staging","uat","stage",
  "qa","demo","beta","sandbox","alpha","git","gitlab","github","bitbucket","jenkins",
  "ci","cd","build","jira","confluence","wiki","docs","grafana","kibana",
  "prometheus","monitor","monitoring","status","statuspage","backup","db","database","mysql","postgres","postgresql","mssql",
  "redis","mongo","ftp","sftp","ssh","s3","cdn","static","assets","media","img","images",
  "files","file","download","downloads","crm","erp","intranet","extranet","support","help","helpdesk","shop",
  "store","blog","forum","community","m","mobile","app","apps","my","secure","ldap","radius","proxy","gw",
  "gateway","firewall","devops","registry","docker","k8s","kubernetes","vault","sonar","nexus","artifactory",
  "cloud","cdn1","cdn2","edge","origin","mail2","smtp2","mx3","mx10","newsletter","bounce","tracking",
  "go","link","links","redirect","search","cdn-images","assets2","static1","static2","uploads",
];
const ENTRY_POINT_GROUPS: Array<{ label: string; names: string[] }> = [
  { label: "Panele / logowanie", names: ["admin","administrator","console","dashboard","manage","portal","login","logon","sso","auth","id","panel","cpanel","webadmin","account","accounts"] },
  { label: "Zdalny dostęp", names: ["vpn","remote","owa","exchange","autodiscover","ssh","rdp","citrix"] },
  { label: "DevOps / CI", names: ["git","gitlab","github","bitbucket","jenkins","ci","cd","build","jira","confluence","wiki","sonar","nexus","registry","docker","k8s","kubernetes","vault","artifactory"] },
  { label: "Środowiska nieprodukcyjne", names: ["dev","test","testing","staging","uat","qa","demo","beta","sandbox","alpha","api-dev","api-staging","stage"] },
  { label: "Bazy / backup", names: ["db","database","mysql","postgres","postgresql","mssql","redis","mongo","backup","ftp","sftp","s3"] },
  { label: "API / aplikacje", names: ["api","ws","graphql","app","apps","mobile","m"] },
  { label: "Monitoring", names: ["grafana","kibana","prometheus","monitor","monitoring","status","statuspage"] },
  { label: "Poczta", names: ["mail","webmail","smtp","imap","pop","pop3","mx","mx1","mx2"] },
];

async function probeSubdomain(hostname: string, sub: string): Promise<SubdomainHit | null> {
  const fqdn = `${sub}.${hostname}`;
  const d = await doh(fqdn, "A");
  const answers: any[] = asArr(asObj(d).Answer);
  const cname = answersOfType(d, 5).map((a: any) => str(a.data).replace(/\.$/, "")).find(Boolean);
  const ips = answers.filter((a: any) => Number(a.type) === 1 || Number(a.type) === 28).map((a: any) => str(a.data)).filter(Boolean);
  if (!cname && !ips.length) return null;
  let dangling = false; let service: string | undefined;
  if (cname) {
    service = takeoverService(cname);
    if (!ips.length) {
      const t = await doh(cname, "A");
      const ta = asArr(asObj(t).Answer).filter((a: any) => Number(a.type) === 1 || Number(a.type) === 28);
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
  if (dangling.length) rows.push({ k: "Takeover (dangling CNAME)", v: `🔴 ${dangling.map(h => `${h.name} → ${h.cname}`).join(", ")}`, cls: "bad" });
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
    const juicy = disallow.filter(d => /admin|login|config|backup|\.env|\.git|private|internal|dashboard|panel/i.test(d));
    if (juicy.length) rows.push({ k: "🔴 Warte sprawdzenia", v: juicy.slice(0, 20).join(", "), cls: "warn" });
  }
  if (security && !/<html|<!doctype/i.test(security.slice(0, 200))) {
    const lines = security.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const getValues = (key: string) => lines.filter(l => new RegExp(`^${key}:`, "i").test(l)).map(l => l.replace(new RegExp(`^${key}:\\s*`, "i"), ""));
    const contacts = getValues("Contact");
    const expires = getValues("Expires");
    const policy = getValues("Policy");
    facts.securityTxt = contacts;
    rows.push({ k: "security.txt", v: "znaleziony", cls: "good" });
    if (contacts.length) rows.push({ k: "Contact", v: contacts.join(", ") });
    if (expires.length) rows.push({ k: "Expires", v: expires.join(", ") });
    if (policy.length) rows.push({ k: "Policy", v: policy.join(", ") });
  }
  if (rows.length) out.push({ title: "🤖 robots.txt / security.txt", rows });
}

// ============================================================
// WERDYKT / SUMMARY / PRIORITIES / LINKS
// ============================================================
function computeVerdict(f: Facts): { label: string; score: number; cls: RowCls } {
  let score = 0;
  if (f.urlhausUrls?.length) score += 40;
  if (f.threatfoxIocs?.length) score += 40;
  if ((f.abuseipdbScore ?? 0) >= 75) score += 30; else if ((f.abuseipdbScore ?? 0) >= 25) score += 15;
  if ((f.dnsblListed || []).length) score += 15;
  if ((f.greynoise?.classification || "").toLowerCase() === "malicious") score += 25;
  if ((f.otxPulses ?? 0) >= 10) score += 10; else if ((f.otxPulses ?? 0) >= 3) score += 5;
  if (f.torRelay) score += 10;
  if ((f.spamAppears ?? 0) > 0) score += 5;
  if ((f.epssMax ?? 0) >= 0.3) score += 10; else if ((f.epssMax ?? 0) >= 0.1) score += 5;
  if ((f.risk || []).some(r => /Znany atakujący|Tor exit/i.test(r))) score += 10;
  score = Math.min(100, score);
  if (score >= 50) return { label: "🔴 MALICIOUS / WYSOKIE RYZYKO", score, cls: "bad" };
  if (score >= 20) return { label: "🟠 PODEJRZANY / ŚREDNIE RYZYKO", score, cls: "warn" };
  return { label: "🟢 CZYSTY / NISKIE RYZYKO", score, cls: "good" };
}

function buildSummary(f: Facts): Card | null {
  const rows: Row[] = [];
  const add = (k: string, v: unknown, cls?: RowCls) => {
    const s = str(v);
    if (!s) return;
    rows.push({ k, v: s, cls });
  };

  const verdict = computeVerdict(f);
  f.verdict = verdict.label;
  const n = Math.round(verdict.score / 10);
  add("Werdykt", `${verdict.label} — ${verdict.score}/100 ${"█".repeat(n)}${"░".repeat(10 - n)}`, verdict.cls);

  add("IP", f.ip);
  add("Domena / host", f.hostname);
  add("PTR", f.ptr);

  const cv = consensus(f._countryVotes);
  if (cv.top) {
    let s = `${flagEmoji(cv.top)} ${cv.top} (${cv.count}/${cv.total} · ${cv.pct}%)`;
    const others = cv.others.filter(([, c]) => c >= 2);
    if (others.length) s += ` — inne: ${others.slice(0, 2).map(([k, c]) => `${k}(${c})`).join(", ")}`;
    add("Kraj (konsensus)", s);
  }
  add("Kontynent", f.continent);
  add("Miasto", f.city);
  add("Strefa czasowa", f.timezone);

  const av = consensus(f._asnVotes);
  if (av.top) {
    let s = `AS${av.top} (${av.count}/${av.total} · ${av.pct}%)`;
    const others = av.others.filter(([, c]) => c >= 2);
    if (others.length) s += ` — inne: ${others.slice(0, 2).map(([k, c]) => `AS${k}(${c})`).join(", ")}`;
    add("ASN (konsensus)", s);
  }
  add("Operator", f.asnName || f.peeringName);
  add("Prefix", f.prefix || f.networkCidr);
  add("RIR", f.rir);
  add("Typ sieci", detectNetworkType(f));
  add("Cloud provider", detectCloudProvider(f));
  add("Zakres IP", f.ipRangeStart && f.ipRangeEnd ? `${f.ipRangeStart} – ${f.ipRangeEnd}` : undefined);
  add("Abuse", (f.abuse || []).join(", "));

  const riskBits: string[] = [...(f.risk || [])];
  if (f.riskScore !== undefined) {
    const n2 = Math.min(10, Math.max(0, Math.round(f.riskScore / 10)));
    riskBits.push(`${f.riskScore}/100 ${"█".repeat(n2)}${"░".repeat(10 - n2)}`);
  }
  add("Ryzyko", riskBits.join(" · "), riskBits.length ? "warn" : undefined);

  add("AbuseIPDB", f.abuseipdbScore !== undefined ? `${f.abuseipdbScore}% · ${f.abuseipdbReports ?? 0} raportów${f.abuseipdbCats?.length ? ` · ${f.abuseipdbCats.slice(0, 3).join(", ")}` : ""}` : undefined, (f.abuseipdbScore ?? 0) >= 25 ? "warn" : undefined);
  add("GreyNoise", f.greynoise ? `${f.greynoise.classification || "—"}${f.greynoise.actor ? ` · ${f.greynoise.actor}` : ""}` : undefined, (f.greynoise?.classification || "").toLowerCase() === "malicious" ? "bad" : undefined);
  add("Blacklisty", f.dnsblListed?.length ? `🔴 ${f.dnsblListed.length} (${f.dnsblListed.slice(0, 3).join(", ")}${f.dnsblListed.length > 3 ? "…" : ""})` : "✅ brak", f.dnsblListed?.length ? "bad" : "good");
  add("Malware URL (URLhaus)", f.urlhausUrls?.length ? `🔴 ${f.urlhausUrls.length}` : undefined, f.urlhausUrls?.length ? "bad" : undefined);
  add("IOC (ThreatFox)", f.threatfoxIocs?.length ? `🔴 ${f.threatfoxIocs.length}` : undefined, f.threatfoxIocs?.length ? "bad" : undefined);
  add("Otwarte porty", (f.openPorts || []).join(", "));
  add("CVE", (f.cves || []).slice(0, 20).join(", "), (f.cves || []).length ? "warn" : undefined);
  add("CPE", (f.cpes || []).slice(0, 5).join(", "));
  add("Domeny na IP", f.reverseIpCount);
  add("Pulsy OTX", f.otxPulses);
  add("PeeringDB IX / facility", f.peeringIx !== undefined || f.peeringFac !== undefined ? `${f.peeringIx ?? "—"} / ${f.peeringFac ?? "—"}` : undefined);
  add("Subdomeny", f.subdomainCount);
  add("Rejestrator", f.domainRegistrar);
  add("Wiek domeny", f.domainAgeDays !== undefined ? `${f.domainAgeDays} dni` : undefined, f.domainAgeDays !== undefined && f.domainAgeDays < 30 ? "warn" : undefined);
  add("Wygasa", f.domainExpiryDays !== undefined ? `${f.domainExpires} (za ${f.domainExpiryDays} dni)` : f.domainExpires, f.domainExpiryDays !== undefined && f.domainExpiryDays < 30 ? "warn" : undefined);
  add("DNS provider", f.dnsProvider);
  add("Nameservery", (f.nameservers || []).join(", "));
  add("E-mail security", f.emailSecurity);
  add("Certyfikaty CT", f.certCount);
  add("Wayback URL-e", f.waybackUrls?.length);
  return rows.length ? { title: "🎯 Podsumowanie celu", cat: "Summary" } as any : null;
}

function buildPriorities(f: Facts): Card | null {
  const rows: Row[] = [];
  const add = (k: string, v: string) => rows.push({ k, v });

  if (f.urlhausUrls?.length) add("🔴 Malware hosting (URLhaus)", `${f.urlhausUrls.length} złośliwych URL na tym hoście — sprawdź ${f.urlhausUrls.slice(0, 3).join(", ")}`);
  if (f.threatfoxIocs?.length) add("🔴 IOC malware (ThreatFox)", `${f.threatfoxIocs.length} IOC: ${f.threatfoxIocs.slice(0, 3).map(i => i.malware).join(", ")}`);
  if ((f.greynoise?.classification || "").toLowerCase() === "malicious") add("🔴 GreyNoise malicious", `Aktor: ${f.greynoise?.actor || "—"} · ostatnio: ${f.greynoise?.lastSeen || "—"}`);
  if (f.takeoverCandidates?.length) add("🔴 Subdomain takeover", `Kandydaci: ${f.takeoverCandidates.join(", ")}`);
  if (f.cves?.length) add("🔴 Podatności", `${f.cves.length} CVE${f.epssMax !== undefined ? `, max EPSS ${(f.epssMax * 100).toFixed(2)}%${f.epssCve ? ` (${f.epssCve})` : ""}` : ""} — zweryfikuj wersje usług`);
  if (f.riskyServices?.length) add("🔴 Ekspozycja usług", `Sprawdź: ${f.riskyServices.join(", ")}`);
  if (f.dnsblListed?.length) add("🔴 Blacklisty", f.dnsblListed.join(", "));
  if ((f.abuseipdbScore ?? 0) >= 25) add("🔴 AbuseIPDB", `${f.abuseipdbScore}% — IP zgłaszane za nadużycia (${f.abuseipdbReports ?? 0} raportów${f.abuseipdbCats?.length ? `: ${f.abuseipdbCats.slice(0, 4).join(", ")}` : ""})`);

  if (f.spamAppears && f.spamAppears > 0) add("🟠 StopForumSpam", `${f.spamAppears}× zgłoszeń spam`);
  if (f.dmarcPolicy && /^(none|brak)/i.test(f.dmarcPolicy)) add("🟠 E-mail", `DMARC: ${f.dmarcPolicy} — możliwy spoofing domeny`);
  if (f.spfPolicy && /^\+/.test(f.spfPolicy)) add("🟠 E-mail", "SPF +all — polityka permisywna");
  if (f.domainAgeDays !== undefined && f.domainAgeDays < 30) add("🟠 Młoda domena", `Wiek: ${f.domainAgeDays} dni — możliwy phishing`);
  if (f.domainExpiryDays !== undefined && f.domainExpiryDays < 30 && f.domainExpiryDays >= 0) add("🟠 Domena wygasa", `Za ${f.domainExpiryDays} dni — ryzyko przejęcia`);
  if (f.waybackInteresting?.length) add("🟠 Wayback — ciekawe ścieżki", f.waybackInteresting.slice(0, 8).join(", "));

  if (f.entryPoints?.length) add("🟡 Punkty wejścia", f.entryPoints.slice(0, 25).join(", "));
  if (f.bgpMoas) add("🟡 BGP", `MOAS — wielu originów w historii (${(f.bgpOrigins || []).join(", ")})`);
  if (f.torRelay) add("🟡 Tor", `Relay/exit: ${f.torRelay}`);
  if (f.certExpired && f.certExpired > 0) add("🟡 Certyfikaty", `${f.certExpired} wygasłych certów w CT (mogą być historyczne)`);
  if (f.risk?.length) add("Charakterystyka", f.risk.join(", "));
  if (f.commonSubdomains?.length) add("Rekonesans", `${f.commonSubdomains.length} dodatkowych subdomen do sprawdzenia`);
  if (f.waybackUrls?.length) add("Rekonesans", `${f.waybackUrls.length} historycznych URL w Wayback — potencjalnie zapomniane assety`);

  return rows.length ? { title: "🧭 Priorytety pentestu (dane pasywne)", cat: "Summary" } as any : null;
}

// Podmiana wierszy kart summary/priorities po fakcie (funkcje zwracają karty z pustymi rows i uzupełniamy)
function fillSummaryCards(summary: Card | null, priorities: Card | null, f: Facts) {
  const s = buildSummary(f); if (summary && s) { summary.rows = s.rows; }
  const p = buildPriorities(f); if (priorities && p) { priorities.rows = p.rows; }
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
    add("BGP.tools", `https://bgp.tools/ip/${ip}`);
    add("IPinfo", `https://ipinfo.io/${ip}`);
  }
  const asn = asnNumber(f.asn);
  if (asn) {
    add("BGP.tools ASN", `https://bgp.tools/as/${encodeURIComponent(asn)}`);
    add("PeeringDB", `https://www.peeringdb.com/asn/${encodeURIComponent(asn)}`);
    add("HE.net ASN", `https://bgp.he.net/AS${encodeURIComponent(asn)}`);
  }
  if (f.prefix) add("BGP.tools prefix", `https://bgp.tools/prefix/${encodeURIComponent(f.prefix)}`);
  if (f.hostname) {
    const h = encodeURIComponent(f.hostname);
    add("crt.sh", `https://crt.sh/?q=${h}`);
    add("SecurityTrails", `https://securitytrails.com/domain/${h}/dns`);
    add("URLScan domena", `https://urlscan.io/domain/${h}`);
    add("MXToolbox", `https://mxtoolbox.com/SuperTool.aspx?action=dns%3a${h}`);
    add("Wayback", `https://web.archive.org/web/*/${h}/*`);
    add("VirusTotal domena", `https://www.virustotal.com/gui/domain/${h}`);
    add("Google dork", `https://www.google.com/search?q=site:${h}`);
  }
  return { title: "🔗 Dalsza analiza (linki zewnętrzne)", rows: [{ k: "Otwórz", v: links.join(" · "), html: true }] };
}

function buildSourceStats(f: Facts): Card {
  const src = f._src || [];
  const ok = src.filter(s => s.ok);
  const bad = src.filter(s => !s.ok);
  const avg = ok.length ? Math.round(ok.reduce((s, x) => s + x.ms, 0) / ok.length) : 0;
  return {
    title: "📊 Statystyki źródeł",
    rows: [
      { k: "Źródła OK / wszystkie", v: `${ok.length} / ${src.length}`, cls: ok.length > src.length / 2 ? "good" : "warn" },
      { k: "Śr. czas odpowiedzi", v: `${avg} ms` },
      { k: "Nieodpowiedziały", v: bad.slice(0, 15).map(b => b.name).join(", ") || "✅ wszystkie odpowiedziały", cls: bad.length ? "warn" : "good" },
    ],
  };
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
  target = target.replace(/\/.*$/, "").replace(/:\d+$/, "");
  if (!target) {
    try { const d = asObj(await fetchJson("https://ipapi.co/json/")); target = str(d.ip); } catch { target = ""; }
  }
  let hostname = "";
  if (target && !isIP(target)) {
    hostname = target.toLowerCase();
    step(5, `Rozwiązywanie domeny ${target}…`);
    target = await resolveDomain(target);
  }
  const ip = target;
  if (!ip || !isIP(ip)) { status.textContent = "Nie udało się ustalić IP celu."; btn.disabled = false; return; }
  const facts: Facts = { ip, hostname: hostname || undefined, risk: [] };
  step(10, `Skanowanie ${ip}…`);

  // Summary i priorities jako karty-klatki (wypełniane na końcu)
  const summaryCard: Card = { title: "🎯 Podsumowanie celu", rows: [] };
  const prioritiesCard: Card = { title: "🧭 Priorytety pentestu (dane pasywne)", rows: [] };

  // PHASE 1 — Geolokalizacja + RDAP
  await Promise.allSettled([
    probeGeo(ip, facts, cards),
    probeRdap(ip, facts, cards),
    probeIp2c(ip, facts, cards),
  ]);

  step(30, "BGP, reputacja, threat intel…");

  // PHASE 2 — BGP + reputacja + threat intel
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
    addGreyNoiseIntel(ip, facts, cards),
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

  // PHASE 5 — Domena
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

  // PHASE 7 — Podsumowanie
  step(96, "Podsumowanie…");
  fillSummaryCards(summaryCard, prioritiesCard, facts);
  const sorted = categorize(cards);
  const finalCards: Card[] = [];
  if (summaryCard.rows.length) finalCards.push(summaryCard);
  if (prioritiesCard.rows.length) finalCards.push(prioritiesCard);
  finalCards.push(...sorted);
  finalCards.push(buildLinks(facts));
  finalCards.push(buildSourceStats(facts));

  renderCards(finalCards);
  bar.style.width = "100%";
  const ok = (facts._src || []).filter(s => s.ok).length;
  const all = (facts._src || []).length;
  status.textContent = `Zakończono. ${finalCards.length} kart · źródła: ${ok}/${all} odpowiedziało.`;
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

