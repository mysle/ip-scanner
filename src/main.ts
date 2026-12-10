type Row = { k: string; v: string; html?: boolean };
type Card = { title: string; rows: Row[] };
type SubdomainHit = { name: string; ips: string[]; cname?: string; service?: string; dangling?: boolean };
type CveMeta = {
  id: string; cvss?: number; severity?: string; epss?: number; percentile?: number;
  title?: string; description?: string; cwe?: string; published?: string; refs?: string[];
  kev?: boolean;
};
type Tech = { name: string; version?: string; category?: string; source: string };
type PortSvc = { port: number; service: string; product?: string; version?: string; source?: string };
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
  entryPoints?: string[]; riskyServices?: string[]; webUrls?: string[]; externalHosts?: string[];
  robotsDisallow?: string[]; sitemaps?: string[]; securityTxt?: string[];
  bgpOrigins?: string[]; bgpMoas?: boolean; cpes?: string[];
  rdapHandle?: string; rdapName?: string; rdapType?: string;
  ipRangeStart?: string; ipRangeEnd?: string;
  timezone?: string; continent?: string;
  waybackUrls?: string[];
  org?: string; usageType?: string;
  technologies?: Tech[]; portDetails?: PortSvc[];
  httpHeaders?: Record<string, string[]>;
  serverHeader?: string; poweredBy?: string; headerSource?: string;
  edgeProvider?: string; securityHeaderCount?: number;
  httpTitle?: string; httpFinalUrl?: string; httpMethods?: string[];
  securityHeadersFound?: string[]; securityHeadersMissing?: string[]; securityHeaderIssues?: string[]; securityScore?: number;
  cookieIssues?: string[];
  waf?: string;
  srvRecords?: Array<{ service: string; target: string; port: number; priority: number; weight: number }>;
  httpsRecords?: string[]; tlsaRecords?: string[];
  wellKnown?: Array<{ path: string; status: string; detail?: string }>;
  zoneTransfer?: string[];
  emailProviders?: string[]; saasServices?: string[];
  tlsLatest?: { issuer?: string; commonName?: string; notBefore?: string; notAfter?: string; names?: string[] };
  cpeCves?: Record<string, string[]>; cpeCveCount?: number;
  kevCves?: string[];
  _countryVotes?: Record<string, number>;
  _asnVotes?: Record<string, number>;
  _cityVotes?: Record<string, number>;
  _geoSources?: number;
};
const CONFIG = {
  TIMEOUT_MS: 12000,
  CVE_LIMIT: 15,
  CVE_DETAIL_LIMIT: 2,
  CPE_CVE_LIMIT: 2,
  NVD_DELAY_MS: 6500,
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
async function getText(url: string, timeoutMs = CONFIG.TIMEOUT_MS): Promise<string | null> {
  try {
    const res = await fetchWithTimeout(url, timeoutMs);
    if (!res.ok) return null;
    return await res.text();
  } catch { return null; }
}
async function readResponsePrefix(response: Response, maxBytes = 65_536): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    while (length < maxBytes) {
      const { value, done } = await reader.read();
      if (done || !value) break;
      const chunk = value.subarray(0, Math.max(0, maxBytes - length));
      chunks.push(chunk);
      length += chunk.length;
      if (chunk.length < value.length) break;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  return new TextDecoder().decode(bytes);
}
function parseHttpHeaderBlocks(raw: string): Array<{ status: string; headers: Record<string, string[]> }> {
  const blocks: Array<{ status: string; headers: Record<string, string[]> }> = [];
  let current: { status: string; headers: Record<string, string[]> } | undefined;
  for (const line of raw.split(/\r?\n/)) {
    const status = /^HTTP\/\S+\s+(\d{3})(?:\s+(.*))?$/i.exec(line.trim());
    if (status) {
      current = { status: `HTTP ${status[1]}${status[2] ? ` ${status[2]}` : ""}`, headers: {} };
      blocks.push(current);
      continue;
    }
    if (!current) continue;
    const header = /^([^:\s]+):\s*(.*)$/.exec(line);
    if (header) (current.headers[header[1].toLowerCase()] ||= []).push(header[2].trim());
  }
  return blocks;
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
  const query = `name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const google = await getJson(`https://dns.google/resolve?${query}`);
  if (google && [0, 3].includes(Number(google.Status))) return { ...google, _resolver: "Google Public DNS" };
  const cloudflare = await getJson(`https://cloudflare-dns.com/dns-query?${query}`, { headers: { accept: "application/dns-json" } });
  if (cloudflare && [0, 3].includes(Number(cloudflare.Status))) return { ...cloudflare, _resolver: "Cloudflare DNS (awaryjnie)" };
  if (cloudflare) return { ...cloudflare, _resolver: "Cloudflare DNS (awaryjnie)" };
  return google ? { ...google, _resolver: "Google Public DNS" } : null;
}
function txtValues(response: any): string[] {
  return (response?.Answer || [])
    .filter((a: any) => Number(a.type) === 16)
    .map((a: any) => decodeTxtData(a.data))
    .filter(Boolean);
}
function decodeTxtData(raw: unknown): string {
  return String(raw || "")
    .replace(/^"|"$/g, "")
    .replace(/"\s+"/g, "")
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, "\\");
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
function sleep(ms: number): Promise<void> { return new Promise(r => setTimeout(r, ms)); }
function cleanVersion(v?: string): string | undefined {
  if (!v) return undefined;
  const s = String(v).trim().replace(/^v/i, "");
  if (!s || /^(unknown|none|n\/a|undefined|null|x|\*)$/i.test(s)) return undefined;
  return s.slice(0, 40);
}
function extractVersion(raw?: string): string | undefined {
  if (!raw) return undefined;
  const match = String(raw).trim().match(/^v?(\d+(?:\.\d+){0,4}(?:[-+~][A-Za-z0-9._-]+)?)/i);
  return match ? cleanVersion(match[1]) : undefined;
}
function cpeTokens(raw: string): { part: string; vendor: string; product: string; version?: string } | null {
  const s = String(raw || "").trim();
  let part = "", vendor = "", product = "", version = "";
  if (s.startsWith("cpe:2.3:")) {
    const a = s.split(":");
    part = a[2] || ""; vendor = a[3] || ""; product = a[4] || ""; version = a[5] || "";
  } else if (s.startsWith("cpe:/")) {
    const a = s.slice(5).split(":");
    part = a[0] || ""; vendor = a[1] || ""; product = a[2] || ""; version = a[3] || "";
  } else return null;
  if (!product) return null;
  return { part, vendor, product, version: cleanVersion(version) };
}
function parseCpe(raw: string): { vendor: string; product: string; version?: string } | null {
  const t = cpeTokens(raw);
  if (!t) return null;
  const pretty = (x: string) => x.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase());
  const vendor = t.vendor.toLowerCase(), product = t.product.toLowerCase();
  const knownProducts: Record<string, string> = {
    "apache:http_server": "Apache HTTP Server", "microsoft:internet_information_services": "Microsoft IIS",
    "apache:tomcat": "Apache Tomcat", "nginx:nginx": "nginx", "openresty:openresty": "OpenResty",
    "php:php": "PHP", "wordpress:wordpress": "WordPress", "drupal:drupal": "Drupal",
    "djangoproject:django": "Django", "rubyonrails:rails": "Ruby on Rails", "expressjs:express": "Express.js",
    "vercel:next.js": "Next.js", "caddyserver:caddy": "Caddy", "openbsd:openssh": "OpenSSH",
    "openssl:openssl": "OpenSSL", "postgresql:postgresql": "PostgreSQL", "mysql:mysql": "MySQL",
  };
  return { vendor: t.vendor, product: knownProducts[`${vendor}:${product}`] || pretty(t.product), version: t.version };
}
function cpeToMatchString(raw: string): string | null {
  const t = cpeTokens(raw);
  if (!t) return null;
  return `cpe:2.3:a:${t.vendor}:${t.product}${t.version ? `:${t.version}` : ""}`;
}
function matchProductVersion(text: string): Array<{ name: string; version?: string }> {
  const out: Array<{ name: string; version?: string }> = [];
  const re = /\b([A-Za-z][A-Za-z0-9.+\-_]{1,30})\/(\d+(?:\.\d+){0,3}[A-Za-z0-9.\-_]*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) out.push({ name: m[1], version: cleanVersion(m[2]) });
  return out;
}
function addTech(f: Facts, tech: Tech) {
  if (!tech?.name) return;
  const rawName = tech.name.trim();
  const canonical: Record<string, string> = {
    apache: "Apache HTTP Server", "apache httpd": "Apache HTTP Server", "microsoft iis": "Microsoft IIS",
    "express": "Express.js", "nextjs": "Next.js", "vue": "Vue.js", "tomcat": "Apache Tomcat",
    "jquery": "jQuery", "php-fpm": "PHP-FPM", "postgres": "PostgreSQL",
  };
  const name = canonical[rawName.toLowerCase()] || rawName;
  if (!name || name.length > 60) return;
  const norm = (s: string) => s.toLowerCase().replace(/\s+/g, " ").trim();
  const list = f.technologies || (f.technologies = []);
  const version = extractVersion(tech.version) || cleanVersion(tech.version);
  const sameName = list.filter(t => norm(t.name) === norm(name));
  const existing = sameName.find(t => norm(t.version || "") === norm(version || ""))
    || (version ? sameName.find(t => !t.version) : sameName.length === 1 ? sameName[0] : undefined);
  if (existing) {
    if (!existing.version && version) existing.version = version;
    if (!existing.category && tech.category) existing.category = tech.category;
    const sources = uniq([...(existing.source || "").split(" · "), tech.source].filter(Boolean));
    existing.source = sources.slice(0, 4).join(" · ");
    return;
  }
  list.push({ name, version, category: tech.category, source: tech.source });
}
function providersFromText(text: string, map: Array<[RegExp, string]>): string[] {
  const t = String(text || "").toLowerCase();
  return uniq(map.filter(([re]) => re.test(t)).map(([, name]) => name));
}
const EMAIL_PROVIDERS: Array<[RegExp, string]> = [
  [/google\.com|googlemail|_spf\.google|aspmx\.l\.google/, "Google Workspace / Gmail"],
  [/outlook\.com|office365|protection\.outlook|microsoft/, "Microsoft 365 / Exchange Online"],
  [/zoho/, "Zoho Mail"], [/protonmail|proton\.ch/, "Proton Mail"],
  [/yandex/, "Yandex Mail"], [/mail\.ru/, "Mail.ru"],
  [/qq\.com|tencent/, "Tencent / QQ Mail"], [/163\.com|126\.com|netease/, "NetEase Mail"],
  [/sendgrid|sendgrid\.net/, "SendGrid"], [/mailgun/, "Mailgun"],
  [/amazonses|amazonaws.*email|ses\.amazonaws/, "Amazon SES"],
  [/postmark|mtasv\.net/, "Postmark"], [/sparkpost|sparkpostmail/, "SparkPost"],
  [/mandrill|mcsv\.net/, "Mailchimp / Mandrill"], [/mailjet/, "Mailjet"],
  [/brevo|sendinblue/, "Brevo (Sendinblue)"], [/elasticemail/, "Elastic Email"],
  [/mailchannels/, "MailChannels"], [/proofpoint|pphosted/, "Proofpoint"],
  [/mimecast/, "Mimecast"], [/barracuda/, "Barracuda"], [/fortimail|fortinet/, "Fortinet FortiMail"],
  [/sophos/, "Sophos Email"], [/cloudflare/, "Cloudflare Email"],
  [/hostinger/, "Hostinger"], [/ovh/, "OVH"], [/ionos|1and1|1&1/, "IONOS"],
  [/seohost|home\.pl|wp\.pl|poczta\./, "Polski hosting e-mail"],
];
const SaaS_VERIFY: Array<[RegExp, string]> = [
  [/google-site-verification/i, "Google Search Console"],
  [/^MS=ms/i, "Microsoft 365"],
  [/atlassian-domain-verification/i, "Atlassian"],
  [/facebook-domain-verification/i, "Meta / Facebook"],
  [/shopify-verification/i, "Shopify"],
  [/stripe-verification/i, "Stripe"],
  [/docusign/i, "DocuSign"],
  [/zoom-verification/i, "Zoom"],
  [/adobe-idp-site-verification/i, "Adobe"],
  [/salesforce|salesforce-verification/i, "Salesforce"],
  [/slack-domain-verification/i, "Slack"],
  [/dropbox-domain-verification/i, "Dropbox"],
  [/apple-domain-verification/i, "Apple"],
  [/amazonses|amazon-verification/i, "Amazon SES"],
  [/sendgrid/i, "SendGrid"],
  [/mailgun/i, "Mailgun"],
  [/hubspot|hs-domain/i, "HubSpot"],
  [/onepage|weebly/i, "Weebly"],
  [/wix|parastorage/i, "Wix"],
  [/squarespace/i, "Squarespace"],
  [/cloudflare-verify/i, "Cloudflare"],
  [/vercel/i, "Vercel"],
  [/netlify/i, "Netlify"],
];
const HEADER_TECH: Array<[string, RegExp, string, string?]> = [
  ["server", /\bnginx(?:\/([\d.]+))?(?=\s|$)/i, "nginx", "Serwer WWW"],
  ["server", /\bApache(?:\/([\d.]+))?(?=\s|$)/i, "Apache HTTP Server", "Serwer WWW"],
  ["server", /\bMicrosoft-IIS(?:\/([\d.]+))?(?=\s|$)/i, "Microsoft IIS", "Serwer WWW"],
  ["server", /\bLiteSpeed(?:\/([\d.]+))?(?=\s|$)/i, "LiteSpeed", "Serwer WWW"],
  ["server", /\bOpenResty(?:\/([\d.]+))?(?=\s|$)/i, "OpenResty", "Serwer WWW"],
  ["server", /\bgunicorn(?:\/([\d.]+))?(?=\s|$)/i, "Gunicorn", "Aplikacja / WSGI"],
  ["server", /\buvicorn(?:\/([\d.]+))?(?=\s|$)/i, "Uvicorn", "Aplikacja / ASGI"],
  ["server", /\bCaddy(?:\/([\d.]+))?(?=\s|$)/i, "Caddy", "Serwer WWW"],
  ["server", /\bEnvoy(?:\/([\d.]+))?(?=\s|$)/i, "Envoy", "Proxy / service mesh"],
  ["server", /\bJetty(?:\(([\d.]+)\))?(?=\s|$)/i, "Jetty", "Aplikacja / Java"],
  ["server", /\bKestrel(?:\/([\d.]+))?(?=\s|$)/i, "Kestrel", "Serwer WWW / .NET"],
  ["server", /\bWerkzeug(?:\/([\d.]+))?(?=\s|$)/i, "Werkzeug", "Aplikacja / Python"],
  ["server", /\bApache-Coyote(?:\/([\d.]+))?(?=\s|$)/i, "Apache Tomcat connector", "Aplikacja / Java"],
  ["x-powered-by", /php\/([\d.]+)/i, "PHP", "Język / runtime"],
  ["x-powered-by", /express/i, "Express.js", "Framework Node.js"],
  ["x-powered-by", /asp\.net/i, "ASP.NET", "Framework .NET"],
  ["x-powered-by", /servlet/i, "Java Servlet", "Aplikacja / Java"],
  ["x-powered-by", /next\.js/i, "Next.js", "Framework JS"],
  ["x-powered-by", /nuxt/i, "Nuxt", "Framework JS"],
  ["x-powered-by", /node(?:\.js)?(?:\s*[:/]?\s*v?([\d.]+))?/i, "Node.js", "Język / runtime"],
  ["x-runtime", /ruby(?:\s*[-/]?\s*v?([\d.]+))?/i, "Ruby", "Język / runtime"],
  ["x-generator", /\bghost(?:\s*([\d.]+))?/i, "Ghost", "CMS"],
  ["x-generator", /\bmagento(?:\s*([\d.]+))?/i, "Magento", "Platforma e-commerce"],
  ["x-generator", /\bdrupal(?:\s*([\d.]+))?/i, "Drupal", "CMS"],
  ["x-generator", /\bwordpress(?:\s*([\d.]+))?/i, "WordPress", "CMS"],
  ["x-generator", /\bjoomla(?:!?(?:\s*([\d.]+))?)?/i, "Joomla", "CMS"],
  ["x-drupal-cache", /.*/, "Drupal", "CMS"],
  ["x-aspnet-version", /([\d.]+)/, "ASP.NET", "Framework .NET"],
  ["x-aspnetmvc-version", /([\d.]+)/, "ASP.NET MVC", "Framework .NET"],
  ["x-runtime", /.*/, "Ruby on Rails", "Framework Ruby"],
  ["x-vercel-id", /.*/, "Vercel", "Hosting / CDN"],
  ["x-nextjs-cache", /.*/, "Next.js", "Framework JS"],
  ["x-shopify-stage", /.*/, "Shopify", "Platforma e-commerce"],
  ["x-github-request-id", /.*/, "GitHub", "Hosting / platforma"],
];
async function getOwnIp(): Promise<string> {
  const a = await getJson("https://api.ipify.org?format=json");
  if (a?.ip) return String(a.ip);
  const b = await getJson("https://ipwho.is/");
  if (b?.ip) return String(b.ip);
  const c = await getJson("https://ipapi.co/json/");
  if (c?.ip) return String(c.ip);
  return "";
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
const WAF_FINGERPRINTS: Array<[RegExp, string]> = [
  [/cf-mitigated:\s*challenge|cf_clearance|__cf_bm/i, "Cloudflare challenge / bot protection"],
  [/x-sucuri-id|x-sucuri-cache|sucuri website firewall/i, "Sucuri WAF"],
  [/incap_ses|visid_incap|x-iinfo|imperva incapsula/i, "Imperva / Incapsula WAF"],
  [/x-amzn-waf-action|aws.?waf.?block/i, "AWS WAF signal"],
  [/x-wa-info|big-ip asm|f5 asm/i, "F5 BIG-IP ASM signal"],
  [/barracuda.{0,30}block|barra.{0,30}block/i, "Barracuda WAF block page"],
  [/fortiweb.{0,30}(?:block|denied)|fortigate.{0,30}web filter/i, "Fortinet web filter signal"],
  [/mod_security|modsecurity/i, "ModSecurity signal"],
  [/wordfence.{0,40}(?:blocked|firewall)|generated by wordfence/i, "Wordfence firewall signal"],
];
function detectWafFromText(text: string): string | undefined {
  const t = String(text || "").toLowerCase();
  const found = WAF_FINGERPRINTS.filter(([re]) => re.test(t)).map(([, name]) => name);
  return uniq(found).join(", ") || undefined;
}
function detectEdgeFromText(text: string): string | undefined {
  const t = String(text || "").toLowerCase();
  const signals: Array<[RegExp, string]> = [
    [/cf-ray|cf-cache-status|server:\s*cloudflare|cloudflare/i, "Cloudflare edge"],
    [/akamai|ak_bmsc|akamaiedge|edgekey/i, "Akamai edge"],
    [/x-amz-cf-id|cloudfront\.net|x-cache:\s*(?:hit|miss).*cloudfront/i, "AWS CloudFront"],
    [/x-azure-ref|azurefd\.net|azure front door/i, "Azure Front Door / CDN"],
    [/x-vercel-id|x-vercel-cache|vercel/i, "Vercel edge"],
    [/x-nf-request-id|netlify/i, "Netlify edge"],
    [/x-fastly-request-id|fastly|x-served-by:\s*cache-/i, "Fastly edge"],
    [/x-sucuri-id|sucuri/i, "Sucuri edge"],
    [/x-iinfo|incap_ses|imperva|incapsula/i, "Imperva / Incapsula edge"],
  ];
  return uniq(signals.filter(([re]) => re.test(t)).map(([, name]) => name)).join(", ") || undefined;
}
function mergeSignal(existing: string | undefined, added: string | undefined): string | undefined {
  const values = uniq([...(existing || "").split(/\s*;\s*/), ...(added || "").split(/\s*;\s*/)].map(s => s.trim()).filter(Boolean));
  return values.length ? values.join("; ") : undefined;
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
  389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "IKE/IPsec", 512: "rexec",
  513: "rlogin", 514: "rsh/syslog", 587: "SMTP-sub", 636: "LDAPS", 873: "rsync",
  993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL",
  1521: "Oracle", 1701: "L2TP", 1723: "PPTP", 1883: "MQTT", 2049: "NFS",
  2181: "ZooKeeper", 2375: "Docker", 2376: "Docker TLS", 3000: "Grafana/HTTP-alt",
  3128: "Squid proxy", 3306: "MySQL", 3389: "RDP", 4500: "IPsec NAT-T",
  5000: "HTTP-alt", 5060: "SIP", 5061: "SIP TLS", 5432: "PostgreSQL",
  5601: "Kibana", 5672: "RabbitMQ", 5900: "VNC", 5984: "CouchDB", 6379: "Redis",
  6443: "Kubernetes API", 8000: "HTTP-alt", 8080: "HTTP-alt", 8081: "HTTP-alt",
  8086: "InfluxDB", 8088: "HTTP-alt", 8090: "HTTP-alt", 8200: "HashiCorp Vault",
  8443: "HTTPS-alt", 8500: "Consul", 8501: "HTTP-alt", 8600: "Consul DNS",
  8883: "MQTT TLS", 8888: "HTTP-alt", 9000: "HTTP-alt", 9090: "Prometheus",
  9092: "Kafka", 9093: "Alertmanager", 9200: "Elasticsearch", 9300: "Elasticsearch",
  9418: "Git", 9443: "HTTPS-alt", 10000: "Webmin", 10250: "Kubelet",
  11211: "Memcached", 15672: "RabbitMQ mgmt", 27017: "MongoDB", 61616: "ActiveMQ",
};
async function jinaText(url: string): Promise<string | null> {
  const raw = await getText(`https://r.jina.ai/${url}`);
  if (!raw) return null;
  if (/Warning: Target URL returned error/i.test(raw)) return null;
  if (/AbuseAlleviationError|Anonymous access to domain|"code"\s*:\s*(?:4\d\d|5\d\d)/i.test(raw.slice(0, 600))) return null;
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
    if (c.title === "🌐 DNS — rekordy domeny") card.classList.add("dns-card");
    if (c.title === "🛡️ DNSBL — blacklisty IP / domeny") card.classList.add("dnsbl-card");
    if (c.title === "🤖 robots.txt / security.txt") card.classList.add("robots-card");
    if (c.title === "🧩 Aplikacje / technologie i wersje") card.classList.add("tech-card");
    if (c.title === "🧩 Nagłówki HTTP / aplikacja") card.classList.add("http-header-card");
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
  [/AlienVault|Shodan|Tor|DNSBL|StopForumSpam|IPQuery|ipapi\.is|ryzyko|Aplikacje|technologie|Nagłówki HTTP|WhatWeb|punkty wejścia|CVE|CPE|Porty/i, 1],
  [/BGPView|RIPEstat|Team Cymru|PeeringDB|ip\.guide|RIPE|BGP/i, 3],
  [/RDAP|WHOIS/i, 4],
  [/Wayback|E-mail|Infrastruktura e-mail|Certyfikaty|TLS|robots|Subdomeny|Domena|DNS|SRV|Well-known|AXFR|End-of-Life|EOL|security\.txt/i, 5],
  [/geolokalizacja|ipinfo|ipwho|ipapi\.co|ipapi\.is|seeip|freeipapi|ipwhois|iplocate|ip2c|Mapa|myip|Źródła geo/i, 6],
];
function categorize(cards: Card[]): Card[] {
  return cards.slice().sort((a, b) => {
    const ra = CATEGORY_ORDER.find(([re]) => re.test(a.title))?.[1] ?? 99;
    const rb = CATEGORY_ORDER.find(([re]) => re.test(b.title))?.[1] ?? 99;
    return ra - rb || a.title.localeCompare(b.title);
  });
}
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
    const vulns: string[] = Array.isArray(d.vulns)
      ? uniq(d.vulns.map((x: unknown) => String(x).toUpperCase()))
      : [];
    const hosts = Array.isArray(d.hostnames) ? d.hostnames.map(String) : [];
    const cpes = Array.isArray(d.cpes) ? d.cpes.map(String) : [];
    out.push({ title: "Shodan InternetDB", rows: [
      { k: "Porty", v: ports.join(", ") || "—" },
      { k: "Hostnames", v: hosts.join(", ") || "—" },
      { k: "Tagi", v: (d.tags || []).join(", ") || "—" },
      { k: "CVE", v: vulns.join(", ") || "—" },
      { k: "CPE", v: cpes.join(", ") || "—" },
    ]});
    if (ports.length) {
      facts.openPorts = uniq([...(facts.openPorts || []), ...ports]).sort((a, b) => a - b);
      const details: PortSvc[] = ports.map((p: number) => ({ port: p, service: PORT_SERVICES[p] || "nieznana", source: "Shodan InternetDB" }));
      facts.portDetails = [...(facts.portDetails || []), ...details.filter(d => !(facts.portDetails || []).some(x => x.port === d.port))];
    }
    if (vulns.length) {
      facts.cves = uniq([...(facts.cves ?? []), ...vulns]);
      addRisk(facts, `CVE×${facts.cves.length}`);
    }
    if (hosts.length) {
      facts.hostnames = uniq([...(facts.hostnames || []), ...hosts]);
      setIfEmpty(facts, "ptr", hosts[0]);
    }
    if (cpes.length) {
      facts.cpes = uniq([...(facts.cpes || []), ...cpes]);
      for (const cpe of cpes) {
        const parsed = parseCpe(cpe);
        if (parsed) addTech(facts, { name: parsed.product, version: parsed.version, category: "Katalog produktów Shodan (CPE)", source: `InternetDB · CPE: ${cpe}` });
      }
    }
  } catch {}
}
const WHATWEB_TECH: Array<[RegExp, string, string]> = [
  [/wordpress/i, "WordPress", "CMS"], [/drupal/i, "Drupal", "CMS"], [/joomla/i, "Joomla", "CMS"],
  [/magento/i, "Magento", "Platforma e-commerce"], [/shopify/i, "Shopify", "Platforma e-commerce"],
  [/prestashop/i, "PrestaShop", "Platforma e-commerce"], [/woocommerce/i, "WooCommerce", "Platforma e-commerce"],
  [/laravel/i, "Laravel", "Framework PHP"], [/symfony/i, "Symfony", "Framework PHP"],
  [/codeigniter/i, "CodeIgniter", "Framework PHP"], [/django/i, "Django", "Framework Python"],
  [/flask/i, "Flask", "Framework Python"], [/rails/i, "Ruby on Rails", "Framework Ruby"],
  [/express/i, "Express.js", "Framework Node.js"], [/next\.js|nextjs/i, "Next.js", "Framework JS"],
  [/nuxt/i, "Nuxt", "Framework JS"], [/react/i, "React", "Framework JS"],
  [/vue(?:\.js)?/i, "Vue.js", "Framework JS"], [/angular/i, "Angular", "Framework JS"],
  [/jquery/i, "jQuery", "Biblioteka JS"], [/bootstrap/i, "Bootstrap", "Biblioteka CSS"],
  [/cloudflare/i, "Cloudflare", "CDN / edge"], [/akamai/i, "Akamai", "CDN / edge"],
  [/sucuri/i, "Sucuri", "CDN / edge"], [/imperva|incapsula/i, "Imperva", "CDN / edge"],
  [/fastly/i, "Fastly", "CDN"], [/nginx/i, "nginx", "Serwer WWW"],
  [/apache/i, "Apache HTTP Server", "Serwer WWW"], [/microsoft-iis/i, "Microsoft IIS", "Serwer WWW"],
  [/litespeed/i, "LiteSpeed", "Serwer WWW"], [/openresty/i, "OpenResty", "Serwer WWW"],
  [/caddy/i, "Caddy", "Serwer WWW"], [/php/i, "PHP", "Język / runtime"],
  [/asp\.net/i, "ASP.NET", "Framework .NET"], [/tomcat/i, "Apache Tomcat", "Aplikacja / Java"],
  [/jenkins/i, "Jenkins", "DevOps / CI"], [/grafana/i, "Grafana", "Monitoring"],
  [/kibana/i, "Kibana", "Monitoring"], [/gitlab/i, "GitLab", "DevOps / CI"],
];
async function addWhatWebIntel(hostname: string | undefined, ip: string, facts: Facts, out: Card[]): Promise<void> {
  const target = hostname ? `https://${hostname}` : `http://${ip}`;
  const txt = await getText(`https://api.hackertarget.com/whatweb/?q=${encodeURIComponent(target)}`, 20000);
  if (!txt) return;
  const raw = txt.trim();
  if (!raw || /^(error|api count exceeded|valid key required|too many|invalid)/i.test(raw)) return;
  const finalUrl = /final URL is\s+(\S+)/i.exec(raw)?.[1];
  const redirect = /Redirected from\s+(\S+)\s+to\s+(\S+)/i.exec(raw);
  const title = /Title\[([^\]]*)\]/i.exec(raw)?.[1];
  const server = /HTTPServer\[([^\]]*)\]/i.exec(raw)?.[1];
  const powered = /X-Powered-By\[([^\]]*)\]/i.exec(raw)?.[1];
  const metaGen = /MetaGenerator\[([^\]]*)\]/i.exec(raw)?.[1];
  const allow = /Allow\[([^\]]*)\]/i.exec(raw)?.[1];
  const status = /\[(\d{3})\s+([^\]]+)\]/.exec(raw);
  const country = /Country\[([^\]]*)\](?:\[([^\]]*)\])?/i.exec(raw);
  const ipMatch = /IP\[([^\]]*)\]/i.exec(raw)?.[1];
  const cookies = /Cookies\[([^\]]*)\]/i.exec(raw)?.[1];
  const uncommon = /UncommonHeaders\[([^\]]*)\]/i.exec(raw)?.[1];
  const safeCookies = cookies?.split(/,\s*/).map(cookie => cookie.split("=", 1)[0].trim()).filter(Boolean).join(", ");
  const safeRaw = raw.replace(/Cookies\[([^\]]*)\]/gi, (_all, value: string) => `Cookies[${value.split(/,\s*/).map(cookie => `${cookie.split("=", 1)[0].trim()}=<ukryto>`).join(", " )}]`);
  if (finalUrl) facts.httpFinalUrl = finalUrl;
  if (title) facts.httpTitle = title;
  if (allow) facts.httpMethods = allow.split(/[,\s]+/).map(x => x.trim().toUpperCase()).filter(Boolean);
  if (server) {
    const m = /^([^\[\/]+)(?:[\/\[]([^\]]+))?/.exec(server);
    if (m) addTech(facts, { name: m[1].trim(), version: extractVersion(m[2]), category: "Serwer WWW", source: "WhatWeb · banner HTTP" });
    setIfEmpty(facts, "serverHeader", server);
  }
  if (powered) for (const pv of matchProductVersion(powered)) addTech(facts, { name: pv.name, version: pv.version, category: "Nagłówek HTTP", source: "WhatWeb" });
  if (metaGen) {
    const m = /^([^\d]+?)\s*v?([\d.]+)?/i.exec(metaGen);
    if (m) addTech(facts, { name: m[1].trim(), version: extractVersion(m[2]), category: "CMS / generator", source: "WhatWeb · generator strony" });
  }
  const lower = raw.toLowerCase();
  for (const [re, name, category] of WHATWEB_TECH) if (re.test(lower)) addTech(facts, { name, category, source: "WhatWeb" });
  const versionedPlugins: Array<[RegExp, string, string]> = [
    [/\bWordPress\[([^\]]+)\]/i, "WordPress", "CMS"], [/\bDrupal\[([^\]]+)\]/i, "Drupal", "CMS"],
    [/\bJoomla\[([^\]]+)\]/i, "Joomla", "CMS"], [/\bPHP\[([^\]]+)\]/i, "PHP", "Język / runtime"],
    [/\bnginx\[([^\]]+)\]/i, "nginx", "Serwer WWW"], [/\bApache\[([^\]]+)\]/i, "Apache HTTP Server", "Serwer WWW"],
    [/\bMicrosoft-IIS\[([^\]]+)\]/i, "Microsoft IIS", "Serwer WWW"], [/\bOpenResty\[([^\]]+)\]/i, "OpenResty", "Serwer WWW"],
    [/\bLiteSpeed\[([^\]]+)\]/i, "LiteSpeed", "Serwer WWW"], [/\bjQuery\[([^\]]+)\]/i, "jQuery", "Biblioteka JS"],
    [/\bReact\[([^\]]+)\]/i, "React", "Framework JS"], [/\bVue(?:\.js)?\[([^\]]+)\]/i, "Vue.js", "Framework JS"],
    [/\bBootstrap\[([^\]]+)\]/i, "Bootstrap", "Biblioteka CSS"], [/\bMagento\[([^\]]+)\]/i, "Magento", "Platforma e-commerce"],
    [/\bPrestaShop\[([^\]]+)\]/i, "PrestaShop", "Platforma e-commerce"], [/\bTomcat\[([^\]]+)\]/i, "Apache Tomcat", "Aplikacja / Java"],
    [/\bLaravel\[([^\]]+)\]/i, "Laravel", "Framework PHP"], [/\bSymfony\[([^\]]+)\]/i, "Symfony", "Framework PHP"],
    [/\bDjango\[([^\]]+)\]/i, "Django", "Framework Python"], [/\bFlask\[([^\]]+)\]/i, "Flask", "Framework Python"],
    [/\bRails\[([^\]]+)\]/i, "Ruby on Rails", "Framework Ruby"], [/\bExpress(?:\.js)?\[([^\]]+)\]/i, "Express.js", "Framework Node.js"],
    [/\bNext\.js\[([^\]]+)\]/i, "Next.js", "Framework JS"], [/\bNuxt(?:\.js)?\[([^\]]+)\]/i, "Nuxt", "Framework JS"],
    [/\bAngular\[([^\]]+)\]/i, "Angular", "Framework JS"], [/\bGhost\[([^\]]+)\]/i, "Ghost", "CMS"],
    [/\bShopify\[([^\]]+)\]/i, "Shopify", "Platforma e-commerce"], [/\bMagento\[([^\]]+)\]/i, "Magento", "Platforma e-commerce"],
    [/\bMySQL\[([^\]]+)\]/i, "MySQL", "Baza danych"], [/\bPostgreSQL\[([^\]]+)\]/i, "PostgreSQL", "Baza danych"],
    [/\bRedis\[([^\]]+)\]/i, "Redis", "Baza danych / cache"], [/\bOpenSSL\[([^\]]+)\]/i, "OpenSSL", "Biblioteka kryptograficzna"],
  ];
  for (const [re, name, category] of versionedPlugins) {
    const version = re.exec(raw)?.[1];
    if (version) addTech(facts, { name, version: extractVersion(version), category, source: "WhatWeb · wersja z fingerprintu" });
  }
  const waf = detectWafFromText(raw);
  const edge = detectEdgeFromText(raw);
  if (waf) facts.waf = mergeSignal(facts.waf, waf);
  if (edge) facts.edgeProvider = mergeSignal(facts.edgeProvider, edge);
  if (facts.httpMethods?.some(m => ["PUT", "DELETE", "TRACE", "CONNECT"].includes(m))) {
    addRisk(facts, `HTTP ${facts.httpMethods.filter(m => ["PUT", "DELETE", "TRACE", "CONNECT"].includes(m)).join("/")}`);
  }
  const rows: Row[] = [];
  if (finalUrl) rows.push({ k: "Final URL", v: finalUrl });
  if (redirect) rows.push({ k: "Redirect", v: `${redirect[1]} → ${redirect[2]}` });
  if (status) rows.push({ k: "Status HTTP", v: `${status[1]} ${status[2]}` });
  if (title) rows.push({ k: "Title", v: title });
  if (server) rows.push({ k: "Serwer / banner", v: server });
  if (powered) rows.push({ k: "X-Powered-By", v: powered });
  if (metaGen) rows.push({ k: "Meta generator", v: metaGen });
  if (allow) rows.push({ k: "Dozwolone metody", v: allow });
  if (ipMatch || country) rows.push({ k: "IP / kraj", v: [ipMatch, country?.[1], country?.[2] ? `(${country[2]})` : ""].filter(Boolean).join(" ") });
  if (safeCookies) rows.push({ k: "Cookies (same nazwy)", v: safeCookies });
  if (uncommon) rows.push({ k: "Nietypowe nagłówki", v: uncommon });
  if (edge) rows.push({ k: "CDN / reverse proxy (sygnał)", v: edge });
  if (waf) rows.push({ k: "WAF (sygnał)", v: `${waf} · wskaźnik odpowiedzi, nie potwierdzenie konfiguracji` });
  rows.push({ k: "Raw (skrót, wartości cookies ukryte)", v: safeRaw.slice(0, 700) });
  out.push({ title: "🔬 WhatWeb — fingerprint aplikacji", rows });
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
  const kind = ip.includes(":") ? "IPv6" : "IPv4";
  const base = `https://otx.alienvault.com/api/v1/indicators/${kind}/${encodeURIComponent(ip)}`;
  // Endpoint publiczny bez klucza API (OTX general/malware). Endpointy passive_dns/url_list wymagają auth — pomijamy.
  const d = await getJson(`${base}/general`);
  if (!d) return;
  const pi = d.pulse_info || {};
  const pulses: any[] = Array.isArray(pi.pulses) ? pi.pulses : [];
  const count = typeof pi.count === "number" ? pi.count : pulses.length;
  facts.otxPulses = count;
  if (typeof d.reputation === "number") facts.otxReputation = d.reputation;
  const validation = (Array.isArray(d.validation) ? d.validation : []).map((v: any) => v.message || v.name || v).filter(Boolean);
  for (const msg of validation) if (/tor/i.test(String(msg))) addRisk(facts, "Tor");
  const related = pi.related?.other || {};
  const malwareFamilies = (related.malware_families || []).slice(0, 10);
  const adversaries = (related.adversary || []).slice(0, 10);
  const industries = (related.industries || []).slice(0, 10);
  const tags = new Set<string>();
  const pulseRows = pulses.slice(0, 8).map((p: any) => {
    (Array.isArray(p.tags) ? p.tags : []).forEach((t: string) => tags.add(t));
    const meta = [p.author_name && `autor: ${p.author_name}`, p.modified && `aktualizacja: ${String(p.modified).slice(0, 10)}`, p.indicator_count != null && `IOC: ${p.indicator_count}`].filter(Boolean).join(" · ");
    return `${p.name || "Pulse bez nazwy"}${meta ? ` (${meta})` : ""}${p.description ? `\n  ${String(p.description).replace(/\s+/g, " ").slice(0, 220)}` : ""}`;
  });
  const rows: Row[] = [
    { k: "Reputacja OTX", v: `${d.reputation ?? "brak wyniku"} · ocena źródła OTX, nie prawdopodobieństwo infekcji ani werdykt` },
    { k: "Powiązane pulsy", v: `${count} · liczba kolekcji OTX, które wymieniają ten adres` },
    { k: "Walidacja OTX", v: validation.join(" · ") || "brak dodatkowych komunikatów walidacji" },
    { k: "Malware", v: malwareFamilies.join(", ") || "—" },
    { k: "Adwersarze", v: adversaries.join(", ") || "—" },
    { k: "Branże", v: industries.join(", ") || "—" },
    { k: "Tagi", v: Array.from(tags).slice(0, 20).join(", ") || "—" },
    { k: "Pulsy (najnowsze z odpowiedzi)", v: pulseRows.join("\n") || "Brak pulse’ów w zwróconym zestawie." },
    { k: "Interpretacja", v: "Pulse to publiczna kolekcja IOC utworzona przez społeczność. Liczba pulse’ów i ich treść są sygnałami do weryfikacji; nie dowodzą, że host jest obecnie przejęty." },
  ];
  const malware = await getJson(`${base}/malware`);
  if (malware && Array.isArray(malware.data) && malware.data.length) {
    const m = malware.data.slice(0, 10).map((r: any) => {
      const hash = String(r.hash || "").slice(0, 16);
      const det = Array.isArray(r.detections) ? r.detections.slice(0, 3).join("/") : "";
      return `${hash}${det ? ` [${det}]` : ""}`;
    });
    rows.push({ k: "Malware samples", v: m.join(" · ") });
  }
  out.push({ title: "🛡️ AlienVault OTX — reputacja IP", rows });
}
async function addOtxDomainIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(hostname)}/general`);
  if (!d) return;
  const pi = d.pulse_info || {};
  const pulses: any[] = Array.isArray(pi.pulses) ? pi.pulses : [];
  const count = typeof pi.count === "number" ? pi.count : pulses.length;
  facts.otxPulses = Math.max(facts.otxPulses || 0, count);
  const pulseRows = pulses.slice(0, 8).map((p: any) => {
    const meta = [p.author_name && `autor: ${p.author_name}`, p.modified && `aktualizacja: ${String(p.modified).slice(0, 10)}`, p.indicator_count != null && `IOC: ${p.indicator_count}`].filter(Boolean).join(" · ");
    return `${p.name || "Pulse bez nazwy"}${meta ? ` (${meta})` : ""}${p.description ? `\n  ${String(p.description).replace(/\s+/g, " ").slice(0, 220)}` : ""}`;
  });
  const tags = new Set<string>();
  pulses.slice(0, 8).forEach((p: any) => (Array.isArray(p.tags) ? p.tags : []).forEach((t: string) => tags.add(t)));
  out.push({ title: "🛡️ AlienVault OTX — domena", rows: [
    { k: "Domena sprawdzona", v: hostname },
    { k: "Reputacja OTX", v: `${d.reputation ?? "brak wyniku"} · ocena źródła OTX, nie prawdopodobieństwo infekcji ani werdykt` },
    { k: "Powiązane pulsy", v: `${count} · liczba kolekcji OTX, które wymieniają domenę` },
    { k: "Tagi", v: Array.from(tags).slice(0, 15).join(", ") || "—" },
    { k: "Pulsy (najnowsze z odpowiedzi)", v: pulseRows.join("\n") || "Brak pulse’ów w zwróconym zestawie." },
    { k: "Interpretacja", v: "Pulse to publiczna kolekcja IOC utworzona przez społeczność. Wpis może dotyczyć tylko konkretnego URL-a lub historycznej aktywności, a nie całej domeny obecnie." },
  ]});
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
const DNSBL_IP_ZONES: Array<{ zone: string; name: string }> = [
  { zone: "zen.spamhaus.org", name: "Spamhaus ZEN" },
  { zone: "bl.spamcop.net", name: "SpamCop" },
  { zone: "b.barracudacentral.org", name: "Barracuda" },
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
];
type DnsblResult = { state: "listed" | "clear" | "unavailable"; codes: string[]; details: string[]; resolver?: string; ttl?: number; response?: string; reason?: string };
function dnsblCodeMeaning(zone: string, code: string): string {
  if (zone === "zen.spamhaus.org") {
    const meanings: Record<string, string> = {
      "127.0.0.2": "SBL — źródło spamu / operacja spamowa", "127.0.0.3": "CSS — automatycznie wykryte źródło spamu",
      "127.0.0.4": "XBL — adres powiązany z nadużyciem lub przejętym hostem", "127.0.0.9": "DROP — adres w zakresie oznaczonym przez Spamhaus",
      "127.0.0.10": "PBL — zakres, z którego nie powinno się wysyłać poczty bezpośrednio", "127.0.0.11": "PBL — zakres, z którego nie powinno się wysyłać poczty bezpośrednio",
      "127.0.0.30": "BCL — lista reputacyjna botnetów", "127.255.255.252": "błędna nazwa strefy DNSBL",
      "127.255.255.254": "zapytanie przez publiczny resolver DNS jest blokowane", "127.255.255.255": "przekroczony limit zapytań DNSBL",
    };
    return meanings[code] || (/^127\.255\.255\./.test(code) ? "kod błędu Spamhaus — to nie jest wpis reputacyjny" : "wpis Spamhaus; kod nie ma opisu w skanerze");
  }
  if (zone === "dbl.spamhaus.org") {
    const meanings: Record<string, string> = {
      "127.0.1.2": "domena związana ze spamem", "127.0.1.4": "domena związana z phishingiem", "127.0.1.5": "domena związana z malware", "127.0.1.6": "domena botnetu / serwera C&C",
      "127.0.1.102": "nadużyta legalna domena — spam", "127.0.1.103": "nadużyta domena przekierowująca", "127.0.1.104": "nadużyta legalna domena — phishing",
      "127.0.1.105": "nadużyta legalna domena — malware", "127.0.1.106": "nadużyta legalna domena — botnet / C&C", "127.0.1.255": "zapytanie IP jest niedozwolone w DBL",
      "127.255.255.252": "błędna nazwa strefy DNSBL", "127.255.255.254": "zapytanie przez publiczny resolver DNS jest blokowane", "127.255.255.255": "przekroczony limit zapytań DNSBL",
    };
    return meanings[code] || (/^127\.255\.255\./.test(code) ? "kod błędu Spamhaus — to nie jest wpis reputacyjny" : "wpis Spamhaus DBL; sprawdź dokładny kod");
  }
  if (zone === "multi.surbl.org") {
    if (code === "127.0.0.1") return "zapytanie zablokowane przez SURBL — to nie jest wpis domeny";
    const bits = Number(code.split(".")[3]);
    const categories: Array<[number, string]> = [[4, "domena jednorazowej poczty"], [8, "phishing"], [16, "malware"], [32, "śledzenie kliknięć"], [64, "spam / nadużycia"], [128, "zhackowana strona"]];
    const names = categories.filter(([bit]) => (bits & bit) !== 0).map(([, label]) => label);
    return names.length ? names.join(" + ") : "wpis SURBL; nieznany lub zarezerwowany kod bitmaski";
  }
  if (zone === "black.uribl.com") {
    if (code === "127.0.0.1") return "zapytanie URIBL zablokowane lub odrzucone — to nie jest wpis";
    if (code === "127.0.0.2") return "domena na czarnej liście URIBL";
  }
  if (zone === "dnsbl-1.uceprotect.net" && code === "127.0.0.2") return "UCEPROTECT Level 1 — wpis dotyczy tego adresu IP";
  if (zone === "b.barracudacentral.org" && code === "127.0.0.2") return "adres na Barracuda Reputation Block List";
  if (zone === "dnsbl.dronebl.org") {
    const meanings: Record<string, string> = {
      "127.0.0.3": "IRC drone", "127.0.0.5": "bottler", "127.0.0.6": "nieznany spambot", "127.0.0.7": "DDoS drone",
      "127.0.0.8": "otwarty proxy SOCKS", "127.0.0.9": "otwarty proxy HTTP", "127.0.0.10": "łańcuch proxy", "127.0.0.11": "proxy WWW",
      "127.0.0.13": "brute force", "127.0.0.14": "otwarty proxy Wingate", "127.0.0.15": "przejęty router", "127.0.0.16": "robak autorootujący",
      "127.0.0.17": "botnet", "127.0.0.18": "otwarty resolver DNS",
    };
    return meanings[code] || "wpis DroneBL; kod nie ma opisu w skanerze";
  }
  if (code === "127.0.0.2") return "adres znajduje się na tej liście";
  if (/^127\.255\.255\./.test(code)) return "specjalny kod błędu DNSBL — nie interpretuj go jako wpisu";
  return "odpowiedź DNSBL; szczegółowe znaczenie kodu nie jest znane";
}
function dnsblClearLabel(zone: string, response?: string): string {
  const reason = response || "brak rekordu";
  if (zone.endsWith("spamhaus.org")) return `✅ Brak rekordu (${reason}) · publiczny resolver może nie ujawnić pełnego wyniku Spamhaus`;
  if (zone === "multi.surbl.org" || zone === "black.uribl.com") return `✅ Brak rekordu (${reason}) · publiczne resolvery mogą być ograniczane przez tę listę`;
  return `✅ Brak wpisu w odpowiedzi (${reason})`;
}
async function checkDnsbl(qname: string, zone: string): Promise<DnsblResult> {
  const d = await doh(qname, "A");
  if (!d) return { state: "unavailable", codes: [], details: [], reason: "brak odpowiedzi od resolverów DoH" };
  const answers: any[] = (Array.isArray(d.Answer) ? d.Answer : []).filter((a: any) => Number(a.type) === 1);
  const codes: string[] = uniq<string>(answers.map((a: any) => String(a.data || "").trim()).filter((code: string) => Boolean(code)));
  const resolver = d._resolver;
  const ttls = answers.map((a: any) => Number(a.TTL)).filter((n: number) => Number.isFinite(n) && n >= 0);
  const ttl = ttls.length ? Math.min(...ttls) : undefined;
  const response = d.Status === 3 ? "NXDOMAIN" : d.Status === 0 ? (codes.length ? "A record" : "NODATA") : `DNS status ${d.Status ?? "unknown"}`;
  const errorCodes: string[] = codes.filter((code: string) => /^127\.255\.255\./.test(code) || (zone === "dbl.spamhaus.org" && code === "127.0.1.255") || ((zone === "multi.surbl.org" || zone === "black.uribl.com") && code === "127.0.0.1"));
  if (errorCodes.length) return { state: "unavailable", codes, details: txtValues(await doh(qname, "TXT")), resolver, ttl, response, reason: uniq(errorCodes.map(code => dnsblCodeMeaning(zone, code))).join("; ") };
  if (codes.length) {
    if (codes.some((code: string) => !/^127\./.test(code))) return { state: "unavailable", codes, details: [], resolver, ttl, response, reason: "odpowiedź zawiera adres poza 127.0.0.0/8; wynik odrzucono jako nieoczekiwany" };
    return { state: "listed", codes, details: txtValues(await doh(qname, "TXT")), resolver, ttl, response };
  }
  if (d.Status === 0 || d.Status === 3) return { state: "clear", codes: [], details: [], resolver, ttl, response };
  return { state: "unavailable", codes: [], details: [], resolver, ttl, response, reason: "resolver DNS nie zwrócił poprawnego wyniku" };
}
async function addDnsblIntel(ip: string, hostname: string | undefined, facts: Facts, out: Card[]): Promise<void> {
  const rows: Row[] = [];
  const listed: string[] = [];
  const checked: DnsblResult[] = [];
  rows.push({ k: "Sprawdzany cel", v: `${ip}${hostname ? ` · ${hostname}` : ""}` });
  if (!ip.includes(":")) {
    const octets = ip.split(".").map(Number);
    const valid = octets.length === 4 && octets.every(n => Number.isInteger(n) && n >= 0 && n <= 255);
    const special = valid && (octets[0] === 0 || octets[0] === 10 || octets[0] === 127 || octets[0] >= 224 || (octets[0] === 169 && octets[1] === 254) || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) || (octets[0] === 192 && octets[1] === 168) || (octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127) || (octets[0] === 192 && octets[1] === 0 && octets[2] === 2) || (octets[0] === 198 && (octets[1] === 18 || octets[1] === 19 || (octets[1] === 51 && octets[2] === 100))) || (octets[0] === 203 && octets[1] === 0 && octets[2] === 113));
    if (!valid) rows.push({ k: "IP", v: "⚠️ Nieprawidłowy IPv4 — listy IP nie były sprawdzane." });
    else if (special) rows.push({ k: "IP", v: "ℹ️ Adres prywatny, specjalny lub testowy — reputacja publicznych DNSBL nie ma tu miarodajnego zastosowania." });
    else {
    const reversed = ip.split(".").reverse().join(".");
    const results = await mapLimit(DNSBL_IP_ZONES, 6, async z => ({ z, r: await checkDnsbl(`${reversed}.${z.zone}`, z.zone) }));
    for (const { z, r } of results) {
      checked.push(r);
      if (r.state === "listed") listed.push(z.name);
      const value = r.state === "listed"
        ? `🔴 Wpis: ${r.codes.map(code => `${code} — ${dnsblCodeMeaning(z.zone, code)}`).join("\n")}${r.details.length ? `\nOpis listy: ${r.details.join(" · ")}` : ""}`
        : r.state === "unavailable" ? `⚠️ Nie można potwierdzić: ${r.reason || "brak poprawnej odpowiedzi"}${r.codes.length ? `\nKody: ${r.codes.join(", ")}` : ""}${r.details.length ? `\nInformacja resolvera: ${r.details.join(" · ")}` : ""}`
        : dnsblClearLabel(z.zone, r.response);
      rows.push({ k: `IP · ${z.name}`, v: `${value}${r.ttl !== undefined ? ` · TTL odpowiedzi DNS: ${r.ttl}s` : ""}` });
    }
    }
  } else {
    rows.push({ k: "IP · IPv6", v: "⚪ Nie sprawdzono — skaner wykonuje obecnie zapytania IP tylko dla IPv4. Brak wyniku nie oznacza, że adres IPv6 jest czysty." });
  }
  if (hostname) {
    const domain = hostname.toLowerCase().replace(/\.$/, "");
    const results = await mapLimit(DNSBL_DOMAIN_ZONES, 4, async z => ({ z, r: await checkDnsbl(`${domain}.${z.zone}`, z.zone) }));
    for (const { z, r } of results) {
      checked.push(r);
      if (r.state === "listed") listed.push(`domena: ${z.name}`);
      const value = r.state === "listed"
        ? `🔴 Wpis: ${r.codes.map(code => `${code} — ${dnsblCodeMeaning(z.zone, code)}`).join("\n")}${r.details.length ? `\nOpis listy: ${r.details.join(" · ")}` : ""}`
        : r.state === "unavailable" ? `⚠️ Nie można potwierdzić: ${r.reason || "brak poprawnej odpowiedzi"}${r.codes.length ? `\nKody: ${r.codes.join(", ")}` : ""}${r.details.length ? `\nInformacja resolvera: ${r.details.join(" · ")}` : ""}`
        : dnsblClearLabel(z.zone, r.response);
      rows.push({ k: `Domena · ${z.name}`, v: `${value}${r.ttl !== undefined ? ` · TTL odpowiedzi DNS: ${r.ttl}s` : ""}` });
    }
  } else rows.push({ k: "Domena", v: "Nie podano domeny — sprawdzono tylko adres IP." });
  facts.dnsblListed = listed;
  if (listed.length) addRisk(facts, `Blacklist×${listed.length}`);
  const unavailable = checked.filter(result => result.state === "unavailable").length;
  rows.unshift({ k: "Podsumowanie", v: `${listed.length} wpisów · ${checked.length - unavailable - listed.length} odpowiedzi bez wpisu · ${unavailable} list niedostępnych lub nierozstrzygniętych` });
  rows.splice(1, 0, { k: "Sprawdzono", v: `${checked.length} list · ${new Intl.DateTimeFormat("pl-PL", { dateStyle: "medium", timeStyle: "short" }).format(new Date())}` });
  rows.push({ k: "Resolver", v: uniq(checked.map(result => result.resolver).filter(Boolean) as string[]).join(" · ") || "Google Public DNS / Cloudflare DNS przez DNS-over-HTTPS" });
  rows.push({ k: "Jak czytać wynik", v: "DNSBL to listy reputacyjne używane głównie przy filtrowaniu poczty. Wpis IP nie oznacza automatycznie, że strona WWW jest złośliwa. „Brak wpisu” opisuje odpowiedź resolvera, a nie gwarancję czystości; część list blokuje wspólne publiczne resolvery. Kody błędu i odmowy są oznaczane jako nierozstrzygnięte." });
  rows.push({ k: "Lista pominięta", v: "SORBS nie jest liczone jako czyste — operator wyłączył usługę w czerwcu 2024 r." });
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
  const versions = (facts.technologies || []).filter(t => t.version).map(t => `${t.name} ${t.version}`);
  const rows: Row[] = [
    { k: "Porty", v: ports.map(label).join(", ") },
    { k: "Liczba portów", v: String(ports.length) },
    { k: "Web", v: urls.length ? webHtml : "brak typowych portów HTTP", html: urls.length > 0 },
    { k: "Zdalny dostęp", v: remote.map(label).join(", ") || "—" },
    { k: "Bazy / cache", v: databases.map(label).join(", ") || "—" },
    { k: "Ryzykowne", v: risky.length ? `🔴 ${risky.map(label).join(", ")}` : "✅ brak" },
  ];
  if (versions.length) rows.push({ k: "Wersje aplikacji", v: versions.slice(0, 20).join(", ") });
  if (facts.cves?.length) rows.push({ k: "CVE (łącznie)", v: `${facts.cves.length}${facts.cpeCveCount ? ` · z CPE: ${facts.cpeCveCount}` : ""}` });
  rows.push({ k: "Wniosek", v: risky.length ? "Sprawdź ekspozycję wymienionych usług i ich wersje" : "Brak typowo ryzykownych portów" });
  out.push({ title: "🚪 Otwarte porty — interpretacja", rows });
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
/** Wykrywa CISA KEV na podstawie rekordu CVE z CIRCL (ADP „kev” / dopisek „added to CISA KEV”). */
function detectKev(record: any): boolean {
  if (!record) return false;
  try {
    const s = JSON.stringify(record).toLowerCase();
    return /"type"\s*:\s*"kev"/.test(s) || s.includes("added to cisa kev");
  } catch { return false; }
}
function parseCveOrgRecord(id: string, rec: any): CveMeta | null {
  const cna = rec?.containers?.cna;
  if (!cna) return null;
  const metrics = [...(cna.metrics || []), ...(Array.isArray(rec?.containers?.adp) ? rec.containers.adp.flatMap((a: any) => a.metrics || []) : [])];
  const cvss = parseCnaCvss(metrics);
  const description = (cna.descriptions || []).find((x: any) => x.lang === "en")?.value || (cna.descriptions || [])[0]?.value || "";
  const cwe = (cna.problemTypes || []).flatMap((p: any) => p.descriptions || []).map((x: any) => x.cweId || x.description).find(Boolean);
  return {
    id, cvss: cvss.score, severity: cvss.severity, title: cna.title || description.slice(0, 220),
    description, cwe, published: rec?.cveMetadata?.datePublished,
    refs: (cna.references || []).map((r: any) => r.url).filter(Boolean),
    kev: detectKev(rec),
  };
}
async function addCveEnrichment(facts: Facts, out: Card[]): Promise<void> {
  const cves = uniq((facts.cves || []).filter(c => /^CVE-\d{4}-\d+$/i.test(c)).map(c => c.toUpperCase())).slice(0, CONFIG.CVE_LIMIT);
  if (!cves.length) return;
  const epssResp = await getJson(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cves.join(","))}`);
  const epssMap = new Map<string, any>();
  for (const item of epssResp?.data || []) epssMap.set(String(item.cve).toUpperCase(), item);
  const sorted = cves.slice().sort((a, b) => Number(epssMap.get(b)?.epss || 0) - Number(epssMap.get(a)?.epss || 0));
  // CIRCL: rekord CVE dla każdego ID — daje KEV, CVSS, opis i referencje bez klucza i z CORS.
  const circlMap = new Map<string, CveMeta>();
  await mapLimit(cves, 4, async (id) => {
    const rec = await getJson(`https://cve.circl.lu/api/vulnerability/${encodeURIComponent(id)}`);
    const parsed = parseCveOrgRecord(id, rec);
    if (parsed) circlMap.set(id, parsed);
    return null;
  });
  const detailedIds = sorted.slice(0, CONFIG.CVE_DETAIL_LIMIT);
  const details = await mapLimit(detailedIds, 2, async (id) => {
    const nvd = await getJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`);
    const kev = circlMap.get(id)?.kev || false;
    const vuln = nvd?.vulnerabilities?.[0]?.cve;
    if (vuln) {
      const cvss = parseNvdCvss(vuln.metrics);
      const description = (vuln.descriptions || []).find((x: any) => x.lang === "en")?.value || "";
      const cwe = (vuln.weaknesses || []).flatMap((w: any) => w.description || []).map((x: any) => x.value).find(Boolean);
      return { id, cvss: cvss.score, severity: cvss.severity, title: description.slice(0, 220), description, cwe, published: vuln.published, refs: (vuln.references || []).map((r: any) => r.url).filter(Boolean), kev } as CveMeta;
    }
    const parsedCircl = circlMap.get(id);
    if (parsedCircl) return parsedCircl;
    // Ostatnia deska ratunku: CVE.org (MITRE CVE Services) — publiczne, bez klucza.
    const cveorg = await getJson(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(id)}`);
    return parseCveOrgRecord(id, cveorg) || ({ id, kev } as CveMeta);
  });
  const detailMap = new Map(details.filter(Boolean).map(item => [item.id.toUpperCase(), item]));
  const all: CveMeta[] = cves.map(id => {
    const epss = epssMap.get(id);
    return { ...(detailMap.get(id) || circlMap.get(id) || { id }), id, epss: epss ? Number(epss.epss) : undefined, percentile: epss ? Number(epss.percentile) : undefined };
  });
  all.sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0) || (b.epss || 0) - (a.epss || 0) || (b.cvss || 0) - (a.cvss || 0));
  facts.cveDetails = all;
  facts.kevCves = all.filter(c => c.kev).map(c => c.id);
  const best = all.find(c => c.epss !== undefined);
  if (best?.epss !== undefined) { facts.epssMax = best.epss; facts.epssCve = best.id; }
  const rows: Row[] = [];
  if (facts.kevCves.length) rows.push({ k: "🔥 CISA KEV", v: `${facts.kevCves.length} aktywnie wykorzystywanych: ${facts.kevCves.join(", ")}` });
  if (best?.epss !== undefined) rows.push({ k: "Najwyższy EPSS", v: `${best.id} — ${(best.epss * 100).toFixed(2)}%` });
  for (const cve of all) {
    const bits: string[] = [];
    if (cve.kev) bits.push("🔥 KEV");
    if (cve.cvss !== undefined) bits.push(`CVSS ${cve.cvss}${cve.severity ? ` ${cve.severity}` : ""}`);
    if (cve.epss !== undefined) bits.push(`EPSS ${(cve.epss * 100).toFixed(2)}%${cve.percentile !== undefined ? ` (p${(cve.percentile * 100).toFixed(1)})` : ""}`);
    if (cve.cwe) bits.push(String(cve.cwe).slice(0, 60));
    const suffix = cve.title ? ` — ${cve.title}` : "";
    rows.push({ k: cve.id, v: `${bits.join(" · ")}${suffix}`.slice(0, 600) || "—" });
  }
  out.push({ title: "🎯 CVE — priorytetyzacja (CVSS / EPSS / KEV)", rows });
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
  const types = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SOA", "DS", "DNSKEY"];
  const answers = await Promise.all(types.map(t => doh(hostname, t)));
  const dnsRows: Row[] = [];
  const noData: string[] = [];
  const unavailable: string[] = [];
  const typeCodes: Record<string, number> = { A: 1, AAAA: 28, CNAME: 5, MX: 15, TXT: 16, NS: 2, CAA: 257, SOA: 6, DS: 43, DNSKEY: 48 };
  const statusNames: Record<number, string> = { 0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED" };
  const ttl = (a: any) => {
    const seconds = Number(a.TTL);
    if (!Number.isFinite(seconds)) return "";
    const human = seconds >= 86400 ? `${(seconds / 86400).toFixed(seconds % 86400 ? 1 : 0)} d` : seconds >= 3600 ? `${(seconds / 3600).toFixed(seconds % 3600 ? 1 : 0)} h` : seconds >= 60 ? `${(seconds / 60).toFixed(seconds % 60 ? 1 : 0)} min` : `${seconds} s`;
    return ` · cache ${human} (${seconds} s)`;
  };
  const dnssecInfo = answers.find(r => r)?.AD === true ? "AD: resolver potwierdził podpis DNSSEC" : "AD: resolver nie potwierdził podpisu DNSSEC";
  const meta = answers.find(r => r);
  const rcode = meta ? (statusNames[Number(meta.Status)] || `DNS status ${meta.Status}`) : "brak odpowiedzi";
  const resolvers = uniq(answers.map(r => r?._resolver).filter(Boolean));
  const dnsTargets: string[] = [];
  for (let i = 0; i < types.length; i++) {
    const type = types[i];
    const response = answers[i];
    const records = (response?.Answer || []).filter((a: any) => Number(a.type) === typeCodes[type] && Boolean(a.data));
    const vals = records.map((a: any) => {
      const data = String(a.data).trim();
      let detail = data;
      if (type === "MX") {
        const m = /^(\d+)\s+(.+)$/.exec(data);
        if (m) {
          const target = m[2].replace(/\.$/, "");
          detail = `priorytet ${m[1]} · host ${target}`;
          dnsTargets.push(target);
        }
      } else if (type === "NS" || type === "CNAME") {
        detail = data.replace(/\.$/, "");
        dnsTargets.push(detail);
      }
      else if (type === "CAA") {
        const m = /^(\d+)\s+(\S+)\s+"?([^\"]+)"?$/.exec(data);
        if (m) detail = `${m[2]} · ${m[3]} · flaga ${m[1]}${Number(m[1]) & 128 ? " · bit krytyczny" : ""}`;
      } else if (type === "SOA") {
        const p = data.split(/\s+/);
        if (p.length >= 7) detail = `primary ${p[0].replace(/\.$/, "")} · kontakt ${p[1].replace(/\.$/, "")} · serial ${p[2]} · refresh ${p[3]} s · retry ${p[4]} s · expire ${p[5]} s · minimum ${p[6]} s`;
      } else if (type === "DS") {
        const p = data.split(/\s+/);
        if (p.length >= 4) detail = `key tag ${p[0]} · alg ${p[1]} · digest typ ${p[2]} · ${p[3]}`;
      } else if (type === "DNSKEY") {
        const p = data.split(/\s+/);
        if (p.length >= 4) {
          const alg: Record<string, string> = { "8": "RSA/SHA-256", "10": "RSA/SHA-512", "13": "ECDSA P-256/SHA-256", "14": "ECDSA P-384/SHA-384", "15": "Ed25519", "16": "Ed448" };
          const role = Number(p[0]) & 1 ? "KSK / Zone Key" : "ZSK / Zone Key";
          detail = `${role} · ${alg[p[2]] || `algorytm ${p[2]}`} · klucz publiczny ${p[3].length} znaków base64`;
        }
      } else if (type === "TXT") detail = decodeTxtData(data);
      const owner = String(a.name || "").replace(/\.$/, "");
      const ownerInfo = owner && owner.toLowerCase() !== hostname.toLowerCase() ? ` · właściciel: ${owner}` : "";
      return { detail: `${detail}${ownerInfo}${ttl(a)}` };
    });
    if (vals.length) vals.forEach((value: { detail: string }, index: number) => dnsRows.push({
      k: `${type}${vals.length > 1 ? ` · ${index + 1}/${vals.length}` : ""}`,
      v: value.detail,
    }));
    else if (!response) unavailable.push(type);
    else if (response.Status === 0) noData.push(type);
    else dnsRows.push({ k: type, v: `${statusNames[Number(response.Status)] || `DNS status ${response.Status}`}${response.Comment ? ` · ${String(response.Comment).slice(0, 180)}` : ""}` });
    if (type === "NS" && records.length && !facts.nameservers?.length) {
      const ns = records.map((a: any) => String(a.data || "").replace(/\.$/, "")).filter(Boolean);
      facts.nameservers = ns;
      facts.dnsProvider = detectDnsProvider(ns);
    }
  }
  if (noData.length) dnsRows.push({ k: "Brak rekordu", v: `${noData.join(", ")} · odpowiedź NOERROR (brak danych tego typu)` });
  if (unavailable.length) dnsRows.push({ k: "Brak odpowiedzi", v: `${unavailable.join(", ")} · resolver nie zwrócił odpowiedzi` });
  const resolverFlags: string[] = [];
  if (meta?.RA) resolverFlags.push("resolver obsługuje rekurencję");
  if (meta?.AD) resolverFlags.push("odpowiedź DNSSEC zweryfikowana (AD)");
  if (dnsRows.length) {
    dnsRows.unshift({ k: "Odpowiedź resolvera", v: `${rcode} · ${resolvers.join(" + ") || "brak resolvera"}${resolverFlags.length ? ` · ${resolverFlags.join(" · ")}` : ` · ${dnssecInfo}`}` });
    dnsRows.unshift({ k: "Badana nazwa", v: hostname });
    out.push({ title: "🌐 DNS — rekordy domeny", rows: dnsRows });
  }
  const mailAndNsHosts = uniq(dnsTargets.map(h => h.replace(/\.$/, "").toLowerCase())).filter(h => h && h !== hostname).slice(0, 10);
  if (mailAndNsHosts.length) {
    const resolved = await mapLimit(mailAndNsHosts, 5, async host => {
      const [a, aaaa] = await Promise.all([doh(host, "A"), doh(host, "AAAA")]);
      const ips = uniq([...(a?.Answer || []).filter((r: any) => Number(r.type) === 1).map((r: any) => String(r.data)), ...(aaaa?.Answer || []).filter((r: any) => Number(r.type) === 28).map((r: any) => String(r.data))]);
      return { host, ips };
    });
    const hostRows = resolved.filter(r => r.ips.length).map(r => ({ k: r.host, v: r.ips.join(" · ") }));
    if (hostRows.length) out.push({ title: "🧭 DNS — adresy hostów MX / NS / CNAME", rows: hostRows });
  }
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
type SpfTree = { domains: string[]; records: Record<string, string>; lookupTerms: number; unresolved: string[]; multiple: string[]; missing: string[]; unavailable: string[]; cycles: string[]; capped: boolean };
function rsaDkimModulusBits(base64: string): number | undefined {
  try {
    const bytes = Uint8Array.from(atob(base64.replace(/\s+/g, "")), c => c.charCodeAt(0));
    let offset = 0;
    const readLength = (): number => {
      const first = bytes[offset++];
      if (first === undefined) throw new Error("DER length missing");
      if ((first & 0x80) === 0) return first;
      const count = first & 0x7f;
      if (!count || count > 4 || offset + count > bytes.length) throw new Error("DER length invalid");
      let length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + bytes[offset++];
      return length;
    };
    if (bytes[offset++] !== 0x30) return undefined;
    const sequenceLength = readLength();
    if (sequenceLength > bytes.length - offset || bytes[offset++] !== 0x02) return undefined;
    const modulusLength = readLength();
    if (!modulusLength || modulusLength > bytes.length - offset) return undefined;
    const integerEnd = offset + modulusLength;
    while (offset < integerEnd - 1 && bytes[offset] === 0) offset++;
    const firstByte = bytes[offset];
    const remainingBytes = integerEnd - offset;
    if (firstByte === undefined || remainingBytes <= 0) return undefined;
    return (remainingBytes - 1) * 8 + Math.floor(Math.log2(firstByte)) + 1;
  } catch { return undefined; }
}
async function inspectSpfTree(domain: string, rootRecords?: string[], rootAvailable = true): Promise<SpfTree> {
  const result: SpfTree = { domains: [], records: {}, lookupTerms: 0, unresolved: [], multiple: [], missing: [], unavailable: [], cycles: [], capped: false };
  const cache = new Map<string, Promise<{ records: string[]; available: boolean }>>();
  const readRecords = (host: string) => {
    const key = host.toLowerCase();
    if (!cache.has(key)) cache.set(key, doh(host, "TXT").then(r => ({ records: txtValues(r).filter(v => /^v=spf1(?:\s|$)/i.test(v)), available: Boolean(r && [0, 3].includes(Number(r.Status))) })));
    return cache.get(key)!;
  };
  if (rootRecords) cache.set(domain.toLowerCase(), Promise.resolve({ records: rootRecords, available: rootAvailable }));
  let visits = 0;
  const walk = async (host: string, path: string[], depth: number): Promise<number> => {
    const normalized = host.toLowerCase().replace(/\.$/, "");
    if (path.includes(normalized)) { result.cycles.push(`${path.join(" → ")} → ${normalized}`); return 0; }
    if (depth > 8 || visits >= 25) { result.capped = true; return 0; }
    visits++;
    result.domains.push(normalized);
    const lookup = await readRecords(normalized);
    if (!lookup.available) { result.unavailable.push(normalized); return 0; }
    if (!lookup.records.length && path.length) result.missing.push(normalized);
    if (lookup.records.length !== 1) {
      if (lookup.records.length > 1) result.multiple.push(`${normalized}: ${lookup.records.length} rekordy SPF`);
      return 0;
    }
    result.records[normalized] = lookup.records[0];
    const terms = lookup.records[0].trim().split(/\s+/).slice(1);
    let count = 0;
    const references: string[] = [];
    const nextPath = [...path, normalized];
    for (const raw of terms) {
      const term = raw.replace(/^[+\-~?]/, "");
      if (/^(?:a(?=$|[:/])|mx(?=$|[:/])|ptr(?=$|:)|exists:|include:)/i.test(term) || /^redirect=/i.test(term)) count++;
      const reference = /^(?:include:|redirect=)(.+)$/i.exec(term)?.[1];
      if (!reference) continue;
      if (/%\{/.test(reference)) { result.unresolved.push(`${normalized}: ${reference} (makro SPF)`); continue; }
      if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$/i.test(reference)) {
        result.unresolved.push(`${normalized}: ${reference} (niepoprawna nazwa)`);
        continue;
      }
      references.push(reference);
    }
    const nestedCounts = await Promise.all(references.map(reference => walk(reference, nextPath, depth + 1)));
    return count + nestedCounts.reduce((sum, childCount) => sum + childCount, 0);
  };
  result.lookupTerms = await walk(domain, [], 0);
  result.domains = uniq(result.domains);
  result.unresolved = uniq(result.unresolved);
  result.multiple = uniq(result.multiple);
  result.missing = uniq(result.missing);
  result.unavailable = uniq(result.unavailable);
  result.cycles = uniq(result.cycles);
  return result;
}
async function addEmailSecurityIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  // DKIM selectors are not enumerable; this is a broad, explicitly limited
  // dictionary probe. A miss does not prove that the domain has no DKIM.
  const dkimSelectors = ["default", "google", "selector1", "selector2", "selector3", "selector2023", "selector2024", "selector2025", "selector2026", "k1", "k2", "k3", "mail", "email", "dkim", "dkim1", "dkim2", "s1", "s2", "s3", "smtp", "sendgrid", "amazonses", "mandrill", "cm", "zoho", "protonmail", "m1", "m2", "mx", "key1", "key2", "hs1", "hs2", "hubspot", "zendesk1", "zendesk2", "mailjet", "postmark", "sparkpost", "em", "d", "google1", "google2", "everlytickey1", "everlytickey2"];
  const [txt, dmarcResp, bimiResp, mtaStsResp, tlsRptResp, dnskeyResp, dsResp, mailMxResp, dkimResults] = await Promise.all([
    doh(hostname, "TXT"),
    doh(`_dmarc.${hostname}`, "TXT"),
    doh(`default._bimi.${hostname}`, "TXT"),
    doh(`_mta-sts.${hostname}`, "TXT"),
    doh(`_smtp._tls.${hostname}`, "TXT"),
    doh(hostname, "DNSKEY"),
    doh(hostname, "DS"),
    doh(hostname, "MX"),
    mapLimit(dkimSelectors, 6, async sel => ({ sel, response: await doh(`${sel}._domainkey.${hostname}`, "TXT") })),
  ]);
  const dnsReadable = (response: any) => Boolean(response && [0, 3].includes(Number(response.Status)));
  const spfRecords = txtValues(txt).filter(v => /^v=spf1(?:\s|$)/i.test(v));
  const spf = spfRecords[0];
  const dmarcCandidates = txtValues(dmarcResp).filter(v => /^v=DMARC1(?:;|$)/i.test(v));
  const dmarc = dmarcCandidates.find(v => /^v=DMARC1(?:;|$)/.test(v));
  const bimi = txtValues(bimiResp).find(v => /^v=BIMI1/i.test(v));
  const mtaSts = txtValues(mtaStsResp).find(v => /^v=STSv1(?:;|$)/.test(v));
  const tlsRptCandidates = txtValues(tlsRptResp).filter(v => /^v=TLSRPTv1(?:;|$)/.test(v));
  const tlsRpt = tlsRptCandidates[0];
  const dnskeys = (dnskeyResp?.Answer || []).filter((a: any) => Number(a.type) === 48);
  const dsRecords = (dsResp?.Answer || []).filter((a: any) => Number(a.type) === 43);
  const mxRecords = (mailMxResp?.Answer || []).filter((a: any) => Number(a.type) === 15).map((a: any) => {
    const m = /^(\d+)\s+(.+)$/.exec(String(a.data || ""));
    return m ? { priority: Number(m[1]), host: m[2].replace(/\.$/, ""), ttl: a.TTL } : undefined;
  }).filter(Boolean) as Array<{ priority: number; host: string; ttl?: number }>;
  let implicitMxAddresses: string[] = [];
  if (!mxRecords.length && mailMxResp?.Status === 0) {
    const [a, aaaa] = await Promise.all([doh(hostname, "A"), doh(hostname, "AAAA")]);
    implicitMxAddresses = uniq([...(a?.Answer || []).filter((r: any) => Number(r.type) === 1).map((r: any) => String(r.data)), ...(aaaa?.Answer || []).filter((r: any) => Number(r.type) === 28).map((r: any) => String(r.data))]);
  }
  const mxHosts = uniq(mxRecords.length ? mxRecords.map(r => r.host) : implicitMxAddresses.length ? [hostname] : []);
  const [mxTlsaResults, mxAddressResults] = await Promise.all([
    mapLimit(mxHosts, 5, async host => ({ host, response: await doh(`_25._tcp.${host}`, "TLSA") })),
    mapLimit(mxHosts, 5, async host => {
      const [a, aaaa] = await Promise.all([doh(host, "A"), doh(host, "AAAA")]);
      return { host, ips: uniq([...(a?.Answer || []).filter((r: any) => Number(r.type) === 1).map((r: any) => String(r.data)), ...(aaaa?.Answer || []).filter((r: any) => Number(r.type) === 28).map((r: any) => String(r.data))]) };
    }),
  ]);
  const mailTlsaRecords = mxTlsaResults.flatMap(r => (r.response?.Answer || []).filter((a: any) => Number(a.type) === 52).map((a: any) => ({ host: r.host, data: String(a.data || ""), ttl: a.TTL, dnssec: Boolean(r.response?.AD) })));
  const spfMechanisms = spf ? spf.split(/\s+/).slice(1) : [];
  const spfTree = await inspectSpfTree(hostname, spfRecords, Boolean(txt && [0, 3].includes(Number(txt.Status))));
  const spfAll = spfMechanisms.find(m => /^[+\-~?]?all$/i.test(m));
  const spfQualifier = spfAll?.[0] && /[+\-~?]/.test(spfAll[0]) ? spfAll[0] : "+";
  const spfPolicy = spf ? (spfAll ? ({ "+": "PASS — jawne dozwolenie", "-": "FAIL — odrzucaj", "~": "SOFTFAIL — oznacz jako podejrzane", "?": "NEUTRAL — bez rozstrzygnięcia" }[spfQualifier]) : "brak mechanizmu all — pozostałe źródła dostają wynik neutralny") : "brak";
  const dmarcTags = new Map<string, string>();
  const dmarcTagNames: string[] = [];
  if (dmarc) for (const part of dmarc.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) {
      const key = part.slice(0, i).trim();
      dmarcTagNames.push(key);
      dmarcTags.set(key, part.slice(i + 1).trim());
    }
  }
  const duplicateDmarcTags = uniq(dmarcTagNames.filter((key, index) => dmarcTagNames.indexOf(key) !== index));
  const unknownDmarcTags = uniq(dmarcTagNames.filter(key => !["v", "adkim", "aspf", "fo", "np", "p", "psd", "rua", "ruf", "sp", "t"].includes(key)));
  const dmarcPolicy = dmarc ? (dmarcTags.get("p") || "none (domyślnie)") : "brak";
  const invalidDmarcValues = [
    ...(dmarcTags.has("p") && !["none", "quarantine", "reject"].includes(dmarcTags.get("p") || "") ? ["p"] : []),
    ...(["sp", "np"].some(k => dmarcTags.has(k) && !["none", "quarantine", "reject"].includes(dmarcTags.get(k) || "")) ? ["sp/np"] : []),
    ...(dmarcTags.has("t") && !["y", "n"].includes(dmarcTags.get("t") || "") ? ["t"] : []),
    ...(["adkim", "aspf"].some(k => dmarcTags.has(k) && !["r", "s"].includes(dmarcTags.get(k) || "")) ? ["adkim/aspf"] : []),
  ];
  const dmarcUsable = Boolean(dmarc && dmarcCandidates.length === 1 && !duplicateDmarcTags.length && !invalidDmarcValues.length);
  const foundDkim: Array<{ selector: string; value: string; keyType: string; keyBits?: number; ttl?: number; revoked: boolean }> = [];
  const invalidDkim: string[] = [];
  const dkimAnswered = dkimResults.filter(r => dnsReadable(r?.response)).length;
  for (const r of dkimResults) {
    if (!r) continue;
    const recs = txtValues(r.response).filter(v => /(?:^|;)\s*p=/i.test(v));
    for (const value of recs) {
      const keyTags = value.split(";").map(part => part.trim()).filter(Boolean).map(part => {
        const i = part.indexOf("=");
        return (i > 0 ? [part.slice(0, i).trim(), part.slice(i + 1).trim()] : [part.trim(), ""]) as [string, string];
      });
      const duplicateKeyTags = uniq(keyTags.map(([tag]) => tag).filter((tag, index, all) => all.indexOf(tag) !== index));
      if (duplicateKeyTags.length) { invalidDkim.push(`${r.sel}: powtórzone tagi ${duplicateKeyTags.join(", ")}`); continue; }
      const tags = new Map(keyTags);
      const versionTag = tags.get("v");
      const firstTag = value.split(";")[0]?.split("=")[0]?.trim();
      if (versionTag && (versionTag !== "DKIM1" || firstTag !== "v")) { invalidDkim.push(`${r.sel}: niepoprawny tag v`); continue; }
      const keyAlgorithm = tags.get("k") || "rsa";
      const keyType = tags.has("k") ? keyAlgorithm : "rsa (domyślny)";
      const key = tags.get("p") || "";
      if (!key && !tags.has("p")) { invalidDkim.push(`${r.sel}: brak wymaganego tagu p`); continue; }
      if (key && (!/^[A-Za-z0-9+/]+={0,2}$/.test(key) || key.length % 4 === 1)) { invalidDkim.push(`${r.sel}: p nie wygląda na poprawny Base64`); continue; }
      const keyBits = keyAlgorithm.toLowerCase() === "rsa" && key ? rsaDkimModulusBits(key) : undefined;
      const answer = r.response?.Answer?.find((a: any) => Number(a.type) === 16);
      foundDkim.push({ selector: r.sel, value, keyType, keyBits, ttl: answer?.TTL, revoked: !key });
    }
  }
  const dmarcTag = (key: string) => dmarcTags.get(key);
  const dmarcReporting = [dmarcTag("rua") ? `rua=${dmarcTag("rua")}` : "", dmarcTag("ruf") ? `ruf=${dmarcTag("ruf")}` : ""].filter(Boolean).join(" · ");
  const dmarcAlignment = `adkim=${dmarcTag("adkim") || "r (domyślnie)"} · aspf=${dmarcTag("aspf") || "r (domyślnie)"}`;
  const dnssecAd = Boolean(dnskeyResp?.AD || dsResp?.AD);
  const dnssecStatus = dnssecAd ? "zweryfikowane przez resolver (flaga AD)" : (dsRecords.length || dnskeys.length) ? "rekordy są, ale resolver nie potwierdził AD" : (!dnskeyResp || !dsResp) ? "brak odpowiedzi DNS" : "brak DS/DNSKEY — domena może nie być podpisana";
  const mtaPolicy = await getText(`https://mta-sts.${hostname}/.well-known/mta-sts.txt`);
  const mtaFields = mtaPolicy?.split(/\r?\n/).map(s => s.trim()).filter(Boolean) || [];
  const mtaMode = mtaFields.find(s => /^mode:/i.test(s))?.split(":").slice(1).join(":").trim();
  const mtaMx = mtaFields.filter(s => /^mx:/i.test(s)).map(s => s.slice(s.indexOf(":") + 1).trim());
  const mtaMaxAge = mtaFields.find(s => /^max_age:/i.test(s))?.split(":").slice(1).join(":").trim();
  const mtaVersion = mtaFields.find(s => /^version:/i.test(s))?.split(":").slice(1).join(":").trim();
  const mtaId = mtaSts?.split(";").map(s => s.trim()).find(s => /^id=/i.test(s))?.slice(3).trim();
  const mtaPolicyIssues: string[] = [];
  if (mtaSts && !/;\s*id=[^;\s]+/i.test(mtaSts)) mtaPolicyIssues.push("rekord DNS nie ma id");
  if (mtaPolicy) {
    if (mtaVersion !== "STSv1") mtaPolicyIssues.push("brak poprawnego version: STSv1");
    if (!/^(enforce|testing|none)$/.test(mtaMode || "")) mtaPolicyIssues.push("brak poprawnego mode");
    if (!mtaMaxAge || !/^\d+$/.test(mtaMaxAge) || Number(mtaMaxAge) > 31557600) mtaPolicyIssues.push("max_age poza zakresem lub brak");
    if (mtaMode !== "none" && !mtaMx.length) mtaPolicyIssues.push("brak wymaganego mx");
    if (mtaMx.some(pattern => pattern.includes("*") && !/^\*\.[a-z0-9.-]+$/i.test(pattern))) mtaPolicyIssues.push("niepoprawny wildcard w mx");
    if ((mxRecords.length || implicitMxAddresses.length) && mtaMx.length) {
      const matches = (host: string, pattern: string) => {
        const h = host.toLowerCase().replace(/\.$/, "");
        const p = pattern.toLowerCase().replace(/\.$/, "");
        if (!p.startsWith("*.")) return h === p;
        const suffix = p.slice(2);
        return h.endsWith(`.${suffix}`) && h.split(".").length === suffix.split(".").length + 1;
      };
      const actualMxHosts = mxRecords.length ? mxRecords.map(r => r.host) : implicitMxAddresses.length ? [hostname] : [];
      const missed = actualMxHosts.filter(host => !mtaMx.some(pattern => matches(host, pattern)));
      if (missed.length) mtaPolicyIssues.push(`MX poza polityką: ${missed.join(", ")}`);
    }
  }
  facts.spfPolicy = spfPolicy;
  facts.dmarcPolicy = dmarcPolicy;
  facts.dkimSelectors = foundDkim.filter(r => !r.revoked).map(r => `${r.selector} (${r.keyType}${r.keyBits ? ` ${r.keyBits} bit` : ""})`);
  const dkimFound = foundDkim.some(r => !r.revoked);
  const hasDmarcEnforcement = dmarcUsable && /^(reject|quarantine)$/i.test(dmarcPolicy) && dmarcTag("t") !== "y";
  facts.emailSecurity = (!dnsReadable(txt) || !dnsReadable(dmarcResp)) ? "Niepełne dane DNS" : (!dmarcUsable || !spf) ? "Wymaga poprawy" : (!hasDmarcEnforcement || !dkimFound || !mtaSts || !mtaPolicy || mtaPolicyIssues.length > 0 || !spfAll || spfQualifier === "+") ? "Częściowa ochrona" : "Podstawowe mechanizmy wykryte";
  if ((dnsReadable(dmarcResp) && !dmarc) || (dmarc && /^(none|brak)/i.test(dmarcPolicy))) addRisk(facts, dmarc ? "DMARC none" : "DMARC brak");
  if (dnsReadable(txt) && !spf) addRisk(facts, "SPF brak");
  if (spfAll && spfQualifier === "+") addRisk(facts, "SPF +all");
  const rows: Row[] = [
    { k: "Cel", v: hostname },
    { k: "SPF — werdykt", v: !spf ? (dnsReadable(txt) ? "Nie znaleziono rekordu SPF" : "Nie udało się wiarygodnie odczytać TXT") : `${spfPolicy} · mechanizm końcowy: ${spfAll || "brak"}` },
  ];
  if (spf) {
    rows.push({ k: "SPF — rekord", v: spf });
    const mechanismNames: Record<string, string> = { all: "all (domyślna decyzja dla pozostałych nadawców)", a: "a (adresy A/AAAA domeny)", mx: "mx (adresy serwerów MX)", include: "include (delegowana polityka SPF)", ip4: "ip4 (sieć IPv4)", ip6: "ip6 (sieć IPv6)", exists: "exists (dynamiczne sprawdzenie A)", ptr: "ptr (reverse DNS; mechanizm odradzany)", redirect: "redirect (przekazanie całej oceny SPF)" };
    const readableMechanisms = spfMechanisms.map(m => {
      const term = m.replace(/^[+\-~?]/, "");
      const kind = term.includes(":") ? term.slice(0, term.indexOf(":")) : term.includes("=") ? term.slice(0, term.indexOf("=")) : term.split(/[/:]/)[0];
      return `${m} — ${mechanismNames[kind.toLowerCase()] || "mechanizm SPF"}`;
    });
    rows.push({ k: "SPF — mechanizmy", v: readableMechanisms.join(" · ") || "brak mechanizmów" });
    rows.push({ k: "SPF — limit DNS", v: `${spfTree.lookupTerms} zapytań powodujących lookup w odczytanym drzewie (górne oszacowanie; limit SPF wynosi 10). Obejmuje znalezione include/redirect, ale wynik zależy od IP nadawcy.` });
    if (spfTree.lookupTerms > 10) rows.push({ k: "SPF — błąd limitu", v: "Oszacowany łańcuch przekracza limit 10 zapytań DNS SPF; może to powodować permerror podczas sprawdzania nadawcy." });
    else if (spfTree.lookupTerms === 10) rows.push({ k: "SPF — ostrzeżenie", v: "Oszacowanie dochodzi do limitu 10 zapytań DNS SPF; każda nieuwzględniona gałąź może wywołać permerror." });
    if (spfTree.domains.length > 1) rows.push({ k: "SPF — include / redirect", v: spfTree.domains.join(" → ") });
    for (const [domain, record] of Object.entries(spfTree.records).filter(([domain]) => domain !== hostname.toLowerCase())) rows.push({ k: `SPF — rekord ${domain}`, v: record });
    if (spfTree.missing.length) rows.push({ k: "SPF — brak rekordu w łańcuchu", v: spfTree.missing.join(", ") });
    if (spfTree.unavailable.length) rows.push({ k: "SPF — niepełny odczyt", v: `Nie udało się odczytać TXT: ${spfTree.unavailable.join(", ")}` });
    if (spfTree.unresolved.length) rows.push({ k: "SPF — nierozwinięte cele", v: spfTree.unresolved.join(" · ") });
    if (spfTree.multiple.length) rows.push({ k: "SPF — błędne cele", v: spfTree.multiple.join(" · ") });
    if (spfTree.cycles.length) rows.push({ k: "SPF — cykl", v: spfTree.cycles.join(" · ") });
    if (spfTree.capped) rows.push({ k: "SPF — limit analizy", v: "Rozwinięcie zatrzymano po 25 domenach lub 8 poziomach zagnieżdżenia; dalsza część łańcucha nie została sprawdzona." });
    if (spfRecords.length > 1) rows.push({ k: "SPF — błąd", v: `Wykryto ${spfRecords.length} rekordy SPF. Odbiorcy zwykle traktują wiele rekordów SPF jako permerror; należy opublikować jeden.` });
  }
  rows.push({ k: "MX — serwery odbiorcze", v: mxRecords.length ? mxRecords.map(mx => `priorytet ${mx.priority}: ${mx.host}${mx.ttl != null ? ` (TTL ${mx.ttl}s)` : ""}`).join(" · ") : !dnsReadable(mailMxResp) ? "Nie udało się wiarygodnie odczytać MX" : implicitMxAddresses.length ? `Brak jawnych MX; używany jest implicit MX ${hostname}: ${implicitMxAddresses.join(", ")}` : "Brak jawnych MX i brak adresu A/AAAA dla implicit MX." });
  for (const mx of mxRecords) {
    const ips = mxAddressResults.find(r => r.host === mx.host)?.ips || [];
    rows.push({ k: `MX — ${mx.host}`, v: `priorytet ${mx.priority}${ips.length ? ` · A/AAAA: ${ips.join(", ")}` : " · brak znalezionych A/AAAA"}` });
  }
  if (!mxRecords.length && implicitMxAddresses.length) rows.push({ k: `Implicit MX — ${hostname}`, v: `A/AAAA: ${implicitMxAddresses.join(", ")}` });
  rows.push({ k: "DMARC — polityka", v: !dmarc ? (!dnsReadable(dmarcResp) ? `Nie udało się wiarygodnie odczytać _dmarc.${hostname}` : dmarcCandidates.length ? "Znaleziony wpis ma niepoprawną wielkość liter/składnię wersji; DMARC wymaga v=DMARC1 jako pierwszego tagu." : `Nie znaleziono rekordu pod _dmarc.${hostname}`) : `p=${dmarcPolicy} · sp=${dmarcTag("sp") || "dziedziczy p"} · np=${dmarcTag("np") || "dziedziczy sp/p"} · tryb=${dmarcTag("t") === "y" ? "testowy (nie egzekwuje polityki)" : dmarcTag("t") === "n" || !dmarcTag("t") ? "egzekwowanie (domyślnie)" : `nieznana wartość t=${dmarcTag("t")}`}${dmarcUsable ? "" : " · rekord niejednoznaczny lub niepoprawny"}` });
  if (dmarc) {
    rows.push({ k: "DMARC — rekord", v: dmarc });
    rows.push({ k: "DMARC — zgodność", v: dmarcAlignment });
    rows.push({ k: "DMARC — organizacja", v: `psd=${dmarcTag("psd") || "u (domyślnie)"} · fo=${dmarcTag("fo") || "0 (domyślnie)"}` });
    if (dmarcReporting) rows.push({ k: "DMARC — raporty", v: dmarcReporting });
    rows.push({ k: "DMARC — raportowanie", v: dmarcReporting ? "Adresy raportów wykryte; sprawdź, czy skrzynki są obsługiwane i skonfigurowane." : "Brak rua/ruf — domena nie wskazuje odbiorcy raportów DMARC." });
    if (dmarcCandidates.length > 1) rows.push({ k: "DMARC — błąd", v: `Znaleziono ${dmarcCandidates.length} rekordy DMARC; publikuj jeden rekord pod _dmarc.` });
    if (duplicateDmarcTags.length) rows.push({ k: "DMARC — błąd składni", v: `Powtórzone tagi: ${duplicateDmarcTags.join(", ")}` });
    if (invalidDmarcValues.length) rows.push({ k: "DMARC — niepoprawne wartości", v: `Sprawdź tagi: ${invalidDmarcValues.join(", ")}` });
    if (unknownDmarcTags.length) rows.push({ k: "DMARC — nieznane tagi", v: `${unknownDmarcTags.join(", ")} · aktualna specyfikacja każe ignorować nieznane tagi.` });
    if (dmarcTag("pct") !== undefined) rows.push({ k: "DMARC — historyczny tag", v: `pct=${dmarcTag("pct")} jest z poprzedniej wersji i nie jest obsługiwany w aktualnym RFC; test mode wyraża t=y.` });
  }
  rows.push({ k: "DKIM — wykryte selektory", v: foundDkim.length ? `${foundDkim.length} z ${dkimSelectors.length} sprawdzonych` : dkimAnswered ? `Nie znaleziono w ${dkimAnswered}/${dkimSelectors.length} odpowiedziach DNS. Selektorów nie da się wylistować, więc to nie dowodzi braku DKIM.` : `Nie udało się odczytać odpowiedzi dla ${dkimSelectors.length} selektorów.` });
  for (const key of foundDkim) rows.push({ k: `DKIM — ${key.selector}`, v: `${key.revoked ? "klucz odwołany (p= puste)" : `${key.keyType}${key.keyBits ? ` · około ${key.keyBits} bit` : ""}`} · TTL ${key.ttl ?? "?"}s · ${key.value}` });
  if (invalidDkim.length) rows.push({ k: "DKIM — błędne rekordy", v: invalidDkim.join(" · ") });
  rows.push({ k: "BIMI", v: bimi ? `${bimi} · rekord DNS znaleziony pod domyślnym selektorem; logo/VMC nie są tu walidowane.` : !dnsReadable(bimiResp) ? `Nie udało się wiarygodnie odczytać default._bimi.${hostname}` : `Brak rekordu BIMI pod default._bimi.${hostname}` });
  rows.push({ k: "MTA-STS — rekord DNS", v: mtaSts ? `${mtaSts} · id=${mtaId || "brak"}` : !dnsReadable(mtaStsResp) ? `Nie udało się wiarygodnie odczytać _mta-sts.${hostname}` : `Brak rekordu DNS _mta-sts.${hostname}` });
  if (mtaPolicy) rows.push({ k: "MTA-STS — polityka HTTPS", v: mtaFields.join(" · ") });
  if (mtaSts) rows.push({ k: "MTA-STS — zgodność", v: !mtaPolicy ? "Rekord DNS wskazuje politykę, ale pobranie pliku HTTPS nie powiodło się (możliwy brak CORS)." : mtaPolicyIssues.length ? `Wymaga uwagi: ${mtaPolicyIssues.join(" · ")}` : `Pola wymagane rozpoznane; tryb ${mtaMode}, max_age ${mtaMaxAge}s. Sprawdzono dopasowanie MX.` });
  else if (mtaPolicy) rows.push({ k: "MTA-STS — uwaga", v: "Plik polityki istnieje, ale brak rekordu DNS _mta-sts wskazującego politykę; serwery wysyłające nie wykryją tej konfiguracji." });
  const tlsRptTags = new Map((tlsRpt || "").split(";").map(s => s.trim()).filter(Boolean).map(s => {
    const i = s.indexOf("=");
    return i > 0 ? [s.slice(0, i).trim(), s.slice(i + 1).trim()] as [string, string] : [s, ""] as [string, string];
  }));
  const tlsRptUris = (tlsRptTags.get("rua") || "").split(",").map(s => s.trim()).filter(Boolean);
  rows.push({ k: "TLS-RPT", v: tlsRpt ? `${tlsRpt} · miejsca raportów: ${tlsRptUris.join(", ") || "brak wymaganego rua"} · rekord wykryty; skaner nie wysyła testowego raportu.` : !dnsReadable(tlsRptResp) ? `Nie udało się wiarygodnie odczytać _smtp._tls.${hostname}` : `Brak rekordu pod _smtp._tls.${hostname}` });
  if (tlsRpt && !tlsRptUris.length) rows.push({ k: "TLS-RPT — błąd składni", v: "Rekord nie ma wymaganego rua; nie wskazuje miejsca raportowania." });
  if (tlsRptCandidates.length > 1) rows.push({ k: "TLS-RPT — błąd", v: `Wykryto ${tlsRptCandidates.length} rekordy TLS-RPT; zgodnie ze specyfikacją powinien pozostać jeden.` });
  if (mxHosts.length) rows.push({ k: "DANE SMTP — TLSA", v: mailTlsaRecords.length ? mailTlsaRecords.map(r => `${r.host}: ${r.data} · ${r.dnssec ? "DNSSEC AD potwierdzone" : "brak potwierdzenia DNSSEC"} · TTL ${r.ttl ?? "?"}s`).join(" | ") : `Brak TLSA pod _25._tcp dla hostów ${mxHosts.join(", ")}. Brak rekordu nie pozwala wnioskować o błędzie TLS.` });
  rows.push({ k: "DNSSEC", v: `${dnssecStatus} · DS: ${dsRecords.length} · DNSKEY: ${dnskeys.length}` });
  if (dsRecords.length) rows.push({ k: "DS", v: dsRecords.map((a: any) => a.data).join(" | ") });
  if (dnskeys.length) rows.push({ k: "DNSKEY", v: dnskeys.map((a: any) => String(a.data || "")).join(" | ").slice(0, 500) });
  rows.push({ k: "Podsumowanie", v: `${facts.emailSecurity} — ocena orientacyjna na podstawie wykrytych rekordów; skaner nie potwierdza dostarczalności wiadomości ani faktycznego egzekwowania polityk.` });
  rows.push({ k: "Zakres sprawdzenia", v: "Analiza publicznego DNS i pliku MTA-STS. Skaner nie wysyła wiadomości, nie sprawdza nagłówków otrzymanej poczty ani nie nawiązuje połączenia SMTP/STARTTLS z serwerem." });
  const recommendations: string[] = [];
  if (dnsReadable(txt) && !spf) recommendations.push("SPF: zinwentaryzuj wszystkie systemy wysyłające pocztę i opublikuj jeden rekord SPF.");
  else if (spf && !spfAll) recommendations.push("SPF: rozważ dodanie końcowego all po sprawdzeniu wszystkich nadawców; obecny rekord nie określa jawnie wyniku dla pozostałych.");
  if (dnsReadable(dmarcResp) && !dmarc) recommendations.push("DMARC: dodaj poprawny rekord _dmarc; zacznij od monitoringu p=none i skrzynki rua, potem zmieniaj politykę po analizie raportów.");
  else if (dmarc && !dmarcUsable) recommendations.push("DMARC: popraw składnię i zostaw jeden prawidłowy rekord; obecnej polityki nie można wiarygodnie ocenić.");
  else if (dmarc && /^none(?:$|\s|\()/i.test(dmarcPolicy)) recommendations.push("DMARC: p=none tylko monitoruje; analizuj raporty i rozważ stopniowe egzekwowanie po potwierdzeniu poprawnego SPF/DKIM.");
  if (!dkimFound && dkimAnswered) recommendations.push("DKIM: nie wykryto znanych selektorów; sprawdź selektor u dostawcy poczty i zweryfikuj go ręcznie, bo selektorów nie da się enumerować.");
  if (dnsReadable(mtaStsResp) && !mtaSts) recommendations.push("MTA-STS: dodaj rekord _mta-sts i politykę HTTPS, jeśli chcesz wymuszać TLS między serwerami poczty.");
  if (dnsReadable(tlsRptResp) && !tlsRpt) recommendations.push("TLS-RPT: dodaj _smtp._tls z adresem do raportów, aby otrzymywać raporty o problemach z TLS.");
  if (recommendations.length) rows.push({ k: "Co warto zrobić", v: recommendations.join(" · ") });
  out.push({ title: "📧 Poczta domeny — SPF, DMARC, DKIM i TLS", rows });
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
  const rows: Row[] = [{ k: "Domena", v: hostname }];
  const isDocument = (text: string | null): text is string => !!text && !/<html|<!doctype/i.test(text.slice(0, 300));
  const robotDocument = isDocument(robots) ? robots : null;
  const securityDocument = isDocument(security) ? security : null;

  if (robotDocument) {
    const lines = robotDocument.split(/\r?\n/).map(line => line.replace(/\s*#.*$/, "").trim()).filter(Boolean);
    const directives = lines.map(line => {
      const m = /^([a-z-]+)\s*:\s*(.*)$/i.exec(line);
      return m ? { key: m[1].toLowerCase(), value: m[2].trim() } : null;
    }).filter((item): item is { key: string; value: string } => !!item);
    const disallow = directives.filter(item => item.key === "disallow" && item.value).map(item => item.value);
    const allow = directives.filter(item => item.key === "allow" && item.value).map(item => item.value);
    const sitemaps = uniq(directives.filter(item => item.key === "sitemap" && item.value).map(item => item.value));
    const agents = uniq(directives.filter(item => item.key === "user-agent" && item.value).map(item => item.value));
    facts.robotsDisallow = uniq(disallow);
    facts.sitemaps = uniq([...(facts.sitemaps || []), ...sitemaps]);
    const robotsSummary = disallow.length
      ? `${uniq(disallow).length} wskazówek Disallow dla robotów indeksujących`
      : "plik znaleziony; nie zawiera niepustych reguł Disallow";
    rows.push({ k: "🤖 robots.txt", v: `✅ Znaleziony · ${robotsSummary}` });
    rows.push({ k: "Co to oznacza", v: "To wskazówki dla robotów (np. wyszukiwarek), a nie blokada dostępu. Wymienione ścieżki mogą być nadal publicznie dostępne." });
    if (agents.length) rows.push({ k: "Reguły dla robotów", v: agents.slice(0, 20).join(", ") });
    if (disallow.length) rows.push({ k: "Pomijane ścieżki", v: uniq(disallow).slice(0, 30).join("\n") });
    if (allow.length) rows.push({ k: "Jawnie dozwolone ścieżki", v: uniq(allow).slice(0, 20).join("\n") });
    if (sitemaps.length) rows.push({ k: "Mapy witryny", v: sitemaps.slice(0, 10).join("\n") });
    const crawlDelay = directives.filter(item => item.key === "crawl-delay" && item.value).map(item => item.value);
    if (crawlDelay.length) rows.push({ k: "Opóźnienie indeksowania", v: `${uniq(crawlDelay).join(", ")} s` });
  } else {
    rows.push({ k: "🤖 robots.txt", v: "⚪ Nie znaleziono czytelnego pliku; może nie istnieć albo serwer/proxy nie udostępnił jego treści." });
  }

  if (securityDocument) {
    const fields = new Map<string, string[]>();
    for (const line of securityDocument.split(/\r?\n/)) {
      const clean = line.trim();
      const m = /^([a-z][a-z-]*)\s*:\s*(.*?)\s*$/i.exec(clean);
      if (m && m[2]) {
        const key = m[1].toLowerCase();
        const values = fields.get(key) || [];
        values.push(m[2]);
        fields.set(key, values);
      }
    }
    const get = (key: string) => fields.get(key) || [];
    const contacts = get("contact");
    const expires = get("expires");
    const policies = get("policy");
    facts.securityTxt = contacts;
    rows.push({ k: "🛡️ security.txt", v: "✅ Znaleziony · plik kontaktowy dla zgłoszeń bezpieczeństwa" });
    if (contacts.length) rows.push({ k: "Kontakt ds. bezpieczeństwa", v: contacts.join("\n") });
    else rows.push({ k: "Kontakt", v: "Plik nie zawiera rozpoznanego pola Contact." });
    if (policies.length) rows.push({ k: "Zasady zgłaszania", v: policies.join("\n") });
    if (expires.length) {
      const expiry = Date.parse(expires[0]);
      const state = Number.isFinite(expiry) ? (expiry < Date.now() ? " · termin minął" : " · nadal ważny") : "";
      rows.push({ k: "Ważność pliku", v: `${expires.join("\n")}${state}` });
    }
    for (const [field, label] of [["preferred-languages", "Preferowane języki"], ["encryption", "Szyfrowanie"], ["acknowledgments", "Podziękowania"], ["hiring", "Rekrutacja"], ["canonical", "Adres kanoniczny"]]) {
      const values = get(field);
      if (values.length) rows.push({ k: label, v: values.join("\n") });
    }
  } else {
    rows.push({ k: "🛡️ security.txt", v: "⚪ Nie znaleziono czytelnego pliku; może nie istnieć albo serwer/proxy nie udostępnił jego treści." });
  }
  rows.push({ k: "Źródło", v: `https://${hostname}/robots.txt · https://${hostname}/.well-known/security.txt` });
  out.push({ title: "🤖 robots.txt / security.txt", rows });
}
async function addHttpHeadersIntel(hostname: string | undefined, ip: string, facts: Facts, out: Card[]): Promise<void> {
  // A byte-ranged GET exposes useful HTML metadata while limiting the body read.
  const authority = hostname || (ip.includes(":") ? `[${ip}]` : ip);
  const candidates = [`https://${authority}`, `http://${authority}`];
  let used = "", failure = "Nie uzyskano odpowiedzi ze źródła proxy.";
  let finalStatus = "", headers: Record<string, string[]> = {};
  let pageBody = "";
  let usedHackerTarget = false;
  let fallbackRedirects: string[] = [];
  for (const candidate of candidates) {
    let response: Response | undefined;
    try {
      response = await fetchWithTimeout(`https://proxy.cors.dev/${candidate}`, 30_000, {
        method: "GET", credentials: "omit",
        headers: { Range: "bytes=0-65535", Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5" },
      });
    } catch (error) {
      const err = error as Error;
      failure = err.name === "AbortError"
        ? `Przekroczono limit czasu podczas pobierania nagłówków dla ${candidate}.`
        : "Nie udało się połączyć z proxy CORS (błąd sieci lub CORS).";
      continue;
    }
    const source = response.headers.get("x-cors-source")?.toLowerCase();
    const proxyError = response.headers.get("x-cors-error");
    if (source === "gateway" || (!response.ok && source !== "upstream" && response.status !== 405 && response.status !== 501)) {
      await response.body?.cancel().catch(() => {});
      failure = response.status === 429
        ? "Proxy ograniczyło częstotliwość zapytań (HTTP 429). Odczekaj chwilę i spróbuj ponownie."
        : `Proxy nie pobrało odpowiedzi${proxyError ? ` (${proxyError})` : ` · HTTP ${response.status}`}.`;
      continue;
    }
    const getSource = response.headers.get("x-cors-source")?.toLowerCase();
    const getProxyError = response.headers.get("x-cors-error");
    if (getSource === "gateway" || (!response.ok && getSource !== "upstream")) {
      await response.body?.cancel().catch(() => {});
      failure = response.status === 429
        ? "Proxy ograniczyło częstotliwość zapytań (HTTP 429). Odczekaj chwilę i spróbuj ponownie."
        : `Proxy nie pobrało odpowiedzi${getProxyError ? ` (${getProxyError})` : ` · HTTP ${response.status}`}.`;
      continue;
    }
    finalStatus = `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ""}`;
    used = candidate;
    response.headers.forEach((value, key) => {
      const name = key.toLowerCase();
      // Do not mistake metadata added by the proxy for target response headers.
      if (name.startsWith("x-cors-") || name.startsWith("access-control-")) return;
      (headers[name] ||= []).push(value);
    });
    try { pageBody = await readResponsePrefix(response); } catch { pageBody = ""; }
    break;
  }
  if (!used || Object.keys(headers).length < 3) {
    const target = used || candidates[0];
    const fallbackText = await getText(`https://api.hackertarget.com/httpheaders/?q=${encodeURIComponent(target)}`, 25_000);
    if (fallbackText && !/^(?:error|api count exceeded|valid key required|too many|quota|invalid)/i.test(fallbackText.trim())) {
      const blocks = parseHttpHeaderBlocks(fallbackText);
      const finalBlock = blocks[blocks.length - 1];
      if (finalBlock && Object.keys(finalBlock.headers).length) {
        const merged: Record<string, string[]> = { ...finalBlock.headers };
        for (const [key, vals] of Object.entries(headers)) merged[key] = uniq([...(merged[key] || []), ...vals]);
        headers = merged;
        finalStatus ||= finalBlock.status;
        used ||= target;
        usedHackerTarget = true;
        fallbackRedirects = blocks.slice(0, -1).map(block => {
          const location = block.headers.location?.[0];
          return `${block.status}${location ? ` → ${location}` : ""}`;
        });
      }
    } else if (fallbackText) {
      failure = `${failure} Dodatkowe źródło HackerTarget nie zwróciło danych (limit zapytań lub błąd usługi).`;
    } else {
      failure = `${failure} Nie udało się też pobrać zapasowego wyniku z HackerTarget.`;
    }
  }
  if (!used || !finalStatus) {
    out.push({ title: "🧩 Nagłówki HTTP / aplikacja", rows: [
      { k: "Wynik", v: "Nie udało się pobrać nagłówków odpowiedzi HTTP." },
      { k: "Przyczyna", v: failure },
      { k: "Sprawdzane adresy", v: candidates.join(" · ") },
      { k: "Źródło", v: "cors.dev — publiczne proxy CORS; sprawdzono HTTPS i HTTP" },
      { k: "Dodatkowe źródło", v: "HackerTarget HTTP Headers — używane awaryjnie przy braku lub skąpej odpowiedzi proxy" },
    ] });
    return;
  }
  const values = (key: string) => headers[key.toLowerCase()] || [];
  const first = (key: string) => values(key)[0];
  const cookies = values("set-cookie");
  facts.httpHeaders = headers;
  facts.headerSource = usedHackerTarget ? "cors.dev + HackerTarget HTTP Headers" : "cors.dev";
  const allowedMethods = uniq(values("allow").flatMap(value => value.split(/[\s,]+/).map(method => method.trim().toUpperCase()).filter(Boolean)));
  if (allowedMethods.length) facts.httpMethods = uniq([...(facts.httpMethods || []), ...allowedMethods]);
  const contentType = first("content-type") || "";
  const htmlDoc = /html|xhtml/i.test(contentType) || /<html|<!doctype\s+html/i.test(pageBody.slice(0, 500));
  let htmlTitle = "", generator = "";
  if (htmlDoc && pageBody) {
    const parsedHtml = new DOMParser().parseFromString(pageBody, "text/html");
    htmlTitle = parsedHtml.title.replace(/\s+/g, " ").trim().slice(0, 240);
    const generatorMeta = Array.from(parsedHtml.querySelectorAll("meta")).find(meta =>
      [meta.getAttribute("name"), meta.getAttribute("property")].some(value => value?.toLowerCase() === "generator")
    );
    generator = generatorMeta?.getAttribute("content")?.replace(/\s+/g, " ").trim().slice(0, 180) || "";
    if (htmlTitle && !facts.httpTitle) facts.httpTitle = htmlTitle;
    if (generator) {
      const versioned = /^(.+?)\s+v?(\d+(?:\.\d+){0,4}(?:[-+~][\w.-]+)?)$/i.exec(generator);
      const productName = (versioned?.[1] || generator).trim();
      addTech(facts, { name: productName, version: versioned?.[2], category: "CMS / generator", source: `HTML · meta generator: ${generator}` });
    }
    const assetRefs = Array.from(pageBody.matchAll(/<(?:script|link)\b[^>]*(?:src|href)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))[^>]*>/gi))
      .map(m => m[1] || m[2] || m[3] || "").join("\n");
    const fingerprintText = `${pageBody.slice(0, 65_536)}\n${assetRefs}`;
    const htmlFingerprints: Array<[RegExp, string, string, RegExp?]> = [
      [/wp-content|wp-includes|wp-json/i, "WordPress", "CMS"],
      [/drupal\.settings|\/sites\/(?:default|all)\/(?:modules|themes)\//i, "Drupal", "CMS"],
      [/cdn\.shopify\.com|Shopify\.theme/i, "Shopify", "Platforma e-commerce"],
      [/\/_next\/static\//i, "Next.js", "Framework JS"], [/\/_nuxt\//i, "Nuxt", "Framework JS"],
      [/\/jquery(?:-|\/)(\d+(?:\.\d+){0,2})[^/]*\.js/i, "jQuery", "Biblioteka JS", /\/jquery(?:-|\/)(\d+(?:\.\d+){0,2})/i],
      [/\/bootstrap(?:-|\/)(\d+(?:\.\d+){0,2})[^/]*\.(?:js|css)/i, "Bootstrap", "Biblioteka CSS", /\/bootstrap(?:-|\/)(\d+(?:\.\d+){0,2})/i],
      [/\/angular(?:\.min)?\.js/i, "Angular", "Framework JS"], [/\/vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js/i, "Vue.js", "Framework JS"],
      [/react-dom(?:\.production)?(?:\.min)?\.js/i, "React", "Framework JS"],
      [/\/bootstrap(?:\.min)?\.(?:js|css)/i, "Bootstrap", "Biblioteka CSS"],
      [/\/@vite\/client|vite\/modulepreload/i, "Vite", "Narzędzie frontend"], [/astro-island|astro\/components/i, "Astro", "Framework JS"],
      [/___gatsby|\/page-data\//i, "Gatsby", "Framework JS"], [/webpackChunk|webpackJsonp/i, "Webpack", "Narzędzie frontend"],
      [/data-sveltekit|sveltekit/i, "SvelteKit", "Framework JS"],
    ];
    for (const [pattern, name, category, versionPattern] of htmlFingerprints) {
      const match = versionPattern?.exec(fingerprintText);
      if (pattern.test(fingerprintText)) addTech(facts, { name, version: extractVersion(match?.[1]), category, source: "HTML · metadane / ścieżka zasobu" });
    }
  }
  const raw = [finalStatus, ...Object.entries(headers).flatMap(([key, vals]) => vals.map(value => `${key}: ${value}`))].join("\n");
  const server = values("server").join(" · ");
  const powered = values("x-powered-by").join(" · ");
  if (server) facts.serverHeader = mergeSignal(facts.serverHeader, server);
  if (powered) facts.poweredBy = mergeSignal(facts.poweredBy, powered);
  for (const [header, re, name, category] of HEADER_TECH) for (const value of values(header)) {
    const match = re.exec(value);
    if (match) addTech(facts, { name, version: extractVersion(match[1]), category: category || "Technologia", source: `${header}: ${value}` });
  }
  for (const value of values("alt-svc")) {
    if (/(?:^|[,\s])h3(?:-[\w.-]+)?\s*=/i.test(value)) addTech(facts, { name: "HTTP/3 (QUIC)", category: "Protokół", source: `alt-svc: ${value}` });
    if (/(?:^|[,\s])h2\s*=/i.test(value)) addTech(facts, { name: "HTTP/2", category: "Protokół", source: `alt-svc: ${value}` });
  }
  for (const value of [server, powered, ...values("via")]) if (value) {
    for (const product of matchProductVersion(value)) addTech(facts, { name: product.name, version: product.version, category: "Nagłówek HTTP", source: "Banner HTTP" });
  }
  const cookieFingerprints: Array<[RegExp, string, string]> = [
    [/^php(?:sess|ssid)/, "PHP", "Język / runtime"], [/^jsessionid/, "Java (Servlet)", "Aplikacja / Java"],
    [/^asp\.net_sessionid|^aspnet/, "ASP.NET", "Framework .NET"], [/^laravel_session/, "Laravel", "Framework PHP"],
    [/^ci_session/, "CodeIgniter", "Framework PHP"], [/^wp-|wordpress/, "WordPress", "CMS"],
    [/^csrftoken|^django/, "Django", "Framework Python"], [/^_rails|_session_id/, "Ruby on Rails", "Framework Ruby"],
    [/^connect\.sid/, "Express.js", "Framework Node.js"], [/^_shopify|^shopify/, "Shopify", "Platforma e-commerce"],
    [/^_ga$|^_gid$|^_ga_/, "Google Analytics", "Analityka"], [/^__cf|^cf_clearance/, "Cloudflare", "CDN / bot protection"],
    [/^ak_bmsc|^bm_sz/, "Akamai", "CDN / bot protection"], [/^incap_ses|^visid_incap/, "Imperva Incapsula", "CDN / bot protection"],
  ];
  const cookieSummaries: string[] = [];
  const cookieIssues: string[] = [];
  for (const cookie of cookies) {
    const [pair = "", ...rawAttrs] = cookie.split(";");
    const name = pair.split("=", 1)[0].trim();
    const attrs = new Map<string, string>();
    for (const attr of rawAttrs) {
      const [key, ...rest] = attr.trim().split("=");
      if (key) attrs.set(key.toLowerCase(), rest.join("=").trim());
    }
    const secure = attrs.has("secure"), httpOnly = attrs.has("httponly");
    const sameSite = attrs.get("samesite");
    const shown = [secure && "Secure", httpOnly && "HttpOnly", sameSite && `SameSite=${sameSite}`, attrs.has("path") && `Path=${attrs.get("path")}`, attrs.has("domain") && `Domain=${attrs.get("domain")}`, attrs.has("max-age") && `Max-Age=${attrs.get("max-age")}`, attrs.has("expires") && `Expires=${attrs.get("expires")}`].filter(Boolean);
    cookieSummaries.push(`${name || "(bez nazwy)"}${shown.length ? ` · ${shown.join("; ")}` : " · brak jawnych flag"}`);
    const problems: string[] = [];
    if (sameSite?.toLowerCase() === "none" && !secure) problems.push("SameSite=None wymaga Secure");
    if (/^__secure-/i.test(name) && !secure) problems.push("prefiks __Secure- wymaga Secure");
    if (/^__host-/i.test(name) && (!secure || attrs.get("path") !== "/" || attrs.has("domain"))) problems.push("prefiks __Host- wymaga Secure, Path=/ i braku Domain");
    if (/^__http-/i.test(name) && (!secure || !httpOnly)) problems.push("prefiks __Http- wymaga Secure i HttpOnly");
    if (/^__host-http-/i.test(name) && (!secure || !httpOnly || attrs.get("path") !== "/" || attrs.has("domain"))) problems.push("prefiks __Host-Http- wymaga Secure, HttpOnly, Path=/ i braku Domain");
    if (/(?:^|[_-])(?:session|auth|token|sid|jwt|remember)(?:$|[_-])/i.test(name) || /^(?:phpsessid|jsessionid|asp\.net_sessionid|connect\.sid)$/i.test(name)) {
      if (!secure) problems.push("cookie sesyjna bez Secure");
      if (!httpOnly) problems.push("cookie sesyjna bez HttpOnly");
    }
    if (problems.length) cookieIssues.push(`${name}: ${uniq(problems).join(", ")}`);
    for (const [pattern, tech, category] of cookieFingerprints) if (pattern.test(name.toLowerCase())) addTech(facts, { name: tech, category, source: `Nazwa cookie: ${name}` });
  }
  facts.cookieIssues = cookies.length ? cookieIssues.slice(0, 20) : undefined;

  const secureProbe = used.startsWith("https://");
  const valid: string[] = [], missing: string[] = [], headerIssues: string[] = [];
  const cspValues = values("content-security-policy").filter(value => value.trim());
  const cspReportValues = values("content-security-policy-report-only").filter(value => value.trim());
  const cspReport = cspReportValues[0];
  if (cspValues.length) {
    valid.push("CSP");
    if (cspValues.some(value => /['"]unsafe-(?:inline|eval)['"]|\bdefault-src\s+\*/i.test(value))) headerIssues.push("Co najmniej jedna polityka CSP zawiera szeroką lub osłabiającą regułę (unsafe-* albo default-src *)");
  } else missing.push("Content-Security-Policy");
  if (!secureProbe) { /* HSTS is meaningful only on the HTTPS response. */ }
  else {
    const hsts = first("strict-transport-security");
    const maxAge = /(?:^|;)\s*max-age\s*=\s*(\d+)/i.exec(hsts || "");
    if (hsts && maxAge && Number(maxAge[1]) > 0) {
      valid.push("HSTS");
      if (Number(maxAge[1]) < 15_552_000) headerIssues.push(`HSTS max-age is short (${maxAge[1]} seconds)`);
    } else { missing.push("Strict-Transport-Security"); if (hsts) headerIssues.push("HSTS jest obecny, ale max-age nie jest poprawny lub wynosi 0"); }
  }
  const xfo = first("x-frame-options")?.trim().toLowerCase();
  const frameAncestors = cspValues.some(value => /(?:^|;)\s*frame-ancestors\b/i.test(value));
  if (frameAncestors || xfo === "deny" || xfo === "sameorigin") valid.push("Ochrona przed osadzaniem (frame-ancestors / X-Frame-Options)");
  else missing.push("Ochrona przed osadzaniem (frame-ancestors / X-Frame-Options)");
  if (first("x-frame-options") && !["deny", "sameorigin"].includes(xfo || "") && !frameAncestors) headerIssues.push("X-Frame-Options ma nierozpoznaną wartość");
  if (/^nosniff$/i.test(first("x-content-type-options")?.trim() || "")) valid.push("X-Content-Type-Options"); else missing.push("X-Content-Type-Options");
  const referrer = first("referrer-policy")?.split(",").pop()?.trim().toLowerCase();
  if (["no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"].includes(referrer || "")) {
    valid.push("Referrer-Policy"); if (referrer === "unsafe-url") headerIssues.push("Referrer-Policy=unsafe-url może ujawniać pełny adres strony");
  } else missing.push("Referrer-Policy");
  if (first("permissions-policy")?.trim()) valid.push("Permissions-Policy"); else missing.push("Permissions-Policy");
  const policyHeaders: Array<[string, string, RegExp]> = [
    ["cross-origin-opener-policy", "COOP", /^(same-origin|same-origin-allow-popups)$/i],
    ["cross-origin-embedder-policy", "COEP", /^(require-corp|credentialless)$/i],
    ["cross-origin-resource-policy", "CORP", /^(same-origin|same-site|cross-origin)$/i],
  ];
  for (const [key, label, pattern] of policyHeaders) {
    const value = first(key)?.trim();
    if (value && pattern.test(value)) valid.push(label);
    else {
      missing.push(label);
      if (value?.toLowerCase() === "unsafe-none") headerIssues.push(`${label}=unsafe-none nie włącza izolacji między źródłami`);
    }
  }
  if (cspReport) headerIssues.push("Content-Security-Policy-Report-Only raportuje reguły, ale samodzielnie ich nie egzekwuje");
  facts.securityHeadersFound = valid;
  facts.securityHeadersMissing = missing;
  facts.securityHeaderIssues = headerIssues;
  facts.securityHeaderCount = valid.length + missing.length;
  facts.securityScore = Math.round(valid.length / Math.max(1, facts.securityHeaderCount) * 100);

  const edge = detectEdgeFromText(raw);
  const waf = detectWafFromText(raw);
  if (edge) facts.edgeProvider = mergeSignal(facts.edgeProvider, edge);
  if (waf) facts.waf = mergeSignal(facts.waf, waf);
  const rows: Row[] = [{ k: "Badany adres", v: used }];
  rows.push({ k: "Status końcowy", v: finalStatus });
  rows.push({ k: "Pobranie", v: usedHackerTarget
    ? "cors.dev + zapasowe HackerTarget HTTP Headers · HackerTarget śledzi przekierowania; publiczny endpoint może mieć limit zapytań"
    : "cors.dev · publiczne proxy CORS · GET z limitem odczytu 64 KB; sprawdzany HTTPS, a następnie HTTP" });
  if (fallbackRedirects.length) rows.push({ k: "Przekierowania", v: fallbackRedirects.join("\n") });
  if (contentType) rows.push({ k: "Typ odpowiedzi", v: contentType });
  if (first("content-length")) rows.push({ k: "Rozmiar odpowiedzi", v: `${first("content-length")} B${pageBody.length >= 65_536 ? " · odczytano tylko początek strony" : ""}` });
  if (server) rows.push({ k: "Serwer / banner", v: server });
  if (powered) rows.push({ k: "X-Powered-By", v: powered });
  if (facts.httpTitle) rows.push({ k: "Tytuł strony", v: facts.httpTitle });
  if (generator) rows.push({ k: "Generator wskazany w HTML", v: generator });
  if (facts.httpFinalUrl) rows.push({ k: "Końcowy URL", v: facts.httpFinalUrl });
  if (facts.httpMethods?.length) rows.push({ k: "Metody HTTP", v: facts.httpMethods.join(", ") });
  const headerTech = (facts.technologies || []).filter(tech => (tech.source || "").split(" · ").some(source => /^(?:server|x-|via|alt-svc|Nazwa cookie:|Banner HTTP|HTML)/i.test(source)));
  if (headerTech.length) rows.push({ k: "Wykryte aplikacje / komponenty", v: uniq(headerTech.map(tech => `${tech.name}${tech.version ? ` ${tech.version}` : " · wersji nie ujawniono"} · ${tech.source}`)).slice(0, 25).join("\n") });
  const infra = ["via", "x-cache", "x-cache-hits", "x-served-by", "cf-ray", "x-amz-cf-id", "x-vercel-id", "server-timing", "location", "last-modified", "cache-control", "vary", "alt-svc"]
    .flatMap(key => values(key).map(value => `${key}: ${value}`));
  if (infra.length) rows.push({ k: "Proxy, cache i dostarczanie", v: infra.slice(0, 20).join("\n") });
  if (facts.edgeProvider) rows.push({ k: "CDN / reverse proxy (sygnał)", v: facts.edgeProvider });
  if (facts.waf) rows.push({ k: "WAF (sygnał)", v: `${facts.waf} · wskaźnik odpowiedzi, nie potwierdzenie konfiguracji` });
  rows.push({ k: "Nagłówki ochronne", v: `${valid.length}/${facts.securityHeaderCount} rozpoznanych · wynik orientacyjny ${facts.securityScore}%${!secureProbe ? " · HSTS pominięto, ponieważ odpowiedź pochodzi z HTTP" : ""}` });
  if (valid.length) rows.push({ k: "Znalezione zabezpieczenia", v: valid.join("\n") });
  if (missing.length) rows.push({ k: "Niezaobserwowane zabezpieczenia", v: missing.join("\n") });
  if (headerIssues.length) rows.push({ k: "Uwagi do konfiguracji", v: headerIssues.join("\n") });
  rows.push({ k: "Ograniczenia odczytu", v: "Żądanie nie wysyła cookies ani danych logowania, a treść odpowiedzi jest czytana maksymalnie do 64 KB. Publiczne proxy może ukryć Set-Cookie albo zmienić nagłówki. „Niezaobserwowane” oznacza brak nagłówka w odczytanej odpowiedzi — proxy lub wariant odpowiedzi mogą mieć wpływ na wynik." });
  if (cspValues.length) rows.push({ k: "CSP (egzekwowana)", v: cspValues.join("\n---\n").slice(0, 2500) });
  if (cspReportValues.length) rows.push({ k: "CSP Report-Only", v: cspReportValues.join("\n---\n").slice(0, 1500) });
  const hsts = first("strict-transport-security");
  if (hsts) rows.push({ k: "HSTS", v: `${hsts}${!secureProbe ? " · odebrano po HTTP, ta odpowiedź nie ustanawia HSTS" : ""}` });
  if (cookies.length) rows.push({ k: "Cookies (wartości ukryte)", v: cookieSummaries.slice(0, 20).join("\n") });
  else rows.push({ k: "Cookies", v: "cors.dev nie udostępnia nagłówka Set-Cookie, więc flag Secure / HttpOnly / SameSite nie można ocenić z tego źródła." });
  if (cookieIssues.length) rows.push({ k: "Problemy cookie", v: cookieIssues.slice(0, 20).join("\n") });
  const displayHeaders = Object.keys(headers).sort().map(key => key === "set-cookie"
    ? cookies.map(cookie => {
      const [pair = "", ...attrs] = cookie.split(";");
      const name = pair.split("=", 1)[0].trim();
      return `${name}=${attrs.map(attr => attr.trim()).join("; ")}`;
    }).map(line => `  ${line}`).join("\n")
    : values(key).map(value => `  ${value}`).join("\n")
  ).join("\n");
  rows.push({ k: "Nagłówki odpowiedzi celu", v: displayHeaders.slice(0, 12_000) + (displayHeaders.length > 12_000 ? "\n… obcięto długi wynik" : "") || "Serwer nie zwrócił dodatkowych nagłówków." });
  out.push({ title: "🧩 Nagłówki HTTP / aplikacja", rows });
}
const TECH_TO_CPE: Record<string, string> = {
  "nginx": "nginx:nginx", "apache": "apache:http_server", "apache http server": "apache:http_server",
  "microsoft iis": "microsoft:internet_information_services", "php": "php:php", "openssh": "openbsd:openssh",
  "openssl": "openssl:openssl", "wordpress": "wordpress:wordpress", "drupal": "drupal:drupal",
  "jquery": "jquery:jquery", "tomcat": "apache:tomcat", "jetty": "eclipse:jetty",
  "express.js": "expressjs:express", "next.js": "vercel:next.js", "laravel": "laravel:laravel",
  "django": "djangoproject:django", "ruby on rails": "rubyonrails:rails", "codeigniter": "codeigniter:codeigniter",
  "openresty": "openresty:openresty", "litespeed": "litespeedtech:litespeed_web_server", "caddy": "caddyserver:caddy",
};
function fullCpe(match: string): string {
  const parts = match.split(":");
  if (parts.length >= 13) return match;
  return match + ":*".repeat(13 - parts.length);
}
async function nvdByCpe(match: string): Promise<{ ids: string[]; total: number; error?: boolean }> {
  const base = "https://services.nvd.nist.gov/rest/json/cves/2.0";
  const query = `cpeName=${encodeURIComponent(fullCpe(match))}&isVulnerable`;
  // NVD returns results ordered by publication date. Fetch the first page so
  // the examples are current; jumping to total-pageSize selected the oldest page.
  const src = await getJson(`${base}?${query}&resultsPerPage=30`);
  if (!src) return { ids: [], total: 0, error: true };
  const total = Number(src.totalResults ?? 0);
  if (!total) return { ids: [], total: 0 };
  const ids: string[] = uniq<string>(((src?.vulnerabilities || []) as any[]).map((v: any) => v?.cve?.id).filter(Boolean).map((x: any) => String(x).toUpperCase()));
  return { ids, total };
}
async function circlByProduct(vendor: string, product: string): Promise<string[]> {
  const d = await getJson(`https://cve.circl.lu/api/search/${encodeURIComponent(vendor)}/${encodeURIComponent(product)}`);
  const results = d?.results;
  if (!results || typeof results !== "object") return [];
  const ids: string[] = [];
  for (const bucket of Object.values(results)) {
    if (!Array.isArray(bucket)) continue;
    for (const item of bucket as any[]) {
      const obj = Array.isArray(item) ? item[1] : item;
      const id = obj?.id || obj?.cveMetadata?.cveId;
      if (id && /^CVE-\d{4}-\d+$/i.test(String(id))) ids.push(String(id).toUpperCase());
    }
  }
  return uniq(ids).sort((a, b) => b.localeCompare(a, undefined, { numeric: true })).slice(0, 40);
}
async function addCpeCveIntel(facts: Facts, out: Card[]): Promise<void> {
  const targets: Array<{ label: string; match: string }> = [];
  const labels = new Set<string>();
  const pushTarget = (label: string, match: string) => {
    const key = label.toLowerCase().replace(/\s+/g, " ").trim();
    if (labels.has(key) || targets.some(t => t.match === match)) return;
    labels.add(key);
    targets.push({ label, match });
  };
  for (const cpe of facts.cpes || []) {
    const parsed = parseCpe(cpe);
    const tokens = cpeTokens(cpe);
    // Shodan CPEs describe applications (a), operating systems (o), or hardware (h).
    // Do not silently turn an OS/device CPE into an application CPE or replace its vendor.
    if (!parsed?.version || !tokens || tokens.part !== "a" || !tokens.vendor || !tokens.product) continue;
    const match = `cpe:2.3:a:${tokens.vendor}:${tokens.product}:${tokens.version}`;
    pushTarget(`${parsed.product} ${parsed.version} (CPE: ${tokens.vendor}:${tokens.product})`, match);
    if (targets.length >= CONFIG.CPE_CVE_LIMIT) break;
  }
  if (targets.length < CONFIG.CPE_CVE_LIMIT) {
    for (const t of facts.technologies || []) {
      if (!t.version) continue;
      const key = t.name.toLowerCase();
      const cpePair = TECH_TO_CPE[key];
      if (!cpePair) continue;
      const [vendor, product] = cpePair.split(":");
      const match = `cpe:2.3:a:${vendor}:${product}:${t.version}`;
      pushTarget(`${t.name} ${t.version}`, match);
      if (targets.length >= CONFIG.CPE_CVE_LIMIT) break;
    }
  }
  if (!targets.length) return;
  const rows: Row[] = [];
  const map: Record<string, string[]> = {};
  for (let i = 0; i < targets.length; i++) {
    if (i > 0) await sleep(CONFIG.NVD_DELAY_MS);
    const t = targets[i];
    const res = await nvdByCpe(t.match);
    let ids = res.ids;
    let fromCircl = false;
    if (!ids.length && res.error) {
      const parts = t.match.split(":");
      const vendor = parts[3] || "";
      const product = (parts[4] || "").replace(/\\./g, "");
      if (vendor && product) {
        ids = await circlByProduct(vendor, product);
        fromCircl = ids.length > 0;
      }
    }
    if (ids.length) {
      map[t.match] = ids;
      facts.cves = uniq([...(facts.cves || []), ...ids]);
      const src = fromCircl ? "CIRCL — dopasowanie produktu, bez potwierdzenia wersji" : `NVD — wersja pasuje do konfiguracji podatności; ${res.total} wyników`;
      rows.push({ k: t.label, v: `${src}. Przykładowe CVE: ${ids.slice(0, 8).join(", ")}${ids.length > 8 ? " …" : ""}` });
    } else if (res.error) {
      rows.push({ k: t.label, v: "⚠️ NVD nie odpowiedziało (limit zapytań), CIRCL też bez wyników — spróbuj ponownie później" });
    } else {
      rows.push({ k: t.label, v: "Brak dopasowań w NVD dla podanej wersji. To nie potwierdza, że produkt jest wolny od podatności." });
    }
  }
  facts.cpeCves = map;
  facts.cpeCveCount = uniq(Object.values(map).flat()).length;
  if (facts.cpeCveCount) addRisk(facts, `CPE→CVE×${facts.cpeCveCount}`);
  if (rows.length) out.push({ title: "🎯 CVE dopasowane do aplikacji (CPE→NVD/CIRCL)", rows });
}
async function addEmailInfraIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const [mx, txt] = await Promise.all([doh(hostname, "MX"), doh(hostname, "TXT")]);
  const mxVals = (mx?.Answer || []).map((a: any) => String(a.data || "")).filter(Boolean);
  const txtVals = txtValues(txt);
  const spf = txtVals.find(v => /^v=spf1/i.test(v)) || "";
  const providers = uniq([...providersFromText(mxVals.join(" "), EMAIL_PROVIDERS), ...providersFromText(spf, EMAIL_PROVIDERS)]);
  const saas: string[] = [];
  for (const v of txtVals) for (const [re, name] of SaaS_VERIFY) if (re.test(v)) saas.push(name);
  const spfIncludes = (spf.match(/include:([^\s]+)/gi) || []).map(s => s.replace(/^include:/i, ""));
  facts.emailProviders = providers;
  facts.saasServices = uniq(saas);
  for (const p of providers) addTech(facts, { name: p, category: "E-mail", source: "MX / SPF" });
  for (const s of facts.saasServices) addTech(facts, { name: s, category: "SaaS / weryfikacja", source: "TXT" });
  const rows: Row[] = [];
  if (mxVals.length) rows.push({ k: "MX", v: mxVals.join(", ").slice(0, 400) });
  if (providers.length) rows.push({ k: "Dostawca e-mail", v: providers.join(", ") });
  if (spfIncludes.length) rows.push({ k: "SPF include", v: spfIncludes.join(", ").slice(0, 400) });
  if (facts.saasServices.length) rows.push({ k: "Weryfikacje SaaS (TXT)", v: facts.saasServices.join(", ") });
  const verif = txtVals.filter(v => /^(google-site-verification|ms=|atlassian-domain-verification|facebook-domain-verification|shopify-verification|stripe-verification|docusign|zoom-verification|adobe-idp|slack-domain|dropbox-domain|apple-domain|cloudflare-verify)/i.test(v));
  if (verif.length) rows.push({ k: "Rekordy TXT (weryfikacja)", v: verif.map(v => v.slice(0, 120)).join(" · ").slice(0, 500) });
  if (rows.length) out.push({ title: "📧 Infrastruktura e-mail / SaaS", rows });
}
const SRV_QUERIES: Array<{ service: string; name: string }> = [
  { service: "SIP/TCP", name: "_sip._tcp" }, { service: "SIP/UDP", name: "_sip._udp" },
  { service: "SIPS/TCP", name: "_sips._tcp" }, { service: "XMPP client", name: "_xmpp-client._tcp" },
  { service: "XMPP server", name: "_xmpp-server._tcp" }, { service: "IMAP", name: "_imap._tcp" },
  { service: "IMAPS", name: "_imaps._tcp" }, { service: "POP3", name: "_pop3._tcp" },
  { service: "POP3S", name: "_pop3s._tcp" }, { service: "SMTP submission", name: "_submission._tcp" },
  { service: "Autodiscover", name: "_autodiscover._tcp" }, { service: "CalDAV", name: "_caldavs._tcp" },
  { service: "CardDAV", name: "_carddavs._tcp" }, { service: "LDAP", name: "_ldap._tcp" },
  { service: "Kerberos", name: "_kerberos._tcp" }, { service: "KPASSWD", name: "_kpasswd._tcp" },
  { service: "Global Catalog", name: "_gc._tcp" }, { service: "KMS/VLMC", name: "_vlmcs._tcp" },
  { service: "SIP federation TLS", name: "_sipfederationtls._tcp" }, { service: "Minecraft", name: "_minecraft._tcp" },
];
async function addDnsServiceIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const results = await mapLimit(SRV_QUERIES, 6, async (q) => ({ q, d: await doh(`${q.name}.${hostname}`, "SRV") }));
  const records: NonNullable<Facts["srvRecords"]> = [];
  for (const { q, d } of results) {
    for (const a of d?.Answer || []) {
      if (Number(a.type) !== 33 || !a.data) continue;
      const [priority, weight, port, target] = String(a.data).trim().split(/\s+/);
      if (!target) continue;
      records.push({
        service: q.service, target: String(target).replace(/\.$/, ""),
        port: Number(port) || 0, priority: Number(priority) || 0, weight: Number(weight) || 0,
      });
    }
  }
  if (records.length) {
    facts.srvRecords = records;
    out.push({ title: "📡 DNS SRV — odkryte usługi", rows: records.map(r => ({
      k: r.service, v: `${r.target}:${r.port} · prio ${r.priority} · waga ${r.weight}`,
    })) });
  }
  const [httpsResp, tlsaResp] = await Promise.all([
    doh(hostname, "HTTPS"),
    doh(`_443._tcp.${hostname}`, "TLSA"),
  ]);
  const https: string[] = (httpsResp?.Answer || []).filter((a: any) => Number(a.type) === 65).map((a: any) => String(a.data || "")).filter(Boolean);
  const tlsa: string[] = (tlsaResp?.Answer || []).filter((a: any) => Number(a.type) === 52).map((a: any) => String(a.data || "")).filter(Boolean);
  if (https.length) {
    facts.httpsRecords = https;
    if (https.some(h => /(^|\s|,)alpn=[^ ]*h3/i.test(h))) addTech(facts, { name: "HTTP/3 (QUIC)", category: "Protokół", source: "DNS HTTPS" });
    if (https.some(h => /alpn=[^ ]*h2/i.test(h))) addTech(facts, { name: "HTTP/2", category: "Protokół", source: "DNS HTTPS" });
  }
  if (tlsa.length) facts.tlsaRecords = tlsa;
  if (https.length || tlsa.length) {
    const rows: Row[] = [];
    if (https.length) rows.push({ k: "HTTPS / SVCB", v: https.slice(0, 6).join(" · ") });
    if (tlsa.length) rows.push({ k: "TLSA (443)", v: tlsa.slice(0, 6).join(" · ") });
    out.push({ title: "📡 DNS HTTPS / TLSA", rows });
  }
}
const WELL_KNOWN_PATHS: Array<{ path: string; kind: "json" | "text" | "xml" }> = [
  { path: "/.well-known/openid-configuration", kind: "json" },
  { path: "/.well-known/oauth-authorization-server", kind: "json" },
  { path: "/.well-known/change-password", kind: "text" },
  { path: "/.well-known/assetlinks.json", kind: "json" },
  { path: "/.well-known/apple-app-site-association", kind: "json" },
  { path: "/sitemap.xml", kind: "xml" },
];
function tryParseJson(body: string): any | null {
  const trimmed = body.trim();
  const start = trimmed.indexOf("{");
  const arrStart = trimmed.indexOf("[");
  const idx = start < 0 ? arrStart : (arrStart < 0 ? start : Math.min(start, arrStart));
  if (idx < 0) return null;
  const slice = trimmed.slice(idx);
  try { return JSON.parse(slice); } catch {}
  const lastObj = Math.max(slice.lastIndexOf("}"), slice.lastIndexOf("]"));
  if (lastObj > 0) { try { return JSON.parse(slice.slice(0, lastObj + 1)); } catch {} }
  return null;
}
async function addWellKnownIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const results = await mapLimit(WELL_KNOWN_PATHS, 4, async (item) => ({ item, body: await jinaText(`https://${hostname}${item.path}`) }));
  const found: NonNullable<Facts["wellKnown"]> = [];
  const rows: Row[] = [];
  for (const { item, body } of results) {
    if (!body) continue;
    const text = body.trim();
    if (!text || /not found|does not exist|404/i.test(text.slice(0, 120))) continue;
    if (item.kind === "json") {
      const json = tryParseJson(text);
      if (json) {
        const detailBits: string[] = [];
        if (json.issuer) detailBits.push(`issuer: ${json.issuer}`);
        if (json.authorization_endpoint) detailBits.push(`authorize: ${json.authorization_endpoint}`);
        if (json.token_endpoint) detailBits.push(`token: ${json.token_endpoint}`);
        if (json.jwks_uri) detailBits.push(`jwks: ${json.jwks_uri}`);
        if (Array.isArray(json.grant_types_supported)) detailBits.push(`grant: ${json.grant_types_supported.join("/")}`);
        if (Array.isArray(json.scopes_supported)) detailBits.push(`scopes: ${json.scopes_supported.slice(0, 12).join(" ")}`);
        if (Array.isArray(json)) {
          for (const entry of json.slice(0, 6)) {
            if (entry?.target?.package_name || entry?.target?.sha256_cert_fingerprints) {
              detailBits.push(`${entry.target.package_name || "?"} [${(entry.target.sha256_cert_fingerprints || []).map((s: string) => String(s).slice(0, 16)).join(",")}]`);
            } else if (entry?.applinks?.details) {
              for (const d of entry.applinks.details.slice(0, 6)) detailBits.push(`${d.appID || "?"} → ${(d.paths || d.components?.map((c: any) => c["/"] ) || []).slice(0, 8).join(" ")}`);
            }
          }
        }
        found.push({ path: item.path, status: "200 JSON", detail: detailBits.join(" · ").slice(0, 600) });
        rows.push({ k: item.path, v: detailBits.length ? detailBits.join(" · ").slice(0, 700) : "✅ JSON (bez rozpoznanych pól)" });
        if (/openid-configuration/i.test(item.path)) addTech(facts, { name: "OpenID Connect", category: "Uwierzytelnianie", source: "well-known" });
        if (/oauth-authorization-server/i.test(item.path)) addTech(facts, { name: "OAuth 2.0 Authorization Server", category: "Uwierzytelnianie", source: "well-known" });
        if (/assetlinks\.json/i.test(item.path)) addTech(facts, { name: "Android App Links", category: "Aplikacja mobilna", source: "well-known" });
        if (/apple-app-site-association/i.test(item.path)) addTech(facts, { name: "Apple Universal Links", category: "Aplikacja mobilna", source: "well-known" });
      } else if (text.length > 2) {
        found.push({ path: item.path, status: "200 (nie-JSON)", detail: text.slice(0, 200) });
        rows.push({ k: item.path, v: text.slice(0, 400) });
      }
    } else if (item.kind === "xml") {
      const locs = Array.from(text.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)).map(m => m[1]);
      if (locs.length) {
        found.push({ path: item.path, status: `200 XML (${locs.length} URL)`, detail: locs.slice(0, 10).join(", ") });
        rows.push({ k: "sitemap.xml", v: `${locs.length} URL: ${locs.slice(0, 15).join(", ")}` });
        facts.sitemaps = uniq([...(facts.sitemaps || []), ...locs]);
      }
    } else {
      if (text.length > 2) {
        found.push({ path: item.path, status: "200", detail: text.slice(0, 200) });
        rows.push({ k: item.path, v: text.slice(0, 300) });
        if (/change-password/i.test(item.path)) addTech(facts, { name: "Zmiana hasła (well-known)", category: "Bezpieczeństwo", source: "well-known" });
      }
    }
  }
  if (found.length) {
    facts.wellKnown = found;
    out.push({ title: "📚 Well-known — konfiguracje i assety", rows });
  }
}
async function addPageLinksIntel(hostname: string | undefined, ip: string, facts: Facts, out: Card[]): Promise<void> {
  const target = hostname ? `https://${hostname}` : `http://${ip}`;
  const txt = await getText(`https://api.hackertarget.com/pagelinks/?q=${encodeURIComponent(target)}`, 20000);
  if (!txt) return;
  const raw = txt.trim();
  if (!raw || /API count exceeded|no links found|valid key required|page not found/i.test(raw.slice(0, 140))) return;
  const links = uniq(raw.split(/\r?\n/).map(s => s.trim()).filter(s => /^https?:\/\//i.test(s)));
  if (!links.length) return;
  const host = (hostname || "").toLowerCase();
  const isInternal = (l: string) => { try { const h = new URL(l).hostname.toLowerCase(); return !!host && (h === host || h.endsWith(`.${host}`)); } catch { return false; } };
  const internal = links.filter(isInternal);
  const externalHosts = uniq(links.filter(l => !isInternal(l)).map(l => { try { return new URL(l).hostname; } catch { return ""; } }).filter(Boolean));
  facts.entryPoints = uniq([...(facts.entryPoints || []), ...internal.slice(0, 60)]);
  if (externalHosts.length) facts.externalHosts = uniq([...(facts.externalHosts || []), ...externalHosts.slice(0, 40)]);
  const rows: Row[] = [
    { k: "Linki na stronie", v: String(links.length) },
    { k: "Wewnętrzne", v: internal.slice(0, 30).join(" · ") || "—" },
    { k: "Zewnętrzne hosty", v: externalHosts.slice(0, 30).join(", ") || "—" },
  ];
  out.push({ title: "🕸️ HackerTarget — linki / punkty wejścia", rows });
}
const EOL_SLUGS: Record<string, string> = {
  "nginx": "nginx", "apache http server": "apache-http-server", "apache": "apache-http-server",
  "php": "php", "wordpress": "wordpress", "drupal": "drupal", "joomla": "joomla",
  "laravel": "laravel", "symfony": "symfony", "django": "django", "ruby on rails": "rails",
  "node.js": "nodejs", "nodejs": "nodejs", "express.js": "express", "next.js": "nextjs",
  "react": "react", "angular": "angular", "vue.js": "vue", "jquery": "jquery",
  "mysql": "mysql", "mariadb": "mariadb", "postgresql": "postgresql", "redis": "redis",
  "mongodb": "mongodb", "elasticsearch": "elasticsearch", "kubernetes": "kubernetes",
  "docker": "docker-engine", "openssl": "openssl", "apache tomcat": "tomcat", "tomcat": "tomcat",
  "caddy": "caddy", "apache kafka": "apache-kafka", "apache cassandra": "apache-cassandra",
  "apache activemq": "apache-activemq", "apache subversion": "apache-subversion",
  "python": "python", "ruby": "ruby", "magento": "magento", "phpmyadmin": "phpmyadmin",
};
function versionParts(v?: string): number[] {
  return String(v || "").split(/[^\d]+/).filter(Boolean).slice(0, 4).map(n => Number(n) || 0);
}
function cmpVersion(a: string, b: string): number {
  const pa = versionParts(a), pb = versionParts(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d;
  }
  return 0;
}
async function addEolIntel(facts: Facts, out: Card[]): Promise<void> {
  const picked = new Map<string, { slug: string; label: string; version: string }>();
  for (const t of facts.technologies || []) {
    if (!t.version) continue;
    const slug = EOL_SLUGS[t.name.toLowerCase().trim()];
    if (!slug || picked.has(slug)) continue;
    picked.set(slug, { slug, label: t.name, version: t.version });
  }
  const items = Array.from(picked.values()).slice(0, 8);
  if (!items.length) return;
  const results = await mapLimit(items, 4, async (item) => ({ item, data: await getJson(`https://endoflife.date/api/${item.slug}.json`) }));
  const rows: Row[] = [];
  let eolCount = 0;
  for (const { item, data } of results) {
    if (!Array.isArray(data) || !data.length) continue;
    const vp = versionParts(item.version);
    if (!vp.length) continue;
    const cycle = data.find((c: any) => {
      const cp = versionParts(String(c.cycle));
      return cp.length && vp.length && cp[0] === vp[0] && (cp[1] ?? vp[1]) === (vp[1] ?? cp[1]);
    }) || data.find((c: any) => String(c.cycle).startsWith(String(vp[0])));
    if (!cycle) continue;
    const bits: string[] = [];
    const eol = cycle.eol;
    const eolDays = typeof eol === "string" ? daysUntil(eol) : undefined;
    if (eol === true) { bits.push(`cykl ${cycle.cycle}: 🔴 EOL`); eolCount++; }
    else if (typeof eol === "string") {
      if (eolDays !== undefined && eolDays < 0) { bits.push(`cykl ${cycle.cycle}: 🔴 EOL od ${eol}`); eolCount++; }
      else bits.push(`cykl ${cycle.cycle}: EOL ${eol}${eolDays !== undefined ? ` (za ${eolDays} dni)` : ""}`);
    } else bits.push(`cykl ${cycle.cycle}: ✅ wspierana`);
    if (cycle.latest && cmpVersion(cycle.latest, item.version) > 0) bits.push(`nowsza łatka: ${cycle.latest}`);
    rows.push({ k: `${item.label} ${item.version}`, v: bits.join(" · ") });
  }
  if (rows.length) {
    if (eolCount) addRisk(facts, `EOL×${eolCount}`);
    out.push({ title: "🗓️ End-of-Life / aktualność wersji (endoflife.date)", rows });
  }
}
async function addZoneTransferIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const txt = await getText(`https://api.hackertarget.com/zonetransfer/?q=${encodeURIComponent(hostname)}`, 30000);
  if (!txt) return;
  if (/API count exceeded|valid key required|quota/i.test(txt.slice(0, 160))) return;
  const lines = txt.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  const records = lines.filter(l => !l.startsWith(";") && /^(?:\S+\s+){3,}/.test(l));
  if (!records.length) {
    if (/Transfer failed/i.test(txt)) out.push({ title: "🔐 AXFR — transfer strefy DNS", rows: [{ k: "Wynik", v: "✅ transfer strefy odrzucony (poprawnie)" }] });
    return;
  }
  facts.zoneTransfer = records.slice(0, 250);
  addRisk(facts, "AXFR otwarty");
  out.push({ title: "🔐 AXFR — transfer strefy DNS", rows: [
    { k: "Wynik", v: `🔴 Otwarty transfer strefy — ${records.length} rekordów` },
    { k: "Rekordy (próbka)", v: records.slice(0, 40).join(" · ").slice(0, 900) },
  ]});
}
async function addTlsIntel(hostname: string | undefined, ip: string, facts: Facts, out: Card[]): Promise<void> {
  const target = hostname || ip;
  const d = await getJson(`https://crt.sh/?q=${encodeURIComponent(target)}&output=json`);
  if (!Array.isArray(d) || !d.length) return;
  const certs = d.filter((x: any) => x.not_after).sort((a: any, b: any) => Date.parse(b.not_after) - Date.parse(a.not_after));
  const latest = certs[0];
  if (!latest) return;
  const names = uniq(String(latest.name_value || "").split(/\r?\n/).map((s: string) => s.trim()).filter(Boolean));
  facts.tlsLatest = { issuer: latest.issuer_name, commonName: latest.common_name, notBefore: latest.not_before, notAfter: latest.not_after, names };
  const days = daysUntil(latest.not_after);
  if (days !== undefined && days < 0) addRisk(facts, "Certyfikat wygasł");
  else if (days !== undefined && days < 21) addRisk(facts, "Certyfikat wkrótce wygasa");
  if (latest.issuer_name && !/Not Found/i.test(String(latest.issuer_name))) {
    const issuer = String(latest.issuer_name).replace(/^.*?CN=/, "").replace(/,.*$/, "");
    addTech(facts, { name: `TLS: ${issuer}`, category: "Certyfikat", source: "crt.sh" });
  }
  out.push({ title: "📜 TLS — certyfikat (crt.sh)", rows: [
    { k: "CN", v: latest.common_name || "—" },
    { k: "Wystawca", v: latest.issuer_name || "—" },
    { k: "Ważny od", v: latest.not_before || "—" },
    { k: "Ważny do", v: `${latest.not_after || "—"}${days !== undefined ? ` (za ${days} dni)` : ""}` },
    { k: "SAN", v: names.slice(0, 30).join(", ") || "—" },
  ]});
}
function techSourceFamilies(source: string): string[] {
  const parts = source.split(" · ").map(s => s.trim()).filter(Boolean);
  const families = parts.map(part => {
    const s = part.toLowerCase();
    if (s.includes("whatweb")) return "WhatWeb";
    if (s.includes("internetdb")) return "Shodan InternetDB";
    if (s.includes("cookie")) return "Nazwa cookie";
    if (/^(server|x-|via|alt-svc|banner http)/.test(s)) return "Nagłówki HTTP";
    if (s.startsWith("html")) return "HTML strony";
    if (s.includes("mx / spf") || s === "txt" || s.includes("dns https")) return "DNS / poczta";
    if (s.includes("well-known")) return "well-known";
    if (s.includes("crt.sh")) return "Certificate Transparency";
    return part;
  }).filter(part => !/^wersja z fingerprintu$/i.test(part));
  return uniq(families);
}
function addTechnologiesCard(facts: Facts, out: Card[]): void {
  const techs = (facts.technologies || []).filter(t => t.name);
  if (!techs.length) {
    out.push({ title: "🧩 Aplikacje / technologie i wersje", rows: [
      { k: "Wynik", v: "Nie udało się potwierdzić technologii. Niektóre serwery ukrywają bannery, a proxy lub fingerprint może nie zwrócić danych." },
      { k: "Co sprawdzono", v: "Nagłówki HTTP, fingerprint WhatWeb, cookies, dane CPE z InternetDB oraz wybrane rekordy i pliki publiczne." },
    ] });
    return;
  }
  const byCat = new Map<string, Tech[]>();
  const byName = new Map<string, Tech[]>();
  for (const t of techs) {
    const category = t.category || "Inne";
    if (!byCat.has(category)) byCat.set(category, []);
    byCat.get(category)!.push(t);
    const key = t.name.toLowerCase();
    if (!byName.has(key)) byName.set(key, []);
    byName.get(key)!.push(t);
  }
  const fmt = (t: Tech) => `${t.name}${t.version ? ` ${t.version}` : ""}`;
  const namesCount = byName.size;
  const namesWithVersion = Array.from(byName.values()).filter(group => group.some(t => t.version)).length;
  const rows: Row[] = [
    { k: "Wynik skanowania", v: `${namesCount} różnych produktów / usług · wersję odczytano dla ${namesWithVersion}` },
    { k: "Zakres", v: "Sprawdzono publiczne bannery i nagłówki HTTP, fingerprint WhatWeb, nazwy cookies, katalog CPE z Shodan InternetDB oraz wybrane rekordy DNS i pliki publiczne. CPE to standardowy identyfikator produktu; wpis z katalogu nie oznacza, że wersja jest obecnie aktywna." },
    { k: "Jak interpretować", v: "„Wersja odczytana” oznacza, że źródło podało numer wprost. „Sygnał pośredni” wskazuje fingerprint lub nazwę cookie. Serwer może ukrywać albo zmieniać te dane; wykrycie nie potwierdza podatności." },
  ];
  for (const [category, list] of Array.from(byCat.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
    rows.push({ k: `${category} (${list.length})`, v: uniq(list.map(fmt)).sort().join("\n") });
  }
  if (facts.portDetails?.length) {
    rows.push({ k: "Usługi sugerowane przez porty", v: `${facts.portDetails.slice(0, 20).map(port => `${port.port}/tcp · ${port.service}`).join("\n")}\nTo typowe skojarzenia numerów portów z usługami z danych Shodan; nie potwierdzają produktu ani wersji działającej na porcie.` });
  }
  const conflicting = Array.from(byName.values()).filter(group => uniq(group.map(t => t.version).filter(Boolean) as string[]).length > 1);
  if (conflicting.length) {
    rows.push({ k: "Różne wersje w źródłach", v: conflicting.map(group => `${group[0].name}: ${group.filter(t => t.version).map(t => `${t.version} [${techSourceFamilies(t.source || "").join(", ") || "źródło nieopisane"}]`).join(" · ")}`).join("\n") });
  }
  const evidence = techs.slice(0, 60).map(t => {
    const families = techSourceFamilies(t.source || "");
    const quality = t.version ? "wersja odczytana" : families.includes("Nazwa cookie") ? "wskazówka z cookie" : families.includes("DNS / poczta") ? "wskazówka z DNS" : families.includes("HTML strony") ? "sygnał z HTML" : families.includes("Shodan InternetDB") ? "katalogowy fingerprint CPE" : "fingerprint";
    const proof = (t.source || "").split(" · ").map(source => source.trim().slice(0, 120)).filter(Boolean).join(" | ");
    return `${fmt(t)} · ${quality} · ${families.join(", ") || "źródło nieopisane"}${proof ? ` · dowód: ${proof}` : ""}`;
  });
  rows.push({ k: "Dowody dla wykryć", v: evidence.join("\n") + (techs.length > evidence.length ? `\n… oraz ${techs.length - evidence.length} dalszych wpisów` : "") });
  out.push({ title: "🧩 Aplikacje / technologie i wersje", rows });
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
  add("Blacklisty", f.dnsblListed?.length ? `🔴 ${f.dnsblListed.length} (${f.dnsblListed.slice(0, 3).join(", ")}${f.dnsblListed.length > 3 ? "…" : ""})` : "✅ brak");
  const techs = f.technologies || [];
  if (techs.length) {
    const groups = new Map<string, Tech[]>();
    for (const tech of techs) {
      const key = tech.name.toLowerCase();
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key)!.push(tech);
    }
    const products = Array.from(groups.values());
    const withVersion = products.filter(group => group.some(tech => tech.version));
    const top = products.slice(0, 10).map(group => {
      const versions = uniq(group.map(tech => tech.version).filter(Boolean) as string[]);
      return `${group[0].name}${versions.length ? ` ${versions.join(" / ")}` : ""}`;
    });
    add("Technologie", `${products.length} produktów (${withVersion.length} z wersją): ${top.join(", ")}${products.length > top.length ? " …" : ""}`);
  }
  if (f.serverHeader || f.poweredBy) add("Banner HTTP", [f.serverHeader, f.poweredBy].filter(Boolean).join(" · "));
  add("Tytuł strony", f.httpTitle);
  add("Final URL", f.httpFinalUrl);
  add("Metody HTTP", f.httpMethods?.join(", "));
  add("CDN / reverse proxy", f.edgeProvider);
  add("WAF (sygnał)", f.waf);
  add("Security headers", f.securityScore !== undefined ? `${f.securityScore}% (${(f.securityHeadersFound || []).length}/${f.securityHeaderCount || 0})${f.securityHeadersMissing?.length ? ` · brak: ${f.securityHeadersMissing.slice(0, 4).join(", ")}` : ""}` : undefined);
  add("Flagi cookie", f.cookieIssues?.length ? `⚠️ ${f.cookieIssues.slice(0, 4).join(" · ")}` : undefined);
  add("SRV", f.srvRecords?.length ? f.srvRecords.map(r => `${r.service}→${r.target}:${r.port}`).join(", ") : undefined);
  add("Well-known", f.wellKnown?.length ? f.wellKnown.map(w => w.path).join(", ") : undefined);
  add("AXFR", f.zoneTransfer?.length ? `🔴 otwarty transfer strefy (${f.zoneTransfer.length} rekordów)` : undefined);
  add("Otwarte porty", (f.openPorts || []).length ? `${f.openPorts!.length}: ${f.openPorts!.join(", ")}` : undefined);
  add("Usługi portów", (f.portDetails || []).slice(0, 16).map(p => `${p.port} ${p.service}`).join(", ") || undefined);
  add("CVE", (f.cves || []).length ? `${f.cves!.length}: ${f.cves!.slice(0, 20).join(", ")}${f.cves!.length > 20 ? " …" : ""}` : undefined);
  add("🔥 CISA KEV", f.kevCves?.length ? `${f.kevCves.length}: ${f.kevCves.join(", ")}` : undefined);
  add("CVE z CPE", f.cpeCveCount ? `${f.cpeCveCount} (dopasowane do aplikacji)` : undefined);
  add("CPE", (f.cpes || []).length ? `${f.cpes!.length}: ${f.cpes!.slice(0, 5).join(", ")}` : undefined);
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
  add("Dostawca e-mail", f.emailProviders?.length ? f.emailProviders.join(", ") : undefined);
  add("SaaS / weryfikacje", f.saasServices?.length ? f.saasServices.join(", ") : undefined);
  add("Zewnętrzne hosty (linki)", f.externalHosts?.length ? f.externalHosts.slice(0, 20).join(", ") : undefined);
  add("Certyfikaty CT", f.certCount);
  add("TLS wystawca", f.tlsLatest?.issuer);
  add("TLS ważny do", f.tlsLatest?.notAfter);
  add("Wayback URL-e", f.waybackUrls?.length);
  add("Źródła geo", f._geoSources);
  return rows.length ? { title: "🎯 Podsumowanie celu", rows } : null;
}
function buildPriorities(f: Facts): Card | null {
  const rows: Row[] = [];
  const add = (k: string, v: string) => rows.push({ k, v });
  if (f.takeoverCandidates?.length) add("🔴 Subdomain takeover", `Kandydaci: ${f.takeoverCandidates.join(", ")}`);
  if (f.zoneTransfer?.length) add("🔴 AXFR", `Otwarty transfer strefy DNS — ${f.zoneTransfer.length} rekordów`);
  if (f.kevCves?.length) add("🔴 CISA KEV", `${f.kevCves.length} aktywnie wykorzystywanych CVE: ${f.kevCves.join(", ")}`);
  if (f.cves?.length) add("🔴 Podatności", `${f.cves.length} CVE${f.epssMax !== undefined ? `, max EPSS ${(f.epssMax * 100).toFixed(2)}%${f.epssCve ? ` (${f.epssCve})` : ""}` : ""}`);
  if (f.cpeCveCount) add("🔴 CVE per aplikacja", `${f.cpeCveCount} CVE dopasowanych po CPE/wersji — sprawdź kartę CPE→NVD/CIRCL`);
  if (f.cookieIssues?.length) add("🟠 Cookies", `${f.cookieIssues.length} problemów z flagami: ${f.cookieIssues.slice(0, 4).join(" · ")}`);
  if (f.httpMethods?.some(m => ["PUT", "DELETE", "TRACE", "CONNECT"].includes(m))) add("🟠 Metody HTTP", `Włączone ryzykowne metody: ${f.httpMethods.filter(m => ["PUT", "DELETE", "TRACE", "CONNECT"].includes(m)).join(", ")}`);
  if (f.riskyServices?.length) add("🔴 Ekspozycja usług", `Sprawdź: ${f.riskyServices.join(", ")}`);
  if (f.dnsblListed?.length) add("🔴 Blacklisty", f.dnsblListed.join(", "));
  if (f.spamAppears && f.spamAppears > 0) add("🟠 StopForumSpam", `${f.spamAppears}× zgłoszeń spam`);
  if (f.dmarcPolicy && /^(none|brak)/i.test(f.dmarcPolicy)) add("🟠 E-mail", `DMARC: ${f.dmarcPolicy}`);
  if (f.spfPolicy && /^\+/.test(f.spfPolicy)) add("🟠 E-mail", "SPF +all — polityka permisywna");
  if (f.domainAgeDays !== undefined && f.domainAgeDays < 30) add("🟠 Młoda domena", `Wiek: ${f.domainAgeDays} dni`);
  if (f.domainExpiryDays !== undefined && f.domainExpiryDays < 30 && f.domainExpiryDays >= 0) add("🟠 Domena wygasa", `Za ${f.domainExpiryDays} dni`);
  if (f.entryPoints?.length) add("🟡 Punkty wejścia", f.entryPoints.slice(0, 25).join(", "));
  if (f.bgpMoas) add("🟡 BGP", `MOAS — ${(f.bgpOrigins || []).join(", ")}`);
  if (f.torRelay) add("🟡 Tor", `Relay/exit: ${f.torRelay}`);
  if (f.certExpired && f.certExpired > 0) add("🟡 Certyfikaty", `${f.certExpired} wygasłych w CT`);
  if (f.securityScore !== undefined && f.securityScore < 50) add("🟡 Nagłówki bezpieczeństwa", `${f.securityScore}% — brak: ${(f.securityHeadersMissing || []).join(", ")}`);
  const techsWithVer = (f.technologies || []).filter(t => t.version);
  if (techsWithVer.length) add("🟡 Wersje aplikacji", techsWithVer.map(t => `${t.name} ${t.version}`).slice(0, 12).join(", "));
  if (f.emailProviders?.length) add("ℹ️ E-mail", f.emailProviders.join(", "));
  if (f.risk?.length) add("Charakterystyka", f.risk.join(", "));
  if (f.commonSubdomains?.length) add("Rekonesans", `${f.commonSubdomains.length} common subdomen`);
  if (f.waybackUrls?.length) add("Rekonesans", `${f.waybackUrls.length} historycznych URL w Wayback`);
  if (f.srvRecords?.length) add("Rekonesans", `${f.srvRecords.length} rekordów SRV: ${f.srvRecords.slice(0, 8).map(r => `${r.service}→${r.target}:${r.port}`).join(", ")}`);
  if (f.wellKnown?.length) add("Rekonesans", `Well-known: ${f.wellKnown.map(w => w.path).join(", ")}`);
  return rows.length ? { title: "🧭 Priorytety (dane pasywne)", rows } : null;
}
function buildAttackSurface(f: Facts): Card | null {
  const rows: Row[] = [];
  const add = (k: string, v: unknown) => { if (v === undefined || v === null || v === "") return; rows.push({ k, v: String(v) }); };
  add("Cel", [f.hostname, f.ip].filter(Boolean).join(" / "));
  if (f.openPorts?.length) {
    const svc = f.openPorts.map(p => {
      const detail = f.portDetails?.find(d => d.port === p);
      return `${p}${PORT_SERVICES[p] ? `/${PORT_SERVICES[p]}` : ""}${detail?.product ? ` (${detail.product}${detail.version ? ` ${detail.version}` : ""})` : ""}`;
    });
    add("Porty / usługi", svc.join(", "));
  }
  add("Final URL", f.httpFinalUrl);
  add("Tytuł strony", f.httpTitle);
  add("Metody HTTP", f.httpMethods?.join(", "));
  add("Serwer WWW", f.serverHeader);
  add("X-Powered-By", f.poweredBy);
  add("CDN / reverse proxy", f.edgeProvider);
  add("WAF (sygnał)", f.waf);
  const versions = (f.technologies || []).filter(t => t.version).map(t => `${t.name} ${t.version}`);
  add("Wersje aplikacji", versions.slice(0, 24).join(", "));
  if (f.cookieIssues?.length) add("⚠️ Słabe flagi cookie", f.cookieIssues.join(" · "));
  if (f.securityHeadersMissing?.length) add("Brakujące nagłówki", f.securityHeadersMissing.join(", "));
  if (f.srvRecords?.length) add("SRV (usługi)", f.srvRecords.map(r => `${r.service} → ${r.target}:${r.port}`).join(" · "));
  if (f.httpsRecords?.length) add("HTTPS / SVCB", f.httpsRecords.slice(0, 4).join(" · "));
  if (f.tlsaRecords?.length) add("TLSA", f.tlsaRecords.slice(0, 4).join(" · "));
  if (f.wellKnown?.length) add("Well-known", f.wellKnown.map(w => `${w.path}${w.detail ? `: ${w.detail}` : ""}`).join(" · ").slice(0, 700));
  if (f.zoneTransfer?.length) add("🔴 AXFR", `Otwarty transfer strefy DNS (${f.zoneTransfer.length} rekordów)`);
  if (f.entryPoints?.length) add("Punkty wejścia", f.entryPoints.slice(0, 30).join(", "));
  if (f.externalHosts?.length) add("Zewnętrzne hosty", f.externalHosts.slice(0, 30).join(", "));
  if (f.commonSubdomains?.length) add("Subdomeny (common)", f.commonSubdomains.slice(0, 30).map(s => `${s.name}${s.ips?.length ? ` (${s.ips.join("/")})` : ""}${s.dangling ? " ⚠️ dangling" : ""}`).join(", "));
  if (f.cpes?.length) add("CPE", f.cpes.slice(0, 12).join(", "));
  if (f.cveDetails?.length) {
    const top = [...f.cveDetails].sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0) || (b.cvss || 0) - (a.cvss || 0) || (b.epss || 0) - (a.epss || 0));
    add("CVE (top)", top.slice(0, 12).map(c => `${c.id}${c.kev ? " 🔥KEV" : ""}${c.cvss ? ` CVSS ${c.cvss}` : ""}${c.epss !== undefined ? ` EPSS ${(c.epss * 100).toFixed(1)}%` : ""}`).join(" · "));
  }
  return rows.length > 1 ? { title: "🗺️ Attack surface — dla pentestera", rows } : null;
}
function buildCveLinks(f: Facts): Card | null {
  const ids = uniq([...(f.cveDetails || []).map(c => c.id), ...(f.cves || [])]).slice(0, 25);
  if (!ids.length) return null;
  const links: string[] = [];
  const add = (label: string, url: string) => links.push(`<a class="ext" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`);
  for (const id of ids.slice(0, 12)) {
    const meta = f.cveDetails?.find(c => c.id === id);
    const isKev = meta?.kev;
    add(`${id}${isKev ? " 🔥" : ""} (NVD)`, `https://nvd.nist.gov/vuln/detail/${id}`);
    add(`${id} (CVE.org)`, `https://www.cve.org/CVERecord?id=${id}`);
    add(`${id} (Exploit-DB)`, `https://www.exploit-db.com/search?cve=${encodeURIComponent(id)}`);
    add(`${id} (GitHub PoC)`, `https://github.com/search?q=${encodeURIComponent(id + " PoC exploit")}&type=repositories`);
  }
  if (f.cveDetails?.some(c => c.refs?.length)) {
    const interesting = f.cveDetails
      .flatMap(c => (c.refs || []).filter(r => /github|exploit-db|packetstorm|vulncheck|rapid7|tenable|zerodayinitiative|securityfocus|advisories|poc|exploit/i.test(r)).map(r => ({ cve: c.id, url: r })))
      .slice(0, 10);
    for (const ref of interesting) {
      let host = ref.url;
      try { host = new URL(ref.url).hostname; } catch {}
      add(`${ref.cve} (${host})`, ref.url);
    }
  }
  if (f.kevCves?.length) add("CISA KEV — szukaj", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog");
  return { title: "🔗 CVE — źródła i PoC", rows: [{ k: "Otwórz", v: links.join(" · "), html: true }] };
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
    target = await getOwnIp();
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
    addIpapiIsIntel(ip, facts, cards),
    addReverseIpIntel(ip, facts, cards),
    addDnsblIntel(ip, hostname || undefined, facts, cards),
    addStopForumSpamIntel(ip, facts, cards),
    addTorRelayIntel(ip, facts, cards),
    addHttpHeadersIntel(hostname || undefined, ip, facts, cards),
    addWhatWebIntel(hostname || undefined, ip, facts, cards),
    addPageLinksIntel(hostname || undefined, ip, facts, cards),
    probeShodan(ip, facts, cards),
    probeTorExit(ip, facts, cards),
  ]);
  step(60, "Analiza portów i podatności…");
  if (facts.openPorts?.length) addPortIntel(facts, cards);
  step(64, "Dopasowanie CVE do wykrytych aplikacji (CPE→NVD)…");
  await addCpeCveIntel(facts, cards).catch(() => {});
  if (facts.cves?.length) {
    step(72, "Wzbogacanie CVE (CVSS / EPSS)…");
    await addCveEnrichment(facts, cards).catch(() => {});
  }
  if (hostname) {
    step(80, "Analiza domeny, DNS, CT, subdomen, Wayback…");
    await Promise.allSettled([
      addDomainIntel(hostname, facts, cards),
      addEmailSecurityIntel(hostname, facts, cards),
      addEmailInfraIntel(hostname, facts, cards),
      addCertificateTransparency(hostname, facts, cards),
      addTlsIntel(hostname, ip, facts, cards),
      addCommonSubdomains(hostname, facts, cards),
      addRobotsSecurityTxt(hostname, facts, cards),
      addDnsServiceIntel(hostname, facts, cards),
      addWellKnownIntel(hostname, facts, cards),
      addZoneTransferIntel(hostname, facts, cards),
      addOtxDomainIntel(hostname, facts, cards),
      addWaybackIntel(hostname, facts, cards),
    ]);
  }
  applyConsensus(facts);
  if (facts.asn) {
    step(92, "PeeringDB…");
    await addPeeringDb(facts.asn, facts, cards).catch(() => {});
  }
  step(94, "Weryfikacja EOL / aktualności wersji…");
  await addEolIntel(facts, cards).catch(() => {});
  step(95, "Porządkowanie technologii…");
  addTechnologiesCard(facts, cards);
  step(96, "Podsumowanie…");
  const summary = buildSummary(facts);
  const attackSurface = buildAttackSurface(facts);
  const priorities = buildPriorities(facts);
  const cveLinks = buildCveLinks(facts);
  const sorted = categorize(cards);
  const finalCards: Card[] = [];
  if (summary) finalCards.push(summary);
  if (attackSurface) finalCards.push(attackSurface);
  if (priorities) finalCards.push(priorities);
  if (cveLinks) finalCards.push(cveLinks);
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

