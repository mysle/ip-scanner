// app.ts — IP OSINT / Recon v4
// Wyniki są obserwacjami źródeł, a nie gwarancją prawdy.
// Źródła wymagające kluczy są wywoływane przez /api/osint — nigdy bezpośrednio z przeglądarki.

type Link = { label: string; url: string };
type Row = { k: string; v: string; links?: Link[] };
type Card = { title: string; rows: Row[]; category?: number };
type Json = any;

type GeoObservation = {
  countryCode?: string;
  countryName?: string;
  continent?: string;
  region?: string;
  city?: string;
  postal?: string;
  latitude?: unknown;
  longitude?: unknown;
  timezone?: string;
  asn?: unknown;
  org?: string;
  extra?: Row[];
};

type CveMeta = {
  id: string;
  cvss?: number;
  severity?: string;
  epss?: number;
  percentile?: number;
  description?: string;
  published?: string;
};

type Facts = {
  rawTarget: string;
  host?: string;
  ips: string[];
  omittedIps: number;

  countryVotes: Map<string, Map<string, number>>;
  countryNames: Map<string, Map<string, string>>;
  asnVotes: Map<string, Map<string, number>>;
  asnNames: Map<string, Map<string, Map<string, number>>>;
  cityVotes: Map<string, Map<string, number>>;
  continentVotes: Map<string, Map<string, number>>;
  timezoneVotes: Map<string, Map<string, number>>;

  risk: Set<string>;
  riskScores: Map<string, { source: string; ip: string; score: number }>;
  openPorts: Map<string, number[]>;
  cves: Set<string>;
  cpes: Set<string>;
  cveDetails: CveMeta[];

  ptr: Map<string, Set<string>>;
  prefixes: Set<string>;
  rirs: Set<string>;
  abuseContacts: Set<string>;
  currentOrigins: Set<string>;
  historicalOrigins: Set<string>;
  bgpMoas: boolean;

  urlhausUrls: Set<string>;
  threatfoxIocs: Map<string, string>;
  dnsblListed: Set<string>;
  dnsblChecks: number;
  spamByIp: Map<string, { appears: number; frequency: number }>;
  abuseIpdbByIp: Map<string, { score: number; reports: number }>;
  otxCounts: Map<string, number>;

  subdomains: Set<string>;
  takeoverCandidates: Set<string>;
  entryPoints: Set<string>;
  waybackUrls: Set<string>;
  nameservers: string[];
  domainRegistrar?: string;
  domainCreated?: string;
  domainExpires?: string;
  domainAgeDays?: number;
  domainExpiryDays?: number;
  dnsProvider?: string;
  spfPolicy?: string;
  dmarcPolicy?: string;
  dkimSelectors: string[];
  robotsDisallow: string[];
  securityContacts: string[];
  certCount?: number;
  certExpired?: number;
  certWildcard?: number;
  peering: Map<string, { name: string; ix: number; fac: number }>;
};

const MAX_IPS_PER_DOMAIN = 8;
const API_BASE =
  ((window as Window & { OSINT_CONFIG?: { apiBase?: string } }).OSINT_CONFIG?.apiBase ||
    "/api/osint").replace(/\/+$/, "");

const $ = <T extends HTMLElement>(selector: string) =>
  document.querySelector<T>(selector);

const r = (k: string, v: unknown): Row => ({
  k,
  v: v === undefined || v === null || v === "" ? "—" : String(v),
});

function createFacts(rawTarget: string, host?: string): Facts {
  return {
    rawTarget,
    host,
    ips: [],
    omittedIps: 0,
    countryVotes: new Map(),
    countryNames: new Map(),
    asnVotes: new Map(),
    asnNames: new Map(),
    cityVotes: new Map(),
    continentVotes: new Map(),
    timezoneVotes: new Map(),
    risk: new Set(),
    riskScores: new Map(),
    openPorts: new Map(),
    cves: new Set(),
    cpes: new Set(),
    cveDetails: [],
    ptr: new Map(),
    prefixes: new Set(),
    rirs: new Set(),
    abuseContacts: new Set(),
    currentOrigins: new Set(),
    historicalOrigins: new Set(),
    bgpMoas: false,
    urlhausUrls: new Set(),
    threatfoxIocs: new Map(),
    dnsblListed: new Set(),
    dnsblChecks: 0,
    spamByIp: new Map(),
    abuseIpdbByIp: new Map(),
    otxCounts: new Map(),
    subdomains: new Set(),
    takeoverCandidates: new Set(),
    entryPoints: new Set(),
    waybackUrls: new Set(),
    nameservers: [],
    dkimSelectors: [],
    robotsDisallow: [],
    securityContacts: [],
    peering: new Map(),
  };
}

function stringify(value: unknown): string {
  if (value === undefined || value === null || value === "") return "—";
  if (Array.isArray(value)) return value.map(stringify).join(", ");
  return String(value);
}

function optionalRow(rows: Row[], key: string, value: unknown): void {
  if (value === undefined || value === null || value === "") return;
  rows.push(r(key, value));
}

function flagEmoji(code?: string): string {
  if (!code || !/^[a-z]{2}$/i.test(code)) return "";
  const base = 0x1f1e6;
  const a = "A".charCodeAt(0);
  const x = code.toUpperCase();
  return String.fromCodePoint(base + x.charCodeAt(0) - a, base + x.charCodeAt(1) - a);
}

function countryLabel(code: string, observedName?: string): string {
  let name = observedName || code;
  try {
    const displayNames = new Intl.DisplayNames(["pl"], { type: "region" });
    name = observedName || displayNames.of(code) || code;
  } catch {
    // W starszych przeglądarkach pozostaje kod kraju.
  }
  return `${flagEmoji(code)} ${name} (${code})`.trim();
}

function incrementNested(
  target: Map<string, Map<string, number>>,
  parent: string,
  value: string,
): void {
  let child = target.get(parent);
  if (!child) {
    child = new Map();
    target.set(parent, child);
  }
  child.set(value, (child.get(value) || 0) + 1);
}

function recordCountry(f: Facts, ip: string, code?: unknown, name?: unknown): void {
  const cc = String(code || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc)) return;

  incrementNested(f.countryVotes, ip, cc);
  let names = f.countryNames.get(ip);
  if (!names) {
    names = new Map();
    f.countryNames.set(ip, names);
  }
  if (name && !names.has(cc)) names.set(cc, String(name));
}

function normalizeAsn(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  const match = String(value).trim().match(/^(?:AS\s*)?(\d{1,10})(?:\b|$)/i);
  if (!match) return undefined;
  const number = Number(match[1]);
  if (!Number.isSafeInteger(number) || number < 1 || number > 4294967295) return undefined;
  return String(number);
}

function recordAsn(f: Facts, ip: string, value?: unknown, name?: unknown): void {
  const asn = normalizeAsn(value);
  if (!asn) return;

  incrementNested(f.asnVotes, ip, asn);
  if (!name || !String(name).trim()) return;

  let byIp = f.asnNames.get(ip);
  if (!byIp) {
    byIp = new Map();
    f.asnNames.set(ip, byIp);
  }
  let names = byIp.get(asn);
  if (!names) {
    names = new Map();
    byIp.set(asn, names);
  }
  const text = String(name).trim();
  names.set(text, (names.get(text) || 0) + 1);
}

function recordTextVote(
  target: Map<string, Map<string, number>>,
  ip: string,
  value: unknown,
): void {
  const text = String(value || "").trim();
  if (text) incrementNested(target, ip, text);
}

function topVote(map?: Map<string, number>): [string, number] | undefined {
  if (!map?.size) return undefined;
  return [...map.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0];
}

function totalVotes(map?: Map<string, number>): number {
  if (!map) return 0;
  return [...map.values()].reduce((sum, n) => sum + n, 0);
}

function topAsnName(f: Facts, ip: string, asn: string): string | undefined {
  const names = f.asnNames.get(ip)?.get(asn);
  return topVote(names)?.[0];
}

function addGeoRows(ip: string, f: Facts, g: GeoObservation): Row[] {
  recordCountry(f, ip, g.countryCode, g.countryName);
  recordAsn(f, ip, g.asn, g.org);
  recordTextVote(f.cityVotes, ip, g.city);
  recordTextVote(f.continentVotes, ip, g.continent);
  recordTextVote(f.timezoneVotes, ip, g.timezone);

  const rows: Row[] = [r("IP", ip)];
  const cc = String(g.countryCode || "").toUpperCase();
  optionalRow(
    rows,
    "Kraj",
    g.countryName || (cc && /^[A-Z]{2}$/.test(cc) ? countryLabel(cc) : undefined),
  );
  if (cc && /^[A-Z]{2}$/.test(cc) && g.countryName) {
    rows.push(r("Kod kraju", cc));
  }
  optionalRow(rows, "Kontynent", g.continent);
  optionalRow(rows, "Region", g.region);
  optionalRow(rows, "Miasto", g.city);
  optionalRow(rows, "Kod pocztowy", g.postal);

  const lat = Number(g.latitude);
  const lon = Number(g.longitude);
  if (Number.isFinite(lat) && Number.isFinite(lon) && Math.abs(lat) <= 90 && Math.abs(lon) <= 180) {
    rows.push({
      k: "Lat/Lon",
      v: `${lat}, ${lon}`,
      links: [{
        label: "Mapa",
        url: `https://www.openstreetmap.org/?mlat=${encodeURIComponent(String(lat))}&mlon=${encodeURIComponent(String(lon))}#map=8/${lat}/${lon}`,
      }],
    });
  }
  optionalRow(rows, "Strefa czasowa", g.timezone);
  optionalRow(rows, "ASN", normalizeAsn(g.asn) ? `AS${normalizeAsn(g.asn)}` : g.asn);
  optionalRow(rows, "Organizacja / ISP", g.org);
  if (g.extra) rows.push(...g.extra);
  return rows;
}

function safeError(error: unknown): string {
  const text = error instanceof Error ? error.message : String(error);
  if (/AbortError|aborted|timeout/i.test(text)) return "timeout";
  if (/failed to fetch|networkerror|load failed/i.test(text)) return "brak odpowiedzi (sieć/CORS)";
  return text.slice(0, 100) || "nieznany błąd";
}

function categoryFor(title: string): number {
  if (/URLhaus|ThreatFox|AbuseIPDB|AlienVault|OTX|DNSBL|Tor|StopForum|IPQuery|IPQS/i.test(title)) return 1;
  if (/CVE|port|Shodan/i.test(title)) return 2;
  if (/BGP|RIPE|Cymru|PeeringDB|ASN|ip\.guide/i.test(title)) return 3;
  if (/RDAP|WHOIS/i.test(title)) return 4;
  if (/Wayback|E-mail|Certyfikat|robots|Subdomen|Domena|DNS|security\.txt/i.test(title)) return 5;
  if (/ipapi|ipwho|ipinfo|ipdata|ip2location|ipgeolocation|freeip|geolokal|Mapa/i.test(title)) return 6;
  return 99;
}

async function capture(
  title: string,
  cards: Card[],
  work: () => Promise<Row[]>,
  category = categoryFor(title),
): Promise<void> {
  try {
    const rows = await work();
    cards.push({
      title,
      category,
      rows: rows.length ? rows : [r("Status", "Brak danych w tym źródle")],
    });
  } catch (error) {
    cards.push({
      title,
      category,
      rows: [r("Status", `Źródło niedostępne: ${safeError(error)}`)],
    });
  }
}

class Semaphore {
  private active = 0;
  private readonly waiting: Array<() => void> = [];

  constructor(private readonly limit: number) {}

  async run<T>(work: () => Promise<T>): Promise<T> {
    if (this.active >= this.limit) {
      await new Promise<void>(resolve => this.waiting.push(resolve));
    }
    this.active++;
    try {
      return await work();
    } finally {
      this.active--;
      this.waiting.shift()?.();
    }
  }
}

const requestSemaphore = new Semaphore(8);

async function fetchText(url: string, init: RequestInit = {}, timeoutMs = 12000): Promise<string> {
  return requestSemaphore.run(async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers = new Headers(init.headers || {});
      if (!headers.has("Accept")) headers.set("Accept", "application/json,text/plain,*/*");
      const response = await fetch(url, {
        ...init,
        headers,
        signal: controller.signal,
        credentials: "omit",
      });
      const text = await response.text();
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return text;
    } finally {
      clearTimeout(timer);
    }
  });
}

async function fetchJson(url: string, init: RequestInit = {}): Promise<Json> {
  const text = await fetchText(url, init);
  try {
    return JSON.parse(text.replace(/^\uFEFF/, ""));
  } catch {
    throw new Error("odpowiedź nie jest poprawnym JSON-em");
  }
}

async function fetchJsonProxy(path: string, init: RequestInit = {}): Promise<Json> {
  return fetchJson(`${API_BASE}${path}`, init);
}

function dohUrl(name: string, type: string): string {
  const url = new URL("https://dns.google/resolve");
  url.searchParams.set("name", name);
  url.searchParams.set("type", type);
  return url.toString();
}

async function doh(name: string, type: string): Promise<Json> {
  return fetchJson(dohUrl(name, type));
}

async function dohQuiet(name: string, type: string): Promise<Json | null> {
  try {
    return await doh(name, type);
  } catch {
    return null;
  }
}

function decodeTxt(value: unknown): string {
  const text = String(value || "");
  const pieces = text.match(/"(?:\\.|[^"\\])*"/g);
  if (pieces?.length) {
    return pieces
      .map(piece => piece.slice(1, -1).replace(/\\(["\\])/g, "$1"))
      .join("");
  }
  return text.replace(/^"|"$/g, "").replace(/\\"/g, '"');
}

function txtValues(response: Json): string[] {
  return (response?.Answer || [])
    .filter((answer: Json) => Number(answer.type) === 16)
    .map((answer: Json) => decodeTxt(answer.data))
    .filter(Boolean);
}

function isIPv4(value: string): boolean {
  const parts = value.split(".");
  return parts.length === 4 && parts.every(part =>
    /^\d{1,3}$/.test(part) && Number(part) <= 255 && String(Number(part)) === part,
  );
}

function expandIPv6(value: string): string | null {
  let address = value.replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();

  if (address.includes(".")) {
    const lastColon = address.lastIndexOf(":");
    if (lastColon < 0) return null;
    const ipv4 = address.slice(lastColon + 1);
    if (!isIPv4(ipv4)) return null;
    const octets = ipv4.split(".").map(Number);
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    address = `${address.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const parts = address.split("::");
  if (parts.length > 2) return null;

  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  if (head.concat(tail).some(group => !/^[0-9a-f]{1,4}$/.test(group))) return null;

  let groups: string[];
  if (parts.length === 1) {
    if (head.length !== 8) return null;
    groups = head;
  } else {
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...Array(missing).fill("0"), ...tail];
  }
  if (groups.length !== 8) return null;
  return groups.map(group => group.padStart(4, "0")).join("");
}

function isIPv6(value: string): boolean {
  return expandIPv6(value) !== null;
}

function stripBrackets(value: string): string {
  return value.startsWith("[") && value.endsWith("]") ? value.slice(1, -1) : value;
}

type ParsedTarget = { ip?: string; host?: string; error?: string };

function parseTarget(raw: string): ParsedTarget {
  const value = raw.trim();
  if (!value) return { error: "Wpisz adres IP lub domenę." };

  let candidate = value;
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const url = new URL(candidate);
      if (url.protocol !== "http:" && url.protocol !== "https:") {
        return { error: "Obsługiwane są tylko adresy HTTP i HTTPS." };
      }
      candidate = stripBrackets(url.hostname);
    } catch {
      return { error: "Nieprawidłowy URL." };
    }
  } else if (/^\[[^\]]+\](?::\d+)?$/.test(candidate)) {
    try {
      candidate = stripBrackets(new URL(`https://${candidate}`).hostname);
    } catch {
      return { error: "Nieprawidłowy adres IPv6." };
    }
  }

  candidate = candidate.trim().replace(/\.$/, "").split("%")[0];

  if (isIPv4(candidate) || isIPv6(candidate)) return { ip: candidate.toLowerCase() };

  if (/[\/?#@\s]/.test(candidate)) {
    return { error: "Podaj domenę, adres IP albo pełny URL HTTP(S)." };
  }

  try {
    const parsed = new URL(`https://${candidate}`);
    candidate = stripBrackets(parsed.hostname).toLowerCase().replace(/\.$/, "");
  } catch {
    return { error: "Nieprawidłowa domena lub adres IP." };
  }

  if (isIPv4(candidate) || isIPv6(candidate)) return { ip: candidate };
  if (candidate.length > 253) return { error: "Nazwa hosta jest za długa." };

  const labels = candidate.split(".");
  if (labels.some(label =>
    !label ||
    label.length > 63 ||
    !/^[a-z0-9-]+$/i.test(label) ||
    label.startsWith("-") ||
    label.endsWith("-"),
  )) {
    return { error: "Nieprawidłowa nazwa hosta." };
  }

  return { host: candidate };
}

function isGlobalIPv4(ip: string): boolean {
  if (!isIPv4(ip)) return false;
  const [a, b, c, d] = ip.split(".").map(Number);
  const number = ((a * 256 + b) * 256 + c) * 256 + d;
  const cidr = (base: string, bits: number) => {
    const octets = base.split(".").map(Number);
    const start = ((octets[0] * 256 + octets[1]) * 256 + octets[2]) * 256 + octets[3];
    const block = 2 ** (32 - bits);
    return number >= start && number < start + block;
  };

  const reserved: Array<[string, number]> = [
    ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
    ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24],
    ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
    ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24],
    ["224.0.0.0", 4], ["240.0.0.0", 4],
  ];
  return !reserved.some(([base, bits]) => cidr(base, bits));
}

function isGlobalIP(ip: string): boolean {
  if (isIPv4(ip)) return isGlobalIPv4(ip);
  const expanded = expandIPv6(ip);
  if (!expanded) return false;
  // Global unicast 2000::/3. Dokumentacyjny 2001:db8::/32 jest wykluczony.
  return (expanded[0] === "2" || expanded[0] === "3") && !expanded.startsWith("20010db8");
}

function reversePtrName(ip: string): string | null {
  if (isIPv4(ip)) return `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  const expanded = expandIPv6(ip);
  if (!expanded) return null;
  return `${expanded.split("").reverse().join(".")}.ip6.arpa`;
}

async function resolveDomain(host: string): Promise<{ ips: string[]; rows: Row[] }> {
  const [a, aaaa, cname] = await Promise.all([
    dohQuiet(host, "A"),
    dohQuiet(host, "AAAA"),
    dohQuiet(host, "CNAME"),
  ]);

  const ipv4 = (a?.Answer || [])
    .filter((item: Json) => Number(item.type) === 1 && isIPv4(String(item.data)))
    .map((item: Json) => String(item.data));
  const ipv6 = (aaaa?.Answer || [])
    .filter((item: Json) => Number(item.type) === 28 && isIPv6(String(item.data)))
    .map((item: Json) => String(item.data).toLowerCase());
  const cnames = [
    ...(a?.Answer || []),
    ...(aaaa?.Answer || []),
    ...(cname?.Answer || []),
  ]
    .filter((item: Json) => Number(item.type) === 5)
    .map((item: Json) => String(item.data || "").replace(/\.$/, ""))
    .filter(Boolean);

  const ips = [...new Set([...ipv4, ...ipv6])];
  const rows: Row[] = [
    r("Domena", host),
    r("A", ipv4.join(", ") || "brak odpowiedzi A"),
    r("AAAA", ipv6.join(", ") || "brak odpowiedzi AAAA"),
  ];
  if (cnames.length) rows.push(r("CNAME", [...new Set(cnames)].join(", ")));
  if (!ips.length) {
    rows.push(r("Uwagi", "Nie uzyskano adresu IP; analiza domeny może nadal zwrócić dane."));
  }
  return { ips, rows };
}

async function mapLimit<T, R>(
  items: T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (true) {
      const index = next++;
      if (index >= items.length) return;
      try {
        results[index] = await fn(items[index], index);
      } catch {
        results[index] = undefined as R;
      }
    }
  });
  await Promise.all(workers);
  return results;
}

// -------------------- Geolokalizacja --------------------

type GeoSpec = {
  name: string;
  url: (ip: string) => string;
  parse: (data: Json) => GeoObservation;
  check?: (data: Json) => void;
  after?: (data: Json, ip: string, facts: Facts) => void;
};

const GEO_SPECS: GeoSpec[] = [
  {
    name: "ipapi.co",
    url: ip => `https://ipapi.co/${encodeURIComponent(ip)}/json/`,
    check: d => { if (d?.error) throw new Error(String(d.reason || "API zwróciło błąd")); },
    parse: d => ({
      countryCode: d.country_code, countryName: d.country_name, continent: d.continent_code,
      region: d.region, city: d.city, postal: d.postal, latitude: d.latitude,
      longitude: d.longitude, timezone: d.timezone, asn: d.asn, org: d.org,
    }),
  },
  {
    name: "ipwho.is",
    url: ip => `https://ipwho.is/${encodeURIComponent(ip)}`,
    check: d => { if (d?.success === false) throw new Error(String(d.message || "API zwróciło błąd")); },
    parse: d => ({
      countryCode: d.country_code, countryName: d.country, continent: d.continent,
      region: d.region, city: d.city, latitude: d.latitude, longitude: d.longitude,
      timezone: d.timezone?.id, asn: d.connection?.asn, org: d.connection?.org || d.connection?.isp,
      extra: [
        r("Typ IP", d.type), r("Stolica kraju", d.country_capital),
        r("EU", d.is_eu),
      ],
    }),
  },
  {
    name: "ipinfo.io",
    url: ip => `https://ipinfo.io/${encodeURIComponent(ip)}/json`,
    check: d => { if (d?.error) throw new Error(String(d.error.message || "API zwróciło błąd")); },
    parse: d => {
      const loc = String(d.loc || "").split(",");
      const org = String(d.org || "");
      const asn = org.match(/^AS\d+/i)?.[0];
      return {
        countryCode: d.country,
        region: d.region,
        city: d.city,
        postal: d.postal,
        latitude: loc[0],
        longitude: loc[1],
        timezone: d.timezone,
        asn,
        org: org.replace(/^AS\d+\s*/i, ""),
        extra: [r("Hostname", d.hostname), r("Bogon", d.bogon)],
      };
    },
  },
  {
    name: "freegeoip.app",
    url: ip => `https://freegeoip.app/json/${encodeURIComponent(ip)}`,
    parse: d => ({
      countryCode: d.country_code, countryName: d.country_name,
      region: d.region_name, city: d.city, postal: d.zip_code,
      latitude: d.latitude, longitude: d.longitude, timezone: d.time_zone,
    }),
  },
  {
    name: "seeip.org",
    url: ip => `https://api.seeip.org/geoip/${encodeURIComponent(ip)}`,
    parse: d => ({
      countryCode: d.country_code, countryName: d.country,
      region: d.region, city: d.city, latitude: d.latitude,
      longitude: d.longitude, timezone: d.timezone,
    }),
  },
  {
    name: "db-ip.com",
    url: ip => `https://api.db-ip.com/v2/free/${encodeURIComponent(ip)}`,
    parse: d => ({
      countryCode: d.countryCode, countryName: d.countryName,
      continent: d.continentName, region: d.stateProv, city: d.city, postal: d.zipCode,
    }),
  },
  {
    name: "freeipapi.com",
    url: ip => `https://freeipapi.com/api/json/${encodeURIComponent(ip)}`,
    parse: d => ({
      countryCode: d.countryCode, countryName: d.countryName,
      region: d.regionName, city: d.cityName, postal: d.zipCode,
      latitude: d.latitude, longitude: d.longitude, timezone: d.timeZone,
      asn: d.asn, org: d.asnOrganization,
    }),
  },
  {
    name: "ipwhois.app",
    url: ip => `https://ipwhois.app/json/${encodeURIComponent(ip)}`,
    check: d => { if (d?.success === false) throw new Error(String(d.message || "API zwróciło błąd")); },
    parse: d => ({
      countryCode: d.country_code, countryName: d.country,
      region: d.region, city: d.city, latitude: d.latitude,
      longitude: d.longitude, timezone: d.timezone, asn: d.asn, org: d.org || d.isp,
    }),
  },
  {
    name: "ip-api.io",
    url: ip => `https://ip-api.io/json/${encodeURIComponent(ip)}`,
    parse: d => ({
      countryCode: d.country_code, countryName: d.country_name,
      region: d.region, city: d.city, latitude: d.latitude,
      longitude: d.longitude, asn: d.asn, org: d.org,
    }),
  },
  {
    name: "ipapi.is",
    url: ip => `https://api.ipapi.is/?q=${encodeURIComponent(ip)}`,
    parse: d => ({
      countryCode: d.asn?.country,
      countryName: d.country_name,
      region: d.region,
      city: d.city,
      timezone: d.timezone,
      asn: d.asn?.asn,
      org: d.company?.name || d.asn?.org || d.asn?.name,
      extra: [
        r("Hostname", d.hostname),
        r("Bogon", d.is_bogon),
        r("Firma", d.company?.name),
        r("Typ firmy", d.company?.type),
        r("ASN route", d.asn?.route),
      ],
    }),
    after: (d, ip, f) => {
      if (d?.is_tor) f.risk.add("Tor — ipapi.is");
      if (d?.is_proxy) f.risk.add("Proxy — ipapi.is");
      if (d?.is_vpn) f.risk.add("VPN — ipapi.is");
      if (d?.is_abuser) f.risk.add("Abuser — ipapi.is");
    },
  },
  {
    name: "iplocate.io",
    url: ip => `https://api.iplocate.io/api/lookup/${encodeURIComponent(ip)}`,
    parse: d => ({
      countryCode: d.country_code, countryName: d.country,
      region: d.subdivision || d.region, city: d.city,
      postal: d.postal_code, latitude: d.latitude, longitude: d.longitude,
      timezone: d.time_zone, asn: d.asn?.asn || d.asn,
      org: d.asn?.name || d.organization,
    }),
  },
];

async function probeGeo(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await Promise.all(GEO_SPECS.map(spec =>
    capture(`${spec.name} — ${ip}`, cards, async () => {
      const data = await fetchJson(spec.url(ip));
      spec.check?.(data);
      spec.after?.(data, ip, facts);
      return addGeoRows(ip, facts, spec.parse(data));
    }),
  ));

  await probeKeyedGeo(ip, facts, cards);
}

async function probeKeyedGeo(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  const sources: Array<{
    name: string;
    route: string;
    parse: (d: Json) => GeoObservation;
    after?: (d: Json) => void;
  }> = [
    {
      name: "ip2location.io",
      route: "ip2location",
      parse: d => ({
        countryCode: d.country_code, countryName: d.country_name,
        region: d.region_name, city: d.city_name, postal: d.zip_code,
        latitude: d.latitude, longitude: d.longitude, timezone: d.time_zone,
        asn: d.asn, org: d.as,
      }),
    },
    {
      name: "ipgeolocation.io",
      route: "ipgeolocation",
      parse: d => ({
        countryCode: d.country_code2, countryName: d.country_name,
        region: d.state_prov, city: d.city, postal: d.zipcode,
        latitude: d.latitude, longitude: d.longitude,
        timezone: d.time_zone?.name, asn: d.asn?.asn, org: d.isp || d.organization,
      }),
    },
    {
      name: "ipdata.co",
      route: "ipdata",
      parse: d => ({
        countryCode: d.country_code, countryName: d.country_name,
        region: d.region, city: d.city, postal: d.postal,
        latitude: d.latitude, longitude: d.longitude,
        timezone: d.time_zone?.name, asn: d.asn?.asn, org: d.asn?.name,
        extra: [
          r("ISP", d.asn?.domain),
          r("Tor", d.threat?.is_tor),
          r("Proxy", d.threat?.is_proxy),
          r("Anonim", d.threat?.is_anonymous),
          r("Znany atakujący", d.threat?.is_known_attacker),
        ],
      }),
      after: d => {
        if (d?.threat?.is_tor) facts.risk.add("Tor — ipdata");
        if (d?.threat?.is_proxy) facts.risk.add("Proxy — ipdata");
        if (d?.threat?.is_known_attacker) facts.risk.add("Znany atakujący — ipdata");
      },
    },
    {
      name: "ipqualityscore",
      route: "ipqualityscore",
      parse: d => ({
        countryCode: d.country_code,
        region: d.region,
        city: d.city,
        asn: d.ASN,
        org: d.ISP || d.organization,
        extra: [
          r("Proxy", d.proxy), r("VPN", d.vpn), r("Tor", d.tor),
          r("Bot", d.bot_status), r("Fraud score", d.fraud_score),
          r("Ostatnio widziany", d.recent_abuse),
        ],
      }),
      after: d => {
        if (d?.success === false) throw new Error(String(d.message || "API zwróciło błąd"));
        if (d?.proxy) facts.risk.add("Proxy — IPQualityScore");
        if (d?.vpn) facts.risk.add("VPN — IPQualityScore");
        if (d?.tor) facts.risk.add("Tor — IPQualityScore");
        const score = Number(d?.fraud_score);
        if (Number.isFinite(score)) facts.riskScores.set(`IPQS:${ip}`, {
          source: "IPQualityScore", ip, score,
        });
      },
    },
    {
      name: "ip-api.com",
      route: "ip-api",
      parse: d => ({
        countryCode: d.countryCode, countryName: d.country,
        region: d.regionName, city: d.city, postal: d.zip,
        latitude: d.lat, longitude: d.lon, timezone: d.timezone,
        asn: String(d.as || "").match(/^AS\d+/i)?.[0],
        org: d.org || d.isp,
        extra: [
          r("Reverse DNS", d.reverse), r("Mobile", d.mobile),
          r("Proxy", d.proxy), r("Hosting", d.hosting),
        ],
      }),
      after: d => {
        if (d?.status === "fail") throw new Error(String(d.message || "API zwróciło błąd"));
        if (d?.proxy) facts.risk.add("Proxy — ip-api.com");
        if (d?.hosting) facts.risk.add("Hosting — ip-api.com");
        if (d?.mobile) facts.risk.add("Mobile — ip-api.com");
        if (d?.reverse) {
          let set = facts.ptr.get(ip);
          if (!set) { set = new Set(); facts.ptr.set(ip, set); }
          set.add(String(d.reverse));
        }
      },
    },
  ];

  await Promise.all(sources.map(source =>
    capture(`${source.name} — ${ip}`, cards, async () => {
      const data = await fetchJsonProxy(`/geo/${source.route}?ip=${encodeURIComponent(ip)}`);
      source.after?.(data);
      return addGeoRows(ip, facts, source.parse(data));
    }),
  ));
}

// -------------------- IP, RDAP i BGP --------------------

function findRegistrar(entities: Json[] = []): string | undefined {
  for (const entity of entities || []) {
    if ((entity.roles || []).includes("registrar")) {
      const vcard = entity?.vcardArray?.[1];
      const fn = Array.isArray(vcard)
        ? vcard.find((item: Json) => Array.isArray(item) && item[0] === "fn")
        : undefined;
      if (fn?.[3]) return String(fn[3]);
    }
    const nested = findRegistrar(entity.entities || []);
    if (nested) return nested;
  }
  return undefined;
}

async function probePtr(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`DNS PTR — ${ip}`, cards, async () => {
    const ptrName = reversePtrName(ip);
    if (!ptrName) return [];
    const data = await doh(ptrName, "PTR");
    const names = (data?.Answer || [])
      .filter((item: Json) => Number(item.type) === 12)
      .map((item: Json) => String(item.data || "").replace(/\.$/, ""))
      .filter(Boolean);
    if (names.length) facts.ptr.set(ip, new Set(names));
    return [r("Adres IP", ip), r("PTR", [...new Set(names)].join(", ") || "brak rekordu")];
  });
}

async function probeRdap(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await Promise.all([
    capture(`RDAP / WHOIS — ${ip}`, cards, async () => {
      const data = await fetchJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`);
      const rows: Row[] = [r("Adres", ip)];
      optionalRow(rows, "Handle", data.handle);
      optionalRow(rows, "Nazwa sieci", data.name);
      optionalRow(rows, "Typ", data.type);
      optionalRow(rows, "Zakres od", data.startAddress);
      optionalRow(rows, "Zakres do", data.endAddress);
      optionalRow(rows, "Kraj", data.country);
      if (/^[A-Z]{2}$/i.test(String(data.country || ""))) {
        recordCountry(facts, ip, data.country);
      }
      const entities = (data.entities || []).map((entity: Json) => entity.handle).filter(Boolean);
      if (entities.length) rows.push(r("Encje", entities.join(", ")));
      for (const event of data.events || []) {
        if (event.eventAction && event.eventDate) rows.push(r(event.eventAction, event.eventDate));
      }
      return rows;
    }),
    capture(`RIPE Stat WHOIS — ${ip}`, cards, async () => {
      const data = await fetchJson(
        `https://stat.ripe.net/data/whois/data.json?resource=${encodeURIComponent(ip)}`,
      );
      const records = data?.data?.records?.[0] || [];
      const rows: Row[] = [];
      for (const record of records) {
        const key = String(record.key || record.type || "info");
        const value = Array.isArray(record.value)
          ? record.value.join(", ")
          : String(record.value ?? "");
        if (!value) continue;
        rows.push(r(key, value));
        if (key.toLowerCase() === "country" && /^[A-Z]{2}$/i.test(value)) {
          recordCountry(facts, ip, value);
        }
        if (key.toLowerCase() === "abuse-mailbox") facts.abuseContacts.add(value);
      }
      return rows.slice(0, 35);
    }),
  ]);
}

async function addRipeIntel(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`RIPEstat — BGP / prefix — ${ip}`, cards, async () => {
    const enc = encodeURIComponent(ip);
    const prefixResponse = await fetchJson(
      `https://stat.ripe.net/data/prefix-overview/data.json?resource=${enc}`,
    );
    const pd = prefixResponse?.data;
    if (!pd) return [];

    const prefix = String(pd.resource || "");
    if (prefix) facts.prefixes.add(prefix);
    const asns: Json[] = Array.isArray(pd.asns) ? pd.asns : [];
    for (const item of asns) recordAsn(facts, ip, item.asn, item.holder);

    const primaryAsn = asns[0]?.asn;
    const calls: Array<Promise<Json | null>> = [
      dohQuiet("", ""), // miejsce na zachowanie stabilnej kolejności; nie jest używane jako wynik
    ];
    calls.pop();

    const [routing, asOverview, neighbours, abuse, rpki, history] = await Promise.all([
      fetchJson(`https://stat.ripe.net/data/routing-status/data.json?resource=${encodeURIComponent(prefix || ip)}`).catch(() => null),
      primaryAsn
        ? fetchJson(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${encodeURIComponent(String(primaryAsn))}`).catch(() => null)
        : Promise.resolve(null),
      primaryAsn
        ? fetchJson(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS${encodeURIComponent(String(primaryAsn))}`).catch(() => null)
        : Promise.resolve(null),
      fetchJson(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${enc}`).catch(() => null),
      primaryAsn && prefix
        ? fetchJson(`https://stat.ripe.net/data/rpki-validation/data.json?resource=AS${encodeURIComponent(String(primaryAsn))}&prefix=${encodeURIComponent(prefix)}`).catch(() => null)
        : Promise.resolve(null),
      fetchJson(`https://stat.ripe.net/data/routing-history/data.json?resource=${encodeURIComponent(prefix || ip)}&max_rows=20`).catch(() => null),
    ]);

    const rows: Row[] = [
      r("IP", ip),
      r("Prefix", prefix || "—"),
      r("Ogłoszony", pd.announced),
      r("ASN-y", asns.map(a => `AS${a.asn} ${a.holder || ""}`.trim()).join(", ") || "—"),
      r("Blok RIR", pd.block ? `${pd.block.resource || ""} — ${pd.block.desc || pd.block.name || ""}` : "—"),
      r("Powiązane prefiksy", pd.actual_num_related ?? pd.related_prefixes?.length ?? "—"),
    ];

    const currentOrigins = (routing?.data?.origins || [])
      .map((origin: Json) => `AS${origin.origin}`)
      .filter(Boolean);
    for (const origin of currentOrigins) facts.currentOrigins.add(origin);
    const uniqueCurrent = [...new Set(currentOrigins)];
    if (uniqueCurrent.length > 1) facts.bgpMoas = true;

    if (routing?.data) {
      rows.push(r("Originy routingu (teraz)", uniqueCurrent.join(", ") || "—"));
      rows.push(r("Widoczność RIS v4", routing.data.visibility?.v4
        ? `${routing.data.visibility.v4.ris_peers_seeing}/${routing.data.visibility.v4.total_ris_peers}`
        : "—"));
      rows.push(r("RPKI / walidacja", "szczegóły w RIPEstat; zależą od dostępności źródła"));
    }

    const asData = asOverview?.data;
    if (asData) {
      rows.push(r("ASN holder", asData.holder || "—"));
      rows.push(r("ASN ogłoszony", asData.announced));
    }

    const neighbourList = (neighbours?.data?.neighbours || [])
      .slice()
      .sort((a: Json, b: Json) => (b.power || 0) - (a.power || 0))
      .slice(0, 8)
      .map((item: Json) => `AS${item.asn} (${item.type || "?"})`);
    if (neighbourList.length) rows.push(r("Sąsiedzi ASN (próbka)", neighbourList.join(", ")));

    const abuseContacts = abuse?.data?.abuse_contacts || [];
    for (const contact of abuseContacts) facts.abuseContacts.add(String(contact));
    if (abuseContacts.length) rows.push(r("Kontakty abuse", abuseContacts.join(", ")));

    const rpkiData = rpki?.data;
    if (rpkiData) {
      rows.push(r("RPKI status", rpkiData.status || "—"));
      const roas = (rpkiData.validating_roas || [])
        .map((item: Json) => `${item.prefix} (AS${item.origin}, max ${item.max_length ?? "—"})`);
      if (roas.length) rows.push(r("ROA", roas.join(" · ")));
    }

    const historyOrigins = (history?.data?.by_origin || [])
      .map((item: Json) => `AS${item.origin}`)
      .filter(Boolean);
    for (const origin of historyOrigins) facts.historicalOrigins.add(origin);
    if (historyOrigins.length) {
      // Różne originy w historii nie oznaczają automatycznie bieżącego MOAS.
      rows.push(r("Originy w historii", [...new Set(historyOrigins)].join(", ")));
    }

    return rows;
  });
}

function cymruQueryName(ip: string): string | null {
  if (isIPv4(ip)) return `${ip.split(".").reverse().join(".")}.origin.asn.cymru.com`;
  const expanded = expandIPv6(ip);
  return expanded ? `${expanded.split("").reverse().join(".")}.origin6.asn.cymru.com` : null;
}

async function addCymruIntel(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`Team Cymru — ${ip}`, cards, async () => {
    const query = cymruQueryName(ip);
    if (!query) return [];
    const response = await doh(query, "TXT");
    const raw = (response?.Answer || []).find((item: Json) => Number(item.type) === 16)?.data;
    if (!raw) return [];

    const [asn, prefix, country, rir, allocationDate] =
      decodeTxt(raw).split("|").map((part: string) => part.trim());

    recordAsn(facts, ip, asn);
    recordCountry(facts, ip, country);
    if (prefix) facts.prefixes.add(prefix);
    if (rir) facts.rirs.add(rir.toUpperCase());

    const rows: Row[] = [
      r("ASN", asn ? `AS${asn}` : "—"),
      r("Prefix", prefix),
      r("Kraj", country),
      r("RIR", rir?.toUpperCase()),
      r("Data alokacji", allocationDate),
    ];

    if (asn) {
      const asnResponse = await doh(`AS${asn}.asn.cymru.com`, "TXT").catch(() => null);
      const asnRaw = (asnResponse?.Answer || []).find((item: Json) => Number(item.type) === 16)?.data;
      if (asnRaw) {
        const [, country2, rir2, date2, name] =
          decodeTxt(asnRaw).split("|").map((part: string) => part.trim());
        recordAsn(facts, ip, asn, name);
        rows.push(r("Nazwa ASN", name), r("Kraj ASN", country2), r("RIR ASN", rir2), r("Data ASN", date2));
      }
    }
    return rows;
  });
}

async function addIpGuide(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`ip.guide — ${ip}`, cards, async () => {
    const data = await fetchJson(`https://ip.guide/${encodeURIComponent(ip)}`);
    const network = data.network || {};
    const as = network.autonomous_system || {};
    const location = data.location || {};

    recordAsn(facts, ip, as.asn, as.organization || as.name);
    recordCountry(facts, ip, as.country, as.country);
    recordCountry(facts, ip, location.country_code, location.country);
    if (network.cidr) facts.prefixes.add(String(network.cidr));
    if (as.rir) facts.rirs.add(String(as.rir).toUpperCase());

    return [
      r("CIDR", network.cidr),
      r("Zakres hostów", network.hosts ? `${network.hosts.start} – ${network.hosts.end}` : "—"),
      r("ASN", as.asn ? `AS${as.asn}` : "—"),
      r("Nazwa ASN", as.name),
      r("Organizacja", as.organization),
      r("Kraj / RIR ASN", [as.country, as.rir].filter(Boolean).join(" / ")),
      r("Lokalizacja", [location.city, location.country].filter(Boolean).join(", ")),
      r("Strefa czasowa", location.timezone),
      r("Lat/Lon", location.latitude !== undefined && location.longitude !== undefined
        ? `${location.latitude}, ${location.longitude}` : "—"),
    ];
  });
}

async function addBgpView(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`BGPView — ${ip}`, cards, async () => {
    const data = await fetchJson(`https://api.bgpview.io/ip/${encodeURIComponent(ip)}`);
    if (data?.status !== "ok") return [];
    const prefixes: Json[] = data?.data?.prefixes || [];
    if (!prefixes.length) return [];

    for (const prefix of prefixes) {
      if (prefix.prefix) facts.prefixes.add(String(prefix.prefix));
      recordAsn(facts, ip, prefix.asn?.asn, prefix.asn?.description || prefix.asn?.name);
    }

    const allocation = data.data.rir_allocation || {};
    if (allocation.rir_name) facts.rirs.add(String(allocation.rir_name).toUpperCase());

    const rows: Row[] = [
      r("Znalezione prefiksy", prefixes.length),
      r("RIR", allocation.rir_name),
      r("Prefiksy (próbka)", prefixes.slice(0, 12).map((p: Json) =>
        `${p.prefix || "?"} — AS${p.asn?.asn || "?"} ${p.asn?.description || ""}`.trim(),
      ).join(" · ")),
    ];

    const asn = prefixes[0]?.asn?.asn;
    if (asn) {
      const [upstreams, ixs] = await Promise.all([
        fetchJson(`https://api.bgpview.io/asn/${encodeURIComponent(String(asn))}/upstreams`).catch(() => null),
        fetchJson(`https://api.bgpview.io/asn/${encodeURIComponent(String(asn))}/ixs`).catch(() => null),
      ]);
      const topUpstreams = (upstreams?.data?.ipv4_upstreams || [])
        .slice(0, 10)
        .map((item: Json) => `AS${item.asn} ${item.name || item.description || ""}`.trim());
      if (topUpstreams.length) rows.push(r("Upstreams IPv4 (próbka)", topUpstreams.join(", ")));

      const ixList = ixs?.data?.ixs || [];
      if (ixList.length) rows.push(r("IX (próbka)", ixList.slice(0, 12).map((item: Json) => item.name).join(", ")));
    }
    return rows;
  });
}

async function addIpQuery(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`IPQuery — ryzyko / sieć — ${ip}`, cards, async () => {
    const data = await fetchJson(`https://api.ipquery.io/${encodeURIComponent(ip)}`);
    const risk = data.risk || {};
    const location = data.location || {};
    const isp = data.isp || {};

    recordAsn(facts, ip, isp.asn, isp.isp || isp.org);
    recordCountry(facts, ip, location.country_code, location.country);
    recordTextVote(facts.cityVotes, ip, location.city);

    if (risk.is_vpn) facts.risk.add("VPN — IPQuery");
    if (risk.is_tor) facts.risk.add("Tor — IPQuery");
    if (risk.is_proxy) facts.risk.add("Proxy — IPQuery");
    if (risk.is_datacenter) facts.risk.add("Datacenter — IPQuery");
    if (risk.is_mobile) facts.risk.add("Mobile — IPQuery");

    const score = Number(risk.risk_score);
    if (Number.isFinite(score)) {
      facts.riskScores.set(`IPQuery:${ip}`, { source: "IPQuery", ip, score });
    }

    return [
      r("ISP / organizacja", isp.isp || isp.org),
      r("ASN", isp.asn),
      r("Kraj / miasto", [location.country, location.city].filter(Boolean).join(", ")),
      r("VPN", risk.is_vpn), r("Tor", risk.is_tor), r("Proxy", risk.is_proxy),
      r("Datacenter", risk.is_datacenter), r("Mobile", risk.is_mobile),
      r("Risk score (tylko IPQuery)", risk.risk_score),
    ];
  });
}

async function addShodan(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`Shodan InternetDB — ${ip}`, cards, async () => {
    let data: Json;
    try {
      data = await fetchJson(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`);
    } catch (error) {
      if (error instanceof Error && /HTTP 404/.test(error.message)) {
        return [r("Status", "Brak rekordu w Shodan InternetDB")];
      }
      throw error;
    }

    const ports = Array.isArray(data.ports)
      ? [...new Set(data.ports.map(Number).filter((port: number) => Number.isInteger(port) && port > 0 && port < 65536))]
      : [];
    if (ports.length) facts.openPorts.set(ip, ports);

    for (const cve of data.vulns || []) {
      if (/^CVE-\d{4}-\d+$/i.test(String(cve))) facts.cves.add(String(cve).toUpperCase());
    }
    for (const cpe of data.cpes || []) facts.cpes.add(String(cpe));

    return [
      r("Porty zgłoszone przez Shodan", ports.join(", ") || "—"),
      r("Hostnames", (data.hostnames || []).join(", ") || "—"),
      r("Tagi", (data.tags || []).join(", ") || "—"),
      r("CVE zgłoszone przez Shodan", (data.vulns || []).join(", ") || "—"),
      r("CPE", (data.cpes || []).join(", ") || "—"),
      r("Interpretacja", "To obserwacje Shodan; nie potwierdzają aktualnej podatności ani aktualnego stanu usługi."),
    ];
  });
}

async function addIpRdapWhoisAlias(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  // Alias zachowany dla czytelności pipeline'u.
  await probeRdap(ip, facts, cards);
}

// -------------------- Reputacja / threat intelligence --------------------

async function addOtx(ipOrHost: string, type: "IPv4" | "IPv6" | "domain", facts: Facts, cards: Card[]): Promise<void> {
  await capture(`AlienVault OTX — ${ipOrHost}`, cards, async () => {
    const query = new URLSearchParams({
      type,
      indicator: ipOrHost,
      section: "general",
    });
    const data = await fetchJsonProxy(`/otx?${query.toString()}`);
    const pulses = data?.pulse_info?.pulses || [];
    const count = Number(data?.pulse_info?.count ?? pulses.length);
    facts.otxCounts.set(ipOrHost, count);

    const tags = new Set<string>();
    for (const pulse of pulses.slice(0, 8)) {
      for (const tag of pulse.tags || []) tags.add(String(tag));
    }

    return [
      r("Pulsy", count),
      r("Reputacja", data.reputation),
      r("Walidacja", (data.validation || []).map((item: Json) => item.message || item.name).filter(Boolean).join(", ")),
      r("Tagi (próbka)", [...tags].slice(0, 20).join(", ")),
      r("Nazwy pulsów (próbka)", pulses.slice(0, 8).map((item: Json) => item.name).filter(Boolean).join(" · ")),
    ];
  });
}

async function addAbuseIpdb(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`AbuseIPDB — ${ip}`, cards, async () => {
    const data = await fetchJsonProxy(`/abuseipdb/check?ip=${encodeURIComponent(ip)}`);
    const item = data?.data || data;
    if (!item || item.abuseConfidenceScore === undefined) return [];

    const score = Number(item.abuseConfidenceScore);
    const reports = Number(item.totalReports || 0);
    facts.abuseIpdbByIp.set(ip, { score, reports });
    if (score >= 25) facts.risk.add(`AbuseIPDB ${ip}: ${score}%`);
    recordAsn(facts, ip, item.asn);
    recordCountry(facts, ip, item.countryCode);

    const rows: Row[] = [
      r("IP", item.ipAddress),
      r("Publiczny", item.isPublic),
      r("Wersja", item.ipVersion ? `IPv${item.ipVersion}` : "—"),
      r("Kraj", item.countryCode ? `${flagEmoji(item.countryCode)} ${item.countryCode}` : "—"),
      r("ISP", item.isp),
      r("Domena", item.domain),
      r("Typ użycia", item.usageType),
      r("ASN", item.asn),
      r("Hostnames", (item.hostnames || []).join(", ")),
      r("Abuse confidence", `${score}%`),
      r("Raporty", reports),
      r("Różni użytkownicy", item.numDistinctUsers),
      r("Ostatni raport", item.lastReportedAt),
    ];

    if (Array.isArray(item.reports) && item.reports.length) {
      rows.push(r(
        "Ostatnie raporty",
        item.reports.slice(0, 8).map((report: Json) =>
          `${String(report.reportedAt || "").slice(0, 10)} [${(report.categories || []).join("/")}] ${String(report.comment || "").slice(0, 80)}`,
        ).join(" · "),
      ));
    }
    return rows;
  });
}

async function addUrlhaus(target: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`URLhaus — ${target}`, cards, async () => {
    const data = await fetchJsonProxy("/urlhaus/host", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host: target }),
    });

    const urls = Array.isArray(data?.urls) ? data.urls : [];
    if (!urls.length || data?.query_status === "no_results") {
      return [r("Status", "Brak wyników URLhaus dla tego zapytania")];
    }

    for (const item of urls) if (item.url) facts.urlhausUrls.add(String(item.url));
    facts.risk.add(`URLhaus: ${urls.length} URL dla ${target}`);

    return [
      r("Liczba URL-i", urls.length),
      r("URL-e (próbka)", urls.slice(0, 15).map((item: Json) => {
        const tags = (item.tags || []).slice(0, 3).join(",");
        return `[${item.threat || "?"}] ${item.url || "?"} ${item.date_added || ""}${tags ? ` [${tags}]` : ""}`;
      }).join(" · ")),
      r("Blacklisty", data.blacklists ? Object.keys(data.blacklists).join(", ") : "—"),
    ];
  });
}

async function addThreatFox(target: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`ThreatFox — ${target}`, cards, async () => {
    const data = await fetchJsonProxy("/threatfox/search", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ search_term: target, exact_match: true }),
    });

    const items = Array.isArray(data?.data) ? data.data : [];
    if (!items.length || /no_results|no_result/i.test(String(data?.query_status || ""))) {
      return [r("Status", "Brak IOC ThreatFox dla tego zapytania")];
    }

    for (const item of items) {
      const ioc = String(item.ioc || "");
      if (ioc) facts.threatfoxIocs.set(ioc, String(item.malware_printable || item.malware || "?"));
    }
    facts.risk.add(`ThreatFox: ${items.length} IOC dla ${target}`);

    return [
      r("Liczba IOC", items.length),
      r("IOC (próbka)", items.slice(0, 12).map((item: Json) =>
        `[${item.malware_printable || item.malware || "?"}] ${item.ioc_type || "?"} ${item.ioc || ""} (${String(item.first_seen_utc || "").slice(0, 10)})`,
      ).join(" · ")),
    ];
  });
}

const DNSBL_IP_ZONES = [
  ["zen.spamhaus.org", "Spamhaus ZEN"],
  ["bl.spamcop.net", "SpamCop"],
  ["b.barracudacentral.org", "Barracuda"],
  ["dnsbl.sorbs.net", "SORBS"],
  ["dnsbl-1.uceprotect.net", "UCEPROTECT L1"],
  ["psbl.surriel.com", "PSBL"],
  ["all.s5h.net", "S5H"],
  ["dnsbl.dronebl.org", "DroneBL"],
] as const;

const DNSBL_DOMAIN_ZONES = [
  ["dbl.spamhaus.org", "Spamhaus DBL"],
  ["multi.surbl.org", "SURBL"],
  ["black.uribl.com", "URIBL"],
  ["rhsbl.sorbs.net", "SORBS RHSBL"],
] as const;

async function checkDnsbl(qname: string): Promise<{ state: "listed" | "clean" | "blocked" | "unknown"; code?: string }> {
  const data = await dohQuiet(qname, "A");
  if (!data) return { state: "unknown" };

  if (Number(data.Status) === 3) return { state: "clean" };
  if (Number(data.Status) !== 0) return { state: "unknown" };

  const answer = (data.Answer || []).find((item: Json) => Number(item.type) === 1);
  if (!answer) return { state: "clean" };

  const code = String(answer.data || "");
  if (/^127\.255\.255\./.test(code)) return { state: "blocked", code };
  if (/^127\./.test(code)) return { state: "listed", code };
  return { state: "unknown", code };
}

async function addDnsbl(
  target: string,
  kind: "ip" | "domain",
  facts: Facts,
  cards: Card[],
): Promise<void> {
  await capture(`DNSBL — ${kind}: ${target}`, cards, async () => {
    let zones: ReadonlyArray<readonly [string, string]>;
    let qnames: Array<{ zone: string; name: string; query: string }> = [];

    if (kind === "ip") {
      const reversed = isIPv4(target)
        ? target.split(".").reverse().join(".")
        : expandIPv6(target)?.split("").reverse().join(".");
      if (!reversed) return [r("Status", "Nieprawidłowy adres IP")];
      zones = DNSBL_IP_ZONES;
      qnames = zones.map(([zone, name]) => ({ zone, name, query: `${reversed}.${zone}` }));
    } else {
      zones = DNSBL_DOMAIN_ZONES;
      qnames = zones.map(([zone, name]) => ({ zone, name, query: `${target}.${zone}` }));
    }

    const results = await mapLimit(qnames, 6, async item => ({
      item,
      result: await checkDnsbl(item.query),
    }));

    const rows: Row[] = [];
    for (const entry of results) {
      if (!entry) continue;
      const { item, result } = entry;
      facts.dnsblChecks++;
      if (result.state === "listed") {
        const label = `${target} — ${item.name}`;
        facts.dnsblListed.add(label);
        facts.risk.add(`DNSBL: ${item.name}`);
        rows.push(r(item.name, `LISTED (${result.code || "kod DNS"})`));
      } else if (result.state === "blocked") {
        rows.push(r(item.name, "Resolver lub zapytanie niedostępne według odpowiedzi DNSBL"));
      } else if (result.state === "clean") {
        rows.push(r(item.name, "Brak wpisu według odpowiedzi DNS"));
      } else {
        rows.push(r(item.name, "Wynik nieustalony — resolver/API nie dał jednoznacznej odpowiedzi"));
      }
    }
    return rows;
  });
}

async function addStopForumSpam(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`StopForumSpam — ${ip}`, cards, async () => {
    const data = await fetchJson(
      `https://api.stopforumspam.org/api?ip=${encodeURIComponent(ip)}&json`,
    );
    const item = data?.ip;
    if (!item) return [];
    const appears = Number(item.appears || 0);
    const frequency = Number(item.frequency || 0);
    facts.spamByIp.set(ip, { appears, frequency });
    if (appears > 0) facts.risk.add(`StopForumSpam: ${ip}`);

    return [
      r("Wystąpienia", appears),
      r("Częstotliwość", frequency),
      r("Ostatnio widziany", item.lastseen),
      r("ASN", item.asn ? `AS${item.asn}` : "—"),
      r("Kraj", item.country),
      r("Interpretacja", appears > 0 ? "IP widziane w bazie StopForumSpam" : "Brak zgłoszeń według tego źródła"),
    ];
  });
}

async function addTorRelay(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`Tor Onionoo — ${ip}`, cards, async () => {
    const data = await fetchJson(
      `https://onionoo.torproject.org/details?search=${encodeURIComponent(ip)}`,
    );
    const relays: Json[] = Array.isArray(data?.relays) ? data.relays : [];
    if (!relays.length) return [];

    const relay = relays[0];
    const flags: string[] = Array.isArray(relay.flags) ? relay.flags : [];
    const nickname = relay.nickname || relay.fingerprint || "Tor relay";
    facts.risk.add(flags.includes("Exit") ? `Tor exit: ${ip}` : `Tor relay: ${ip}`);

    return [
      r("Nickname", relay.nickname),
      r("Fingerprint", relay.fingerprint),
      r("Flagi", flags.join(", ")),
      r("Exit", flags.includes("Exit")),
      r("Kraj", relay.country_name || relay.country),
      r("ASN", relay.as_name),
      r("Pierwszy raz", relay.first_seen),
      r("Ostatnio", relay.last_seen),
      r("Wersja", relay.version),
      r("Relay", nickname),
      r("OR addresses", (relay.or_addresses || []).join(", ")),
    ];
  });
}

async function addTorExitList(ips: string[], facts: Facts, cards: Card[]): Promise<void> {
  await capture("Tor Project — lista exit nodes", cards, async () => {
    const text = await fetchText("https://check.torproject.org/torbulkexitlist");
    const entries = new Set(text.split(/\r?\n/).map(line => line.trim().toLowerCase()).filter(Boolean));
    const matches = ips.filter(ip => entries.has(ip.toLowerCase()));
    for (const ip of matches) facts.risk.add(`Tor exit: ${ip}`);
    return [
      r("Sprawdzone adresy", ips.length),
      r("Znalezione exit nodes", matches.join(", ") || "brak w pobranej liście"),
      r("Uwaga", "Wynik dotyczy listy pobranej w chwili zapytania; brak wpisu nie wyklucza użycia Tor."),
    ];
  });
}

async function addReverseIp(ip: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`HackerTarget reverse IP — ${ip}`, cards, async () => {
    const text = await fetchText(
      `https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(ip)}`,
    );
    if (/error|api count exceeded|invalid/i.test(text.slice(0, 120))) {
      return [r("Status", text.trim().slice(0, 180))];
    }
    const domains = [...new Set(text.split(/\r?\n/).map(line => line.trim()).filter(Boolean))];
    return [
      r("Liczba domen", domains.length),
      r("Domeny (próbka)", domains.slice(0, 60).join(", ")),
    ];
  });
}

// -------------------- CVE / porty --------------------

const PORT_SERVICES: Record<number, string> = {
  20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
  80: "HTTP", 110: "POP3", 111: "rpcbind", 123: "NTP", 135: "MS RPC",
  139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS",
  445: "SMB", 465: "SMTPS", 587: "SMTP-submission", 636: "LDAPS",
  873: "rsync", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
  2049: "NFS", 2375: "Docker", 2376: "Docker TLS", 3000: "HTTP-alt",
  3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5601: "Kibana",
  5900: "VNC", 5984: "CouchDB", 6379: "Redis", 8000: "HTTP-alt",
  8080: "HTTP-alt", 8443: "HTTPS-alt", 8888: "HTTP-alt", 9000: "HTTP-alt",
  9200: "Elasticsearch", 9300: "Elasticsearch", 9443: "HTTPS-alt",
  11211: "Memcached", 27017: "MongoDB",
};

function portLabel(port: number): string {
  return `${port}${PORT_SERVICES[port] ? ` ${PORT_SERVICES[port]}` : ""}`;
}

function addPortIntel(facts: Facts, cards: Card[]): void {
  for (const [ip, ports] of facts.openPorts) {
    const webPorts = ports.filter(port => [80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9000, 9443].includes(port));
    const remote = ports.filter(port => [22, 23, 3389, 5900, 5901].includes(port));
    const databases = ports.filter(port => [1433, 1521, 3306, 5432, 5984, 6379, 9200, 9300, 11211, 27017].includes(port));
    const risky = ports.filter(port => [21, 23, 69, 111, 135, 139, 445, 512, 513, 514, 873, 2049, 2375, 2376, 3389, 5900, 6379, 9200, 27017].includes(port));

    const links: Link[] = webPorts.map(port => {
      const https = [443, 8443, 9443].includes(port);
      const standard = port === 80 || port === 443;
      return {
        label: `${https ? "https" : "http"}://${ip}${standard ? "" : `:${port}`}`,
        url: `${https ? "https" : "http"}://${ip}${standard ? "" : `:${port}`}`,
      };
    });

    cards.push({
      title: `Interpretacja portów — ${ip}`,
      category: 2,
      rows: [
        r("Źródło", "Shodan InternetDB; to nie jest aktywny skan wykonany przez tę aplikację"),
        r("Porty", ports.map(portLabel).join(", ")),
        { k: "Typowe porty WWW", v: links.length ? "Adresy są linkami poniżej" : "brak wśród wykrytych", links },
        r("Zdalny dostęp", remote.map(portLabel).join(", ") || "—"),
        r("Bazy / cache", databases.map(portLabel).join(", ") || "—"),
        r("Porty wymagające weryfikacji", risky.map(portLabel).join(", ") || "brak w tej próbce"),
        r("Uwaga", "Numer portu nie potwierdza wersji, konfiguracji ani podatności usługi."),
      ],
    });
  }
}

function parseNvdCvss(metrics: Json): { score?: number; severity?: string } {
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const first = metrics?.[key]?.[0];
    const cvss = first?.cvssData || {};
    if (typeof cvss.baseScore === "number") {
      return {
        score: cvss.baseScore,
        severity: cvss.baseSeverity || first.baseSeverity,
      };
    }
  }
  return {};
}

async function addCveEnrichment(facts: Facts, cards: Card[]): Promise<void> {
  const ids = [...facts.cves].filter(id => /^CVE-\d{4}-\d+$/i.test(id)).slice(0, 12);
  if (!ids.length) return;

  await capture("CVE — CVSS / EPSS", cards, async () => {
    const epssResponse = await fetchJson(
      `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(ids.join(","))}`,
    ).catch(() => null);
    const epss = new Map<string, Json>();
    for (const item of epssResponse?.data || []) epss.set(String(item.cve).toUpperCase(), item);

    const details = await mapLimit(ids.slice(0, 6), 2, async id => {
      const response = await fetchJson(
        `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`,
      ).catch(() => null);
      const cve = response?.vulnerabilities?.[0]?.cve;
      if (!cve) return { id, description: "" } as CveMeta;

      const cvss = parseNvdCvss(cve.metrics);
      const description = (cve.descriptions || []).find((item: Json) => item.lang === "en")?.value || "";
      return {
        id,
        cvss: cvss.score,
        severity: cvss.severity,
        description: description.slice(0, 240),
        published: cve.published,
      } as CveMeta;
    });

    const detailById = new Map(details.map(item => [item.id.toUpperCase(), item]));
    const all: CveMeta[] = ids.map(id => {
      const score = epss.get(id.toUpperCase());
      return {
        ...(detailById.get(id.toUpperCase()) || { id }),
        id: id.toUpperCase(),
        epss: score ? Number(score.epss) : undefined,
        percentile: score ? Number(score.percentile) : undefined,
      };
    }).sort((a, b) => (b.epss || 0) - (a.epss || 0));

    facts.cveDetails = all;
    return [
      r("Liczba CVE zgłoszonych przez Shodan", facts.cves.size),
      r("Uwaga", "Obecność CVE w Shodan nie potwierdza, że host nadal jest podatny; wymagane jest sprawdzenie produktu i wersji."),
      ...all.map(item => {
        const detailsText = [
          item.cvss !== undefined ? `CVSS ${item.cvss}${item.severity ? ` ${item.severity}` : ""}` : "",
          item.epss !== undefined ? `EPSS ${(item.epss * 100).toFixed(2)}%` : "",
          item.published || "",
          item.description || "",
        ].filter(Boolean).join(" · ");
        return r(item.id, detailsText || "Brak szczegółów w NVD / EPSS");
      }),
    ];
  });
}

// -------------------- PeeringDB --------------------

async function addPeeringDb(asn: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture(`PeeringDB — AS${asn}`, cards, async () => {
    const response = await fetchJson(`https://www.peeringdb.com/api/net?asn=${encodeURIComponent(asn)}`);
    const net = response?.data?.[0];
    if (!net) return [];

    const ixCount = Number(net.ix_count || 0);
    const facCount = Number(net.fac_count || 0);
    facts.peering.set(asn, { name: String(net.name || ""), ix: ixCount, fac: facCount });

    const [ixResponse, facResponse] = await Promise.all([
      fetchJson(`https://www.peeringdb.com/api/netixlan?net_id=${encodeURIComponent(String(net.id))}`).catch(() => null),
      fetchJson(`https://www.peeringdb.com/api/netfac?net_id=${encodeURIComponent(String(net.id))}`).catch(() => null),
    ]);
    const ixs: Json[] = ixResponse?.data || [];
    const facilities: Json[] = facResponse?.data || [];

    return [
      r("Nazwa", net.name),
      r("ASN", net.asn ? `AS${net.asn}` : "—"),
      r("Typ", net.info_type || net.info_types?.join(", ")),
      r("Ruch / ratio / zasięg", [net.info_traffic, net.info_ratio, net.info_scope].filter(Boolean).join(" / ")),
      r("IPv6", net.info_ipv6),
      r("IRR AS-SET", net.irr_as_set),
      r("Prefiksy v4 / v6", `${net.info_prefixes4 ?? "—"} / ${net.info_prefixes6 ?? "—"}`),
      r("IX / facility", `${net.ix_count ?? "—"} / ${net.fac_count ?? "—"}`),
      r("Polityka", net.policy_general),
      r("WWW", net.website),
      r("IX (próbka)", ixs.slice(0, 12).map((item: Json) =>
        `${item.name}${item.speed ? ` (${Math.round(item.speed / 1000)} G)` : ""}`,
      ).join(" · ")),
      r("Facility (próbka)", facilities.slice(0, 12).map((item: Json) =>
        `${item.name}${item.city ? ` — ${item.city}` : ""}${item.country ? `, ${item.country}` : ""}`,
      ).join(" · ")),
    ];
  });
}

// -------------------- Domena --------------------

const DNS_PROVIDERS: Array<[RegExp, string]> = [
  [/cloudflare/i, "Cloudflare"], [/awsdns|route53/i, "AWS Route 53"],
  [/azure-dns|azure/i, "Azure DNS"], [/googledomains|google/i, "Google Cloud DNS"],
  [/godaddy|domaincontrol/i, "GoDaddy"], [/registrar-servers|namecheap/i, "Namecheap"],
  [/ovh/i, "OVH"], [/hetzner/i, "Hetzner"], [/digitalocean/i, "DigitalOcean"],
  [/linode|akamai/i, "Akamai / Linode"], [/vercel/i, "Vercel"], [/netlify/i, "Netlify"],
];

function detectDnsProvider(nameservers: string[]): string | undefined {
  const text = nameservers.join(" ").toLowerCase();
  return DNS_PROVIDERS.find(([regex]) => regex.test(text))?.[1];
}

function daysSince(value?: string): number | undefined {
  if (!value) return undefined;
  const time = Date.parse(value);
  if (!Number.isFinite(time)) return undefined;
  return Math.max(0, Math.floor((Date.now() - time) / 86400000));
}

function daysUntil(value?: string): number | undefined {
  if (!value) return undefined;
  const time = Date.parse(value);
  if (!Number.isFinite(time)) return undefined;
  return Math.ceil((time - Date.now()) / 86400000);
}

async function addDomainRdap(host: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture("RDAP — domena", cards, async () => {
    const data = await fetchJson(`https://rdap.org/domain/${encodeURIComponent(host)}`);
    const events = new Map<string, string>();
    for (const event of data.events || []) {
      if (event.eventAction) events.set(String(event.eventAction).toLowerCase(), String(event.eventDate || ""));
    }

    const registrar = findRegistrar(data.entities || []);
    const nameservers = (data.nameservers || [])
      .map((item: Json) => String(item.ldhName || ""))
      .filter(Boolean);

    facts.domainRegistrar = registrar;
    facts.domainCreated = events.get("registration");
    facts.domainExpires = events.get("expiration");
    facts.domainAgeDays = daysSince(facts.domainCreated);
    facts.domainExpiryDays = daysUntil(facts.domainExpires);
    facts.nameservers = nameservers;
    facts.dnsProvider = detectDnsProvider(nameservers);

    return [
      r("Domena", data.ldhName || host),
      r("Handle", data.handle),
      r("Rejestrator", registrar),
      r("Utworzona", facts.domainCreated),
      r("Wiek", facts.domainAgeDays !== undefined ? `${facts.domainAgeDays} dni` : "brak daty w RDAP"),
      r("Wygasa", facts.domainExpires),
      r("Pozostało", facts.domainExpiryDays !== undefined ? `${facts.domainExpiryDays} dni` : "—"),
      r("Ostatnia zmiana", events.get("last changed")),
      r("Status", (data.status || []).join(", ")),
      r("Nameservery", nameservers.join(", ")),
      r("DNS provider (heurystyka)", facts.dnsProvider),
      r("DNSSEC delegacja", data.secureDNS?.delegationSigned),
    ];
  });
}

async function addDomainDns(host: string, cards: Card[]): Promise<void> {
  await capture("DNS — rekordy domeny", cards, async () => {
    const types = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SOA", "DS", "DNSKEY"];
    const results = await mapLimit(types, 6, async type => ({
      type,
      data: await dohQuiet(host, type),
    }));

    const rows: Row[] = [];
    for (const result of results) {
      if (!result?.data) {
        rows.push(r(result?.type || "DNS", "nie uzyskano odpowiedzi"));
        continue;
      }
      const answers = (result.data.Answer || []).map((item: Json) =>
        Number(item.type) === 16 ? decodeTxt(item.data) : String(item.data || ""),
      ).filter(Boolean);
      if (answers.length) rows.push(r(result.type, answers.slice(0, 20).join(" | ")));
      else rows.push(r(result.type, `brak rekordu (DNS status ${result.data.Status ?? "?"})`));
    }
    return rows;
  });
}

async function addCrtSh(host: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture("crt.sh — Certificate Transparency / nazwy", cards, async () => {
    const query = encodeURIComponent(`%.${host}`);
    const certs = await fetchJson(`https://crt.sh/?q=${query}&output=json`);
    if (!Array.isArray(certs) || !certs.length) return [];

    const names = new Set<string>();
    const issuers = new Map<string, number>();
    let expired = 0;
    let wildcard = 0;

    for (const cert of certs) {
      const issuer = String(cert.issuer_name || "nieznany");
      issuers.set(issuer, (issuers.get(issuer) || 0) + 1);
      if (cert.not_after && Date.parse(cert.not_after) < Date.now()) expired++;

      for (const rawName of String(cert.name_value || "").split(/\r?\n/)) {
        const name = rawName.trim().toLowerCase();
        const clean = name.startsWith("*.") ? name.slice(2) : name;
        if (clean === host || clean.endsWith(`.${host}`)) {
          names.add(name);
          if (name.startsWith("*.")) wildcard++;
          else facts.subdomains.add(name);
        }
      }
    }

    facts.certCount = certs.length;
    facts.certExpired = expired;
    facts.certWildcard = wildcard;
    for (const name of names) {
      const clean = name.startsWith("*.") ? name.slice(2) : name;
      if (clean !== host && clean.endsWith(`.${host}`)) facts.subdomains.add(clean);
    }

    const topIssuers = [...issuers.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8)
      .map(([name, count]) => `${name} (${count})`);

    return [
      r("Wyniki CT zwrócone przez crt.sh", certs.length),
      r("Unikalne nazwy", names.size),
      r("Wygasłe certyfikaty w wynikach", expired),
      r("Nazwy wildcard", wildcard),
      r("Wystawcy (próbka)", topIssuers.join(", ")),
      r("Nazwy (próbka)", [...names].slice(0, 60).join(", ")),
      r("Uwaga", "Wyniki CT mogą obejmować certyfikaty historyczne i nie oznaczają aktywności hosta."),
    ];
  });
}

async function addCertSpotter(host: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture("CertSpotter — CT", cards, async () => {
    const url = new URL("https://api.certspotter.com/v1/issuances");
    url.searchParams.set("domain", host);
    url.searchParams.set("include_subdomains", "true");
    url.searchParams.set("expand", "dns_names");
    url.searchParams.set("expand", "issuer");
    const data = await fetchJson(url.toString());
    if (!Array.isArray(data) || !data.length) return [];

    const names = new Set<string>();
    const issuers = new Set<string>();
    for (const cert of data) {
      if (cert.issuer?.friendly_name) issuers.add(String(cert.issuer.friendly_name));
      for (const raw of cert.dns_names || []) {
        const name = String(raw).toLowerCase();
        if (name === host || name.endsWith(`.${host}`)) {
          names.add(name);
          facts.subdomains.add(name.replace(/^\*\./, ""));
        }
      }
    }
    return [
      r("Wyniki zwrócone w tej odpowiedzi", data.length),
      r("Nazwy DNS (próbka)", [...names].slice(0, 50).join(", ")),
      r("Wystawcy (próbka)", [...issuers].slice(0, 12).join(", ")),
      r("Uwaga", "Liczba z odpowiedzi API nie musi oznaczać pełnej historii certyfikatów."),
    ];
  });
}

async function addWayback(host: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture("Wayback Machine — CDX", cards, async () => {
    const url = new URL("https://web.archive.org/cdx/search/cdx");
    url.searchParams.set("url", `${host}/*`);
    url.searchParams.set("output", "json");
    url.searchParams.set("limit", "100");
    url.searchParams.set("collapse", "urlkey");
    url.searchParams.set("fl", "original,timestamp");
    const data = await fetchJson(url.toString());
    if (!Array.isArray(data) || data.length < 2) return [];

    const records = data.slice(1) as string[][];
    const urls = [...new Set(records.map(row => String(row?.[0] || "")).filter(Boolean))];
    const timestamps = records.map(row => String(row?.[1] || "")).filter(Boolean).sort();
    for (const item of urls.slice(0, 30)) facts.waybackUrls.add(item);

    const formatDate = (stamp?: string) =>
      stamp && stamp.length >= 8 ? `${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 8)}` : "—";

    return [
      r("URL-e zwrócone w tej odpowiedzi", urls.length),
      r("Najstarszy snapshot", formatDate(timestamps[0])),
      r("Najnowszy snapshot", formatDate(timestamps[timestamps.length - 1])),
      r("URL-e (próbka)", urls.slice(0, 25).join(" · ")),
    ];
  });
}

const DKIM_SELECTORS = [
  "default", "google", "selector1", "selector2", "k1", "mail", "dkim",
  "s1", "s2", "amazonses", "mandrill", "cm", "zoho", "protonmail",
];

async function addEmailSecurity(host: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture("E-mail security — SPF / DMARC / DKIM", cards, async () => {
    const [txt, dmarcResponse, bimiResponse, mtaStsResponse, tlsRptResponse, dsResponse, dkim] =
      await Promise.all([
        dohQuiet(host, "TXT"),
        dohQuiet(`_dmarc.${host}`, "TXT"),
        dohQuiet(`default._bimi.${host}`, "TXT"),
        dohQuiet(`_mta-sts.${host}`, "TXT"),
        dohQuiet(`_smtp._tls.${host}`, "TXT"),
        dohQuiet(host, "DS"),
        mapLimit(DKIM_SELECTORS, 6, async selector => ({
          selector,
          response: await dohQuiet(`${selector}._domainkey.${host}`, "TXT"),
        })),
      ]);

    const spfRecords = txtValues(txt).filter(value => /^v=spf1/i.test(value));
    const dmarcRecords = txtValues(dmarcResponse).filter(value => /^v=DMARC1/i.test(value));
    const dmarc = dmarcRecords[0];
    const spf = spfRecords[0];

    const spfAll = spf?.split(/\s+/).find(part => /^[+\-~?]?all$/i.test(part));
    const spfQualifier = spfAll ? (spfAll.match(/^([+\-~?])/)?.[1] || "+") : undefined;
    facts.spfPolicy = spf ? (spfQualifier === "+" ? "+all" : spfQualifier ? `${spfQualifier}all` : "brak all") : "brak";

    const tags = new Map<string, string>();
    for (const part of (dmarc || "").split(";")) {
      const index = part.indexOf("=");
      if (index > 0) tags.set(part.slice(0, index).trim().toLowerCase(), part.slice(index + 1).trim());
    }
    facts.dmarcPolicy = dmarc ? (tags.get("p") || "brak p") : "brak";

    const dkimFound: string[] = [];
    for (const result of dkim) {
      if (!result?.response) continue;
      const records = txtValues(result.response).filter(value => /(?:^|;)\s*p=/i.test(value));
      if (records.length) {
        const keyType = records.map(value => /(?:^|;)\s*k=([a-z0-9]+)/i.exec(value)?.[1]).find(Boolean);
        dkimFound.push(`${result.selector}${keyType ? ` (${keyType})` : ""}`);
      }
    }
    facts.dkimSelectors = dkimFound;

    if (!dmarc || /^(none|brak)/i.test(facts.dmarcPolicy)) facts.risk.add(dmarc ? "DMARC p=none" : "DMARC brak");
    if (!spf) facts.risk.add("SPF brak");
    if (spfQualifier === "+") facts.risk.add("SPF +all");

    const dsRecords = (dsResponse?.Answer || []).filter((item: Json) => Number(item.type) === 43);
    const rows: Row[] = [
      r("SPF", spfRecords.length > 1 ? `UWAGA: znaleziono ${spfRecords.length} rekordy SPF (możliwy permerror); ${spfRecords.join(" | ")}` : spf || "brak rekordu SPF"),
      r("DMARC", dmarcRecords.length > 1 ? `UWAGA: znaleziono ${dmarcRecords.length} rekordy DMARC; ${dmarcRecords.join(" | ")}` : dmarc || "brak rekordu DMARC"),
      r("Polityka DMARC", facts.dmarcPolicy),
      r("DKIM", dkimFound.length ? dkimFound.join(", ") : `nie znaleziono w sprawdzonych ${DKIM_SELECTORS.length} selectorach; to nie dowodzi, że DKIM nie istnieje`),
      r("BIMI", txtValues(bimiResponse).find(value => /^v=BIMI1/i.test(value)) || "brak znalezionego rekordu"),
      r("MTA-STS", txtValues(mtaStsResponse).find(value => /^v=STSv1/i.test(value)) || "brak znalezionego rekordu"),
      r("TLS-RPT", txtValues(tlsRptResponse).find(value => /^v=TLSRPTv1/i.test(value)) || "brak znalezionego rekordu"),
      r("DNSSEC DS", dsRecords.length ? `${dsRecords.length} rekord(ów) DS` : "brak DS w odpowiedzi"),
      r("Uwaga", "Brak odpowiedzi DNS lub nieznany selector nie jest dowodem braku konfiguracji."),
    ];
    return rows;
  });
}

const COMMON_SUBDOMAINS = [
  "www", "mail", "webmail", "smtp", "imap", "pop", "mx", "ns1", "ns2", "dns",
  "vpn", "remote", "owa", "autodiscover", "exchange", "portal", "admin", "login",
  "sso", "auth", "dashboard", "console", "manage", "cpanel", "api", "api-dev",
  "api-staging", "graphql", "dev", "test", "staging", "uat", "qa", "demo", "beta",
  "sandbox", "git", "gitlab", "jenkins", "ci", "jira", "confluence", "wiki",
  "grafana", "kibana", "prometheus", "monitor", "status", "backup", "db", "mysql",
  "postgres", "redis", "mongo", "ftp", "sftp", "cdn", "static", "assets", "files",
  "crm", "erp", "intranet", "support", "help", "shop", "store", "blog", "app",
  "ldap", "proxy", "gateway", "registry", "docker", "vault", "sonar", "nexus",
];

const ENTRY_POINT_GROUPS: Array<{ label: string; names: string[] }> = [
  { label: "Panele / logowanie", names: ["admin", "login", "sso", "auth", "dashboard", "console", "cpanel"] },
  { label: "Zdalny dostęp", names: ["vpn", "remote", "owa", "exchange", "autodiscover"] },
  { label: "DevOps / CI", names: ["git", "gitlab", "jenkins", "ci", "jira", "confluence", "registry", "docker", "vault"] },
  { label: "Środowiska nieprodukcyjne", names: ["dev", "test", "staging", "uat", "qa", "demo", "beta", "sandbox"] },
  { label: "Bazy / backup", names: ["db", "mysql", "postgres", "redis", "mongo", "backup", "ftp", "sftp"] },
  { label: "API / aplikacje", names: ["api", "api-dev", "api-staging", "graphql", "app"] },
  { label: "Monitoring", names: ["grafana", "kibana", "prometheus", "monitor", "status"] },
  { label: "Poczta", names: ["mail", "webmail", "smtp", "imap", "pop", "mx"] },
];

const TAKEOVER_FINGERPRINTS: Array<[RegExp, string]> = [
  [/github\.io$/i, "GitHub Pages"], [/herokuapp\.com$|herokudns\.com$/i, "Heroku"],
  [/s3[.-][a-z0-9-]*\.amazonaws\.com$|s3\.amazonaws\.com$/i, "AWS S3"],
  [/cloudfront\.net$/i, "AWS CloudFront"], [/azurewebsites\.net$|cloudapp\.net$|azurefd\.net$/i, "Azure"],
  [/netlify\.app$|netlify\.com$/i, "Netlify"], [/vercel\.app$|now\.sh$/i, "Vercel"],
  [/surge\.sh$/i, "Surge"], [/bitbucket\.io$/i, "Bitbucket"], [/wordpress\.com$/i, "WordPress.com"],
  [/shopify\.com$|myshopify\.com$/i, "Shopify"], [/webflow\.io$/i, "Webflow"],
  [/firebaseapp\.com$|web\.app$/i, "Firebase"], [/appspot\.com$/i, "Google App Engine"],
  [/render\.com$|onrender\.com$/i, "Render"], [/pantheonsite\.io$/i, "Pantheon"],
  [/readthedocs\.io$/i, "Read the Docs"], [/notion\.site$/i, "Notion"],
];

function takeoverService(cname: string): string | undefined {
  return TAKEOVER_FINGERPRINTS.find(([regex]) => regex.test(cname))?.[1];
}

async function probeSubdomain(host: string, sub: string): Promise<{
  name: string; ips: string[]; cname?: string; service?: string; danglingCandidate?: boolean;
} | null> {
  const name = `${sub}.${host}`;
  const [a, aaaa] = await Promise.all([dohQuiet(name, "A"), dohQuiet(name, "AAAA")]);
  const answers = [...(a?.Answer || []), ...(aaaa?.Answer || [])];
  const ips = answers
    .filter((item: Json) => [1, 28].includes(Number(item.type)))
    .map((item: Json) => String(item.data || ""));
  const cname = answers
    .find((item: Json) => Number(item.type) === 5)?.data
    ?.toString().replace(/\.$/, "");

  if (!ips.length && !cname) return null;

  const service = cname ? takeoverService(cname) : undefined;
  let danglingCandidate = false;
  if (service && cname && !ips.length) {
    const [targetA, targetAAAA] = await Promise.all([
      dohQuiet(cname, "A"),
      dohQuiet(cname, "AAAA"),
    ]);
    const targetIps = [...(targetA?.Answer || []), ...(targetAAAA?.Answer || [])]
      .filter((item: Json) => [1, 28].includes(Number(item.type)));
    danglingCandidate = targetIps.length === 0;
  }
  return { name, ips, cname, service, danglingCandidate };
}

async function addCommonSubdomains(host: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture("Subdomeny — ograniczony DNS brute force", cards, async () => {
    const results = (await mapLimit(COMMON_SUBDOMAINS, 8, sub => probeSubdomain(host, sub)))
      .filter(Boolean) as NonNullable<Awaited<ReturnType<typeof probeSubdomain>>>[];

    results.sort((a, b) => a.name.localeCompare(b.name));
    for (const item of results) facts.subdomains.add(item.name);

    const rows: Row[] = [
      r("Znalezione rekordy", results.length),
      r("Hosty (próbka)", results.slice(0, 70).map(item =>
        `${item.name} → ${item.ips.join("/") || item.cname || "?"}`,
      ).join(" · ")),
      r("CNAME (próbka)", results.filter(item => item.cname)
        .map(item => `${item.name} → ${item.cname}`).join(" · ")),
    ];

    const candidates = results.filter(item => item.danglingCandidate && item.cname && item.service);
    for (const item of candidates) {
      facts.takeoverCandidates.add(item.name);
      facts.risk.add(`Możliwy dangling CNAME: ${item.name}`);
    }
    if (candidates.length) {
      rows.push(r(
        "Kandydaci do ręcznej weryfikacji",
        candidates.map(item => `${item.name} → ${item.cname} (${item.service})`).join(", "),
      ));
      rows.push(r("Uwaga", "To kandydaci, nie potwierdzony subdomain takeover."));
    }

    for (const group of ENTRY_POINT_GROUPS) {
      const hits = results.filter(item => group.names.includes(item.name.split(".")[0])).map(item => item.name);
      for (const name of hits) facts.entryPoints.add(name);
      if (hits.length) rows.push(r(group.label, hits.join(", ")));
    }
    return rows;
  });
}

async function addHostSearch(host: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture("HackerTarget — hostsearch", cards, async () => {
    const text = await fetchText(
      `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(host)}`,
    );
    if (/error|api count exceeded|invalid/i.test(text.slice(0, 120))) {
      return [r("Status", text.trim().slice(0, 180))];
    }
    const lines = text.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    const names = lines.map(line => line.split(",")[0]?.trim().toLowerCase()).filter(Boolean);
    for (const name of names) {
      if (name === host || name.endsWith(`.${host}`)) facts.subdomains.add(name);
    }
    return [
      r("Wyniki", lines.length),
      r("Hosty (próbka)", lines.slice(0, 60).join(" · ")),
    ];
  });
}

async function jinaText(url: string): Promise<string | null> {
  const raw = await fetchText(`https://r.jina.ai/${url}`);
  if (/Warning: Target URL returned error/i.test(raw)) return null;
  const marker = raw.indexOf("Markdown Content:");
  return (marker >= 0 ? raw.slice(marker + "Markdown Content:".length) : raw).trim() || null;
}

async function addRobotsSecurityTxt(host: string, facts: Facts, cards: Card[]): Promise<void> {
  await capture("robots.txt / security.txt", cards, async () => {
    const [robots, securityWellKnown, securityRoot] = await Promise.all([
      jinaText(`https://${host}/robots.txt`).catch(() => null),
      jinaText(`https://${host}/.well-known/security.txt`).catch(() => null),
      jinaText(`https://${host}/security.txt`).catch(() => null),
    ]);

    const rows: Row[] = [];
    if (robots && !/<html|<!doctype/i.test(robots.slice(0, 200))) {
      const lines = robots.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
      const disallow = lines.filter(line => /^disallow:/i.test(line))
        .map(line => line.replace(/^disallow:\s*/i, "")).filter(Boolean);
      const sitemaps = lines.filter(line => /^sitemap:/i.test(line))
        .map(line => line.replace(/^sitemap:\s*/i, "")).filter(Boolean);
      facts.robotsDisallow = [...new Set(disallow)];
      rows.push(r("robots.txt", `znaleziony, ${lines.length} linii`));
      if (disallow.length) rows.push(r("Disallow", disallow.slice(0, 40).join(", ")));
      if (sitemaps.length) rows.push(r("Sitemap", sitemaps.slice(0, 10).join(", ")));
    } else {
      rows.push(r("robots.txt", "nie uzyskano poprawnej treści"));
    }

    const security = securityWellKnown || securityRoot;
    if (security && !/<html|<!doctype/i.test(security.slice(0, 200))) {
      const lines = security.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
      const values = (key: string) => lines
        .filter(line => new RegExp(`^${key}:`, "i").test(line))
        .map(line => line.replace(new RegExp(`^${key}:\\s*`, "i"), ""));
      const contacts = values("Contact");
      facts.securityContacts = contacts;
      rows.push(r("security.txt", "znaleziony"));
      if (contacts.length) rows.push(r("Contact", contacts.join(", ")));
      if (values("Expires").length) rows.push(r("Expires", values("Expires").join(", ")));
      if (values("Policy").length) rows.push(r("Policy", values("Policy").join(", ")));
    } else {
      rows.push(r("security.txt", "nie znaleziono poprawnej treści pod sprawdzonymi ścieżkami"));
    }
    return rows;
  });
}

async function addOtxDomain(host: string, facts: Facts, cards: Card[]): Promise<void> {
  await addOtx(host, "domain", facts, cards);
}

async function probeDomain(host: string, facts: Facts, cards: Card[]): Promise<void> {
  await Promise.allSettled([
    addDomainRdap(host, facts, cards),
    addDomainDns(host, cards),
    addCrtSh(host, facts, cards),
    addCertSpotter(host, facts, cards),
    addWayback(host, facts, cards),
    addEmailSecurity(host, facts, cards),
    addCommonSubdomains(host, facts, cards),
    addHostSearch(host, facts, cards),
    addRobotsSecurityTxt(host, facts, cards),
    addOtxDomain(host, facts, cards),
    addUrlhaus(host, facts, cards),
    addThreatFox(host, facts, cards),
    addDnsbl(host, "domain", facts, cards),
  ]);
}

// -------------------- Pipeline IP --------------------

async function probeIp(ip: string, host: string | undefined, facts: Facts, cards: Card[]): Promise<void> {
  if (!isGlobalIP(ip)) {
    cards.push({
      title: `IP — ${ip}`,
      category: 1,
      rows: [r("Status", "Adres prywatny lub specjalnego przeznaczenia; pominięto zapytania do zewnętrznych serwisów IP.")],
    });
    return;
  }

  await Promise.allSettled([
    probeGeo(ip, facts, cards),
    probePtr(ip, facts, cards),
    probeRdap(ip, facts, cards),
    addRipeIntel(ip, facts, cards),
    addCymruIntel(ip, facts, cards),
    addIpGuide(ip, facts, cards),
    addBgpView(ip, facts, cards),
    addIpQuery(ip, facts, cards),
    addShodan(ip, facts, cards),
    addOtx(ip, isIPv6(ip) ? "IPv6" : "IPv4", facts, cards),
    addAbuseIpdb(ip, facts, cards),
    addUrlhaus(ip, facts, cards),
    addThreatFox(ip, facts, cards),
    addDnsbl(ip, "ip", facts, cards),
    addStopForumSpam(ip, facts, cards),
    addTorRelay(ip, facts, cards),
    addReverseIp(ip, facts, cards),
  ]);

  // Parametr zachowany, by było jasne, że IP może należeć do domeny wejściowej.
  void host;
}

// -------------------- Podsumowanie i renderowanie --------------------

function buildSummary(facts: Facts): Card {
  const rows: Row[] = [
    r("Wejście", facts.rawTarget),
  ];
  if (facts.host) rows.push(r("Domena / host", facts.host));
  rows.push(r(
    "Adresy IP",
    `${facts.ips.join(", ") || "brak"}${facts.omittedIps ? ` … pominięto ${facts.omittedIps}` : ""}`,
  ));

  for (const ip of facts.ips.slice(0, MAX_IPS_PER_DOMAIN)) {
    const country = topVote(facts.countryVotes.get(ip));
    const countryTotal = totalVotes(facts.countryVotes.get(ip));
    const countryName = country?.[0]
      ? facts.countryNames.get(ip)?.get(country[0])
      : undefined;

    if (country) {
      let value = `${countryLabel(country[0], countryName)} (${country[1]}/${countryTotal} obserwacji)`;
      const alternatives = [...(facts.countryVotes.get(ip) || new Map()).entries()]
        .filter(([code]) => code !== country[0])
        .sort((a, b) => b[1] - a[1])
        .slice(0, 3);
      if (alternatives.length) value += `; rozbieżne: ${alternatives.map(([code, count]) => `${code} (${count})`).join(", ")}`;
      rows.push(r(`${ip} — kraj`, value));
    }

    const asn = topVote(facts.asnVotes.get(ip));
    if (asn) {
      const name = topAsnName(facts, ip, asn[0]);
      rows.push(r(
        `${ip} — ASN`,
        `AS${asn[0]}${name ? ` ${name}` : ""} (${asn[1]}/${totalVotes(facts.asnVotes.get(ip))} obserwacji)`,
      ));
    }

    const city = topVote(facts.cityVotes.get(ip));
    if (city) rows.push(r(`${ip} — miasto`, city[0]));

    const ptr = facts.ptr.get(ip);
    if (ptr?.size) rows.push(r(`${ip} — PTR`, [...ptr].join(", ")));
  }

  if (facts.prefixes.size) rows.push(r("Prefixy", [...facts.prefixes].join(", ")));
  if (facts.rirs.size) rows.push(r("RIR", [...facts.rirs].join(", ")));
  if (facts.abuseContacts.size) rows.push(r("Kontakty abuse", [...facts.abuseContacts].join(", ")));

  if (facts.risk.size) rows.push(r("Sygnały ryzyka (z podanym źródłem)", [...facts.risk].join(" · ")));
  if (facts.riskScores.size) {
    rows.push(r("Vendor scores (nie są porównywalne między źródłami)", [...facts.riskScores.values()]
      .map(item => `${item.source}/${item.ip}: ${item.score}`)
      .join(" · ")));
  }

  if (facts.abuseIpdbByIp.size) {
    rows.push(r("AbuseIPDB", [...facts.abuseIpdbByIp.entries()]
      .map(([ip, item]) => `${ip}: ${item.score}% / ${item.reports} raportów`)
      .join(" · ")));
  }
  if (facts.dnsblChecks) {
    rows.push(r(
      "DNSBL",
      facts.dnsblListed.size
        ? `wpisy: ${[...facts.dnsblListed].join(", ")}`
        : `brak wykrytych wpisów w wykonanych ${facts.dnsblChecks} zapytaniach; nie jest to gwarancja czystości`,
    ));
  }
  if (facts.urlhausUrls.size) rows.push(r("URLhaus", `${facts.urlhausUrls.size} unikalnych URL-i`));
  if (facts.threatfoxIocs.size) rows.push(r("ThreatFox", `${facts.threatfoxIocs.size} unikalnych IOC`));
  if (facts.otxCounts.size) {
    rows.push(r("Pulsy OTX", [...facts.otxCounts.entries()].map(([target, count]) => `${target}: ${count}`).join(" · ")));
  }
  if (facts.openPorts.size) {
    rows.push(r("Porty zgłoszone przez Shodan", [...facts.openPorts.entries()]
      .map(([ip, ports]) => `${ip}: ${ports.join(", ")}`)
      .join(" · ")));
  }
  if (facts.cves.size) rows.push(r("CVE zgłoszone przez Shodan", [...facts.cves].join(", ")));
  if (facts.cpes.size) rows.push(r("CPE", [...facts.cpes].slice(0, 20).join(", ")));
  if (facts.currentOrigins.size) rows.push(r("Originy BGP", [...facts.currentOrigins].join(", ")));
  if (facts.bgpMoas) rows.push(r("BGP MOAS", "więcej niż jeden origin w obserwacji routingu — wymaga weryfikacji"));
  if (facts.historicalOrigins.size) rows.push(r("Originy historyczne", [...facts.historicalOrigins].join(", ")));

  if (facts.host) {
    if (facts.domainRegistrar) rows.push(r("Rejestrator", facts.domainRegistrar));
    if (facts.domainCreated) rows.push(r("Utworzona", `${facts.domainCreated}${facts.domainAgeDays !== undefined ? ` (${facts.domainAgeDays} dni)` : ""}`));
    if (facts.domainExpires) rows.push(r(
      "Wygasa",
      `${facts.domainExpires}${facts.domainExpiryDays !== undefined ? ` (${facts.domainExpiryDays} dni)` : ""}`,
    ));
    if (facts.nameservers.length) rows.push(r("Nameservery", facts.nameservers.join(", ")));
    if (facts.dnsProvider) rows.push(r("DNS provider — heurystyka", facts.dnsProvider));
    if (facts.spfPolicy) rows.push(r("SPF", facts.spfPolicy));
    if (facts.dmarcPolicy) rows.push(r("DMARC", facts.dmarcPolicy));
    if (facts.dkimSelectors.length) rows.push(r("DKIM — znalezione selectory", facts.dkimSelectors.join(", ")));
    if (facts.subdomains.size) rows.push(r("Nazwy hostów znalezione w źródłach", facts.subdomains.size));
    if (facts.takeoverCandidates.size) rows.push(r("Kandydaci dangling CNAME", [...facts.takeoverCandidates].join(", ")));
    if (facts.certCount !== undefined) rows.push(r("Wyniki CT", facts.certCount));
    if (facts.waybackUrls.size) rows.push(r("URL-e Wayback (próbka)", facts.waybackUrls.size));
    if (facts.securityContacts.length) rows.push(r("security.txt — Contact", facts.securityContacts.join(", ")));
  }

  rows.push(r("Metodologia", "Wyniki pochodzą z zewnętrznych źródeł; brak danych nie oznacza, że zasób jest czysty lub nie istnieje."));
  return { title: "Podsumowanie celu", category: 0, rows };
}

function buildPriorities(facts: Facts): Card | null {
  const rows: Row[] = [];
  const add = (key: string, value: string) => rows.push(r(key, value));

  if (facts.urlhausUrls.size) {
    add("URLhaus", `${facts.urlhausUrls.size} URL-i zgłoszonych przez URLhaus — sprawdź wpisy i ich daty.`);
  }
  if (facts.threatfoxIocs.size) {
    add("ThreatFox", `${facts.threatfoxIocs.size} IOC — zweryfikuj typ, malware i aktualność.`);
  }
  if (facts.takeoverCandidates.size) {
    add("Dangling CNAME — kandydaci", [...facts.takeoverCandidates].join(", "));
  }
  if (facts.cves.size) {
    add("CVE z Shodan", `${facts.cves.size} zgłoszeń; potwierdź produkt, wersję i aktualny stan hosta.`);
  }
  if (facts.dnsblListed.size) {
    add("DNSBL", [...facts.dnsblListed].join(", "));
  }
  for (const [ip, item] of facts.abuseIpdbByIp) {
    if (item.score >= 25) add("AbuseIPDB", `${ip}: ${item.score}% i ${item.reports} raportów.`);
  }
  for (const [ip, item] of facts.spamByIp) {
    if (item.appears > 0) add("StopForumSpam", `${ip}: ${item.appears} wystąpień.`);
  }
  if (facts.dmarcPolicy && /^(none|brak)/i.test(facts.dmarcPolicy)) {
    add("E-mail", `DMARC: ${facts.dmarcPolicy}; polityka nie egzekwuje reject/quarantine.`);
  }
  if (facts.spfPolicy === "+all") add("E-mail", "SPF zawiera +all — bardzo permisywna polityka.");
  if (facts.domainAgeDays !== undefined && facts.domainAgeDays < 30) {
    add("Domena", `Wiek według RDAP: ${facts.domainAgeDays} dni; sam wiek nie dowodzi nadużycia.`);
  }
  if (facts.domainExpiryDays !== undefined && facts.domainExpiryDays >= 0 && facts.domainExpiryDays < 30) {
    add("Domena", `Termin wygaśnięcia według RDAP za ${facts.domainExpiryDays} dni.`);
  }
  if (facts.entryPoints.size) add("Punkty do weryfikacji", [...facts.entryPoints].slice(0, 30).join(", "));
  if (facts.risk.size) add("Inne sygnały", [...facts.risk].join(" · "));

  return rows.length ? { title: "Priorytety do ręcznej weryfikacji", category: 0, rows } : null;
}

function buildLinks(facts: Facts): Card {
  const links: Link[] = [];
  const add = (label: string, url: string) => links.push({ label, url });

  for (const ip of facts.ips.slice(0, 4)) {
    const encoded = encodeURIComponent(ip);
    add(`Shodan ${ip}`, `https://www.shodan.io/host/${encoded}`);
    add(`Censys ${ip}`, `https://search.censys.io/hosts/${encoded}`);
    add(`VirusTotal ${ip}`, `https://www.virustotal.com/gui/ip-address/${encoded}`);
    add(`AbuseIPDB ${ip}`, `https://www.abuseipdb.com/check/${encoded}`);
    add(`RIPEstat ${ip}`, `https://stat.ripe.net/${encoded}`);
    add(`GreyNoise ${ip}`, `https://viz.greynoise.io/ip/${encoded}`);
  }
  if (facts.host) {
    const host = encodeURIComponent(facts.host);
    add("crt.sh", `https://crt.sh/?q=${host}`);
    add("URLScan", `https://urlscan.io/domain/${host}`);
    add("Wayback", `https://web.archive.org/web/*/${facts.host}/*`);
    add("MXToolbox DNS", `https://mxtoolbox.com/SuperTool.aspx?action=dns%3a${host}`);
  }
  for (const [asn] of facts.peering) {
    add(`PeeringDB AS${asn}`, `https://www.peeringdb.com/asn/${encodeURIComponent(asn)}`);
    add(`BGP.tools AS${asn}`, `https://bgp.tools/as/${encodeURIComponent(asn)}`);
  }

  return {
    title: "Dalsza analiza — linki",
    category: 99,
    rows: [{ k: "Otwórz", v: "Linki zewnętrzne", links }],
  };
}

function renderCards(cards: Card[]): void {
  const root = $("#results");
  if (!root) return;
  root.replaceChildren();

  for (const item of cards) {
    const card = document.createElement("section");
    card.className = "card";

    const heading = document.createElement("h3");
    heading.textContent = item.title;
    card.appendChild(heading);

    for (const rowData of item.rows) {
      const row = document.createElement("div");
      row.className = "row";

      const key = document.createElement("span");
      key.className = "key";
      key.textContent = rowData.k;

      const value = document.createElement("span");
      value.className = "val";
      value.textContent = rowData.v;

      row.append(key, value);

      for (const link of rowData.links || []) {
        try {
          const url = new URL(link.url);
          if (url.protocol !== "https:" && url.protocol !== "http:") continue;
          const anchor = document.createElement("a");
          anchor.className = "ext";
          anchor.href = url.href;
          anchor.target = "_blank";
          anchor.rel = "noopener noreferrer";
          anchor.textContent = link.label;
          row.appendChild(anchor);
        } catch {
          // Pomijamy nieprawidłowy link.
        }
      }

      card.appendChild(row);
    }
    root.appendChild(card);
  }
}

function sortCards(cards: Card[]): Card[] {
  return cards
    .map((card, index) => ({ card, index }))
    .sort((a, b) =>
      (a.card.category ?? categoryFor(a.card.title)) -
      (b.card.category ?? categoryFor(b.card.title)) ||
      a.index - b.index,
    )
    .map(item => item.card);
}

// -------------------- Skanowanie --------------------

async function scan(raw: string): Promise<void> {
  const input = $("#ip");
  const button = $("#scan");
  const status = $("#status");
  const progress = $("#progress-bar");

  if (!(button instanceof HTMLButtonElement)) return;

  button.disabled = true;
  if (progress) progress.style.width = "0%";
  if (status) status.textContent = "Przygotowywanie zapytań…";

  const cards: Card[] = [];
  const setProgress = (percent: number, message: string) => {
    if (progress) progress.style.width = `${percent}%`;
    if (status) status.textContent = message;
  };

  try {
    const parsed = parseTarget(raw);
    if (parsed.error) {
      renderCards([{ title: "Błędne wejście", rows: [r("Status", parsed.error)] }]);
      if (status) status.textContent = parsed.error;
      return;
    }

    const host = parsed.host;
    const facts = createFacts(raw.trim(), host);
    let allIps: string[] = [];

    if (parsed.ip) {
      allIps = [parsed.ip];
      cards.push({
        title: "Cel",
        category: 0,
        rows: [r("Adres IP", parsed.ip)],
      });
    } else if (host) {
      setProgress(5, `Rozwiązywanie domeny ${host}…`);
      const resolution = await resolveDomain(host);
      allIps = resolution.ips;
      cards.push({ title: "DNS — rozwiązywanie celu", category: 5, rows: resolution.rows });
    }

    const uniqueIps = [...new Set(allIps.map(ip => ip.toLowerCase()))];
    facts.ips = uniqueIps.slice(0, MAX_IPS_PER_DOMAIN);
    facts.omittedIps = Math.max(0, uniqueIps.length - facts.ips.length);

    if (facts.ips.length) {
      setProgress(12, `Analiza ${facts.ips.length} adresów IP…`);
      await mapLimit(facts.ips, 2, async (ip, index) => {
        setProgress(
          12 + Math.round((index / Math.max(1, facts.ips.length)) * 35),
          `Źródła IP: ${ip} (${index + 1}/${facts.ips.length})…`,
        );
        await probeIp(ip, host, facts, cards);
      });

      setProgress(50, "Sprawdzanie listy Tor i portów…");
      await addTorExitList(facts.ips, facts, cards);
      addPortIntel(facts, cards);

      if (facts.cves.size) {
        setProgress(58, "Wzbogacanie CVE / EPSS…");
        await addCveEnrichment(facts, cards);
      }
    } else if (!host) {
      cards.push({
        title: "Adres IP",
        rows: [r("Status", "Nie uzyskano adresu IP do analizy.")],
      });
    }

    if (host) {
      setProgress(68, `Analiza domeny ${host}…`);
      await probeDomain(host, facts, cards);
    }

    const asnCounts = new Map<string, number>();
    for (const map of facts.asnVotes.values()) {
      for (const [asn, count] of map) asnCounts.set(asn, (asnCounts.get(asn) || 0) + count);
    }
    const topAsns = [...asnCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 3)
      .map(([asn]) => asn);

    if (topAsns.length) {
      setProgress(88, "Sprawdzanie PeeringDB…");
      await mapLimit(topAsns, 2, asn => addPeeringDb(asn, facts, cards));
    }

    setProgress(96, "Budowanie podsumowania…");
    const finalCards: Card[] = [buildSummary(facts)];
    const priorities = buildPriorities(facts);
    if (priorities) finalCards.push(priorities);
    finalCards.push(...sortCards(cards));
    finalCards.push(buildLinks(facts));

    renderCards(finalCards);
    setProgress(100, `Zakończono. ${finalCards.length} kart; IP: ${facts.ips.length}${facts.omittedIps ? `, pominięto ${facts.omittedIps}` : ""}.`);
  } catch (error) {
    cards.push({
      title: "Błąd skanowania",
      rows: [r("Status", safeError(error))],
    });
    renderCards(cards);
    if (status) status.textContent = `Skanowanie przerwane: ${safeError(error)}`;
  } finally {
    button.disabled = false;
    if (input instanceof HTMLInputElement) input.disabled = false;
  }
}

function init(): void {
  const input = $("#ip");
  const button = $("#scan");
  if (!(input instanceof HTMLInputElement) || !(button instanceof HTMLButtonElement)) {
    console.warn("Brak #ip lub #scan w DOM.");
    return;
  }

  button.addEventListener("click", () => void scan(input.value));
  input.addEventListener("keydown", event => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      void scan(input.value);
    }
  });

  const query = new URLSearchParams(location.search).get("q");
  if (query) {
    input.value = query;
    setTimeout(() => void scan(query), 50);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
```

Aby działały źródła wymagające sekretów, potrzebny jest serwerowy proxy. Przykładowy `server.ts` dla lokalnego użycia — klucze ustaw w zmiennych środowiskowych, nie w frontendzie:

```ts
import express from "express";
import { isIP } from "node:net";

const app = express();
app.use(express.json({ limit: "32kb" }));

const env = (name: string): string => process.env[name] || "";

async function forwardJson(
  res: express.Response,
  url: string,
  init: RequestInit = {},
): Promise<void> {
  try {
    const response = await fetch(url, init);
    const body = await response.text();
    res.status(response.status);
    res.type(response.headers.get("content-type") || "application/json");
    res.send(body);
  } catch {
    res.status(502).json({ error: "Upstream API niedostępne" });
  }
}

function safeHost(value: unknown): string | null {
  const host = String(value || "").trim().toLowerCase().replace(/\.$/, "");
  if (
    !host ||
    host.length > 253 ||
    /[\/?#@\s]/.test(host) ||
    !/^[a-z0-9.:-]+$/i.test(host)
  ) return null;
  return host;
}

// Nie wystawiaj publicznie bez uwierzytelniania i limitów zapytań.
app.get("/api/osint/abuseipdb/check", async (req, res) => {
  const key = env("ABUSEIPDB_API_KEY");
  const ip = String(req.query.ip || "");

  if (!key) return res.status(503).json({ error: "Brak ABUSEIPDB_API_KEY na serwerze" });
  if (!isIP(ip)) return res.status(400).json({ error: "Nieprawidłowy adres IP" });

  const url = new URL("https://api.abuseipdb.com/api/v2/check");
  url.searchParams.set("ipAddress", ip);
  url.searchParams.set("maxAgeInDays", "90");
  url.searchParams.set("verbose", "true");

  await forwardJson(res, url.toString(), {
    headers: { Key: key, Accept: "application/json" },
  });
});

app.get("/api/osint/otx", async (req, res) => {
  const key = env("OTX_API_KEY");
  const type = String(req.query.type || "");
  const indicator = String(req.query.indicator || "");
  const section = String(req.query.section || "general");
  const allowedTypes = new Set(["IPv4", "IPv6", "domain"]);
  const allowedSections = new Set(["general", "passive_dns", "malware", "url_list"]);

  if (!key) return res.status(503).json({ error: "Brak OTX_API_KEY na serwerze" });
  if (!allowedTypes.has(type) || !allowedSections.has(section)) {
    return res.status(400).json({ error: "Nieprawidłowy typ lub sekcja OTX" });
  }
  if (type === "IPv4" && isIP(indicator) !== 4) {
    return res.status(400).json({ error: "Nieprawidłowy IPv4" });
  }
  if (type === "IPv6" && isIP(indicator) !== 6) {
    return res.status(400).json({ error: "Nieprawidłowy IPv6" });
  }
  if (type === "domain" && !safeHost(indicator)) {
    return res.status(400).json({ error: "Nieprawidłowa domena" });
  }

  const url =
    `https://otx.alienvault.com/api/v1/indicators/` +
    `${type}/${encodeURIComponent(indicator)}/${section}`;

  await forwardJson(res, url, {
    headers: { "X-OTX-API-KEY": key, Accept: "application/json" },
  });
});

app.post("/api/osint/urlhaus/host", async (req, res) => {
  const key = env("ABUSECH_AUTH_KEY");
  const host = safeHost(req.body?.host);

  if (!key) return res.status(503).json({ error: "Brak ABUSECH_AUTH_KEY na serwerze" });
  if (!host) return res.status(400).json({ error: "Nieprawidłowy host" });

  const body = new URLSearchParams({ host });
  await forwardJson(res, "https://urlhaus-api.abuse.ch/v1/host/", {
    method: "POST",
    headers: {
      "Auth-Key": key,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body,
  });
});

app.post("/api/osint/threatfox/search", async (req, res) => {
  const key = env("ABUSECH_AUTH_KEY");
  const searchTerm = safeHost(req.body?.search_term);

  if (!key) return res.status(503).json({ error: "Brak ABUSECH_AUTH_KEY na serwerze" });
  if (!searchTerm) return res.status(400).json({ error: "Nieprawidłowy search_term" });

  await forwardJson(res, "https://threatfox-api.abuse.ch/api/v1/", {
    method: "POST",
    headers: {
      "Auth-Key": key,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({
      query: "search_ioc",
      search_term: searchTerm,
      exact_match: true,
    }),
  });
});

const GEO_KEYS: Record<string, string> = {
  ip2location: "IP2LOCATION_API_KEY",
  ipgeolocation: "IPGEOLOCATION_API_KEY",
  ipdata: "IPDATA_API_KEY",
  ipqualityscore: "IPQUALITYSCORE_API_KEY",
};

app.get("/api/osint/geo/:source", async (req, res) => {
  const source = String(req.params.source);
  const ip = String(req.query.ip || "");
  if (!isIP(ip)) return res.status(400).json({ error: "Nieprawidłowy adres IP" });

  const keyName = GEO_KEYS[source];
  if (!keyName) {
    if (source !== "ip-api") return res.status(404).json({ error: "Nieznane źródło geo" });
  }

  const key = keyName ? env(keyName) : "";
  if (keyName && !key) return res.status(503).json({ error: `Brak ${keyName} na serwerze` });

  let url: URL;
  switch (source) {
    case "ip2location":
      url = new URL("https://api.ip2location.io/");
      url.searchParams.set("ip", ip);
      url.searchParams.set("key", key);
      break;
    case "ipgeolocation":
      url = new URL("https://api.ipgeolocation.io/ipgeo");
      url.searchParams.set("ip", ip);
      url.searchParams.set("apiKey", key);
      break;
    case "ipdata":
      url = new URL(`https://api.ipdata.co/${encodeURIComponent(ip)}`);
      url.searchParams.set("api-key", key);
      break;
    case "ipqualityscore":
      url = new URL(`https://ipqualityscore.com/api/json/ip/${encodeURIComponent(key)}/${encodeURIComponent(ip)}`);
      break;
    case "ip-api":
      // Darmowy endpoint ip-api.com jest HTTP-only; wywołanie z backendu omija problem mixed content.
      url = new URL(`http://ip-api.com/json/${encodeURIComponent(ip)}`);
      url.searchParams.set("fields", "status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,mobile,proxy,hosting,query");
      break;
    default:
      return res.status(404).json({ error: "Nieznane źródło geo" });
  }

  await forwardJson(res, url.toString(), { headers: { Accept: "application/json" } });
});

app.listen(Number(process.env.PORT || 3000), "127.0.0.1", () => {
  console.log(`OSINT proxy działa na porcie ${process.env.PORT || 3000}`);
});
