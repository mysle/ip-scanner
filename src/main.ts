type Row = { k: string; v: string; html?: boolean };
type Card = { title: string; rows: Row[] };
type SubdomainHit = { name: string; ips: string[]; cname?: string; service?: string; dangling?: boolean };
type CveMeta = {
  id: string;
  cvss?: number;
  severity?: string;
  epss?: number;
  percentile?: number;
  title?: string;
  description?: string;
  cwe?: string;
  published?: string;
  refs?: string[];
};
type DnsResponse = {
  provider: string;
  status?: number;
  ad: boolean;
  error?: string;
};
type DnsRecord = {
  name: string;
  type: number;
  data: string;
  ttl?: number;
  resolvers: string[];
};
type DnsQuery = {
  name: string;
  type: string;
  records: DnsRecord[];
  responses: DnsResponse[];
};
type DnsHostLookup = {
  name: string;
  role: string;
  ips: string[];
  status: string;
};
type DomainDnsData = {
  hostname: string;
  queries: Map<string, DnsQuery>;
  srvQueries: DnsQuery[];
  tlsaQueries: DnsQuery[];
  records: DnsRecord[];
  resolvedIps: string[];
  cnameChain: string[];
  hostLookups: DnsHostLookup[];
};
type Facts = {
  ip?: string;
  hostname?: string;
  ptr?: string;
  country?: string;
  countryCode?: string;
  city?: string;
  region?: string;
  lat?: number;
  lon?: number;
  postal?: string;
  asn?: string;
  asnName?: string;
  prefix?: string;
  rir?: string;
  isp?: string;
  abuse?: string[];
  risk?: string[];
  riskScore?: number;
  openPorts?: number[];
  cves?: string[];
  hostnames?: string[];
  reverseIpCount?: number;
  otxPulses?: number;
  otxReputation?: number;
  peeringIx?: number;
  peeringFac?: number;
  peeringName?: string;
  subdomainCount?: number;
  domainRegistrar?: string;
  domainCreated?: string;
  domainExpires?: string;
  nameservers?: string[];
  networkCidr?: string;
  allocation?: string;
  allocationName?: string;
  dnsblListed?: string[];
  dnsblChecked?: boolean;
  spamAppears?: number;
  spamFrequency?: number;
  torRelay?: string;
  epssMax?: number;
  epssCve?: string;
  cveDetails?: CveMeta[];
  spfPolicy?: string;
  dmarcPolicy?: string;
  dkimSelectors?: string[];
  emailSecurity?: string;
  certCount?: number;
  certIssuers?: string[];
  certExpired?: number;
  certWildcard?: number;
  domainAgeDays?: number;
  domainExpiryDays?: number;
  dnsProvider?: string;
  takeoverCandidates?: string[];
  commonSubdomains?: SubdomainHit[];
  entryPoints?: string[];
  riskyServices?: string[];
  webUrls?: string[];
  robotsDisallow?: string[];
  sitemaps?: string[];
  securityTxt?: string[];
  bgpOrigins?: string[];
  bgpMoas?: boolean;
  cpes?: string[];
  abuseipdbScore?: number;
  abuseipdbReports?: number;
  rdapHandle?: string;
  rdapName?: string;
  rdapType?: string;
  ipRangeStart?: string;
  ipRangeEnd?: string;
  timezone?: string;
  continent?: string;
  urlhausUrls?: string[];
  threatfoxIocs?: { ioc: string; malware: string }[];
  waybackUrls?: string[];
  org?: string;
  usageType?: string;
  resolvedIps?: string[];
  scannedIps?: string[];
  dnsRecords?: DnsRecord[];
  dnsRecordCount?: number;
  dnssecStatus?: string;
  _countryVotes?: Record<string, number>;
  _asnVotes?: Record<string, number>;
  _cityVotes?: Record<string, number>;
  _geoSources?: number;
};

const CONFIG = {
  OTX_KEY: "",
  ABUSEIPDB_KEY: "",
  TIMEOUT_MS: 12000,
  CVE_LIMIT: 12,
  CVE_DETAIL_LIMIT: 4,
  MAX_IPS_PER_DOMAIN: 3,
};

const $ = <T extends HTMLElement>(sel: string) => document.querySelector(sel) as T | null;

const ISO2_TO_NAME: Record<string, string> = {
  AD: "Andorra", AE: "United Arab Emirates", AF: "Afghanistan", AL: "Albania",
  AM: "Armenia", AO: "Angola", AR: "Argentina", AT: "Austria", AU: "Australia",
  AZ: "Azerbaijan", BA: "Bosnia and Herzegovina", BD: "Bangladesh", BE: "Belgium",
  BG: "Bulgaria", BH: "Bahrain", BR: "Brazil", BY: "Belarus", CA: "Canada",
  CH: "Switzerland", CL: "Chile", CN: "China", CO: "Colombia", CY: "Cyprus",
  CZ: "Czechia", DE: "Germany", DK: "Denmark", DZ: "Algeria", EE: "Estonia",
  EG: "Egypt", ES: "Spain", FI: "Finland", FR: "France", GB: "United Kingdom",
  GE: "Georgia", GR: "Greece", HK: "Hong Kong", HR: "Croatia", HU: "Hungary",
  ID: "Indonesia", IE: "Ireland", IL: "Israel", IN: "India", IQ: "Iraq",
  IR: "Iran", IS: "Iceland", IT: "Italy", JP: "Japan", KE: "Kenya",
  KR: "South Korea", KW: "Kuwait", KZ: "Kazakhstan", LB: "Lebanon",
  LT: "Lithuania", LU: "Luxembourg", LV: "Latvia", MA: "Morocco",
  MD: "Moldova", MX: "Mexico", MY: "Malaysia", NG: "Nigeria",
  NL: "Netherlands", NO: "Norway", NZ: "New Zealand", PH: "Philippines",
  PK: "Pakistan", PL: "Poland", PT: "Portugal", QA: "Qatar", RO: "Romania",
  RS: "Serbia", RU: "Russia", SA: "Saudi Arabia", SE: "Sweden",
  SG: "Singapore", SI: "Slovenia", SK: "Slovakia", TH: "Thailand",
  TR: "Turkey", TW: "Taiwan", UA: "Ukraine", US: "United States",
  UZ: "Uzbekistan", VN: "Vietnam", ZA: "South Africa",
};

const NAME_TO_ISO2: Record<string, string> = Object.fromEntries(
  Object.entries(ISO2_TO_NAME).map(([code, name]) => [name.toUpperCase(), code])
);

Object.assign(NAME_TO_ISO2, {
  "UNITED STATES OF AMERICA": "US",
  USA: "US",
  UK: "GB",
  "GREAT BRITAIN": "GB",
  "CZECH REPUBLIC": "CZ",
  POLSKA: "PL",
  NIEMCY: "DE",
  ROSJA: "RU",
  "THE NETHERLANDS": "NL",
  HOLLAND: "NL",
  "SOUTH KOREA": "KR",
  "REPUBLIC OF KOREA": "KR",
  "VIET NAM": "VN",
  "RUSSIAN FEDERATION": "RU",
  "KOREA, REPUBLIC OF": "KR",
});

const DNS_TYPES: Record<string, number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33,
  NAPTR: 35,
  DS: 43,
  SSHFP: 44,
  DNSKEY: 48,
  TLSA: 52,
  SVCB: 64,
  HTTPS: 65,
  CAA: 257,
};

const DNS_RESOLVERS = [
  { name: "Google Public DNS", url: "https://dns.google/resolve" },
  {
    name: "Cloudflare DoH",
    url: "https://cloudflare-dns.com/dns-query",
    headers: { Accept: "application/dns-json" },
  },
];

const DNS_CACHE = new Map<string, Promise<DnsQuery>>();

const DOMAIN_RR_TYPES = [
  "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA",
  "DS", "DNSKEY", "HTTPS", "SVCB", "NAPTR",
];

const COMMON_SRV_NAMES = [
  "_sip._tcp",
  "_sips._tcp",
  "_xmpp-client._tcp",
  "_xmpp-server._tcp",
  "_autodiscover._tcp",
  "_submission._tcp",
  "_imap._tcp",
  "_imaps._tcp",
  "_pop3._tcp",
  "_pop3s._tcp",
  "_ldap._tcp",
  "_kerberos._tcp",
  "_matrix._tcp",
  "_minecraft._tcp",
  "_turn._udp",
  "_stun._udp",
];

const COMMON_TLSA_NAMES = [
  "_25._tcp",
  "_465._tcp",
  "_587._tcp",
  "_993._tcp",
  "_995._tcp",
  "_443._tcp",
];

function isIPv4(value: string): boolean {
  const parts = value.split(".");
  return parts.length === 4 && parts.every(part =>
    /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255
  );
}

function expandIPv6(ip: string): string | null {
  let address = ip.split("%")[0].toLowerCase();

  if (address.includes(".")) {
    const separator = address.lastIndexOf(":");
    if (separator < 0) return null;
    const ipv4 = address.slice(separator + 1);
    if (!isIPv4(ipv4)) return null;
    const octets = ipv4.split(".").map(Number);
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    address = `${address.slice(0, separator + 1)}${high}:${low}`;
  }

  if (!address.includes(":")) return null;

  const parts = address.split("::");
  if (parts.length > 2) return null;

  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  let groups: string[];

  if (parts.length === 2) {
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...Array(missing).fill("0"), ...tail];
  } else {
    groups = address.split(":");
    if (groups.length !== 8) return null;
  }

  if (groups.length !== 8 || groups.some(group => !/^[0-9a-f]{1,4}$/i.test(group))) {
    return null;
  }

  return groups.map(group => group.padStart(4, "0")).join("");
}

function isIPv6(value: string): boolean {
  return expandIPv6(value) !== null;
}

function isIP(value: string): boolean {
  return isIPv4(value) || isIPv6(value);
}

function validDomainName(value: string): boolean {
  if (!value || value.length > 253 || isIP(value)) return false;
  const labels = value.split(".");
  return labels.every(label =>
    label.length > 0 &&
    label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label)
  );
}

function normalizeTarget(raw: string): string | undefined {
  let value = raw.trim();
  if (!value) return undefined;

  if (/^[\d.]+$/.test(value) && !isIPv4(value)) return undefined;

  if (isIPv4(value)) return value;
  if (isIPv6(value)) return value.split("%")[0].toLowerCase();

  try {
    const parsed = /^https?:\/\//i.test(value)
      ? new URL(value)
      : new URL(`http://${value}`);
    let hostname = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();

    if (isIPv4(hostname)) return hostname;
    if (isIPv6(hostname)) return hostname;
    if (!validDomainName(hostname)) return undefined;

    return hostname;
  } catch {
    return undefined;
  }
}

function isPublicIPv4(ip: string): boolean {
  if (!isIPv4(ip)) return false;
  const [a, b, c] = ip.split(".").map(Number);

  if (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 0 || b === 168)) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  ) return false;

  return true;
}

function isPublicIP(ip: string): boolean {
  if (isIPv4(ip)) return isPublicIPv4(ip);
  const expanded = expandIPv6(ip);
  if (!expanded) return false;

  if (expanded === "00000000000000000000000000000000") return false;
  if (expanded === "00000000000000000000000000000001") return false;
  if (expanded.startsWith("fc") || expanded.startsWith("fd")) return false;
  if (/^fe[89ab]/i.test(expanded.slice(0, 4))) return false;
  if (expanded.startsWith("ff")) return false;
  if (expanded.startsWith("20010db8")) return false;

  if (expanded.startsWith("00000000000000000000ffff")) {
    const mapped = expanded.slice(-8);
    const ipv4 = [
      parseInt(mapped.slice(0, 2), 16),
      parseInt(mapped.slice(2, 4), 16),
      parseInt(mapped.slice(4, 6), 16),
      parseInt(mapped.slice(6, 8), 16),
    ].join(".");
    return isPublicIPv4(ipv4);
  }

  const firstGroup = parseInt(expanded.slice(0, 4), 16);
  return firstGroup >= 0x2000 && firstGroup <= 0x3fff;
}

function esc(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, ch => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch] as string));
}

function flagEmoji(code?: string): string {
  if (!code || !/^[A-Za-z]{2}$/.test(code)) return "";
  const base = 0x1f1e6;
  const offset = "A".charCodeAt(0);
  return String.fromCodePoint(
    base + code.toUpperCase().charCodeAt(0) - offset,
    base + code.toUpperCase().charCodeAt(1) - offset
  );
}

function countryCodeOf(raw?: unknown): string | undefined {
  if (raw == null) return undefined;
  const value = String(raw).trim();
  if (!value || value === "—" || value === "-" || value.toLowerCase() === "unknown") return undefined;
  if (/^[A-Za-z]{2}$/.test(value)) return value.toUpperCase();

  if (/^[A-Za-z]{3}$/.test(value)) {
    const map3: Record<string, string> = {
      POL: "PL", DEU: "DE", USA: "US", GBR: "GB", FRA: "FR", NLD: "NL",
      RUS: "RU", UKR: "UA", CZE: "CZ", SVK: "SK", AUT: "AT", CHE: "CH",
      ITA: "IT", ESP: "ES", SWE: "SE", NOR: "NO", FIN: "FI", DNK: "DK",
      BEL: "BE", IRL: "IE", PRT: "PT", HUN: "HU", ROU: "RO", BGR: "BG",
      GRC: "GR", TUR: "TR", CHN: "CN", JPN: "JP", KOR: "KR", IND: "IN",
      BRA: "BR", CAN: "CA", AUS: "AU", NZL: "NZ", SGP: "SG", HKG: "HK",
      ARE: "AE", SAU: "SA", ISR: "IL", ZAF: "ZA",
    };
    return map3[value.toUpperCase()];
  }

  return NAME_TO_ISO2[value.toUpperCase()];
}

function countryNameFromCode(code?: string): string | undefined {
  if (!code) return undefined;
  if (ISO2_TO_NAME[code]) return ISO2_TO_NAME[code];

  try {
    const DisplayNames = (Intl as any).DisplayNames;
    if (DisplayNames) {
      const name = new DisplayNames(["en"], { type: "region" }).of(code);
      if (name && name !== code) return name;
    }
  } catch {}

  return undefined;
}

function countryLabel(code?: string, name?: string): string {
  const cleanName = name && !/^[A-Za-z]{2,3}$/.test(name.trim()) ? name.trim() : undefined;
  const cc = countryCodeOf(code) || countryCodeOf(name);
  const label = cleanName || countryNameFromCode(cc) || code || name || "";
  if (!label && !cc) return "";
  return `${flagEmoji(cc)} ${label}${cc ? ` (${cc})` : ""}`.trim();
}

function uniq<T>(values: T[]): T[] {
  return Array.from(new Set(values));
}

function asNum(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() && Number.isFinite(Number(value))) return Number(value);
  return undefined;
}

function asStr(value: unknown): string | undefined {
  if (value == null) return undefined;
  const text = String(value).trim();
  return text && text !== "—" && text !== "null" && text !== "undefined" ? text : undefined;
}

function extractAsn(raw: unknown): string | undefined {
  if (raw == null) return undefined;

  if (typeof raw === "object") {
    const object = raw as Record<string, unknown>;
    return extractAsn(object.asn ?? object.number ?? object.id);
  }

  const value = String(raw);
  const match = value.match(/\bAS\s*(\d{1,10})\b/i) || value.match(/^\s*(\d{1,10})\s*$/);
  return match?.[1];
}

function asnNumber(asn?: string): string {
  return (asn || "").replace(/^AS/i, "").trim();
}

function dash(value: unknown): string {
  return asStr(value) ?? "—";
}

async function fetchWithTimeout(
  url: string,
  timeoutMs = CONFIG.TIMEOUT_MS,
  init?: RequestInit
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function getJson(url: string, init?: RequestInit): Promise<any | null> {
  try {
    const response = await fetchWithTimeout(url, CONFIG.TIMEOUT_MS, init);
    if (!response.ok) return null;
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("json") || contentType.includes("javascript") || !contentType) {
      return await response.json();
    }
    const text = await response.text();
    try {
      return JSON.parse(text);
    } catch {
      return null;
    }
  } catch {
    return null;
  }
}

async function getJsonWithHeaders(
  url: string,
  headers: Record<string, string>
): Promise<any | null> {
  return getJson(url, { headers });
}

async function getText(url: string): Promise<string | null> {
  try {
    const response = await fetchWithTimeout(url);
    if (!response.ok) return null;
    return await response.text();
  } catch {
    return null;
  }
}

async function mapLimit<T, R>(
  items: T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;

  const workers = Array.from(
    { length: Math.max(1, Math.min(limit, items.length || 1)) },
    async () => {
      while (true) {
        const index = next++;
        if (index >= items.length) return;
        try {
          results[index] = await fn(items[index], index);
        } catch {
          results[index] = undefined as R;
        }
      }
    }
  );

  await Promise.all(workers);
  return results;
}

function dnsTypeNumber(type: string): number {
  return DNS_TYPES[type.toUpperCase()] ?? -1;
}

function dnsTypeName(type: number): string {
  return Object.entries(DNS_TYPES).find(([, value]) => value === type)?.[0] || String(type);
}

function dnsRecordKeyData(type: number, data: string): string {
  const value = data.trim();
  if (type === DNS_TYPES.TXT) return value;
  return value.toLowerCase().replace(/\.$/, "");
}

function mergeDnsRecords(records: DnsRecord[]): DnsRecord[] {
  const merged = new Map<string, DnsRecord>();

  for (const record of records) {
    const key = `${record.type}|${dnsRecordKeyData(record.type, record.data)}`;
    const current = merged.get(key);

    if (!current) {
      merged.set(key, { ...record, resolvers: [...record.resolvers] });
      continue;
    }

    current.resolvers = uniq([...current.resolvers, ...record.resolvers]);
    if (record.ttl !== undefined) {
      current.ttl = current.ttl === undefined ? record.ttl : Math.min(current.ttl, record.ttl);
    }
  }

  return Array.from(merged.values());
}

async function requestDns(
  name: string,
  type: string,
  resolver: typeof DNS_RESOLVERS[number]
): Promise<{ response: DnsResponse; answers: any[] }> {
  try {
    const url = new URL(resolver.url);
    url.searchParams.set("name", name);
    url.searchParams.set("type", type);
    url.searchParams.set("do", "1");
    url.searchParams.set("cd", "0");

    const response = await fetchWithTimeout(url.toString(), CONFIG.TIMEOUT_MS, {
      headers: resolver.headers,
    });

    if (!response.ok) {
      return {
        response: { provider: resolver.name, ad: false, error: `HTTP ${response.status}` },
        answers: [],
      };
    }

    const data = await response.json();
    return {
      response: {
        provider: resolver.name,
        status: typeof data.Status === "number" ? data.Status : undefined,
        ad: Boolean(data.AD),
      },
      answers: Array.isArray(data.Answer) ? data.Answer : [],
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : "błąd zapytania";
    return {
      response: { provider: resolver.name, ad: false, error: message },
      answers: [],
    };
  }
}

async function queryDns(name: string, type: string, redundant = true): Promise<DnsQuery> {
  const normalizedName = name.trim().replace(/\.$/, "").toLowerCase();
  const normalizedType = type.toUpperCase();
  const cacheKey = `${normalizedName}|${normalizedType}|${redundant}`;

  const cached = DNS_CACHE.get(cacheKey);
  if (cached) return cached;

  const promise = (async (): Promise<DnsQuery> => {
    const resolvers = redundant ? DNS_RESOLVERS : [DNS_RESOLVERS[0]];
    const results = await Promise.all(
      resolvers.map(resolver => requestDns(normalizedName, normalizedType, resolver))
    );
    const records: DnsRecord[] = [];

    for (const result of results) {
      for (const answer of result.answers) {
        const data = asStr(answer.data);
        const recordType = Number(answer.type);
        if (!data || !Number.isFinite(recordType)) continue;

        records.push({
          name: String(answer.name || normalizedName).replace(/\.$/, "").toLowerCase(),
          type: recordType,
          data,
          ttl: asNum(answer.TTL),
          resolvers: [result.response.provider],
        });
      }
    }

    return {
      name: normalizedName,
      type: normalizedType,
      records: mergeDnsRecords(records),
      responses: results.map(result => result.response),
    };
  })();

  DNS_CACHE.set(cacheKey, promise);
  return promise;
}

function dnsStatusName(status?: number): string {
  if (status === 0) return "NOERROR";
  if (status === 1) return "FORMERR";
  if (status === 2) return "SERVFAIL";
  if (status === 3) return "NXDOMAIN";
  if (status === 4) return "NOTIMP";
  if (status === 5) return "REFUSED";
  return "brak odpowiedzi";
}

function dnsQueryStatus(query?: DnsQuery): string {
  if (!query) return "brak danych";

  if (query.records.length) {
    return `${query.records.length} rekord(y) DNS`;
  }

  const statuses = query.responses.filter(response => response.status !== undefined);
  const errors = query.responses.filter(response => response.error);

  if (!statuses.length) {
    return errors.length
      ? `brak odpowiedzi (${errors.map(error => `${error.provider}: ${error.error}`).join("; ")})`
      : "brak odpowiedzi resolverów";
  }

  if (statuses.every(response => response.status === 3)) return "NXDOMAIN";

  const hasNoError = statuses.some(response => response.status === 0);
  const hasNxDomain = statuses.some(response => response.status === 3);

  if (hasNoError && hasNxDomain) return "rozbieżność resolverów: NOERROR / NXDOMAIN";
  if (hasNoError && errors.length) return "NOERROR, część resolverów niedostępna";
  if (hasNoError) return "NOERROR — brak rekordu tego typu";

  return statuses.map(response => dnsStatusName(response.status)).join(" / ");
}

function decodeDnsTxt(raw: string): string {
  const chunks = raw.match(/"(?:\\.|[^"\\])*"/g);

  if (!chunks?.length) {
    return raw.replace(/^"|"$/g, "").replace(/\\"/g, '"');
  }

  return chunks
    .map(chunk => chunk.slice(1, -1).replace(/\\(["\\])/g, "$1"))
    .join("");
}

function dnsRecordValue(record: DnsRecord): string {
  const value = record.type === DNS_TYPES.TXT
    ? decodeDnsTxt(record.data)
    : record.data.replace(/\.$/, "");

  const ttl = record.ttl !== undefined ? ` TTL ${record.ttl}s` : "";
  const resolvers = record.resolvers.length ? ` [${record.resolvers.join(", ")}]` : "";
  return `${value}${ttl}${resolvers}`;
}

function dnsRecordsOfType(query: DnsQuery | undefined, type: string): DnsRecord[] {
  if (!query) return [];
  return query.records.filter(record => record.type === dnsTypeNumber(type));
}

function dnsTxtValues(query?: DnsQuery): string[] {
  return dnsRecordsOfType(query, "TXT").map(record => decodeDnsTxt(record.data));
}

function dnsResolverSummary(queries: DnsQuery[]): string {
  return DNS_RESOLVERS.map(resolver => {
    const observations = queries
      .map(query => query.responses.find(response => response.provider === resolver.name))
      .filter((response): response is DnsResponse => Boolean(response))
      .map(response => {
        const status = response.status === undefined ? response.error || "brak odpowiedzi" : dnsStatusName(response.status);
        return `${status}${response.ad ? ", DNSSEC AD" : ""}`;
      });

    return `${resolver.name}: ${uniq(observations).join(" / ") || "brak odpowiedzi"}`;
  }).join(" · ");
}

function cleanDnsHost(value: string): string {
  return value.trim().replace(/\.$/, "").toLowerCase();
}

function cnameTargets(queries: DnsQuery[]): string[] {
  return uniq(
    queries.flatMap(query =>
      query.records
        .filter(record => record.type === DNS_TYPES.CNAME)
        .map(record => cleanDnsHost(record.data))
        .filter(validDomainName)
    )
  );
}

function ipRecords(queries: DnsQuery[]): string[] {
  return uniq(
    queries.flatMap(query =>
      query.records
        .filter(record =>
          (record.type === DNS_TYPES.A && isIPv4(record.data)) ||
          (record.type === DNS_TYPES.AAAA && isIPv6(record.data))
        )
        .map(record => record.data.toLowerCase())
    )
  );
}

function parseDnsTarget(record: DnsRecord): string | undefined {
  const parts = record.data.trim().split(/\s+/);
  const value = record.type === DNS_TYPES.MX ? parts[parts.length - 1] : parts[0];
  if (!value || value === ".") return undefined;
  const host = cleanDnsHost(value);
  return validDomainName(host) ? host : undefined;
}

async function collectDomainDns(hostname: string): Promise<DomainDnsData> {
  const baseQueriesArray = await mapLimit(DOMAIN_RR_TYPES, 8, type => queryDns(hostname, type));
  const queries = new Map<string, DnsQuery>();
  for (const query of baseQueriesArray) queries.set(query.type, query);

  const addressQueries: DnsQuery[] = [
    queries.get("A"),
    queries.get("AAAA"),
  ].filter((query): query is DnsQuery => Boolean(query));

  const cnameChain: string[] = [];
  const seenAliases = new Set<string>([hostname]);
  let pendingAliases = cnameTargets(baseQueriesArray);

  for (let depth = 0; depth < 4 && pendingAliases.length; depth++) {
    const currentAliases = pendingAliases
      .filter(alias => !seenAliases.has(alias))
      .slice(0, 6);

    if (!currentAliases.length) break;
    currentAliases.forEach(alias => seenAliases.add(alias));
    cnameChain.push(...currentAliases);

    const aliasResults = await mapLimit(currentAliases, 3, async alias => {
      const [a, aaaa] = await Promise.all([
        queryDns(alias, "A"),
        queryDns(alias, "AAAA"),
      ]);
      return [a, aaaa];
    });

    const flattened = aliasResults.flat();
    addressQueries.push(...flattened);
    pendingAliases = cnameTargets(flattened);
  }

  const baseRecords = baseQueriesArray.flatMap(query => query.records);
  const targetRoles = new Map<string, string[]>();

  for (const record of baseRecords) {
    if (record.type !== DNS_TYPES.MX && record.type !== DNS_TYPES.NS) continue;
    const target = parseDnsTarget(record);
    if (!target || target === hostname) continue;
    const role = record.type === DNS_TYPES.MX ? "MX" : "NS";
    targetRoles.set(target, uniq([...(targetRoles.get(target) || []), role]));
  }

  const hostLookups = await mapLimit(
    Array.from(targetRoles.entries()).slice(0, 16),
    4,
    async ([target, roles]) => {
      const [a, aaaa] = await Promise.all([
        queryDns(target, "A", false),
        queryDns(target, "AAAA", false),
      ]);
      const ips = ipRecords([a, aaaa]);
      return {
        name: target,
        role: roles.join("/"),
        ips,
        status: ips.length
          ? "A/AAAA zwrócone przez resolver"
          : `${dnsQueryStatus(a)}; ${dnsQueryStatus(aaaa)}`,
      };
    }
  );

  const srvNames = COMMON_SRV_NAMES.map(prefix => `${prefix}.${hostname}`);
  const srvQueries = await mapLimit(srvNames, 6, name => queryDns(name, "SRV", false));

  const tlsaNames = COMMON_TLSA_NAMES.map(prefix => `${prefix}.${hostname}`);
  const tlsaQueries = await mapLimit(tlsaNames, 6, name => queryDns(name, "TLSA", false));

  const allRecords = mergeDnsRecords([
    ...baseQueriesArray.flatMap(query => query.records),
    ...addressQueries.flatMap(query => query.records),
    ...srvQueries.flatMap(query => query.records),
    ...tlsaQueries.flatMap(query => query.records),
  ]);

  return {
    hostname,
    queries,
    srvQueries,
    tlsaQueries,
    records: allRecords,
    resolvedIps: ipRecords(addressQueries),
    cnameChain: uniq(cnameChain),
    hostLookups,
  };
}

function vote(
  votes: Record<string, number> | undefined,
  key: string
): Record<string, number> {
  const result = votes || {};
  result[key] = (result[key] || 0) + 1;
  return result;
}

function voteCountry(facts: Facts, codeOrName?: unknown, name?: unknown): void {
  const code = countryCodeOf(codeOrName) || countryCodeOf(name);
  if (!code) return;

  facts._countryVotes = vote(facts._countryVotes, code);
  facts.countryCode ||= code;
  facts.country ||= asStr(name) || countryNameFromCode(code);
}

function voteAsn(facts: Facts, raw?: unknown): void {
  const number = extractAsn(raw);
  if (!number) return;

  facts._asnVotes = vote(facts._asnVotes, number);
  facts.asn ||= `AS${number}`;
}

function voteCity(facts: Facts, city?: unknown): void {
  const value = asStr(city);
  if (!value || value.length > 80) return;

  const votes = facts._cityVotes || {};
  const existing = Object.keys(votes).find(key => key.toLowerCase() === value.toLowerCase());
  const key = existing || value;

  facts._cityVotes = vote(votes, key);
  facts.city ||= key;
}

function consensus(
  votes?: Record<string, number>
): { top?: string; count: number; total: number; others: Array<[string, number]> } {
  if (!votes) return { count: 0, total: 0, others: [] };

  const entries = Object.entries(votes).sort(
    (a, b) => b[1] - a[1] || a[0].localeCompare(b[0])
  );

  return {
    top: entries[0]?.[0],
    count: entries[0]?.[1] || 0,
    total: entries.reduce((sum, [, count]) => sum + count, 0),
    others: entries.slice(1),
  };
}

function applyConsensus(facts: Facts): void {
  const country = consensus(facts._countryVotes);
  if (country.top) {
    facts.countryCode = country.top;
    facts.country = countryNameFromCode(country.top) || facts.country;
  }

  const asn = consensus(facts._asnVotes);
  if (asn.top) facts.asn = `AS${asn.top}`;

  const city = consensus(facts._cityVotes);
  if (city.top) facts.city = city.top;
}

function addRisk(facts: Facts, ...flags: Array<string | undefined>): void {
  const extra = flags.filter((flag): flag is string => Boolean(flag));
  facts.risk = uniq([...(facts.risk || []), ...extra]);
}

function setIfEmpty<K extends keyof Facts>(facts: Facts, key: K, value: Facts[K]): void {
  if ((facts[key] === undefined || facts[key] === null || facts[key] === "") && value !== undefined) {
    facts[key] = value;
  }
}

function ingestGeo(
  facts: Facts,
  data: {
    city?: unknown;
    region?: unknown;
    countryCode?: unknown;
    countryName?: unknown;
    lat?: unknown;
    lon?: unknown;
    timezone?: unknown;
    postal?: unknown;
    continent?: unknown;
    asn?: unknown;
    org?: unknown;
    isp?: unknown;
  }
): void {
  const lat = asNum(data.lat);
  const lon = asNum(data.lon);
  const hasGeo = Boolean(
    asStr(data.city) ||
    asStr(data.region) ||
    asStr(data.countryCode) ||
    asStr(data.countryName) ||
    (lat !== undefined && lon !== undefined)
  );

  if (hasGeo) facts._geoSources = (facts._geoSources || 0) + 1;

  voteCountry(facts, data.countryCode, data.countryName);
  voteCity(facts, data.city);
  voteAsn(facts, data.asn);

  setIfEmpty(facts, "region", asStr(data.region));
  setIfEmpty(facts, "timezone", asStr(data.timezone));
  setIfEmpty(facts, "postal", asStr(data.postal));
  setIfEmpty(facts, "continent", asStr(data.continent));

  if (
    facts.lat === undefined &&
    lat !== undefined &&
    lon !== undefined &&
    lat >= -90 &&
    lat <= 90 &&
    lon >= -180 &&
    lon <= 180
  ) {
    facts.lat = lat;
    facts.lon = lon;
  }

  const org = asStr(data.org);
  if (org) {
    setIfEmpty(facts, "org", org);
    setIfEmpty(facts, "asnName", org.replace(/^AS\d+\s+/i, ""));
  }

  setIfEmpty(facts, "isp", asStr(data.isp));
}

function extractIPv6CymruName(ip: string): string | null {
  const expanded = expandIPv6(ip);
  return expanded
    ? `${expanded.split("").reverse().join(".")}.origin6.asn.cymru.com`
    : null;
}

function cymruOriginName(ip: string): string | null {
  if (isIPv6(ip)) return extractIPv6CymruName(ip);
  if (isIPv4(ip)) return `${ip.split(".").reverse().join(".")}.origin.asn.cymru.com`;
  return null;
}

async function resolvePtr(ip: string): Promise<string | undefined> {
  let queryName: string;

  if (isIPv4(ip)) {
    queryName = `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  } else {
    const expanded = expandIPv6(ip);
    if (!expanded) return undefined;
    queryName = `${expanded.split("").reverse().join(".")}.ip6.arpa`;
  }

  const result = await queryDns(queryName, "PTR");
  const record = result.records.find(item => item.type === DNS_TYPES.PTR);
  return record ? record.data.replace(/\.$/, "") : undefined;
}

const DNS_PROVIDERS: Array<[RegExp, string]> = [
  [/cloudflare/, "Cloudflare"],
  [/awsdns|route53/, "AWS Route 53"],
  [/azure-dns|azure/, "Azure DNS"],
  [/googledomains|google/, "Google Cloud DNS"],
  [/godaddy|domaincontrol/, "GoDaddy"],
  [/registrar-servers|namecheap/, "Namecheap"],
  [/ovh/, "OVH"],
  [/hetzner/, "Hetzner"],
  [/digitalocean/, "DigitalOcean"],
  [/linode|akamai/, "Akamai / Linode"],
  [/dnsimple/, "DNSimple"],
  [/nsone|\bns1\b/, "NS1"],
  [/ultradns|neustar/, "UltraDNS"],
  [/vercel/, "Vercel"],
  [/netlify/, "Netlify"],
];

function detectDnsProvider(nameservers: string[]): string | undefined {
  const value = nameservers.join(" ").toLowerCase();
  return DNS_PROVIDERS.find(([pattern]) => pattern.test(value))?.[1];
}

const CLOUD_PROVIDERS: Array<[RegExp, string]> = [
  [/amazon|aws|amazon data services/, "AWS (Amazon)"],
  [/google/, "Google Cloud"],
  [/microsoft|azure/, "Azure (Microsoft)"],
  [/digitalocean/, "DigitalOcean"],
  [/ovh/, "OVHcloud"],
  [/hetzner/, "Hetzner"],
  [/linode|akamai/, "Akamai / Linode"],
  [/vultr|choopa/, "Vultr"],
  [/contabo/, "Contabo"],
  [/oracle/, "Oracle Cloud"],
  [/alibaba|aliyun/, "Alibaba Cloud"],
  [/tencent/, "Tencent Cloud"],
  [/cloudflare/, "Cloudflare"],
  [/fastly/, "Fastly"],
  [/leaseweb/, "Leaseweb"],
  [/scaleway|online sas/, "Scaleway"],
  [/upcloud/, "UpCloud"],
  [/gcore/, "Gcore"],
  [/selectel/, "Selectel"],
  [/hostinger/, "Hostinger"],
  [/namecheap/, "Namecheap"],
  [/godaddy/, "GoDaddy"],
  [/ionos|1&1/, "IONOS"],
];

function detectCloudProvider(facts: Facts): string | undefined {
  const value = `${facts.asnName || ""} ${facts.peeringName || ""} ${facts.org || ""} ${facts.isp || ""}`.toLowerCase();
  return CLOUD_PROVIDERS.find(([pattern]) => pattern.test(value))?.[1];
}

function detectNetworkType(facts: Facts): string {
  const value = `${facts.asnName || ""} ${facts.peeringName || ""} ${facts.org || ""} ${facts.usageType || ""}`.toLowerCase();

  if (/university|college|school|academic|education|research|institute|uni-|\.edu\b/.test(value)) return "Edukacja / badania";
  if (/government|gov\b|ministry|municipal|city of|state of|department|agency|public administration/.test(value)) return "Administracja publiczna";
  if (/bank|financial|insurance|fintech|payment/.test(value)) return "Finanse / bankowość";
  if (/mobile|cellular|wireless|gsm|umts|lte|5g|telecom|telekom|orange|t-mobile|vodafone|play\b|plus\b/.test(value)) return "Operator / mobile";
  if (/hosting|datacenter|data center|server|cloud|vps|dedicated|colocation|transit|backbone|cdn/.test(value)) return "Hosting / datacenter";
  if (/broadband|isp\b|internet service|residential|dsl|fiber|cable|communications|networks/.test(value)) return "ISP / dostęp";
  if (/company|corp|corporation|enterprise|business|gmbh|s\.a\.|ltd|llc|inc\b/.test(value)) return "Firma / biznes";
  return "Nieokreślony";
}

const TAKEOVER_FINGERPRINTS: Array<[RegExp, string]> = [
  [/github\.io$/i, "GitHub Pages"],
  [/herokuapp\.com$|herokudns\.com$/i, "Heroku"],
  [/s3[.-][a-z0-9-]*\.amazonaws\.com$|s3\.amazonaws\.com$/i, "AWS S3"],
  [/cloudfront\.net$/i, "AWS CloudFront"],
  [/elasticbeanstalk\.com$/i, "AWS Elastic Beanstalk"],
  [/azurewebsites\.net$|cloudapp\.net$|trafficmanager\.net$|azurefd\.net$|blob\.core\.windows\.net$/i, "Azure"],
  [/netlify\.app$|netlify\.com$/i, "Netlify"],
  [/vercel\.app$|now\.sh$/i, "Vercel"],
  [/surge\.sh$/i, "Surge"],
  [/bitbucket\.io$/i, "Bitbucket"],
  [/wordpress\.com$/i, "WordPress.com"],
  [/ghost\.io$/i, "Ghost"],
  [/pantheon\.io$|pantheonsite\.io$/i, "Pantheon"],
  [/readthedocs\.io$/i, "Read the Docs"],
  [/statuspage\.io$/i, "Statuspage"],
  [/zendesk\.com$/i, "Zendesk"],
  [/freshdesk\.com$/i, "Freshdesk"],
  [/unbounce\.com$/i, "Unbounce"],
  [/tumblr\.com$/i, "Tumblr"],
  [/shopify\.com$|myshopify\.com$/i, "Shopify"],
  [/fly\.io$/i, "Fly.io"],
  [/onrender\.com$|render\.com$/i, "Render"],
  [/fastly\.net$/i, "Fastly"],
  [/edgekey\.net$|akamaiedge\.net$/i, "Akamai"],
  [/webflow\.io$/i, "Webflow"],
  [/web\.app$|firebaseapp\.com$/i, "Firebase"],
  [/appspot\.com$/i, "Google App Engine"],
  [/run\.app$/i, "Google Cloud Run"],
  [/hubspot\.net$|hs-sites\.com$/i, "HubSpot"],
  [/wpengine\.com$/i, "WP Engine"],
];

function takeoverService(cname: string): string | undefined {
  return TAKEOVER_FINGERPRINTS.find(([pattern]) => pattern.test(cname))?.[1];
}

const PORT_SERVICES: Record<number, string> = {
  20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
  53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3",
  111: "rpcbind", 123: "NTP", 135: "MS RPC", 137: "NetBIOS",
  139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP",
  443: "HTTPS", 445: "SMB", 465: "SMTPS", 512: "rexec",
  513: "rlogin", 514: "rsh/syslog", 587: "SMTP-sub",
  636: "LDAPS", 873: "rsync", 993: "IMAPS", 995: "POP3S",
  1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle", 2049: "NFS",
  2375: "Docker", 2376: "Docker TLS", 3000: "HTTP-alt",
  3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5601: "Kibana",
  5900: "VNC", 5984: "CouchDB", 6379: "Redis", 8000: "HTTP-alt",
  8080: "HTTP-alt", 8443: "HTTPS-alt", 8888: "HTTP-alt",
  9000: "HTTP-alt", 9200: "Elasticsearch", 9300: "Elasticsearch",
  9443: "HTTPS-alt", 11211: "Memcached", 27017: "MongoDB",
};

function renderCards(cards: Card[]): void {
  const root = $("#results");
  if (!root) return;

  root.innerHTML = "";

  for (const cardData of cards) {
    const card = document.createElement("div");
    card.className = "card";

    if (cardData.title === "Mapa") {
      card.innerHTML =
        `<h3>${esc(cardData.title)}</h3>` +
        cardData.rows.map(row => `<div class="map">${row.v}</div>`).join("");
    } else {
      card.innerHTML =
        `<h3>${esc(cardData.title)}</h3>` +
        cardData.rows.map(row =>
          `<div class="row"><span class="key">${esc(row.k)}</span><span class="val">${row.html ? row.v : esc(row.v)}</span></div>`
        ).join("");
    }

    root.appendChild(card);
  }
}

function addDomainDnsCard(data: DomainDnsData, facts: Facts, out: Card[]): void {
  const rows: Row[] = [];

  for (const type of DOMAIN_RR_TYPES) {
    const query = data.queries.get(type);
    if (!query) continue;

    const records = dnsRecordsOfType(query, type);
    const values = records.slice(0, 16).map(dnsRecordValue);

    if (values.length) {
      rows.push({
        k: type,
        v: values.join(" | ") + (records.length > values.length ? ` … (+${records.length - values.length})` : ""),
      });
    } else if ((type === "A" || type === "AAAA") && query.records.some(record => record.type === DNS_TYPES.CNAME)) {
      const aliases = query.records
        .filter(record => record.type === DNS_TYPES.CNAME)
        .map(record => record.data.replace(/\.$/, ""));
      rows.push({ k: type, v: `CNAME: ${uniq(aliases).join(", ")}` });
    } else {
      rows.push({ k: type, v: dnsQueryStatus(query) });
    }
  }

  const nsQuery = data.queries.get("NS");
  const nameservers = nsQuery
    ? dnsRecordsOfType(nsQuery, "NS").map(record => record.data.replace(/\.$/, ""))
    : [];

  if (nameservers.length) {
    facts.nameservers = uniq(nameservers);
    facts.dnsProvider = detectDnsProvider(facts.nameservers);
  }

  const mxQuery = data.queries.get("MX");
  const mxRecords = mxQuery ? dnsRecordsOfType(mxQuery, "MX") : [];
  if (mxRecords.some(record => record.data.trim().endsWith(" ."))) {
    rows.push({ k: "MX", v: "Wykryto Null MX — domena deklaruje brak obsługi poczty przychodzącej" });
  }

  if (data.resolvedIps.length) {
    facts.resolvedIps = data.resolvedIps;
    facts.ip ||= data.resolvedIps[0];
    rows.push({ k: "Adresy A/AAAA", v: data.resolvedIps.join(", ") });
  } else {
    facts.resolvedIps = [];
    rows.push({ k: "Adresy A/AAAA", v: "Brak adresu zwróconego przez sprawdzone resolvery" });
  }

  if (data.cnameChain.length) {
    rows.push({ k: "Łańcuch CNAME", v: data.cnameChain.join(" → ") });
  }

  const targetRows = data.hostLookups.map(lookup =>
    `${lookup.role} ${lookup.name} → ${lookup.ips.length ? lookup.ips.join(", ") : lookup.status}`
  );

  if (targetRows.length) {
    rows.push({ k: "Adresy hostów MX/NS", v: targetRows.join(" · ") });
  }

  const srvRecords = data.srvQueries.flatMap(query =>
    dnsRecordsOfType(query, "SRV").map(record => `${query.name}: ${dnsRecordValue(record)}`)
  );

  rows.push({
    k: "SRV",
    v: srvRecords.length
      ? srvRecords.join(" · ")
      : `Brak rekordów w ${data.srvQueries.length} sprawdzonych nazwach SRV`,
  });

  const tlsaRecords = data.tlsaQueries.flatMap(query =>
    dnsRecordsOfType(query, "TLSA").map(record => `${query.name}: ${dnsRecordValue(record)}`)
  );

  rows.push({
    k: "TLSA",
    v: tlsaRecords.length
      ? tlsaRecords.join(" · ")
      : `Brak rekordów w ${data.tlsaQueries.length} sprawdzonych nazwach TLSA`,
  });

  const dnssecQueries = [
    data.queries.get("DS"),
    data.queries.get("DNSKEY"),
    data.queries.get("A"),
    data.queries.get("AAAA"),
  ].filter((query): query is DnsQuery => Boolean(query));

  const hasAd = dnssecQueries.some(query => query.responses.some(response => response.ad));
  const hasDs = Boolean(data.queries.get("DS")?.records.some(record => record.type === DNS_TYPES.DS));
  const hasDnskey = Boolean(data.queries.get("DNSKEY")?.records.some(record => record.type === DNS_TYPES.DNSKEY));

  facts.dnssecStatus = hasAd
    ? "Resolver zwrócił AD — odpowiedź została zwalidowana przez resolver"
    : hasDs || hasDnskey
      ? "Znaleziono DS/DNSKEY; brak flagi AD w odpowiedzi"
      : "Brak potwierdzenia DNSSEC w odpowiedzi resolvera";

  rows.push({
    k: "DNSSEC",
    v: `${facts.dnssecStatus}; DS: ${hasDs ? "tak" : "nie"}; DNSKEY: ${hasDnskey ? "tak" : "nie"}`,
  });

  rows.push({
    k: "Odpowiedzi resolverów A/AAAA",
    v: dnsResolverSummary([
      data.queries.get("A"),
      data.queries.get("AAAA"),
    ].filter((query): query is DnsQuery => Boolean(query))),
  });

  rows.push({
    k: "Interpretacja",
    v: "Odpowiedź DNS potwierdza rekord widoczny dla resolvera; nie sprawdza dostępności usługi TCP/HTTP.",
  });

  facts.dnsRecords = data.records;
  facts.dnsRecordCount = data.records.length;

  out.push({ title: "🌐 DNS — rekordy i aktualne odpowiedzi", rows });
}

async function probeGeo(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const sourceRows: Card[] = [];
  const encoded = encodeURIComponent(ip);

  const jobs: Array<Promise<void>> = [
    (async () => {
      const data = await getJson(`https://ipapi.co/${encoded}/json/`);
      if (!data || data.error) return;

      ingestGeo(facts, {
        city: data.city,
        region: data.region,
        countryCode: data.country_code,
        countryName: data.country_name,
        lat: data.latitude,
        lon: data.longitude,
        timezone: data.timezone,
        postal: data.postal,
        continent: data.continent_code,
        asn: data.asn,
        org: data.org,
      });

      sourceRows.push({
        title: "ipapi.co — geolokalizacja",
        rows: [
          { k: "IP", v: dash(data.ip) },
          { k: "Miasto", v: dash(data.city) },
          { k: "Region", v: dash(data.region) },
          { k: "Kraj", v: countryLabel(data.country_code, data.country_name) || "—" },
          { k: "Kod pocztowy", v: dash(data.postal) },
          { k: "Lat/Lon", v: `${dash(data.latitude)}, ${dash(data.longitude)}` },
          { k: "Strefa czasowa", v: dash(data.timezone) },
          { k: "ASN", v: dash(data.asn) },
          { k: "Organizacja", v: dash(data.org) },
          { k: "Waluta", v: dash(data.currency) },
          { k: "Języki", v: dash(data.languages) },
        ],
      });
    })(),
    (async () => {
      const data = await getJson(`https://ipwho.is/${encoded}`);
      if (!data || data.success === false) return;

      ingestGeo(facts, {
        city: data.city,
        region: data.region,
        countryCode: data.country_code,
        countryName: data.country,
        lat: data.latitude,
        lon: data.longitude,
        timezone: data.timezone?.id || data.timezone,
        continent: data.continent,
        asn: data.connection?.asn,
        org: data.connection?.org,
        isp: data.connection?.isp,
      });

      sourceRows.push({
        title: "ipwho.is",
        rows: [
          { k: "IP", v: dash(data.ip) },
          { k: "Typ", v: dash(data.type) },
          { k: "Kontynent", v: dash(data.continent) },
          { k: "Kraj", v: countryLabel(data.country_code, data.country) || "—" },
          { k: "Region", v: dash(data.region) },
          { k: "Miasto", v: dash(data.city) },
          { k: "Lat/Lon", v: `${dash(data.latitude)}, ${dash(data.longitude)}` },
          { k: "Flaga", v: dash(data.flag?.emoji) },
          { k: "EU", v: String(data.is_eu ?? "—") },
          { k: "ASN", v: dash(data.connection?.asn) },
          { k: "Organizacja", v: dash(data.connection?.org) },
          { k: "ISP", v: dash(data.connection?.isp) },
          { k: "Domena", v: dash(data.connection?.domain) },
        ],
      });
    })(),
    (async () => {
      const data = await getJson(`https://ipinfo.io/${encoded}/json`);
      if (!data?.ip && !data?.city && !data?.org) return;

      const location = String(data.loc || "").split(",");
      const lat = asNum(location[0]);
      const lon = asNum(location[1]);

      ingestGeo(facts, {
        city: data.city,
        region: data.region,
        countryCode: data.country,
        countryName: data.country,
        lat,
        lon,
        timezone: data.timezone,
        postal: data.postal,
        asn: extractAsn(data.org),
        org: data.org,
        isp: data.org,
      });

      if (data.hostname) setIfEmpty(facts, "ptr", asStr(data.hostname));

      sourceRows.push({
        title: "ipinfo.io",
        rows: [
          { k: "IP", v: dash(data.ip) },
          { k: "Miasto", v: dash(data.city) },
          { k: "Region", v: dash(data.region) },
          { k: "Kraj", v: countryLabel(data.country) || "—" },
          { k: "Lokalizacja", v: dash(data.loc) },
          { k: "Organizacja", v: dash(data.org) },
          { k: "Hostname", v: dash(data.hostname) },
          { k: "Strefa czasowa", v: dash(data.timezone) },
        ],
      });
    })(),
    (async () => {
      const data = await getJson(`https://api.db-ip.com/v2/free/${encoded}`);
      if (!data) return;

      ingestGeo(facts, {
        city: data.city,
        region: data.stateProv,
        countryCode: data.countryCode,
        countryName: data.countryName,
        continent: data.continentName,
        postal: data.zipCode,
      });

      sourceRows.push({
        title: "db-ip.com",
        rows: [
          { k: "IP", v: dash(data.ipAddress) },
          { k: "Kraj", v: countryLabel(data.countryCode, data.countryName) || "—" },
          { k: "Region", v: dash(data.stateProv) },
          { k: "Miasto", v: dash(data.city) },
          { k: "Kontynent", v: dash(data.continentName) },
          { k: "Kod pocztowy", v: dash(data.zipCode) },
        ],
      });
    })(),
    (async () => {
      const data = await getJson(`https://freeipapi.com/api/json/${encoded}`);
      if (!data) return;

      ingestGeo(facts, {
        city: data.cityName,
        region: data.regionName,
        countryCode: data.countryCode,
        countryName: data.countryName,
        lat: data.latitude,
        lon: data.longitude,
        timezone: data.timeZone,
        asn: data.asn,
        org: data.asnOrganization,
      });

      sourceRows.push({
        title: "freeipapi.com",
        rows: [
          { k: "IP", v: dash(data.ipAddress) },
          { k: "Kraj", v: countryLabel(data.countryCode, data.countryName) || "—" },
          { k: "Region", v: dash(data.regionName) },
          { k: "Miasto", v: dash(data.cityName) },
          { k: "Lat/Lon", v: `${dash(data.latitude)}, ${dash(data.longitude)}` },
          { k: "ASN", v: dash(data.asn) },
          { k: "Organizacja ASN", v: dash(data.asnOrganization) },
        ],
      });
    })(),
    (async () => {
      const data = await getJson(`https://api.seeip.org/geoip/${encoded}`);
      if (!data) return;

      ingestGeo(facts, {
        city: data.city,
        region: data.region,
        countryCode: data.country_code,
        countryName: data.country,
        lat: data.latitude,
        lon: data.longitude,
        timezone: data.timezone,
        asn: data.asn,
        org: data.organization,
      });

      sourceRows.push({
        title: "seeip.org",
        rows: [
          { k: "IP", v: dash(data.ip) },
          { k: "Kraj", v: countryLabel(data.country_code, data.country) || "—" },
          { k: "Region", v: dash(data.region) },
          { k: "Miasto", v: dash(data.city) },
          { k: "Lat/Lon", v: `${dash(data.latitude)}, ${dash(data.longitude)}` },
          { k: "Organizacja", v: dash(data.organization) },
        ],
      });
    })(),
    (async () => {
      const data = await getJson(`https://get.geojs.io/v1/ip/geo/${encoded}.json`);
      if (!data) return;

      ingestGeo(facts, {
        city: data.city,
        region: data.region,
        countryCode: data.country_code,
        countryName: data.country,
        lat: data.latitude,
        lon: data.longitude,
        timezone: data.timezone,
        org: data.organization,
        isp: data.organization,
      });

      sourceRows.push({
        title: "GeoJS",
        rows: [
          { k: "IP", v: dash(data.ip) },
          { k: "Kraj", v: countryLabel(data.country_code, data.country) || "—" },
          { k: "Region", v: dash(data.region) },
          { k: "Miasto", v: dash(data.city) },
          { k: "Lat/Lon", v: `${dash(data.latitude)}, ${dash(data.longitude)}` },
          { k: "Organizacja", v: dash(data.organization) },
          { k: "Strefa czasowa", v: dash(data.timezone) },
        ],
      });
    })(),
    (async () => {
      const data = await getJson(`https://ipwhois.app/json/${encoded}`);
      if (!data || data.success === false) return;

      ingestGeo(facts, {
        city: data.city,
        region: data.region,
        countryCode: data.country_code,
        countryName: data.country,
        lat: data.latitude,
        lon: data.longitude,
        timezone: data.timezone,
        asn: data.asn,
        org: data.org,
        isp: data.isp,
      });

      sourceRows.push({
        title: "ipwhois.app",
        rows: [
          { k: "IP", v: dash(data.ip) },
          { k: "Kraj", v: countryLabel(data.country_code, data.country) || "—" },
          { k: "Region", v: dash(data.region) },
          { k: "Miasto", v: dash(data.city) },
          { k: "ISP", v: dash(data.isp) },
          { k: "Organizacja", v: dash(data.org) },
          { k: "ASN", v: dash(data.asn) },
        ],
      });
    })(),
  ];

  await Promise.allSettled(jobs);

  const country = consensus(facts._countryVotes);
  const asn = consensus(facts._asnVotes);
  const city = consensus(facts._cityVotes);

  out.push({
    title: "🌍 Geolokalizacja — konsensus",
    rows: [
      { k: "Źródła geo", v: String(facts._geoSources || 0) },
      { k: "Kraj", v: country.top ? `${countryLabel(country.top)} (${country.count}/${country.total})` : "—" },
      { k: "Inne kraje", v: country.others.slice(0, 5).map(([code, count]) => `${code} (${count})`).join(", ") || "—" },
      { k: "Miasto", v: city.top ? `${city.top} (${city.count}/${city.total})` : dash(facts.city) },
      { k: "Region", v: dash(facts.region) },
      { k: "Kontynent", v: dash(facts.continent) },
      { k: "Lat/Lon", v: facts.lat !== undefined && facts.lon !== undefined ? `${facts.lat}, ${facts.lon}` : "—" },
      { k: "Strefa czasowa", v: dash(facts.timezone) },
      { k: "Kod pocztowy", v: dash(facts.postal) },
      { k: "ASN", v: asn.top ? `AS${asn.top} (${asn.count}/${asn.total})` : dash(facts.asn) },
      { k: "Organizacja / ISP", v: [facts.asnName || facts.org, facts.isp].filter(Boolean).join(" · ") || "—" },
    ],
  });

  if (facts.lat !== undefined && facts.lon !== undefined) {
    const latitude = facts.lat;
    const longitude = facts.lon;
    const bbox = `${longitude - 0.5},${latitude - 0.5},${longitude + 0.5},${latitude + 0.5}`;
    out.push({
      title: "Mapa",
      rows: [{
        k: "OpenStreetMap",
        v: `<iframe loading="lazy" referrerpolicy="no-referrer" src="https://www.openstreetmap.org/export/embed.html?bbox=${bbox}&layer=mapnik&marker=${latitude},${longitude}"></iframe>`,
      }],
    });
  }

  out.push(...sourceRows);
}

function findRegistrar(entities: any[] | undefined): string | undefined {
  for (const entity of entities || []) {
    if ((entity.roles || []).includes("registrar")) {
      const vcard = entity?.vcardArray?.[1];
      const entry = Array.isArray(vcard)
        ? vcard.find((item: any) => Array.isArray(item) && item[0] === "fn")
        : undefined;
      if (entry?.[3]) return String(entry[3]);
    }

    const nested = findRegistrar(entity.entities);
    if (nested) return nested;
  }

  return undefined;
}

async function probeRdap(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const data = await getJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`);

  if (data) {
    const rows: Row[] = [];

    if (data.handle) {
      rows.push({ k: "Handle", v: String(data.handle) });
      facts.rdapHandle = String(data.handle);
    }
    if (data.name) {
      rows.push({ k: "Nazwa", v: String(data.name) });
      facts.rdapName = String(data.name);
    }
    if (data.type) {
      rows.push({ k: "Typ", v: String(data.type) });
      facts.rdapType = String(data.type);
    }
    if (data.startAddress) {
      rows.push({ k: "Zakres od", v: String(data.startAddress) });
      facts.ipRangeStart = String(data.startAddress);
    }
    if (data.endAddress) {
      rows.push({ k: "Zakres do", v: String(data.endAddress) });
      facts.ipRangeEnd = String(data.endAddress);
    }
    if (data.country) {
      rows.push({ k: "Kraj", v: countryLabel(data.country) || String(data.country) });
      voteCountry(facts, data.country);
    }

    const cidrs = Array.isArray(data.cidr0_cidrs)
      ? data.cidr0_cidrs.map((item: any) =>
          `${item.v4prefix || item.v6prefix}/${item.length}`
        )
      : [];

    if (cidrs.length) {
      rows.push({ k: "CIDR", v: cidrs.join(", ") });
      setIfEmpty(facts, "networkCidr", cidrs[0]);
    }

    const entities = (data.entities || []).map((entity: any) => {
      const roles = (entity.roles || []).join("/");
      return `${entity.handle || "?"}${roles ? ` [${roles}]` : ""}`;
    });

    if (entities.length) rows.push({ k: "Encje", v: entities.join(", ") });

    for (const event of data.events || []) {
      if (event.eventAction) {
        rows.push({
          k: String(event.eventAction),
          v: String(event.eventDate || ""),
        });
      }
    }

    const remarks = (data.remarks || [])
      .flatMap((remark: any) => remark.description || [])
      .filter(Boolean);

    if (remarks.length) rows.push({ k: "Uwagi", v: remarks.slice(0, 5).join(" · ") });
    if (rows.length) out.push({ title: "RDAP / WHOIS — IP", rows });
  }

  const ripe = await getJson(
    `https://stat.ripe.net/data/whois/data.json?resource=${encodeURIComponent(ip)}`
  );

  const records: any[] = ripe?.data?.records || [];
  const rows: Row[] = [];

  for (const block of records) {
    for (const record of block || []) {
      const key = record.key ?? record.type ?? "info";
      const value = Array.isArray(record.value)
        ? record.value.join(", ")
        : record.value ?? "";

      if (!value) continue;

      rows.push({ k: String(key), v: String(value) });

      if (String(key).toLowerCase() === "netname") {
        setIfEmpty(facts, "rdapName", String(value));
      }
      if (String(key).toLowerCase() === "country") voteCountry(facts, value);
      if (String(key).toLowerCase().includes("abuse")) {
        facts.abuse = uniq([...(facts.abuse || []), String(value)]);
      }
    }
  }

  if (rows.length) out.push({ title: "RIPE Stat WHOIS — IP", rows: rows.slice(0, 40) });
}

async function probeIp2c(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const text = await getText(`https://ip2c.org/${encodeURIComponent(ip)}`);
  if (!text) return;

  const parts = text.trim().split(";");
  if (parts[0] !== "1") return;

  voteCountry(facts, parts[1], parts[3]);

  out.push({
    title: "ip2c.org",
    rows: [
      { k: "Kod ISO-2", v: dash(parts[1]) },
      { k: "Kod ISO-3", v: dash(parts[2]) },
      { k: "Nazwa kraju", v: dash(parts[3]) },
    ],
  });
}

async function probeShodan(ip: string, facts: Facts, out: Card[]): Promise<void> {
  try {
    const response = await fetchWithTimeout(
      `https://internetdb.shodan.io/${encodeURIComponent(ip)}`
    );

    if (response.status === 404) {
      out.push({
        title: "Shodan InternetDB",
        rows: [{ k: "Info", v: "Brak wpisu w Shodan InternetDB" }],
      });
      return;
    }

    if (!response.ok) return;

    const data = await response.json();
    const ports: number[] = Array.isArray(data.ports)
      ? uniq(
          data.ports
            .map(Number)
            .filter((port: number) => Number.isInteger(port) && port > 0 && port <= 65535)
        ).sort((a: number, b: number) => a - b)
      : [];

    const vulnerabilities: string[] = Array.isArray(data.vulns)
      ? uniq(data.vulns.map((item: unknown) => String(item).toUpperCase()))
      : [];

    const hostnames: string[] = Array.isArray(data.hostnames)
      ? uniq(data.hostnames.map(String))
      : [];

    const cpes: string[] = Array.isArray(data.cpes)
      ? uniq(data.cpes.map(String))
      : [];

    const tags: string[] = Array.isArray(data.tags)
      ? data.tags.map(String)
      : [];

    out.push({
      title: "Shodan InternetDB",
      rows: [
        { k: "Porty", v: ports.join(", ") || "—" },
        { k: "Hostnames", v: hostnames.join(", ") || "—" },
        { k: "Tagi", v: tags.join(", ") || "—" },
        { k: "CVE", v: vulnerabilities.join(", ") || "—" },
        { k: "CPE", v: cpes.join(", ") || "—" },
      ],
    });

    if (ports.length) {
      facts.openPorts = uniq([...(facts.openPorts || []), ...ports]).sort((a, b) => a - b);
    }
    if (vulnerabilities.length) {
      facts.cves = uniq([...(facts.cves || []), ...vulnerabilities]);
      addRisk(facts, `CVE×${facts.cves.length}`);
    }
    if (hostnames.length) {
      facts.hostnames = uniq([...(facts.hostnames || []), ...hostnames]);
      setIfEmpty(facts, "ptr", hostnames[0]);
    }
    if (cpes.length) facts.cpes = uniq([...(facts.cpes || []), ...cpes]);
  } catch {}
}

async function probeTorExit(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const text = await getText("https://check.torproject.org/torbulkexitlist");
  if (!text) return;

  const isExit = text.split(/\r?\n/).some(line => line.trim() === ip);
  if (isExit) addRisk(facts, "Tor exit");

  out.push({
    title: "Tor Exit Node",
    rows: [{ k: "Czy IP jest exit node", v: isExit ? "🔴 Tak" : "✅ Nie znaleziono" }],
  });
}

async function addRipeIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const encoded = encodeURIComponent(ip);
  const response = await getJson(
    `https://stat.ripe.net/data/prefix-overview/data.json?resource=${encoded}`
  );

  if (!response?.data) return;

  const data = response.data;
  const asns: any[] = Array.isArray(data.asns) ? data.asns : [];
  const prefix = String(data.resource || "");

  if (prefix) setIfEmpty(facts, "prefix", prefix);

  if (asns[0]?.asn) {
    voteAsn(facts, asns[0].asn);
    if (asns[0].holder) setIfEmpty(facts, "asnName", String(asns[0].holder));
  }

  const rir = data.block
    ? `${data.block.resource || ""} — ${data.block.desc || data.block.name || ""}`.trim()
    : "—";

  out.push({
    title: "RIPEstat — prefix / ASN",
    rows: [
      { k: "Prefix", v: prefix || "—" },
      { k: "Ogłoszony", v: String(data.announced ?? "—") },
      {
        k: "ASN",
        v: asns.map((item: any) => `AS${item.asn} ${item.holder || ""}`.trim()).join(", ") || "—",
      },
      { k: "Blok RIR", v: rir || "—" },
      { k: "Powiązane prefiksy", v: String(data.actual_num_related ?? data.related_prefixes?.length ?? "—") },
    ],
  });

  const asn = asns[0]?.asn;
  if (!asn) return;

  const [routing, overview, neighbours, abuse, rpki] = await Promise.all([
    getJson(`https://stat.ripe.net/data/routing-status/data.json?resource=${encodeURIComponent(prefix || ip)}`),
    getJson(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${asn}`),
    getJson(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS${asn}`),
    getJson(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${encoded}`),
    prefix
      ? getJson(`https://stat.ripe.net/data/rpki-validation/data.json?resource=AS${asn}&prefix=${encodeURIComponent(prefix)}`)
      : Promise.resolve(null),
  ]);

  const routingData = routing?.data;
  if (routingData) {
    const visibility4 = routingData.visibility?.v4;
    const visibility6 = routingData.visibility?.v6;

    out.push({
      title: "RIPEstat — status routingu",
      rows: [
        { k: "Prefix", v: routingData.resource || prefix || "—" },
        {
          k: "Pierwsze ogłoszenie",
          v: routingData.first_seen
            ? `${routingData.first_seen.prefix} / AS${routingData.first_seen.origin} / ${routingData.first_seen.time}`
            : "—",
        },
        {
          k: "Ostatnio widziany",
          v: routingData.last_seen
            ? `${routingData.last_seen.prefix} / AS${routingData.last_seen.origin} / ${routingData.last_seen.time}`
            : "—",
        },
        {
          k: "Widoczność v4",
          v: visibility4
            ? `${visibility4.ris_peers_seeing}/${visibility4.total_ris_peers} peers RIS`
            : "—",
        },
        {
          k: "Widoczność v6",
          v: visibility6
            ? `${visibility6.ris_peers_seeing}/${visibility6.total_ris_peers} peers RIS`
            : "—",
        },
        {
          k: "Origins",
          v: (routingData.origins || []).map((item: any) => `AS${item.origin}`).join(", ") || "—",
        },
      ],
    });
  }

  const overviewData = overview?.data;
  if (overviewData) {
    if (overviewData.holder) setIfEmpty(facts, "asnName", String(overviewData.holder));

    out.push({
      title: "RIPEstat — ASN",
      rows: [
        { k: "ASN", v: `AS${overviewData.resource || asn}` },
        { k: "Holder", v: overviewData.holder || "—" },
        { k: "Ogłoszony", v: String(overviewData.announced ?? "—") },
        {
          k: "Blok",
          v: overviewData.block
            ? `${overviewData.block.resource || ""} — ${overviewData.block.name || overviewData.block.desc || ""}`
            : "—",
        },
      ],
    });
  }

  const neighbourData = neighbours?.data;
  if (neighbourData) {
    const counts = neighbourData.neighbour_counts || {};
    const topNeighbours = (neighbourData.neighbours || [])
      .slice()
      .sort((a: any, b: any) =>
        (b.power || 0) - (a.power || 0) || (b.v4_peers || 0) - (a.v4_peers || 0)
      )
      .slice(0, 10)
      .map((item: any) =>
        `AS${item.asn} (${item.type || "sąsiad"}, ${item.v4_peers || 0} v4 peers)`
      );

    out.push({
      title: "RIPEstat — sąsiedzi ASN",
      rows: [
        { k: "Left / Right", v: `${counts.left ?? "—"} / ${counts.right ?? "—"}` },
        { k: "Unikalni", v: String(counts.unique ?? "—") },
        { k: "Niepewni", v: String(counts.uncertain ?? "—") },
        { k: "Top sąsiedzi", v: topNeighbours.join(", ") || "—" },
      ],
    });
  }

  const abuseContacts: string[] = Array.isArray(abuse?.data?.abuse_contacts)
    ? abuse.data.abuse_contacts.map(String)
    : [];

  if (abuseContacts.length) {
    facts.abuse = uniq([...(facts.abuse || []), ...abuseContacts]);

    out.push({
      title: "RIPEstat — kontakty abuse",
      rows: [
        { k: "RIR", v: abuse.data.authoritative_rir || "—" },
        { k: "E-mail", v: abuseContacts.join(", ") },
      ],
    });
  }

  const rpkiData = rpki?.data;
  if (rpkiData) {
    const roas = (rpkiData.validating_roas || []).map((item: any) =>
      `${item.prefix} (AS${item.origin}, max ${item.max_length ?? "—"})`
    );

    out.push({
      title: "RIPEstat — RPKI",
      rows: [
        { k: "Status", v: rpkiData.status || "—" },
        { k: "Walidator", v: rpkiData.validator || "—" },
        { k: "ROA", v: roas.join(", ") || "—" },
      ],
    });
  }
}

async function addCymruIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const queryName = cymruOriginName(ip);
  if (!queryName) return;

  const originQuery = await queryDns(queryName, "TXT");
  const rawOrigin = dnsTxtValues(originQuery)[0];
  if (!rawOrigin) return;

  const [asn, prefix, country, rir, date] = rawOrigin.split("|").map(value => value.trim());
  voteAsn(facts, asn);
  if (prefix) setIfEmpty(facts, "prefix", prefix);
  if (rir) setIfEmpty(facts, "rir", rir.toUpperCase());
  voteCountry(facts, country);

  out.push({
    title: "Team Cymru — pochodzenie ASN",
    rows: [
      { k: "ASN", v: asn ? `AS${asn}` : "—" },
      { k: "Prefix", v: prefix || "—" },
      { k: "Kraj", v: countryLabel(country) || country || "—" },
      { k: "Rejestr", v: rir ? rir.toUpperCase() : "—" },
      { k: "Przydział", v: date || "—" },
    ],
  });

  if (!asn) return;

  const asnQuery = await queryDns(`AS${asn}.asn.cymru.com`, "TXT");
  const rawAsn = dnsTxtValues(asnQuery)[0];
  if (!rawAsn) return;

  const [asnNumberValue, asnCountry, asnRir, asnDate, name] =
    rawAsn.split("|").map(value => value.trim());

  if (name) setIfEmpty(facts, "asnName", name);

  out.push({
    title: "Team Cymru — ASN",
    rows: [
      { k: "ASN", v: asnNumberValue ? `AS${asnNumberValue}` : "—" },
      { k: "Nazwa", v: name || "—" },
      { k: "Kraj", v: countryLabel(asnCountry) || asnCountry || "—" },
      { k: "Rejestr", v: asnRir ? asnRir.toUpperCase() : "—" },
      { k: "Przydział", v: asnDate || "—" },
    ],
  });
}

async function addIpGuideIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const data = await getJson(`https://ip.guide/${encodeURIComponent(ip)}`);
  if (!data) return;

  const network = data.network || {};
  const autonomousSystem = network.autonomous_system || {};
  const location = data.location || {};

  voteAsn(facts, autonomousSystem.asn);
  if (autonomousSystem.organization) {
    setIfEmpty(facts, "asnName", String(autonomousSystem.organization));
  }
  if (network.cidr) {
    setIfEmpty(facts, "networkCidr", String(network.cidr));
    setIfEmpty(facts, "prefix", String(network.cidr));
  }
  if (autonomousSystem.rir) {
    setIfEmpty(facts, "rir", String(autonomousSystem.rir).toUpperCase());
  }

  voteCountry(facts, autonomousSystem.country || location.country, location.country);
  voteCity(facts, location.city);

  if (location.timezone) setIfEmpty(facts, "timezone", String(location.timezone));

  const latitude = asNum(location.latitude);
  const longitude = asNum(location.longitude);

  if (
    facts.lat === undefined &&
    latitude !== undefined &&
    longitude !== undefined &&
    latitude >= -90 &&
    latitude <= 90 &&
    longitude >= -180 &&
    longitude <= 180
  ) {
    facts.lat = latitude;
    facts.lon = longitude;
  }

  out.push({
    title: "ip.guide — sieć / ASN",
    rows: [
      { k: "Sieć CIDR", v: network.cidr || "—" },
      {
        k: "Zakres hostów",
        v: network.hosts ? `${network.hosts.start} – ${network.hosts.end}` : "—",
      },
      { k: "ASN", v: autonomousSystem.asn ? `AS${autonomousSystem.asn}` : "—" },
      { k: "Nazwa ASN", v: autonomousSystem.name || "—" },
      { k: "Organizacja", v: autonomousSystem.organization || "—" },
      {
        k: "Kraj ASN / RIR",
        v: [autonomousSystem.country, autonomousSystem.rir].filter(Boolean).join(" / ") || "—",
      },
      { k: "Lokalizacja", v: [location.city, location.country].filter(Boolean).join(", ") || "—" },
      { k: "Strefa czasowa", v: location.timezone || "—" },
      {
        k: "Lat/Lon",
        v: latitude !== undefined && longitude !== undefined ? `${latitude}, ${longitude}` : "—",
      },
    ],
  });
}

async function addRipeHierarchyIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const [networkInfo, hierarchy] = await Promise.all([
    getJson(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`),
    getJson(`https://stat.ripe.net/data/address-space-hierarchy/data.json?resource=${encodeURIComponent(ip)}`),
  ]);

  const network = networkInfo?.data;
  const addressHierarchy = hierarchy?.data;
  if (!network && !addressHierarchy) return;

  const rows: Row[] = [];

  if (network?.prefix) {
    rows.push({ k: "Prefix", v: String(network.prefix) });
    setIfEmpty(facts, "prefix", String(network.prefix));
    setIfEmpty(facts, "networkCidr", String(network.prefix));
  }

  if (Array.isArray(network?.asns) && network.asns.length) {
    rows.push({ k: "ASN", v: network.asns.map((asn: string) => `AS${asn}`).join(", ") });
    voteAsn(facts, network.asns[0]);
  }

  if (addressHierarchy?.rir) {
    const rir = String(addressHierarchy.rir).toUpperCase();
    rows.push({ k: "RIR", v: rir });
    setIfEmpty(facts, "rir", rir);
  }

  const lessSpecific = Array.isArray(addressHierarchy?.less_specific)
    ? addressHierarchy.less_specific[0]
    : undefined;

  if (lessSpecific) {
    const allocation = lessSpecific.inetnum || lessSpecific.resource || "";
    const name = lessSpecific.netname || "";
    const description = Array.isArray(lessSpecific.descr)
      ? lessSpecific.descr.join(" ")
      : lessSpecific.descr || "";

    if (allocation) rows.push({ k: "Alokacja", v: String(allocation) });
    if (name) rows.push({ k: "Nazwa alokacji", v: String(name) });
    if (description) rows.push({ k: "Opis alokacji", v: String(description).slice(0, 300) });
    if (lessSpecific.country) {
      rows.push({ k: "Kraj alokacji", v: String(lessSpecific.country) });
      voteCountry(facts, lessSpecific.country);
    }
    if (lessSpecific.org) rows.push({ k: "Organizacja", v: String(lessSpecific.org) });

    facts.allocation ||= String(allocation || "");
    facts.allocationName ||= String(name || "");
  }

  const exact = Array.isArray(addressHierarchy?.exact) ? addressHierarchy.exact : [];
  if (exact.length) {
    rows.push({
      k: "Dokładne wpisy",
      v: exact.slice(0, 6).map((item: any) =>
        `${item.inetnum || item.resource || ""} ${item.netname || ""}`.trim()
      ).join(" · "),
    });
  }

  const moreSpecific = Array.isArray(addressHierarchy?.more_specific)
    ? addressHierarchy.more_specific
    : [];

  if (moreSpecific.length) {
    rows.push({
      k: "Bardziej szczegółowe prefiksy",
      v: moreSpecific.slice(0, 12)
        .map((item: any) => item.inetnum || item.resource || "")
        .filter(Boolean)
        .join(", "),
    });
  }

  if (rows.length) {
    out.push({ title: "RIPE — hierarchia / alokacja adresów", rows });
  }
}

async function addRoutingHistoryIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const resource = facts.prefix || facts.networkCidr || ip;
  const response = await getJson(
    `https://stat.ripe.net/data/routing-history/data.json?resource=${encodeURIComponent(resource)}&max_rows=20`
  );

  const data = response?.data;
  if (!Array.isArray(data?.by_origin) || !data.by_origin.length) return;

  const origins = uniq(data.by_origin.map((item: any) => `AS${item.origin}`));
  let firstSeen = "";
  let lastSeen = "";

  for (const origin of data.by_origin) {
    for (const prefix of origin.prefixes || []) {
      for (const timeline of prefix.timelines || []) {
        if (timeline.starttime && (!firstSeen || timeline.starttime < firstSeen)) {
          firstSeen = timeline.starttime;
        }
        if (timeline.endtime && (!lastSeen || timeline.endtime > lastSeen)) {
          lastSeen = timeline.endtime;
        }
      }
    }
  }

  const routes = data.by_origin.slice(0, 10).map((origin: any) => {
    const prefix = origin.prefixes?.[0];
    return `AS${origin.origin}${prefix?.prefix ? ` ${prefix.prefix}` : ""} (${(origin.prefixes || []).length} pref.)`;
  });

  facts.bgpOrigins = origins;
  facts.bgpMoas = origins.length > 1;

  out.push({
    title: "RIPEstat — historia routingu BGP",
    rows: [
      { k: "Prefix", v: data.resource || resource },
      { k: "Originy", v: origins.join(", ") || "—" },
      { k: "Liczba originów", v: String(origins.length) },
      { k: "MOAS w historii", v: origins.length > 1 ? `Tak — ${origins.join(", ")}` : "Nie wykryto" },
      { k: "Pierwsze ogłoszenie", v: firstSeen || "—" },
      { k: "Ostatnie ogłoszenie", v: lastSeen || "—" },
      { k: "Trasy", v: routes.join(" · ") || "—" },
    ],
  });
}

async function addBgpViewIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const response = await getJson(`https://api.bgpview.io/ip/${encodeURIComponent(ip)}`);
  if (response?.status !== "ok" || !response.data) return;

  const prefixes: any[] = Array.isArray(response.data.prefixes)
    ? response.data.prefixes
    : [];

  if (!prefixes.length) return;

  const prefix = prefixes[0];
  if (prefix.asn?.asn) voteAsn(facts, prefix.asn.asn);
  if (prefix.asn?.description) setIfEmpty(facts, "asnName", String(prefix.asn.description));
  if (prefix.prefix) setIfEmpty(facts, "prefix", String(prefix.prefix));

  const rir = response.data.rir_allocation?.rir_name;
  if (rir) setIfEmpty(facts, "rir", String(rir).toUpperCase());

  const rows: Row[] = [
    { k: "Prefix", v: prefix.prefix || "—" },
    { k: "Nazwa prefixu", v: prefix.description || "—" },
    {
      k: "ASN",
      v: prefix.asn?.asn
        ? `AS${prefix.asn.asn} ${prefix.asn.name || ""} ${prefix.asn.description || ""}`.trim()
        : "—",
    },
    { k: "RIR", v: rir || "—" },
    {
      k: "Alokacja RIR",
      v: response.data.rir_allocation
        ? `${response.data.rir_allocation.prefix || ""} ${response.data.rir_allocation.date_allocated || ""}`.trim()
        : "—",
    },
    { k: "Liczba prefiksów", v: String(prefixes.length) },
  ];

  if (prefix.asn?.asn) {
    const [upstreams, exchanges] = await Promise.all([
      getJson(`https://api.bgpview.io/asn/${prefix.asn.asn}/upstreams`),
      getJson(`https://api.bgpview.io/asn/${prefix.asn.asn}/ixs`),
    ]);

    const v4 = Array.isArray(upstreams?.data?.ipv4_upstreams)
      ? upstreams.data.ipv4_upstreams
      : [];
    const v6 = Array.isArray(upstreams?.data?.ipv6_upstreams)
      ? upstreams.data.ipv6_upstreams
      : [];

    if (v4.length) {
      rows.push({
        k: "Upstreams v4",
        v: v4.slice(0, 10).map((item: any) =>
          `AS${item.asn} (${item.name || item.description || ""})`
        ).join(", "),
      });
    }

    if (v6.length) {
      rows.push({
        k: "Upstreams v6",
        v: v6.slice(0, 10).map((item: any) =>
          `AS${item.asn} (${item.name || item.description || ""})`
        ).join(", "),
      });
    }

    const ixList = Array.isArray(exchanges?.data)
      ? exchanges.data
      : Array.isArray(exchanges?.data?.ixs)
        ? exchanges.data.ixs
        : [];

    if (ixList.length) {
      rows.push({
        k: "IX",
        v: ixList.slice(0, 15).map((item: any) => item.name).filter(Boolean).join(", "),
      });
      facts.peeringIx = Math.max(facts.peeringIx || 0, ixList.length);
    }
  }

  out.push({ title: "BGPView — prefix / upstreams / IX", rows });
}

async function addIpQueryIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const data = await getJson(`https://api.ipquery.io/${encodeURIComponent(ip)}`);
  if (!data) return;

  const risk = data.risk || {};
  const flags: string[] = [];

  if (risk.is_vpn) flags.push("VPN");
  if (risk.is_tor) flags.push("Tor");
  if (risk.is_proxy) flags.push("Proxy");
  if (risk.is_datacenter) flags.push("Datacenter");
  if (risk.is_mobile) flags.push("Mobile");

  addRisk(facts, ...flags);

  const riskScore = asNum(risk.risk_score);
  if (riskScore !== undefined) {
    facts.riskScore = Math.max(facts.riskScore || 0, riskScore);
  }

  voteAsn(facts, data.isp?.asn);
  voteCountry(facts, data.location?.country_code, data.location?.country);
  voteCity(facts, data.location?.city);

  out.push({
    title: "IPQuery — ryzyko / sieć",
    rows: [
      { k: "ISP", v: data.isp?.isp || data.isp?.org || "—" },
      { k: "ASN", v: dash(data.isp?.asn) },
      {
        k: "Kraj / miasto",
        v: [data.location?.country, data.location?.city].filter(Boolean).join(", ") || "—",
      },
      { k: "VPN", v: String(Boolean(risk.is_vpn)) },
      { k: "Tor", v: String(Boolean(risk.is_tor)) },
      { k: "Proxy", v: String(Boolean(risk.is_proxy)) },
      { k: "Datacenter", v: String(Boolean(risk.is_datacenter)) },
      { k: "Mobile", v: String(Boolean(risk.is_mobile)) },
      { k: "Risk score", v: String(risk.risk_score ?? "—") },
    ],
  });
}

async function addIpapiIsIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const data = await getJson(`https://api.ipapi.is/?q=${encodeURIComponent(ip)}`);
  if (!data) return;

  const asnData = data.asn && typeof data.asn === "object" ? data.asn : {};
  const company = data.company && typeof data.company === "object" ? data.company : {};

  voteAsn(facts, asnData.asn ?? data.asn);
  voteCountry(facts, asnData.country || data.country_code || data.country, data.country);
  voteCity(facts, data.city);

  if (data.timezone) setIfEmpty(facts, "timezone", String(data.timezone));
  if (data.hostname) setIfEmpty(facts, "ptr", String(data.hostname));

  if (data.is_bogon) addRisk(facts, "Bogon");
  if (data.is_tor) addRisk(facts, "Tor");
  if (data.is_proxy) addRisk(facts, "Proxy");
  if (data.is_vpn) addRisk(facts, "VPN");
  if (data.is_datacenter) addRisk(facts, "Datacenter");
  if (data.is_abuser) addRisk(facts, "Znany abuzer");

  const organization = company.name || asnData.org || data.organization || "—";

  out.push({
    title: "ipapi.is — host / organizacja",
    rows: [
      { k: "Hostname", v: data.hostname || "—" },
      { k: "Firma", v: organization },
      { k: "ASN", v: asnData.asn ? `AS${asnData.asn}` : dash(data.asn) },
      { k: "Prefix ASN", v: asnData.route || "—" },
      { k: "Kraj", v: countryLabel(asnData.country || data.country_code, data.country) || "—" },
      { k: "Bogon", v: String(data.is_bogon ?? "—") },
      { k: "Tor / Proxy / VPN", v: `${Boolean(data.is_tor)} / ${Boolean(data.is_proxy)} / ${Boolean(data.is_vpn)}` },
      { k: "Datacenter / Abuser", v: `${Boolean(data.is_datacenter)} / ${Boolean(data.is_abuser)}` },
    ],
  });
}

async function addOtxIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  if (!CONFIG.OTX_KEY) return;

  const kind = isIPv6(ip) ? "IPv6" : "IPv4";
  const base = `https://otx.alienvault.com/api/v1/indicators/${kind}/${encodeURIComponent(ip)}`;
  const headers = {
    "X-OTX-API-KEY": CONFIG.OTX_KEY,
    Accept: "application/json",
  };

  const data = await getJsonWithHeaders(`${base}/general`, headers);
  if (!data) return;

  const pulseInfo = data.pulse_info || {};
  const pulses: any[] = Array.isArray(pulseInfo.pulses) ? pulseInfo.pulses : [];
  const count = asNum(pulseInfo.count) ?? pulses.length;

  facts.otxPulses = Math.max(facts.otxPulses || 0, count);
  facts.otxReputation = asNum(data.reputation);

  const validation: string[] = Array.isArray(data.validation)
    ? data.validation.map((item: any) => item.message || item.name).filter(Boolean).map(String)
    : [];

  if (validation.some(value => /tor/i.test(value))) addRisk(facts, "Tor");

  const related = pulseInfo.related?.other || {};
  const malwareFamilies: string[] = Array.isArray(related.malware_families)
    ? related.malware_families.slice(0, 10).map(String)
    : [];
  const adversaries: string[] = Array.isArray(related.adversary)
    ? related.adversary.slice(0, 10).map(String)
    : [];
  const industries: string[] = Array.isArray(related.industries)
    ? related.industries.slice(0, 10).map(String)
    : [];

  const tags = new Set<string>();
  const pulseNames = pulses.slice(0, 8).map((pulse: any) => {
    if (Array.isArray(pulse.tags)) pulse.tags.forEach((tag: string) => tags.add(String(tag)));
    return pulse.name;
  }).filter(Boolean);

  const rows: Row[] = [
    { k: "Reputacja", v: String(data.reputation ?? "—") },
    { k: "Pulsy", v: String(count) },
    { k: "Walidacja", v: validation.join(", ") || "—" },
    { k: "Malware", v: malwareFamilies.join(", ") || "—" },
    { k: "Adwersarze", v: adversaries.join(", ") || "—" },
    { k: "Branże", v: industries.join(", ") || "—" },
    { k: "Tagi", v: Array.from(tags).slice(0, 20).join(", ") || "—" },
    { k: "Ostatnie pulsy", v: pulseNames.join(" · ").slice(0, 500) || "—" },
  ];

  const [passive, malware, urlList] = await Promise.all([
    getJsonWithHeaders(`${base}/passive_dns`, headers),
    getJsonWithHeaders(`${base}/malware`, headers),
    getJsonWithHeaders(`${base}/url_list`, headers),
  ]);

  if (Array.isArray(passive?.passive_dns) && passive.passive_dns.length) {
    rows.push({
      k: "Passive DNS",
      v: passive.passive_dns.slice(0, 20).map((item: any) =>
        `${item.hostname || "?"} → ${item.address || "?"}${item.first ? ` (${String(item.first).slice(0, 10)})` : ""}`
      ).join(" · "),
    });
  }

  if (Array.isArray(malware?.data) && malware.data.length) {
    rows.push({
      k: "Próbki malware",
      v: malware.data.slice(0, 10).map((item: any) => {
        const hash = String(item.hash || "").slice(0, 16);
        const detections = Array.isArray(item.detections) ? item.detections.slice(0, 3).join("/") : "";
        return `${hash}${detections ? ` [${detections}]` : ""}`;
      }).join(" · "),
    });
  }

  if (Array.isArray(urlList?.url_list) && urlList.url_list.length) {
    rows.push({
      k: "URL-e",
      v: urlList.url_list.slice(0, 10).map((item: any) => String(item.url || "")).join(" · "),
    });
  }

  out.push({ title: "AlienVault OTX — reputacja IP", rows });
}

async function addOtxDomainIntel(hostname: string, facts: Facts, out: Card[]): Promise<void> {
  if (!CONFIG.OTX_KEY) return;

  const data = await getJsonWithHeaders(
    `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(hostname)}/general`,
    {
      "X-OTX-API-KEY": CONFIG.OTX_KEY,
      Accept: "application/json",
    }
  );

  if (!data) return;

  const pulseInfo = data.pulse_info || {};
  const pulses: any[] = Array.isArray(pulseInfo.pulses) ? pulseInfo.pulses : [];
  const count = asNum(pulseInfo.count) ?? pulses.length;

  facts.otxPulses = Math.max(facts.otxPulses || 0, count);

  const tags = new Set<string>();
  pulses.slice(0, 10).forEach((pulse: any) => {
    if (Array.isArray(pulse.tags)) pulse.tags.forEach((tag: string) => tags.add(String(tag)));
  });

  out.push({
    title: "AlienVault OTX — domena",
    rows: [
      { k: "Reputacja", v: String(data.reputation ?? "—") },
      { k: "Pulsy", v: String(count) },
      { k: "Tagi", v: Array.from(tags).slice(0, 20).join(", ") || "—" },
      { k: "Ostatnie pulsy", v: pulses.slice(0, 8).map((pulse: any) => pulse.name).filter(Boolean).join(" · ") || "—" },
    ],
  });
}

async function addAbuseIpdbIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  if (!CONFIG.ABUSEIPDB_KEY) return;

  const data = await getJsonWithHeaders(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose=true`,
    {
      Key: CONFIG.ABUSEIPDB_KEY,
      Accept: "application/json",
    }
  );

  if (!data?.data) return;

  const item = data.data;
  const score = asNum(item.abuseConfidenceScore) ?? 0;
  const reports = asNum(item.totalReports) ?? 0;

  facts.abuseipdbScore = score;
  facts.abuseipdbReports = reports;

  if (item.usageType) facts.usageType = String(item.usageType);
  if (score >= 25) addRisk(facts, `AbuseIPDB ${score}%`);
  if (reports > 0) addRisk(facts, `Abuse×${reports}`);

  voteAsn(facts, item.asn);
  voteCountry(facts, item.countryCode);

  const hostnames: string[] = Array.isArray(item.hostnames)
    ? item.hostnames.map(String)
    : [];

  if (hostnames.length) {
    facts.hostnames = uniq([...(facts.hostnames || []), ...hostnames]);
    setIfEmpty(facts, "ptr", hostnames[0]);
  }

  const rows: Row[] = [
    { k: "IP", v: item.ipAddress || "—" },
    { k: "Publiczne", v: String(item.isPublic ?? "—") },
    { k: "Wersja IP", v: item.ipVersion !== undefined ? `IPv${item.ipVersion}` : "—" },
    { k: "Kraj", v: countryLabel(item.countryCode) || "—" },
    { k: "ISP", v: item.isp || "—" },
    { k: "Domena", v: item.domain || "—" },
    { k: "Typ użytkowania", v: item.usageType || "—" },
    { k: "ASN", v: item.asn || "—" },
    { k: "Hostnames", v: hostnames.join(", ") || "—" },
    { k: "Whitelist", v: String(item.isWhitelisted ?? "—") },
    { k: "Abuse confidence", v: score >= 50 ? `🔴 ${score}%` : score >= 25 ? `🟠 ${score}%` : `🟢 ${score}%` },
    { k: "Łącznie raportów", v: String(reports) },
    { k: "Różni użytkownicy", v: String(item.numDistinctUsers ?? 0) },
    { k: "Ostatni raport", v: item.lastReportedAt || "—" },
  ];

  if (Array.isArray(item.reports) && item.reports.length) {
    rows.push({
      k: "Raporty",
      v: item.reports.slice(0, 10).map((report: any) => {
        const categories = Array.isArray(report.categories) ? report.categories.join("/") : "";
        const date = String(report.reportedAt || "").slice(0, 10);
        const comment = report.comment ? ` — ${String(report.comment).slice(0, 80)}` : "";
        return `${date} [${categories}]${comment}`;
      }).join(" · "),
    });
  }

  out.push({ title: "AbuseIPDB — raporty nadużyć", rows });
}

async function addReverseIpIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const text = await getText(
    `https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(ip)}`
  );

  if (!text) return;

  const clean = text.trim();
  if (!clean || /error|api count exceeded|invalid/i.test(clean.slice(0, 120))) return;

  const domains = uniq(
    clean.split(/\r?\n/).map(value => value.trim()).filter(Boolean)
  );

  facts.reverseIpCount = Math.max(facts.reverseIpCount || 0, domains.length);

  out.push({
    title: "HackerTarget — reverse IP",
    rows: [
      { k: "Domeny na IP", v: String(domains.length) },
      {
        k: "Lista",
        v: domains.slice(0, 60).join(", ") +
          (domains.length > 60 ? ` … (+${domains.length - 60})` : ""),
      },
    ],
  });
}

async function addUrlhausIntel(
  ip: string,
  hostname: string | undefined,
  facts: Facts,
  out: Card[]
): Promise<void> {
  const target = hostname || ip;

  try {
    const response = await fetchWithTimeout(
      "https://urlhaus-api.abuse.ch/v1/host/",
      CONFIG.TIMEOUT_MS,
      {
        method: "POST",
        body: new URLSearchParams({ host: target }),
      }
    );

    if (!response.ok) return;

    const data = await response.json();

    if (!data || data.query_status === "no_results" || !Array.isArray(data.urls) || !data.urls.length) {
      out.push({
        title: "URLhaus — abuse.ch",
        rows: [{ k: "Status", v: "Brak zgłoszonych URL w odpowiedzi API" }],
      });
      return;
    }

    const urls = data.urls.slice(0, 15).map((item: any) => {
      const tags = Array.isArray(item.tags) ? item.tags.slice(0, 3).join(",") : "";
      return `[${item.threat || "?"}] ${item.url}${item.date_added ? ` (${String(item.date_added).slice(0, 10)})` : ""}${tags ? ` [${tags}]` : ""}`;
    });

    const blacklists = data.blacklists ? Object.keys(data.blacklists) : [];

    out.push({
      title: "URLhaus — abuse.ch",
      rows: [
        { k: "Status", v: `${data.urls.length} URL w odpowiedzi API` },
        { k: "URL-e", v: urls.join(" · ") },
        { k: "Czarne listy", v: blacklists.join(", ") || "—" },
      ],
    });

    addRisk(facts, `URLhaus×${data.urls.length}`);
    facts.urlhausUrls = uniq([
      ...(facts.urlhausUrls || []),
      ...data.urls.slice(0, 30).map((item: any) => String(item.url || "")).filter(Boolean),
    ]);
  } catch {}
}

async function addThreatFoxIntel(
  ip: string,
  hostname: string | undefined,
  facts: Facts,
  out: Card[]
): Promise<void> {
  const target = hostname || ip;

  try {
    const response = await fetchWithTimeout(
      "https://threatfox-api.abuse.ch/api/v1/",
      CONFIG.TIMEOUT_MS,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query: "search_ioc",
          search_term: target,
          exact_match: true,
        }),
      }
    );

    if (!response.ok) return;

    const data = await response.json();

    if (!data || data.query_status === "no_results" || !Array.isArray(data.data) || !data.data.length) {
      out.push({
        title: "ThreatFox — abuse.ch",
        rows: [{ k: "Status", v: "Brak IOC w odpowiedzi API" }],
      });
      return;
    }

    const indicators = data.data.slice(0, 15).map((item: any) => {
      const malware = item.malware_printable || item.malware || "?";
      const type = item.ioc_type || "?";
      const date = String(item.first_seen_utc || "").slice(0, 10);
      return `[${malware}] ${type} (${date})`;
    });

    out.push({
      title: "ThreatFox — abuse.ch",
      rows: [
        { k: "Status", v: `${data.data.length} IOC w odpowiedzi API` },
        { k: "IOC", v: indicators.join(" · ") },
      ],
    });

    addRisk(facts, `ThreatFox×${data.data.length}`);

    const items = data.data.slice(0, 30).map((item: any) => ({
      ioc: String(item.ioc || ""),
      malware: String(item.malware_printable || item.malware || "?"),
    }));

    facts.threatfoxIocs = [...(facts.threatfoxIocs || []), ...items];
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

async function checkDnsbl(
  queryName: string
): Promise<{ listed: boolean; code?: string; blocked?: boolean; checked: boolean }> {
  const query = await queryDns(queryName, "A");
  const answers = query.records
    .filter(record => record.type === DNS_TYPES.A)
    .map(record => record.data);

  const blockedCode = answers.find(address => /^127\.255\.255\./.test(address));
  if (blockedCode) {
    return { listed: false, code: blockedCode, blocked: true, checked: false };
  }

  const listedCode = answers.find(address => /^127\./.test(address));
  if (listedCode) {
    return { listed: true, code: listedCode, checked: true };
  }

  const validResponses = query.responses.filter(
    response => response.status === 0 || response.status === 3
  );

  if (validResponses.length) {
    return { listed: false, checked: true };
  }

  return { listed: false, checked: false };
}

async function addDnsblIpIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const rows: Row[] = [];
  const listed: string[] = [];

  if (isIPv4(ip)) {
    const reversed = ip.split(".").reverse().join(".");
    const results = await mapLimit(DNSBL_IP_ZONES, 6, async zone => ({
      zone,
      result: await checkDnsbl(`${reversed}.${zone.zone}`),
    }));

    for (const { zone, result } of results) {
      if (result.listed) {
        listed.push(zone.name);
        rows.push({ k: zone.name, v: `LISTED (${result.code || "?"})` });
      } else if (result.blocked) {
        rows.push({ k: zone.name, v: "Resolver zwrócił kod odmowy / ograniczenia" });
      } else if (result.checked) {
        rows.push({ k: zone.name, v: "Brak wpisu w sprawdzonej odpowiedzi" });
      } else {
        rows.push({ k: zone.name, v: "Brak wiarygodnej odpowiedzi resolvera" });
      }
    }
  } else {
    rows.push({ k: "IPv6", v: "Pominięto — ta lista sprawdza wyłącznie IPv4" });
  }

  facts.dnsblListed = uniq([...(facts.dnsblListed || []), ...listed]);
  facts.dnsblChecked = true;

  if (listed.length) addRisk(facts, `Blacklist×${listed.length}`);

  out.push({ title: "DNSBL — blacklisty IP", rows });
}

async function addDnsblDomainIntel(
  hostname: string,
  facts: Facts,
  out: Card[]
): Promise<void> {
  const rows: Row[] = [];
  const listed: string[] = [];

  const results = await mapLimit(DNSBL_DOMAIN_ZONES, 4, async zone => ({
    zone,
    result: await checkDnsbl(`${hostname}.${zone.zone}`),
  }));

  for (const { zone, result } of results) {
    if (result.listed) {
      listed.push(`domena: ${zone.name}`);
      rows.push({ k: zone.name, v: `LISTED (${result.code || "?"})` });
    } else if (result.blocked) {
      rows.push({ k: zone.name, v: "Resolver zwrócił kod odmowy / ograniczenia" });
    } else if (result.checked) {
      rows.push({ k: zone.name, v: "Brak wpisu w sprawdzonej odpowiedzi" });
    } else {
      rows.push({ k: zone.name, v: "Brak wiarygodnej odpowiedzi resolvera" });
    }
  }

  facts.dnsblListed = uniq([...(facts.dnsblListed || []), ...listed]);
  facts.dnsblChecked = true;

  if (listed.length) addRisk(facts, `Blacklist×${listed.length}`);

  out.push({ title: "DNSBL — blacklisty domeny", rows });
}

async function addStopForumSpamIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const data = await getJson(
    `https://api.stopforumspam.org/api?ip=${encodeURIComponent(ip)}&json`
  );

  const item = data?.ip;
  if (!item) return;

  const appears = asNum(item.appears) ?? 0;
  const frequency = asNum(item.frequency) ?? 0;

  facts.spamAppears = Math.max(facts.spamAppears || 0, appears);
  facts.spamFrequency = Math.max(facts.spamFrequency || 0, frequency);

  if (appears > 0) addRisk(facts, "Spam");
  if (item.asn) voteAsn(facts, item.asn);
  if (item.country) voteCountry(facts, item.country);

  out.push({
    title: "StopForumSpam — spam / abuse",
    rows: [
      { k: "Wystąpienia", v: String(appears) },
      { k: "Częstotliwość", v: String(frequency) },
      { k: "Ostatnio widziany", v: item.lastseen || "—" },
      { k: "ASN", v: item.asn ? `AS${item.asn}` : "—" },
      { k: "Kraj", v: countryLabel(item.country) || item.country || "—" },
      { k: "Ocena", v: appears > 0 ? `IP zgłoszone ${appears} razy` : "Brak zgłoszeń w odpowiedzi API" },
    ],
  });
}

async function addTorRelayIntel(ip: string, facts: Facts, out: Card[]): Promise<void> {
  const data = await getJson(
    `https://onionoo.torproject.org/details?search=${encodeURIComponent(ip)}`
  );

  const relays: any[] = Array.isArray(data?.relays) ? data.relays : [];
  if (!relays.length) return;

  const relay = relays[0];
  const flags: string[] = Array.isArray(relay.flags) ? relay.flags.map(String) : [];
  const isExit = flags.includes("Exit");

  facts.torRelay = relay.nickname || relay.fingerprint || "Tor relay";
  addRisk(facts, isExit ? "Tor exit" : "Tor relay");

  out.push({
    title: "Tor — relay / exit",
    rows: [
      { k: "Nickname", v: relay.nickname || "—" },
      { k: "Fingerprint", v: relay.fingerprint || "—" },
      { k: "Flagi", v: flags.join(", ") || "—" },
      { k: "Exit", v: String(isExit) },
      { k: "Kraj", v: relay.country_name || relay.country || "—" },
      { k: "ASN", v: relay.as || relay.as_name || "—" },
      { k: "Pierwszy raz", v: relay.first_seen || "—" },
      { k: "Ostatnio", v: relay.last_seen || "—" },
      { k: "Wersja", v: relay.version || "—" },
      { k: "Consensus weight", v: String(relay.consensus_weight ?? "—") },
      { k: "OR addresses", v: (relay.or_addresses || []).join(", ") || "—" },
    ],
  });
}

function addPortIntel(facts: Facts, out: Card[]): void {
  const ports = facts.openPorts || [];
  if (!ports.length) return;

  const label = (port: number) =>
    `${port}${PORT_SERVICES[port] ? ` ${PORT_SERVICES[port]}` : ""}`;

  const webPorts = ports.filter(port =>
    [80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9000, 9443].includes(port)
  );
  const remotePorts = ports.filter(port => [22, 23, 3389, 5900, 5901].includes(port));
  const databasePorts = ports.filter(port =>
    [1433, 1521, 3306, 5432, 5984, 6379, 9200, 9300, 11211, 27017].includes(port)
  );
  const riskyPorts = ports.filter(port =>
    [21, 23, 69, 111, 135, 139, 445, 512, 513, 514, 873, 2049, 2375, 2376, 3389, 5900, 6379, 9200, 27017].includes(port)
  );

  let host = facts.hostname || facts.ip || "";
  if (host.includes(":") && !host.startsWith("[")) host = `[${host}]`;

  const urls = webPorts.map(port => {
    const scheme = [443, 8443, 9443].includes(port) ? "https" : "http";
    const portSuffix = [80, 443].includes(port) ? "" : `:${port}`;
    return `${scheme}://${host}${portSuffix}`;
  });

  facts.riskyServices = uniq([...(facts.riskyServices || []), ...riskyPorts.map(label)]);
  facts.webUrls = uniq([...(facts.webUrls || []), ...urls]);

  const links = urls.map(url =>
    `<a class="ext" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a>`
  ).join(" · ");

  out.push({
    title: "Otwarte porty — Shodan InternetDB",
    rows: [
      { k: "Porty", v: ports.map(label).join(", ") },
      { k: "Web", v: links || "Brak typowych portów HTTP", html: Boolean(links) },
      { k: "Zdalny dostęp", v: remotePorts.map(label).join(", ") || "—" },
      { k: "Bazy / cache", v: databasePorts.map(label).join(", ") || "—" },
      { k: "Ryzykowne usługi", v: riskyPorts.length ? riskyPorts.map(label).join(", ") : "Brak wskazanych portów" },
      { k: "Uwaga", v: "Lista portów pochodzi z Shodan InternetDB; nie jest bieżącym testem połączenia." },
    ],
  });
}

function parseNvdCvss(metrics: any): { score?: number; severity?: string } {
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const entries = metrics?.[key];
    if (!Array.isArray(entries) || !entries.length) continue;

    const cvss = entries[0]?.cvssData || {};
    if (typeof cvss.baseScore === "number") {
      return {
        score: cvss.baseScore,
        severity: cvss.baseSeverity || entries[0]?.baseSeverity,
      };
    }
  }

  return {};
}

function parseCnaCvss(metrics: any[]): { score?: number; severity?: string } {
  for (const metric of metrics || []) {
    for (const key of ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]) {
      const cvss = metric?.[key];
      if (cvss && typeof cvss.baseScore === "number") {
        return { score: cvss.baseScore, severity: cvss.baseSeverity };
      }
    }
  }

  return {};
}

async function addCveEnrichment(facts: Facts, out: Card[]): Promise<void> {
  const cves = uniq(
    (facts.cves || [])
      .filter(cve => /^CVE-\d{4}-\d+$/i.test(cve))
      .map(cve => cve.toUpperCase())
  ).slice(0, CONFIG.CVE_LIMIT);

  if (!cves.length) return;

  const epssResponse = await getJson(
    `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cves.join(","))}`
  );

  const epssMap = new Map<string, any>();
  for (const item of epssResponse?.data || []) {
    epssMap.set(String(item.cve).toUpperCase(), item);
  }

  const sorted = cves.slice().sort(
    (a, b) => Number(epssMap.get(b)?.epss || 0) - Number(epssMap.get(a)?.epss || 0)
  );

  const details = await mapLimit(
    sorted.slice(0, CONFIG.CVE_DETAIL_LIMIT),
    2,
    async id => {
      const nvd = await getJson(
        `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`
      );
      const vulnerability = nvd?.vulnerabilities?.[0]?.cve;

      if (vulnerability) {
        const cvss = parseNvdCvss(vulnerability.metrics);
        const description =
          vulnerability.descriptions?.find((item: any) => item.lang === "en")?.value || "";
        const cwe = (vulnerability.weaknesses || [])
          .flatMap((weakness: any) => weakness.description || [])
          .map((item: any) => item.value)
          .find(Boolean);

        return {
          id,
          cvss: cvss.score,
          severity: cvss.severity,
          title: description.slice(0, 220),
          description,
          cwe,
          published: vulnerability.published,
          refs: (vulnerability.references || []).map((item: any) => item.url).filter(Boolean),
        } as CveMeta;
      }

      const circl = await getJson(`https://cve.circl.lu/api/cve/${encodeURIComponent(id)}`);
      const cna = circl?.containers?.cna || {};
      const adp = Array.isArray(circl?.containers?.adp) ? circl.containers.adp : [];
      const metrics = [
        ...(cna.metrics || []),
        ...adp.flatMap((item: any) => item.metrics || []),
      ];
      const cvss = parseCnaCvss(metrics);
      const descriptions = Array.isArray(cna.descriptions) ? cna.descriptions : [];
      const description =
        descriptions.find((item: any) => item.lang === "en")?.value ||
        descriptions[0]?.value ||
        "";
      const cwe = (cna.problemTypes || [])
        .flatMap((item: any) => item.descriptions || [])
        .map((item: any) => item.cweId || item.description)
        .find(Boolean);

      return {
        id,
        cvss: cvss.score,
        severity: cvss.severity,
        title: cna.title || description.slice(0, 220),
        description,
        cwe,
        published: circl?.cveMetadata?.datePublished,
        refs: (cna.references || []).map((item: any) => item.url).filter(Boolean),
      } as CveMeta;
    }
  );

  const detailsById = new Map(
    details.filter(Boolean).map(item => [item.id.toUpperCase(), item])
  );

  const all: CveMeta[] = cves.map(id => {
    const epss = epssMap.get(id);
    return {
      ...(detailsById.get(id) || { id }),
      id,
      epss: epss ? Number(epss.epss) : undefined,
      percentile: epss ? Number(epss.percentile) : undefined,
    };
  });

  all.sort((a, b) => (b.epss || 0) - (a.epss || 0));
  facts.cveDetails = all;

  const best = all.find(item => item.epss !== undefined);
  if (best?.epss !== undefined) {
    facts.epssMax = best.epss;
    facts.epssCve = best.id;
  }

  const rows: Row[] = [];

  if (best?.epss !== undefined) {
    rows.push({
      k: "Najwyższy EPSS",
      v: `${best.id} — ${(best.epss * 100).toFixed(2)}%`,
    });
  }

  for (const cve of all) {
    const detailsText: string[] = [];

    if (cve.cvss !== undefined) {
      detailsText.push(`CVSS ${cve.cvss}${cve.severity ? ` ${cve.severity}` : ""}`);
    }
    if (cve.epss !== undefined) {
      detailsText.push(
        `EPSS ${(cve.epss * 100).toFixed(2)}%${cve.percentile !== undefined ? ` (p${(cve.percentile * 100).toFixed(1)})` : ""}`
      );
    }
    if (cve.cwe) detailsText.push(String(cve.cwe).slice(0, 60));

    rows.push({
      k: cve.id,
      v: `${detailsText.join(" · ")}${cve.title ? ` — ${cve.title}` : ""}`.slice(0, 600) || "—",
    });
  }

  out.push({ title: "CVE — CVSS / EPSS", rows });
}

async function addPeeringDb(asn: string, facts: Facts, out: Card[]): Promise<void> {
  const number = asnNumber(asn);
  if (!number) return;

  const response = await getJson(
    `https://www.peeringdb.com/api/net?asn=${encodeURIComponent(number)}`
  );

  const network = response?.data?.[0];
  if (!network) return;

  facts.peeringName = network.name || facts.peeringName;
  facts.peeringIx = asNum(network.ix_count) ?? facts.peeringIx;
  facts.peeringFac = asNum(network.fac_count) ?? facts.peeringFac;

  if (network.name) setIfEmpty(facts, "asnName", String(network.name));

  out.push({
    title: "PeeringDB — sieć",
    rows: [
      { k: "Nazwa", v: network.name || "—" },
      { k: "ASN", v: network.asn ? `AS${network.asn}` : "—" },
      { k: "Typ", v: network.info_type || (network.info_types || []).join(", ") || "—" },
      { k: "Ruch", v: network.info_traffic || "—" },
      { k: "Ratio", v: network.info_ratio || "—" },
      { k: "Zasięg", v: network.info_scope || "—" },
      { k: "IPv6", v: String(Boolean(network.info_ipv6)) },
      { k: "IRR AS-SET", v: network.irr_as_set || "—" },
      { k: "Prefiksy v4 / v6", v: `${network.info_prefixes4 ?? "—"} / ${network.info_prefixes6 ?? "—"}` },
      { k: "IX / facility", v: `${network.ix_count ?? "—"} / ${network.fac_count ?? "—"}` },
      { k: "Polityka", v: network.policy_general || "—" },
      { k: "WWW", v: network.website || "—" },
      { k: "Looking glass", v: network.looking_glass || "—" },
      { k: "Route server", v: network.route_server || "—" },
    ],
  });

  const [ixResponse, facilityResponse] = await Promise.all([
    getJson(`https://www.peeringdb.com/api/netixlan?net_id=${encodeURIComponent(String(network.id))}`),
    getJson(`https://www.peeringdb.com/api/netfac?net_id=${encodeURIComponent(String(network.id))}`),
  ]);

  const exchanges: any[] = Array.isArray(ixResponse?.data) ? ixResponse.data.slice() : [];
  const facilities: any[] = Array.isArray(facilityResponse?.data) ? facilityResponse.data.slice() : [];

  if (exchanges.length || facilities.length) {
    const topExchanges = exchanges
      .sort((a: any, b: any) => (b.speed || 0) - (a.speed || 0))
      .slice(0, 12)
      .map((item: any) =>
        `${item.name}${item.speed ? ` (${Math.round(item.speed / 1000)} G)` : ""}${item.ipaddr4 ? `, ${item.ipaddr4}` : ""}`
      );

    const topFacilities = facilities.slice(0, 12).map((item: any) =>
      `${item.name}${item.city ? ` — ${item.city}` : ""}${item.country ? `, ${item.country}` : ""}`
    );

    out.push({
      title: "PeeringDB — IX / facility",
      rows: [
        { k: "IX", v: topExchanges.join(" · ") || "—" },
        { k: "Facility", v: topFacilities.join(" · ") || "—" },
      ],
    });
  }
}

function daysSince(date?: string): number | undefined {
  if (!date) return undefined;
  const timestamp = Date.parse(date);
  if (Number.isNaN(timestamp)) return undefined;
  return Math.max(0, Math.floor((Date.now() - timestamp) / 86400000));
}

function daysUntil(date?: string): number | undefined {
  if (!date) return undefined;
  const timestamp = Date.parse(date);
  if (Number.isNaN(timestamp)) return undefined;
  return Math.floor((timestamp - Date.now()) / 86400000);
}

async function addDomainIntel(
  hostname: string,
  facts: Facts,
  out: Card[],
  dnsData: DomainDnsData
): Promise<void> {
  const rdap = await getJson(
    `https://rdap.org/domain/${encodeURIComponent(hostname)}`
  );

  if (rdap) {
    const events = new Map<string, string>();

    for (const event of rdap.events || []) {
      if (event.eventAction) {
        events.set(
          String(event.eventAction).toLowerCase(),
          String(event.eventDate || "")
        );
      }
    }

    const registrar = findRegistrar(rdap.entities);
    const nameservers = (rdap.nameservers || [])
      .map((item: any) => item.ldhName || item.unicodeName)
      .filter(Boolean)
      .map(String);

    facts.domainRegistrar = registrar;
    facts.domainCreated = events.get("registration");
    facts.domainExpires = events.get("expiration");
    facts.domainAgeDays = daysSince(facts.domainCreated);
    facts.domainExpiryDays = daysUntil(facts.domainExpires);

    if (nameservers.length && !facts.nameservers?.length) {
      facts.nameservers = uniq(nameservers);
    }

    facts.dnsProvider ||= detectDnsProvider(facts.nameservers || []);

    out.push({
      title: "RDAP — domena",
      rows: [
        { k: "Domena", v: rdap.ldhName || hostname },
        { k: "Handle", v: rdap.handle || "—" },
        { k: "Rejestrator", v: registrar || "—" },
        { k: "Utworzona", v: events.get("registration") || "—" },
        {
          k: "Wiek",
          v: facts.domainAgeDays !== undefined ? `${facts.domainAgeDays} dni` : "—",
        },
        { k: "Wygasa", v: events.get("expiration") || "—" },
        { k: "Ostatnia zmiana", v: events.get("last changed") || "—" },
        { k: "Status", v: (rdap.status || []).join(", ") || "—" },
        { k: "Nameservery", v: (facts.nameservers || []).join(", ") || "—" },
        { k: "DNS provider", v: facts.dnsProvider || "—" },
        {
          k: "DNSSEC RDAP",
          v: rdap.secureDNS
            ? String(Boolean(rdap.secureDNS.delegationSigned))
            : "Brak informacji RDAP",
        },
      ],
    });
  }

  addDomainDnsCard(dnsData, facts, out);
}

async function addCrtShSubdomains(
  hostname: string,
  facts: Facts,
  out: Card[]
): Promise<void> {
  const data = await getJson(
    `https://crt.sh/?q=${encodeURIComponent("%." + hostname)}&output=json`
  );

  if (!Array.isArray(data)) return;

  const names = uniq(
    data.flatMap((item: any) => String(item.name_value || "").split(/\r?\n/))
      .map((name: string) => name.trim().toLowerCase())
      .filter(name => name && (name === hostname || name.endsWith(`.${hostname}`)))
  ).sort();

  const subdomains = names.filter(name => name !== hostname);
  facts.subdomainCount = Math.max(facts.subdomainCount || 0, subdomains.length);

  if (!names.length) {
    out.push({
      title: "crt.sh — Certificate Transparency",
      rows: [{ k: "Wynik", v: "Brak nazw w odpowiedzi crt.sh" }],
    });
    return;
  }

  out.push({
    title: "crt.sh — subdomeny Certificate Transparency",
    rows: [
      { k: "Nazwy hostów", v: String(names.length) },
      { k: "Subdomeny", v: String(subdomains.length) },
      {
        k: "Lista",
        v: names.slice(0, 70).join(", ") + (names.length > 70 ? ` … (+${names.length - 70})` : ""),
      },
    ],
  });
}

async function addHackerTargetSubdomains(
  hostname: string,
  facts: Facts,
  out: Card[]
): Promise<void> {
  const text = await getText(
    `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(hostname)}`
  );

  if (!text) return;

  const lines = text.trim().split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  if (!lines.length || /error|api count exceeded/i.test(lines[0])) return;

  facts.subdomainCount = Math.max(facts.subdomainCount || 0, lines.length);

  out.push({
    title: "HackerTarget — host search",
    rows: [
      { k: "Wyniki", v: String(lines.length) },
      {
        k: "Lista",
        v: lines.slice(0, 70).join(", ") + (lines.length > 70 ? ` … (+${lines.length - 70})` : ""),
      },
    ],
  });
}

async function addWaybackIntel(
  hostname: string,
  facts: Facts,
  out: Card[]
): Promise<void> {
  const url =
    `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(hostname)}/*` +
    "&output=json&limit=60&collapse=urlkey&fl=original,timestamp";

  const data = await getJson(url);
  if (!Array.isArray(data) || data.length < 2) return;

  const rows = data.slice(1);
  const urls = uniq(
    rows.map((row: any[]) => String(row[0] || "")).filter(Boolean)
  );
  const timestamps = rows
    .map((row: any[]) => String(row[1] || ""))
    .filter(Boolean)
    .sort();

  if (!urls.length) return;

  const formatDate = (value?: string) =>
    value && value.length >= 8
      ? `${value.slice(0, 4)}-${value.slice(4, 6)}-${value.slice(6, 8)}`
      : "—";

  facts.waybackUrls = urls.slice(0, 30);

  out.push({
    title: "Wayback Machine — historia URL",
    rows: [
      { k: "URL-e w archiwum", v: String(urls.length) },
      { k: "Najstarszy", v: formatDate(timestamps[0]) },
      { k: "Najnowszy", v: formatDate(timestamps[timestamps.length - 1]) },
      { k: "Próbka URL", v: urls.slice(0, 30).join(" · ") },
    ],
  });
}

async function addEmailSecurityIntel(
  hostname: string,
  facts: Facts,
  out: Card[],
  dnsData: DomainDnsData
): Promise<void> {
  const selectors = [
    "default", "google", "selector1", "selector2", "k1", "mail",
    "dkim", "s1", "s2", "amazonses", "mandrill", "cm", "zoho",
    "protonmail", "selector3", "selector4", "smtp", "mx",
  ];

  const [
    dmarcQuery,
    bimiQuery,
    mtaStsQuery,
    tlsRptQuery,
    dkimResults,
  ] = await Promise.all([
    queryDns(`_dmarc.${hostname}`, "TXT"),
    queryDns(`default._bimi.${hostname}`, "TXT"),
    queryDns(`_mta-sts.${hostname}`, "TXT"),
    queryDns(`_smtp._tls.${hostname}`, "TXT"),
    mapLimit(selectors, 6, async selector => ({
      selector,
      query: await queryDns(`${selector}._domainkey.${hostname}`, "TXT"),
    })),
  ]);

  const spfRecords = dnsTxtValues(dnsData.queries.get("TXT"))
    .filter(value => /^v=spf1\b/i.test(value));
  const dmarc = dnsTxtValues(dmarcQuery).find(value => /^v=DMARC1\b/i.test(value));
  const bimi = dnsTxtValues(bimiQuery).find(value => /^v=BIMI1\b/i.test(value));
  const mtaSts = dnsTxtValues(mtaStsQuery).find(value => /^v=STSv1\b/i.test(value));
  const tlsRpt = dnsTxtValues(tlsRptQuery).find(value => /^v=TLSRPTv1\b/i.test(value));
  const spf = spfRecords[0];

  const spfAll = spf
    ? spf.split(/\s+/).find(part => /^[+\-~?]?all$/i.test(part))
    : undefined;

  const spfPolicy = spf
    ? spfAll
      ? spfAll.replace(/all$/i, "") || "+"
      : "brak all"
    : "brak";

  const dmarcTags = new Map<string, string>();
  if (dmarc) {
    for (const part of dmarc.split(";")) {
      const separator = part.indexOf("=");
      if (separator > 0) {
        dmarcTags.set(
          part.slice(0, separator).trim().toLowerCase(),
          part.slice(separator + 1).trim()
        );
      }
    }
  }

  const dmarcPolicy = dmarcTags.get("p") || (dmarc ? "brak p" : "brak");
  const foundDkim: string[] = [];

  for (const result of dkimResults) {
    const records = dnsTxtValues(result.query)
      .filter(value => /(?:^|;)\s*(?:v=DKIM1|k=|p=)/i.test(value));

    if (!records.length) continue;

    const keyType =
      records.map(value => /(?:^|;)\s*k=([a-z0-9]+)/i.exec(value)?.[1]).find(Boolean) ||
      "typ nieustalony";

    foundDkim.push(`${result.selector} (${keyType})`);
  }

  const dsFound = Boolean(dnsData.queries.get("DS")?.records.some(record => record.type === DNS_TYPES.DS));
  const dnskeyFound = Boolean(dnsData.queries.get("DNSKEY")?.records.some(record => record.type === DNS_TYPES.DNSKEY));
  const dnssecValidated = [dnsData.queries.get("A"), dnsData.queries.get("AAAA")]
    .some(query => query?.responses.some(response => response.ad));

  let score = 0;
  if (spf) score += 1;
  if (spfAll && /^[-~]/.test(spfAll)) score += 1;
  if (dmarc) score += 1;
  if (/^(reject|quarantine)$/i.test(dmarcPolicy)) score += 1;
  if (foundDkim.length) score += 1;
  if (dnssecValidated || dsFound || dnskeyFound) score += 1;
  if (mtaSts) score += 1;
  if (tlsRpt) score += 1;

  facts.spfPolicy = spfPolicy;
  facts.dmarcPolicy = dmarcPolicy;
  facts.dkimSelectors = foundDkim;
  facts.emailSecurity = `${score}/8`;

  if (spfRecords.length > 1) addRisk(facts, "Wiele rekordów SPF");
  if (!dmarc || /^(none|brak)/i.test(dmarcPolicy)) {
    addRisk(facts, dmarc ? "DMARC none" : "DMARC brak");
  }
  if (!spf) addRisk(facts, "SPF brak");
  if (spfAll && /^\+/.test(spfAll)) addRisk(facts, "SPF +all");

  out.push({
    title: "E-mail security — SPF / DMARC / DKIM",
    rows: [
      { k: "SPF", v: spf || "Nie znaleziono rekordu SPF" },
      { k: "Liczba rekordów SPF", v: String(spfRecords.length) },
      { k: "SPF all", v: spfPolicy },
      { k: "DMARC", v: dmarc || "Nie znaleziono rekordu DMARC" },
      { k: "DMARC policy", v: dmarcPolicy },
      { k: "DKIM", v: foundDkim.join(", ") || "Nie znaleziono w sprawdzonych selectorach" },
      { k: "Zakres sprawdzenia DKIM", v: `${selectors.length} typowych selectorów; brak wyniku nie dowodzi braku innych selectorów` },
      { k: "BIMI", v: bimi || "Nie znaleziono" },
      { k: "MTA-STS", v: mtaSts || "Nie znaleziono rekordu TXT" },
      { k: "TLS-RPT", v: tlsRpt || "Nie znaleziono" },
      { k: "DNSSEC", v: `Walidacja AD: ${dnssecValidated ? "tak" : "brak potwierdzenia"}; DS: ${dsFound}; DNSKEY: ${dnskeyFound}` },
      { k: "Checklist", v: `${facts.emailSecurity} znalezionych kontroli` },
    ],
  });
}

async function addCertificateTransparency(
  hostname: string,
  facts: Facts,
  out: Card[]
): Promise<void> {
  const data = await getJson(
    `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(hostname)}&include_subdomains=true&expand=dns_names&expand=issuer`
  );

  if (!Array.isArray(data) || !data.length) return;

  const issuers = new Map<string, number>();
  const names: string[] = [];
  let earliest = "";
  let latest = "";
  let expired = 0;
  let revoked = 0;
  let wildcard = 0;

  for (const certificate of data) {
    const issuer =
      certificate?.issuer?.friendly_name ||
      certificate?.issuer?.name ||
      "nieznany";

    issuers.set(issuer, (issuers.get(issuer) || 0) + 1);

    if (certificate?.not_before && (!earliest || certificate.not_before < earliest)) {
      earliest = certificate.not_before;
    }
    if (certificate?.not_after && (!latest || certificate.not_after > latest)) {
      latest = certificate.not_after;
    }
    if (certificate?.not_after && Date.parse(certificate.not_after) < Date.now()) {
      expired++;
    }
    if (certificate?.revoked) revoked++;

    for (const rawName of certificate?.dns_names || []) {
      const name = String(rawName).toLowerCase();
      const plainName = name.replace(/^\*\./, "");
      if (plainName === hostname || plainName.endsWith(`.${hostname}`)) {
        names.push(name);
      }
    }
  }

  const uniqueNames = uniq(names);
  wildcard = uniqueNames.filter(name => name.startsWith("*.")).length;

  const issuerText = Array.from(issuers.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([name, count]) => `${name} (${count})`);

  facts.certCount = data.length;
  facts.certIssuers = Array.from(issuers.keys());
  facts.certExpired = expired;
  facts.certWildcard = wildcard;

  const subdomains = uniqueNames
    .map(name => name.replace(/^\*\./, ""))
    .filter(name => name !== hostname);

  facts.subdomainCount = Math.max(facts.subdomainCount || 0, uniq(subdomains).length);

  out.push({
    title: "CertSpotter — certyfikaty CT",
    rows: [
      { k: "Certyfikaty w odpowiedzi", v: String(data.length) },
      { k: "Wystawcy", v: issuerText.join(", ") || "—" },
      { k: "Najstarszy start", v: earliest || "—" },
      { k: "Najpóźniejszy koniec", v: latest || "—" },
      { k: "Wygasłe certyfikaty", v: String(expired) },
      { k: "Unieważnione", v: String(revoked) },
      { k: "Wildcard", v: String(wildcard) },
      { k: "Unikalne nazwy", v: String(uniqueNames.length) },
      { k: "Nazwy", v: uniqueNames.slice(0, 60).join(", ") || "—" },
    ],
  });
}

const COMMON_SUBDOMAINS = [
  "www", "mail", "webmail", "smtp", "imap", "pop", "mx", "ns1", "ns2",
  "dns", "vpn", "remote", "owa", "autodiscover", "exchange", "portal",
  "admin", "administrator", "login", "sso", "auth", "id", "dashboard",
  "console", "manage", "cpanel", "webadmin", "api", "api-dev",
  "api-staging", "ws", "graphql", "dev", "test", "staging", "uat", "qa",
  "demo", "beta", "sandbox", "git", "gitlab", "github", "bitbucket",
  "jenkins", "ci", "cd", "build", "jira", "confluence", "wiki", "docs",
  "grafana", "kibana", "prometheus", "monitor", "status", "backup", "db",
  "mysql", "postgres", "mssql", "redis", "mongo", "ftp", "sftp", "ssh",
  "s3", "cdn", "static", "assets", "media", "files", "download", "crm",
  "erp", "intranet", "extranet", "support", "help", "shop", "store",
  "blog", "forum", "m", "mobile", "app", "ldap", "radius", "proxy", "gw",
  "gateway", "firewall", "devops", "registry", "docker", "k8s", "vault",
  "sonar", "nexus",
];

const ENTRY_POINT_GROUPS: Array<{ label: string; names: string[] }> = [
  {
    label: "Panele / logowanie",
    names: ["admin", "administrator", "console", "dashboard", "manage", "portal", "login", "sso", "auth", "id", "cpanel", "webadmin"],
  },
  {
    label: "Zdalny dostęp",
    names: ["vpn", "remote", "owa", "exchange", "autodiscover", "ssh", "rdp", "citrix"],
  },
  {
    label: "DevOps / CI",
    names: ["git", "gitlab", "github", "bitbucket", "jenkins", "ci", "cd", "build", "jira", "confluence", "wiki", "sonar", "nexus", "registry", "docker", "k8s", "vault"],
  },
  {
    label: "Środowiska nieprodukcyjne",
    names: ["dev", "test", "staging", "uat", "qa", "demo", "beta", "sandbox", "api-dev", "api-staging"],
  },
  {
    label: "Bazy / backup",
    names: ["db", "mysql", "postgres", "mssql", "redis", "mongo", "backup", "ftp", "sftp", "s3"],
  },
  {
    label: "API / aplikacje",
    names: ["api", "ws", "graphql", "app", "mobile", "m"],
  },
  {
    label: "Monitoring",
    names: ["grafana", "kibana", "prometheus", "monitor", "status"],
  },
  {
    label: "Poczta",
    names: ["mail", "webmail", "smtp", "imap", "pop", "mx"],
  },
];

async function probeSubdomain(
  hostname: string,
  subdomain: string
): Promise<SubdomainHit | null> {
  const fqdn = `${subdomain}.${hostname}`;
  const [aQuery, aaaaQuery] = await Promise.all([
    queryDns(fqdn, "A", false),
    queryDns(fqdn, "AAAA", false),
  ]);

  const queries = [aQuery, aaaaQuery];
  const records = queries.flatMap(query => query.records);
  const cname = records.find(record => record.type === DNS_TYPES.CNAME)?.data.replace(/\.$/, "");
  const ips = ipRecords(queries);

  if (!cname && !ips.length) return null;

  let dangling = false;
  const service = cname ? takeoverService(cname) : undefined;

  if (cname && service && !ips.length && validDomainName(cleanDnsHost(cname))) {
    const [targetA, targetAAAA] = await Promise.all([
      queryDns(cleanDnsHost(cname), "A", false),
      queryDns(cleanDnsHost(cname), "AAAA", false),
    ]);

    const targetQueries = [targetA, targetAAAA];
    const targetIps = ipRecords(targetQueries);
    const targetAliases = cnameTargets(targetQueries);
    const targetNxDomain = targetQueries.some(query =>
      query.responses.some(response => response.status === 3)
    );

    dangling = !targetIps.length && !targetAliases.length && targetNxDomain;
  }

  return { name: fqdn, ips, cname, service, dangling };
}

async function addCommonSubdomains(
  hostname: string,
  facts: Facts,
  out: Card[]
): Promise<void> {
  const results = await mapLimit(
    COMMON_SUBDOMAINS,
    10,
    subdomain => probeSubdomain(hostname, subdomain)
  );

  const found = results.filter((item): item is SubdomainHit => Boolean(item));
  if (!found.length) return;

  found.sort((a, b) => a.name.localeCompare(b.name));

  facts.commonSubdomains = found;
  facts.subdomainCount = Math.max(facts.subdomainCount || 0, found.length);

  const entries = found.slice(0, 80).map(item =>
    `${item.name} → ${item.ips.length ? item.ips.join("/") : item.cname || "?"}`
  );

  out.push({
    title: "Subdomeny — DNS brute force common",
    rows: [
      { k: "Znalezione rekordy", v: String(found.length) },
      { k: "Lista", v: entries.join(", ") + (found.length > entries.length ? ` … (+${found.length - entries.length})` : "") },
      {
        k: "CNAME",
        v: found.filter(item => item.cname).map(item => `${item.name} → ${item.cname}`).join(", ") || "—",
      },
    ],
  });

  const suspected = found.filter(item => item.dangling);
  const serviceCnames = found.filter(item => item.service);
  facts.takeoverCandidates = suspected.map(item => item.name);

  if (suspected.length) {
    addRisk(facts, `Potencjalny takeover×${suspected.length}`);
  }

  const rows: Row[] = [];

  if (suspected.length) {
    rows.push({
      k: "NXDOMAIN przy CNAME do usługi",
      v: suspected.map(item => `${item.name} → ${item.cname}`).join(", "),
    });
  }

  if (serviceCnames.length) {
    rows.push({
      k: "CNAME do rozpoznanych usług",
      v: serviceCnames.map(item => `${item.name} → ${item.cname} (${item.service})`).join(", "),
    });
  }

  const entryPoints: string[] = [];

  for (const group of ENTRY_POINT_GROUPS) {
    const hits = found.filter(item =>
      group.names.includes(item.name.split(".")[0])
    );

    if (!hits.length) continue;

    const names = hits.map(item => item.name);
    entryPoints.push(...names);
    rows.push({ k: group.label, v: names.join(", ") });
  }

  facts.entryPoints = uniq(entryPoints);

  if (suspected.length) {
    rows.push({
      k: "Weryfikacja",
      v: "NXDOMAIN celu CNAME to kandydat do dalszej kontroli, nie potwierdzenie przejęcia subdomeny.",
    });
  }

  if (rows.length) {
    out.push({ title: "Subdomeny — kandydaci takeover / punkty wejścia", rows });
  }
}

async function jinaText(url: string): Promise<string | null> {
  const text = await getText(`https://r.jina.ai/${url}`);
  if (!text || /Warning: Target URL returned error/i.test(text)) return null;

  const marker = text.indexOf("Markdown Content:");
  const body = marker >= 0
    ? text.slice(marker + "Markdown Content:".length).trim()
    : text.trim();

  return body || null;
}

async function addRobotsSecurityTxt(
  hostname: string,
  facts: Facts,
  out: Card[]
): Promise<void> {
  const [robots, security] = await Promise.all([
    jinaText(`https://${hostname}/robots.txt`),
    jinaText(`https://${hostname}/.well-known/security.txt`),
  ]);

  const rows: Row[] = [];

  if (robots && !/<html|<!doctype/i.test(robots.slice(0, 200))) {
    const lines = robots.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    const disallow = lines
      .filter(line => /^disallow:/i.test(line))
      .map(line => line.replace(/^disallow:\s*/i, ""))
      .filter(Boolean);
    const allow = lines
      .filter(line => /^allow:/i.test(line))
      .map(line => line.replace(/^allow:\s*/i, ""))
      .filter(Boolean);
    const sitemaps = lines
      .filter(line => /^sitemap:/i.test(line))
      .map(line => line.replace(/^sitemap:\s*/i, ""))
      .filter(Boolean);

    facts.robotsDisallow = disallow;
    facts.sitemaps = sitemaps;

    rows.push({ k: "robots.txt", v: `Znaleziony (${lines.length} linii)` });
    if (disallow.length) rows.push({ k: "Disallow", v: disallow.slice(0, 40).join(", ") });
    if (allow.length) rows.push({ k: "Allow", v: allow.slice(0, 20).join(", ") });
    if (sitemaps.length) rows.push({ k: "Sitemap", v: sitemaps.slice(0, 15).join(", ") });
  }

  if (security && !/<html|<!doctype/i.test(security.slice(0, 200))) {
    const lines = security.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    const values = (key: string) =>
      lines
        .filter(line => new RegExp(`^${key}:`, "i").test(line))
        .map(line => line.replace(new RegExp(`^${key}:\\s*`, "i"), ""));

    const contacts = values("Contact");
    const expires = values("Expires");
    const policies = values("Policy");

    facts.securityTxt = contacts;
    rows.push({ k: "security.txt", v: "Znaleziony" });
    if (contacts.length) rows.push({ k: "Contact", v: contacts.join(", ") });
    if (expires.length) rows.push({ k: "Expires", v: expires.join(", ") });
    if (policies.length) rows.push({ k: "Policy", v: policies.join(", ") });
  }

  if (rows.length) out.push({ title: "robots.txt / security.txt", rows });
}

async function scanIpIntel(
  ip: string,
  hostname: string | undefined
): Promise<{ facts: Facts; cards: Card[] }> {
  const facts: Facts = { ip, hostname, risk: [] };
  const cards: Card[] = [];

  if (!isPublicIP(ip)) {
    cards.push({
      title: "IP prywatny lub specjalnego przeznaczenia",
      rows: [
        { k: "IP", v: ip },
        { k: "Status", v: "Nie wysłano prywatnego/specjalnego adresu do zewnętrznych usług OSINT." },
      ],
    });
    return { facts, cards };
  }

  const ptr = await resolvePtr(ip).catch(() => undefined);
  if (ptr) facts.ptr = ptr;

  await Promise.allSettled([
    probeGeo(ip, facts, cards),
    probeRdap(ip, facts, cards),
    probeIp2c(ip, facts, cards),
  ]);

  await Promise.allSettled([
    addRipeIntel(ip, facts, cards),
    addCymruIntel(ip, facts, cards),
    addIpGuideIntel(ip, facts, cards),
    addRipeHierarchyIntel(ip, facts, cards),
    addBgpViewIntel(ip, facts, cards),
    addIpQueryIntel(ip, facts, cards),
    addIpapiIsIntel(ip, facts, cards),
    addOtxIntel(ip, facts, cards),
    addAbuseIpdbIntel(ip, facts, cards),
    addReverseIpIntel(ip, facts, cards),
    addUrlhausIntel(ip, hostname, facts, cards),
    addThreatFoxIntel(ip, hostname, facts, cards),
    addDnsblIpIntel(ip, facts, cards),
    addStopForumSpamIntel(ip, facts, cards),
    addTorRelayIntel(ip, facts, cards),
    probeShodan(ip, facts, cards),
    probeTorExit(ip, facts, cards),
  ]);

  await addRoutingHistoryIntel(ip, facts, cards).catch(() => undefined);

  if (facts.openPorts?.length) addPortIntel(facts, cards);

  if (facts.cves?.length) {
    await addCveEnrichment(facts, cards).catch(() => undefined);
  }

  applyConsensus(facts);

  if (facts.asn) {
    await addPeeringDb(facts.asn, facts, cards).catch(() => undefined);
  }

  return { facts, cards };
}

function mergeFacts(target: Facts, source: Facts): void {
  for (const key of ["country", "countryCode", "city", "region", "asn", "asnName", "prefix", "rir", "isp", "org", "usageType", "ptr", "timezone", "continent", "postal", "peeringName", "rdapHandle", "rdapName", "rdapType", "ipRangeStart", "ipRangeEnd"] as const) {
    if (!target[key] && source[key]) {
      (target as any)[key] = source[key];
    }
  }

  for (const key of ["_countryVotes", "_asnVotes", "_cityVotes"] as const) {
    const targetVotes = target[key] || {};
    const sourceVotes = source[key] || {};
    const merged = { ...targetVotes };

    for (const [name, count] of Object.entries(sourceVotes)) {
      merged[name] = (merged[name] || 0) + count;
    }

    target[key] = merged;
  }

  target._geoSources = (target._geoSources || 0) + (source._geoSources || 0);

  const arrayKeys = [
    "abuse",
    "risk",
    "openPorts",
    "cves",
    "hostnames",
    "cpes",
    "urlhausUrls",
    "dnsblListed",
    "riskyServices",
    "webUrls",
  ] as const;

  for (const key of arrayKeys) {
    const values = [...((target[key] || []) as any[]), ...((source[key] || []) as any[])];
    (target as any)[key] = uniq(values);
  }

  if (source.threatfoxIocs?.length) {
    const values = [...(target.threatfoxIocs || []), ...source.threatfoxIocs];
    target.threatfoxIocs = Array.from(
      new Map(values.map(item => [`${item.ioc}|${item.malware}`, item])).values()
    );
  }

  if (source.cveDetails?.length) {
    const values = [...(target.cveDetails || []), ...source.cveDetails];
    target.cveDetails = Array.from(
      new Map(values.map(item => [item.id, item])).values()
    );
  }

  for (const key of [
    "riskScore",
    "reverseIpCount",
    "otxPulses",
    "peeringIx",
    "peeringFac",
    "spamAppears",
    "spamFrequency",
    "abuseipdbScore",
    "abuseipdbReports",
    "certCount",
    "certExpired",
    "certWildcard",
    "subdomainCount",
  ] as const) {
    const incoming = source[key];
    if (incoming !== undefined) {
      (target as any)[key] = Math.max((target as any)[key] || 0, incoming);
    }
  }

  if (source.otxReputation !== undefined && target.otxReputation === undefined) {
    target.otxReputation = source.otxReputation;
  }

  target.dnsblChecked = Boolean(target.dnsblChecked || source.dnsblChecked);
}

const CATEGORY_ORDER: Array<[RegExp, number]> = [
  [/URLhaus|ThreatFox|AlienVault|AbuseIPDB|Shodan|Tor|DNSBL|StopForumSpam|IPQuery|ipapi\.is|ryzyko/i, 1],
  [/CVE|Porty/i, 2],
  [/BGPView|RIPEstat|Team Cymru|PeeringDB|ip\.guide|RIPE|BGP/i, 3],
  [/RDAP|WHOIS/i, 4],
  [/Wayback|E-mail|CertSpotter|crt\.sh|robots|Subdomeny|domena|DNS|security\.txt|HackerTarget/i, 5],
  [/geolokalizacja|ipinfo|ipwho|geojs|db-ip|freeipapi|ip2c|Mapa|geolokalizacja/i, 6],
];

function categorize(cards: Card[]): Card[] {
  return cards.slice().sort((a, b) => {
    const rankA = CATEGORY_ORDER.find(([pattern]) => pattern.test(a.title))?.[1] ?? 99;
    const rankB = CATEGORY_ORDER.find(([pattern]) => pattern.test(b.title))?.[1] ?? 99;
    return rankA - rankB || a.title.localeCompare(b.title);
  });
}

function buildSummary(facts: Facts): Card | null {
  const rows: Row[] = [];
  const add = (key: string, value: unknown) => {
    if (value === undefined || value === null || value === "") return;
    rows.push({ k: key, v: String(value) });
  };

  add("IP", facts.ip);
  add("Domena / host", facts.hostname);
  add("PTR", facts.ptr);
  add("Adresy A/AAAA", facts.resolvedIps?.join(", "));
  add("IP objęte analizą", facts.scannedIps?.join(", "));

  const country = consensus(facts._countryVotes);
  if (country.top) {
    const otherCountries = country.others.slice(0, 3).map(([code, count]) => `${code} (${count})`);
    add(
      "Kraj",
      `${countryLabel(country.top)} (${country.count}/${country.total})${otherCountries.length ? ` — inne: ${otherCountries.join(", ")}` : ""}`
    );
  } else {
    add("Kraj", countryLabel(facts.countryCode, facts.country) || facts.country);
  }

  add("Kontynent", facts.continent);
  add("Miasto", consensus(facts._cityVotes).top || facts.city);
  add("Region", facts.region);
  add("Lat/Lon", facts.lat !== undefined && facts.lon !== undefined ? `${facts.lat}, ${facts.lon}` : undefined);
  add("Strefa czasowa", facts.timezone);

  const asn = consensus(facts._asnVotes);
  add(
    "ASN",
    asn.top
      ? `AS${asn.top} (${asn.count}/${asn.total})${asn.others.length ? ` — inne: ${asn.others.slice(0, 2).map(([number]) => `AS${number}`).join(", ")}` : ""}`
      : facts.asn
  );

  add("Operator", facts.asnName || facts.peeringName || facts.org);
  add("ISP", facts.isp && facts.isp !== facts.asnName ? facts.isp : undefined);
  add("Prefix", facts.prefix || facts.networkCidr);
  add("RIR", facts.rir);
  add("Typ sieci", detectNetworkType(facts));
  add("Cloud provider", detectCloudProvider(facts));
  add(
    "Zakres IP",
    facts.ipRangeStart && facts.ipRangeEnd ? `${facts.ipRangeStart} – ${facts.ipRangeEnd}` : undefined
  );
  add("Abuse contacts", facts.abuse?.join(", "));

  const riskBits = [...(facts.risk || [])];
  if (facts.riskScore !== undefined) {
    const score = Math.max(0, Math.min(100, Math.round(facts.riskScore)));
    const filled = Math.round(score / 10);
    riskBits.push(`${score}/100 ${"█".repeat(filled)}${"░".repeat(10 - filled)}`);
  }
  add("Ryzyko", riskBits.join(" · "));

  add(
    "AbuseIPDB",
    facts.abuseipdbScore !== undefined
      ? `${facts.abuseipdbScore}% · ${facts.abuseipdbReports ?? 0} raportów`
      : undefined
  );
  add(
    "Blacklisty",
    facts.dnsblChecked
      ? facts.dnsblListed?.length
        ? `Wyniki LISTED: ${facts.dnsblListed.length} (${facts.dnsblListed.slice(0, 4).join(", ")})`
        : "Brak wpisu w sprawdzonych odpowiedziach"
      : undefined
  );
  add("URLhaus", facts.urlhausUrls?.length ? `${facts.urlhausUrls.length} URL` : undefined);
  add("ThreatFox", facts.threatfoxIocs?.length ? `${facts.threatfoxIocs.length} IOC` : undefined);
  add("Otwarte porty", facts.openPorts?.join(", "));
  add("CVE", facts.cves?.slice(0, 20).join(", "));
  add("CPE", facts.cpes?.slice(0, 8).join(", "));
  add("Domeny na IP", facts.reverseIpCount);
  add("Pulsy OTX", facts.otxPulses);
  add(
    "PeeringDB IX / facility",
    facts.peeringIx !== undefined || facts.peeringFac !== undefined
      ? `${facts.peeringIx ?? "—"} / ${facts.peeringFac ?? "—"}`
      : undefined
  );
  add("Subdomeny", facts.subdomainCount);
  add("Rejestrator", facts.domainRegistrar);
  add("Wiek domeny", facts.domainAgeDays !== undefined ? `${facts.domainAgeDays} dni` : undefined);
  add(
    "Wygasa",
    facts.domainExpiryDays !== undefined
      ? `${facts.domainExpires || "data RDAP"} (${facts.domainExpiryDays >= 0 ? `za ${facts.domainExpiryDays} dni` : `${Math.abs(facts.domainExpiryDays)} dni temu`})`
      : facts.domainExpires
  );
  add("DNS provider", facts.dnsProvider);
  add("Nameservery", facts.nameservers?.join(", "));
  add("Rekordy DNS", facts.dnsRecordCount);
  add("DNSSEC", facts.dnssecStatus);
  add("E-mail security", facts.emailSecurity);
  add("Certyfikaty CT", facts.certCount);
  add("Wayback URL-e", facts.waybackUrls?.length);
  add("Źródła geo", facts._geoSources);

  return rows.length ? { title: "Podsumowanie celu", rows } : null;
}

function buildPriorities(facts: Facts): Card | null {
  const rows: Row[] = [];
  const add = (key: string, value: string) => rows.push({ k: key, v: value });

  if (facts.urlhausUrls?.length) {
    add("Malware URL — URLhaus", `${facts.urlhausUrls.length} URL: ${facts.urlhausUrls.slice(0, 3).join(", ")}`);
  }
  if (facts.threatfoxIocs?.length) {
    add("IOC malware — ThreatFox", `${facts.threatfoxIocs.length} IOC: ${facts.threatfoxIocs.slice(0, 3).map(item => item.malware).join(", ")}`);
  }
  if (facts.takeoverCandidates?.length) {
    add("Kandydaci do weryfikacji takeover", facts.takeoverCandidates.join(", "));
  }
  if (facts.cves?.length) {
    add(
      "CVE",
      `${facts.cves.length} CVE${facts.epssMax !== undefined ? `, najwyższy EPSS ${(facts.epssMax * 100).toFixed(2)}%${facts.epssCve ? ` (${facts.epssCve})` : ""}` : ""}`
    );
  }
  if (facts.riskyServices?.length) add("Ekspozycja usług", facts.riskyServices.join(", "));
  if (facts.dnsblListed?.length) add("Blacklisty", facts.dnsblListed.join(", "));
  if (facts.abuseipdbScore !== undefined && facts.abuseipdbScore >= 25) {
    add("AbuseIPDB", `${facts.abuseipdbScore}% — ${facts.abuseipdbReports ?? 0} raportów`);
  }
  if (facts.spamAppears && facts.spamAppears > 0) {
    add("StopForumSpam", `${facts.spamAppears} zgłoszeń`);
  }
  if (facts.dmarcPolicy && /^(none|brak)/i.test(facts.dmarcPolicy)) {
    add("E-mail", `DMARC policy: ${facts.dmarcPolicy}`);
  }
  if (facts.spfPolicy && /^\+/.test(facts.spfPolicy)) {
    add("E-mail", "SPF +all — reguła permisywna");
  }
  if (facts.domainAgeDays !== undefined && facts.domainAgeDays < 30) {
    add("Młoda domena", `Wiek: ${facts.domainAgeDays} dni`);
  }
  if (facts.domainExpiryDays !== undefined && facts.domainExpiryDays >= 0 && facts.domainExpiryDays < 30) {
    add("Domena wygasa", `Za ${facts.domainExpiryDays} dni`);
  }
  if (facts.domainExpiryDays !== undefined && facts.domainExpiryDays < 0) {
    add("Data wygaśnięcia RDAP", `Data minęła ${Math.abs(facts.domainExpiryDays)} dni temu; status wymaga weryfikacji rejestru`);
  }
  if (facts.entryPoints?.length) {
    add("Punkty wejścia", facts.entryPoints.slice(0, 25).join(", "));
  }
  if (facts.bgpMoas) {
    add("MOAS w historii BGP", (facts.bgpOrigins || []).join(", "));
  }
  if (facts.torRelay) add("Tor", facts.torRelay);
  if (facts.certExpired && facts.certExpired > 0) {
    add("Wygasłe certyfikaty CT", String(facts.certExpired));
  }
  if (facts.risk?.length) add("Charakterystyka IP", facts.risk.join(", "));
  if (facts.commonSubdomains?.length) {
    add("Rekonesans DNS", `${facts.commonSubdomains.length} znalezionych nazw common`);
  }
  if (facts.waybackUrls?.length) {
    add("Wayback", `${facts.waybackUrls.length} URL w próbce`);
  }

  return rows.length ? { title: "Priorytety do weryfikacji", rows } : null;
}

function buildLinks(facts: Facts): Card {
  const links: string[] = [];
  const add = (label: string, url: string) => {
    links.push(
      `<a class="ext" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`
    );
  };

  if (facts.ip) {
    const ip = encodeURIComponent(facts.ip);
    add("Shodan", `https://www.shodan.io/host/${ip}`);
    add("Censys", `https://search.censys.io/hosts/${ip}`);
    add("VirusTotal", `https://www.virustotal.com/gui/ip-address/${ip}`);
    add("AbuseIPDB", `https://www.abuseipdb.com/check/${ip}`);
    add("AlienVault OTX", `https://otx.alienvault.com/indicator/ip/${ip}`);
    add("GreyNoise", `https://viz.greynoise.io/ip/${ip}`);
    add("URLhaus", `https://urlhaus.abuse.ch/browse.php?search=${ip}`);
    add("RIPEstat", `https://stat.ripe.net/${ip}`);
  }

  const asn = asnNumber(facts.asn);
  if (asn) {
    add("BGP.tools ASN", `https://bgp.tools/as/${encodeURIComponent(asn)}`);
    add("PeeringDB", `https://www.peeringdb.com/asn/${encodeURIComponent(asn)}`);
  }

  if (facts.prefix) {
    add("BGP.tools prefix", `https://bgp.tools/prefix/${encodeURIComponent(facts.prefix)}`);
  }

  if (facts.hostname) {
    const hostname = encodeURIComponent(facts.hostname);
    add("crt.sh", `https://crt.sh/?q=${hostname}`);
    add("SecurityTrails", `https://securitytrails.com/domain/${hostname}/dns`);
    add("URLScan", `https://urlscan.io/domain/${hostname}`);
    add("MXToolbox", `https://mxtoolbox.com/SuperTool.aspx?action=dns%3a${hostname}`);
    add("Wayback", `https://web.archive.org/web/*/${hostname}/*`);
  }

  return {
    title: "Dalsza analiza — linki zewnętrzne",
    rows: [{ k: "Otwórz", v: links.join(" · "), html: true }],
  };
}

async function scan(raw: string): Promise<void> {
  const status = $("#status");
  const button = $("#scan") as HTMLButtonElement | null;
  const progress = $("#progress-bar");

  if (!status || !button || !progress) return;

  button.disabled = true;
  progress.style.width = "0%";
  status.textContent = "Przygotowywanie skanowania…";

  const step = (percent: number, message: string) => {
    progress.style.width = `${percent}%`;
    status.textContent = message;
  };

  try {
    let input = raw.trim();

    if (!input) {
      const ownIp = await getJson("https://ipapi.co/json/");
      input = String(ownIp?.ip || "");
    }

    const target = normalizeTarget(input);
    if (!target) {
      status.textContent = "Nieprawidłowy adres IP, domena lub URL.";
      return;
    }

    DNS_CACHE.clear();

    const isDirectIp = isIP(target);
    const hostname = isDirectIp ? "" : target;
    let domainDns: DomainDnsData | undefined;

    if (hostname) {
      step(5, `Sprawdzanie DNS: ${hostname}…`);
      domainDns = await collectDomainDns(hostname);
    }

    const resolvedIps = isDirectIp
      ? [target]
      : domainDns?.resolvedIps || [];

    const selectedIps = resolvedIps.slice(0, CONFIG.MAX_IPS_PER_DOMAIN);

    const facts: Facts = {
      ip: selectedIps[0],
      hostname: hostname || undefined,
      resolvedIps,
      scannedIps: selectedIps,
      risk: [],
    };

    const cards: Card[] = [];

    if (selectedIps.length) {
      step(15, `Analiza ${selectedIps.length} z ${resolvedIps.length} adresów IP…`);
    } else if (hostname) {
      step(15, "Brak rekordów A/AAAA; kontynuuję analizę DNS i domeny…");
    }

    const ipResults = await mapLimit(selectedIps, 2, async (ip, index) => {
      const hostForIpIntel = index === 0 ? hostname || undefined : undefined;
      return scanIpIntel(ip, hostForIpIntel);
    });

    for (const result of ipResults) {
      mergeFacts(facts, result.facts);

      for (const card of result.cards) {
        const title = selectedIps.length > 1 && result.facts.ip
          ? `${card.title} — ${result.facts.ip}`
          : card.title;

        cards.push({ ...card, title });
      }
    }

    if (hostname && domainDns) {
      step(65, "Analiza RDAP, rekordów domeny, poczty, CT i subdomen…");

      await Promise.allSettled([
        addDomainIntel(hostname, facts, cards, domainDns),
        addEmailSecurityIntel(hostname, facts, cards, domainDns),
        addCrtShSubdomains(hostname, facts, cards),
        addHackerTargetSubdomains(hostname, facts, cards),
        addCertificateTransparency(hostname, facts, cards),
        addCommonSubdomains(hostname, facts, cards),
        addRobotsSecurityTxt(hostname, facts, cards),
        addOtxDomainIntel(hostname, facts, cards),
        addWaybackIntel(hostname, facts, cards),
        addDnsblDomainIntel(hostname, facts, cards),
      ]);
    }

    applyConsensus(facts);

    step(94, "Budowanie podsumowania…");

    const summary = buildSummary(facts);
    const priorities = buildPriorities(facts);
    const finalCards: Card[] = [];

    if (summary) finalCards.push(summary);
    if (priorities) finalCards.push(priorities);

    finalCards.push(...categorize(cards));
    finalCards.push(buildLinks(facts));

    renderCards(finalCards);

    progress.style.width = "100%";

    const dnsCount = facts.dnsRecordCount ?? 0;
    const scannedCount = selectedIps.length;
    const totalCount = resolvedIps.length;

    status.textContent = hostname
      ? `Zakończono. ${finalCards.length} kart · DNS ${dnsCount} rekordów · IP ${scannedCount}/${totalCount} · ${hostname}`
      : `Zakończono. ${finalCards.length} kart · ${facts._geoSources || 0} źródeł geo · ${target}`;
  } catch (error) {
    const message = error instanceof Error ? error.message : "nieznany błąd";
    status.textContent = `Skanowanie przerwane: ${message}`;
  } finally {
    button.disabled = false;
  }
}

function init(): void {
  const input = $("#ip") as HTMLInputElement | null;
  const button = $("#scan") as HTMLButtonElement | null;

  if (!input || !button) return;

  button.addEventListener("click", () => {
    void scan(input.value);
  });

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

