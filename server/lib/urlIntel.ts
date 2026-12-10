import crypto from 'node:crypto';
import net from 'node:net';
import type {
  RedirectStatus,
  UrlIntelligenceItem,
  UrlThreatClassification,
  UrlVerificationState,
} from '../../shared/types.ts';
import {
  type DnsLookupFn,
  safeResolveRedirect,
  sanitizeUrlForDisplay,
  validatePublicHttpUrl,
} from './ssrf.ts';
import {
  clearProviderCooldown,
  coalesceInFlight,
  getCachedJson,
  hasLocalProviderCooldown,
  isProviderInCooldown,
  setCachedJson,
  setProviderCooldown,
  type RedisStoreOptions,
} from './redisStore.ts';
import { logServerEvent } from './security.ts';

export const URL_CACHE_TTL_MALICIOUS_SECONDS = 6 * 60 * 60; // 6 hours
export const URL_CACHE_TTL_CLEAN_SECONDS = 60 * 60; // 1 hour

const SAFE_BROWSING_COOLDOWN_SECONDS = 120;
const VIRUSTOTAL_COOLDOWN_SECONDS = 180;

const SHORTENER_DOMAINS: Record<string, string> = {
  'bit.ly': 'Bitly (bit.ly)',
  'tinyurl.com': 'TinyURL (tinyurl.com)',
  't.co': 'X / Twitter (t.co)',
  'goo.gl': 'Google Shortener (goo.gl)',
  'rb.gy': 'Rebrandly (rb.gy)',
  'cutt.ly': 'Cutt.ly (cutt.ly)',
  'is.gd': 'is.gd (is.gd)',
  'shorturl.at': 'ShortURL (shorturl.at)',
  'tiny.cc': 'Tiny.cc (tiny.cc)',
  'ow.ly': 'Ow.ly (ow.ly)',
  'rebrand.ly': 'Rebrandly (rebrand.ly)',
  's.id': 's.id (s.id)',
  'lnkd.in': 'LinkedIn Shortener (lnkd.in)',
  'short.link': 'Short.link (short.link)',
  'v.gd': 'v.gd (v.gd)',
};

const HIGH_ABUSE_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'buzz',
  'work',
  'loan',
  'zip',
  'mov',
  'cfd',
  'icu',
]);

const SENSITIVE_QUERY_SIGNAL_KEYS = new Set([
  'otp',
  'pin',
  'upi',
  'password',
  'passwd',
  'kyc',
  'pan',
  'aadhaar',
  'cvv',
  'token',
]);

interface BrandRule {
  brand: string;
  keyword: RegExp;
  officialDomains: string[];
}

const BRAND_RULES: BrandRule[] = [
  { brand: 'SBI / YONO', keyword: /\b(sbi|yono)\b/i, officialDomains: ['sbi.co.in', 'onlinesbi.sbi', 'sbiyono.sbi'] },
  { brand: 'HDFC Bank', keyword: /\bhdfc/i, officialDomains: ['hdfcbank.com'] },
  { brand: 'ICICI Bank', keyword: /\bicici/i, officialDomains: ['icicibank.com'] },
  { brand: 'Axis Bank', keyword: /\baxisbank|axis-?bank/i, officialDomains: ['axisbank.com'] },
  { brand: 'Paytm', keyword: /\bpaytm/i, officialDomains: ['paytm.com'] },
  { brand: 'PhonePe', keyword: /\bphonepe/i, officialDomains: ['phonepe.com'] },
  { brand: 'Google', keyword: /\bgoogle|gpay/i, officialDomains: ['google.com', 'google.co.in'] },
  { brand: 'UIDAI / Aadhaar', keyword: /\baadhaar|uidai/i, officialDomains: ['uidai.gov.in'] },
  { brand: 'Income Tax / PAN', keyword: /\bpan-?kyc|incometax|nsdl/i, officialDomains: ['incometax.gov.in', 'onlineservices.nsdl.com'] },
  { brand: 'University / Campus Fee', keyword: /(edu-?fee|pay-?edu|hall-?ticket|exam-?fee|campus-?fee)/i, officialDomains: ['.edu.in', '.ac.in'] },
];

export interface LocalUrlAnalysis {
  domain: string;
  protocol: string;
  httpsAvailable: boolean;
  isShortened: boolean;
  shortenerProvider: string | null;
  structureSummary: string;
  brandImpersonationSignal: string | null;
  localSignals: string[];
  hasLocalSuspicion: boolean;
}

function matchesOfficialDomain(hostname: string, officialDomains: string[]): boolean {
  const lower = hostname.toLowerCase();
  return officialDomains.some((official) => {
    if (official.startsWith('.')) {
      return lower.endsWith(official);
    }
    return lower === official || lower.endsWith(`.${official}`);
  });
}

function detectBrandImpersonationSignal(
  hostname: string,
  pathname: string,
  isShortened: boolean,
): string | null {
  const combined = `${hostname}${pathname}`.toLowerCase();
  for (const rule of BRAND_RULES) {
    if (rule.keyword.test(combined) && !matchesOfficialDomain(hostname, rule.officialDomains)) {
      if (isShortened) {
        return `URL path references ${rule.brand} while hosted on a URL shortener (${hostname}) rather than an official domain.`;
      }
      return `Domain or path references ${rule.brand} on non-official host "${hostname}".`;
    }
  }
  if (/\.apk($|\?)/i.test(pathname)) {
    return 'Direct Android APK package link detected—high risk of sideloaded malware.';
  }
  return null;
}

/**
 * Standalone Local URL Intelligence Engine (works with zero external APIs).
 */
export function analyzeUrlLocally(parsed: URL, rawUrl: string): LocalUrlAnalysis {
  const domain = parsed.hostname.toLowerCase();
  const protocol = parsed.protocol;
  const httpsAvailable = protocol === 'https:';
  const shortenerProvider = SHORTENER_DOMAINS[domain] ?? null;
  const isShortened = Boolean(shortenerProvider);
  const pathPart = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '/';
  const queryNote = parsed.search ? ' · Has query parameters' : '';
  const structureSummary = `${httpsAvailable ? 'HTTPS' : `${protocol.replace(':', '').toUpperCase()} (unencrypted)`} · Host ${domain} · Path ${pathPart}${queryNote}`;

  const brandImpersonationSignal = detectBrandImpersonationSignal(
    domain,
    parsed.pathname,
    isShortened,
  );

  const localSignals: string[] = [];

  if (!httpsAvailable) {
    localSignals.push('Uses unencrypted HTTP transport instead of HTTPS.');
  }

  if (isShortened) {
    localSignals.push(`URL shortener (${shortenerProvider}) hides the true final destination.`);
  }

  if (brandImpersonationSignal) {
    localSignals.push(brandImpersonationSignal);
  }

  // Punycode / IDN homograph check
  if (domain.split('.').some((label) => label.startsWith('xn--'))) {
    localSignals.push(
      'Contains Punycode (xn--) internationalized domain label, commonly abused in homograph lookalike scams.',
    );
  }

  // Raw IP-address host check
  const unbracketed = domain.replace(/^\[|\]$/g, '');
  if (net.isIP(unbracketed) !== 0) {
    localSignals.push('Uses a raw IP address instead of a registered domain name.');
  }

  // Excessive subdomain nesting check (e.g., sbi.kyc.verify.example.com)
  const labels = domain.split('.').filter(Boolean);
  if (net.isIP(unbracketed) === 0 && labels.length >= 4) {
    localSignals.push(
      `Deeply nested subdomain structure (${labels.length} levels), often used to disguise untrusted root domains.`,
    );
  }

  // High-abuse / disposable TLD check
  const tld = labels.length >= 2 ? labels[labels.length - 1] : '';
  if (tld && HIGH_ABUSE_TLDS.has(tld)) {
    localSignals.push(`Hosted on high-abuse top-level domain (.${tld}) frequently seen in phishing campaigns.`);
  }

  // Embedded credentials (@) in original raw URL
  if (parsed.username || parsed.password || /\/\/[^/\s]*@/.test(rawUrl)) {
    localSignals.push('Contains embedded user-info (@) trick often used to spoof visible hostnames.');
  }

  // Sensitive query parameter check
  const sensitiveKeysFound: string[] = [];
  for (const [k] of Array.from(parsed.searchParams.entries())) {
    if (SENSITIVE_QUERY_SIGNAL_KEYS.has(k.toLowerCase())) {
      sensitiveKeysFound.push(k.toLowerCase());
    }
  }
  if (sensitiveKeysFound.length > 0) {
    localSignals.push(
      `Query string contains sensitive credential/payment parameter names (${Array.from(new Set(sensitiveKeysFound)).join(', ')}).`,
    );
  }

  // Direct Android APK or executable download check
  if (/\.apk($|\?)/i.test(parsed.pathname)) {
    const apkSignal = 'Direct Android APK package link detected—high risk of sideloaded malware.';
    if (!localSignals.includes(apkSignal)) {
      localSignals.push(apkSignal);
    }
  } else if (/\.(exe|scr|bat|msi)($|\?)/i.test(parsed.pathname)) {
    localSignals.push('Direct executable file download path detected.');
  }

  const hasLocalSuspicion = localSignals.length > 0;

  return {
    domain,
    protocol,
    httpsAvailable,
    isShortened,
    shortenerProvider,
    structureSummary,
    brandImpersonationSignal,
    localSignals,
    hasLocalSuspicion,
  };
}

export interface ReputationProviderResult {
  status: 'malicious' | 'clean' | 'unavailable' | 'not_configured';
  provider: string | null;
  detail: string;
  rateLimited?: boolean;
  fromCache?: boolean;
}

export type ReputationLookupFn = (normalizedUrl: string) => Promise<ReputationProviderResult>;

const CACHE_KEY_SENSITIVE_PARAM_PATTERN =
  /^(token|auth|key|api[_-]?key|secret|password|passwd|otp|pin|code|sig|signature|session|sid|jwt|email|phone|mobile|pan|aadhaar|account|acct|upi|cvv)$/i;

/**
 * Produces a canonical, credential-free representation of a URL for deterministic cache keys:
 * - lowercases protocol & hostname
 * - removes embedded username/password and hash fragments
 * - strips default ports (:80 for http, :443 for https)
 * - normalizes non-root trailing slashes
 * - redacts sensitive query parameter values and sorts remaining params deterministically
 */
export function normalizeUrlForCacheKey(rawUrl: string): string {
  const sanitized = sanitizeUrlForDisplay(rawUrl);
  try {
    const parsed = new URL(sanitized);
    parsed.username = '';
    parsed.password = '';
    parsed.hash = '';
    parsed.hostname = parsed.hostname.toLowerCase();

    if (
      (parsed.protocol === 'http:' && parsed.port === '80') ||
      (parsed.protocol === 'https:' && parsed.port === '443')
    ) {
      parsed.port = '';
    }

    if (parsed.pathname.length > 1) {
      parsed.pathname = parsed.pathname.replace(/\/+$/, '') || '/';
    }

    const entries = Array.from(parsed.searchParams.entries()).map(([k, v]) => {
      const lowerKey = k.toLowerCase();
      const safeVal = CACHE_KEY_SENSITIVE_PARAM_PATTERN.test(lowerKey) ? '[REDACTED]' : v;
      return [lowerKey, safeVal] as const;
    });
    entries.sort(([aKey, aVal], [bKey, bVal]) =>
      aKey === bKey ? aVal.localeCompare(bVal) : aKey.localeCompare(bKey),
    );

    parsed.search = '';
    for (const [k, v] of entries) {
      parsed.searchParams.append(k, v);
    }

    return parsed.toString();
  } catch {
    return sanitized.trim().toLowerCase();
  }
}

export function buildUrlReputationCacheKey(rawUrl: string): string {
  const canonical = normalizeUrlForCacheKey(rawUrl);
  const hash = crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 32);
  return `csa:urlrep:${hash}`;
}

function isValidCachedReputation(value: unknown): value is ReputationProviderResult {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Partial<ReputationProviderResult>;
  // Never accept temporary errors, timeouts, unverified, or unknown statuses from URL cache
  if (candidate.status !== 'malicious' && candidate.status !== 'clean') {
    return false;
  }
  if (typeof candidate.detail !== 'string' || candidate.detail.trim().length === 0) {
    return false;
  }
  if (candidate.provider !== null && typeof candidate.provider !== 'string') {
    return false;
  }
  return true;
}

async function querySafeBrowsing(
  urlToCheck: string,
  apiKey: string,
  fetchFn: typeof fetch,
): Promise<ReputationProviderResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const endpoint = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';
    const response = await fetchFn(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Goog-Api-Key': apiKey,
      },
      body: JSON.stringify({
        client: {
          clientId: 'campus-sms-analyzer',
          clientVersion: '1.0.0',
        },
        threatInfo: {
          threatTypes: [
            'MALWARE',
            'SOCIAL_ENGINEERING',
            'UNWANTED_SOFTWARE',
            'POTENTIALLY_HARMFUL_APPLICATION',
          ],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url: urlToCheck }],
        },
      }),
      signal: controller.signal,
    });

    if (response.status === 429) {
      logServerEvent('warn', 'safe_browsing_rate_limited', { status: 429 });
      return {
        status: 'unavailable',
        provider: 'Google Safe Browsing',
        detail: 'URL verification currently unavailable. This link has not been verified.',
        rateLimited: true,
      };
    }

    if (!response.ok) {
      logServerEvent('warn', 'safe_browsing_http_error', { status: response.status });
      return {
        status: 'unavailable',
        provider: 'Google Safe Browsing',
        detail: 'URL verification currently unavailable. This link has not been verified.',
      };
    }

    const bodyText = await response.text();
    if (bodyText.length > 65536) {
      return {
        status: 'unavailable',
        provider: 'Google Safe Browsing',
        detail: 'URL verification currently unavailable. This link has not been verified.',
      };
    }

    const data = JSON.parse(bodyText) as { matches?: Array<{ threatType?: string }> };
    if (Array.isArray(data.matches) && data.matches.length > 0) {
      const types = Array.from(
        new Set(data.matches.map((m) => m.threatType || 'THREAT')),
      ).join(', ');
      return {
        status: 'malicious',
        provider: 'Google Safe Browsing',
        detail: `Flagged by Google Safe Browsing (${types}).`,
      };
    }

    return {
      status: 'clean',
      provider: 'Google Safe Browsing',
      detail:
        'No known threat match in Google Safe Browsing at check time (does not guarantee safety).',
    };
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    logServerEvent('warn', 'safe_browsing_network_error', {
      reason: isTimeout ? 'timeout' : 'network_error',
    });
    return {
      status: 'unavailable',
      provider: 'Google Safe Browsing',
      detail: 'URL verification currently unavailable. This link has not been verified.',
    };
  } finally {
    clearTimeout(timer);
  }
}

async function queryVirusTotal(
  urlToCheck: string,
  apiKey: string,
  fetchFn: typeof fetch,
): Promise<ReputationProviderResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const urlId = Buffer.from(urlToCheck).toString('base64url');
    const response = await fetchFn(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      method: 'GET',
      headers: {
        'x-apikey': apiKey,
        Accept: 'application/json',
      },
      signal: controller.signal,
    });

    if (response.status === 429) {
      logServerEvent('warn', 'virustotal_rate_limited', { status: 429 });
      return {
        status: 'unavailable',
        provider: 'VirusTotal',
        detail: 'URL verification currently unavailable. This link has not been verified.',
        rateLimited: true,
      };
    }

    if (response.status === 404) {
      // Unindexed URL must NEVER be treated as safe
      return {
        status: 'unavailable',
        provider: 'VirusTotal',
        detail: 'URL verification currently unavailable. This link has not been verified.',
      };
    }

    if (!response.ok) {
      logServerEvent('warn', 'virustotal_http_error', { status: response.status });
      return {
        status: 'unavailable',
        provider: 'VirusTotal',
        detail: 'URL verification currently unavailable. This link has not been verified.',
      };
    }

    const bodyText = await response.text();
    if (bodyText.length > 131072) {
      return {
        status: 'unavailable',
        provider: 'VirusTotal',
        detail: 'URL verification currently unavailable. This link has not been verified.',
      };
    }

    const data = JSON.parse(bodyText) as {
      data?: {
        attributes?: {
          last_analysis_stats?: {
            malicious?: number;
            suspicious?: number;
            harmless?: number;
          };
        };
      };
    };

    const stats = data?.data?.attributes?.last_analysis_stats;
    const malicious = Number(stats?.malicious ?? 0);
    const suspicious = Number(stats?.suspicious ?? 0);

    if (malicious > 0 || suspicious > 1) {
      return {
        status: 'malicious',
        provider: 'VirusTotal',
        detail: `Flagged by VirusTotal engines (${malicious} malicious, ${suspicious} suspicious).`,
      };
    }

    return {
      status: 'clean',
      provider: 'VirusTotal',
      detail: 'No known threat match in VirusTotal cache at check time (does not guarantee safety).',
    };
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    logServerEvent('warn', 'virustotal_network_error', {
      reason: isTimeout ? 'timeout' : 'network_error',
    });
    return {
      status: 'unavailable',
      provider: 'VirusTotal',
      detail: 'URL verification currently unavailable. This link has not been verified.',
    };
  } finally {
    clearTimeout(timer);
  }
}

export interface DefaultReputationOptions {
  fetchFn?: typeof fetch;
  redisOptions?: RedisStoreOptions;
  bypassUnavailableCache?: boolean;
  disableCache?: boolean;
}

/**
 * Cache-first, coalesced URL reputation lookup:
 * 1. Check Upstash Redis / L1 cache (6h malicious, 1h clean, 2m outage negative cache)
 * 2. Coalesce concurrent requests for the same URL via singleflight
 * 3. Query Google Safe Browsing (primary)
 * 4. Query VirusTotal ONLY as optional secondary fallback when Safe Browsing is unconfigured or unavailable
 * 5. Never interpret timeout, quota exhaustion, or missing result as safe
 */
export async function defaultReputationLookup(
  normalizedUrl: string,
  options: DefaultReputationOptions = {},
): Promise<ReputationProviderResult> {
  const fetchFn = options.fetchFn ?? fetch;
  const redisOptions = options.redisOptions;

  const safeBrowsingKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  const virusTotalKey = process.env.VIRUSTOTAL_API_KEY?.trim();

  if (!safeBrowsingKey && !virusTotalKey) {
    return {
      status: 'not_configured',
      provider: null,
      detail: 'URL verification currently unavailable. This link has not been verified.',
      fromCache: false,
    };
  }

  // Minimize query leakage before hashing or sending to reputation providers
  const sanitizedForProvider = sanitizeUrlForDisplay(normalizedUrl);
  const cacheKey = buildUrlReputationCacheKey(sanitizedForProvider);

  // 1. Shared cache read (only verified malicious/clean verdicts are ever served from cache)
  if (!options.disableCache) {
    const cached = await getCachedJson<unknown>(cacheKey, redisOptions);
    if (cached.hit && isValidCachedReputation(cached.value)) {
      return {
        status: cached.value.status,
        provider: cached.value.provider,
        detail: cached.value.detail,
        fromCache: true,
      };
    }
  }

  // 2. Singleflight coalescing prevents duplicate upstream API calls for simultaneous checks
  return coalesceInFlight(cacheKey, async () => {
    let finalResult: ReputationProviderResult = {
      status: 'unavailable',
      provider: null,
      detail: 'URL verification currently unavailable. This link has not been verified.',
      fromCache: false,
    };

    let safeBrowsingResolved = false;

    // 3. Primary: Google Safe Browsing v4
    if (safeBrowsingKey) {
      const sbCooldown = await isProviderInCooldown('safe_browsing', redisOptions);
      if (!sbCooldown.active) {
        const sbResult = await querySafeBrowsing(sanitizedForProvider, safeBrowsingKey, fetchFn);
        if (sbResult.status === 'malicious' || sbResult.status === 'clean') {
          if (hasLocalProviderCooldown('safe_browsing')) {
            await clearProviderCooldown('safe_browsing', redisOptions);
          }
          finalResult = { ...sbResult, fromCache: false };
          safeBrowsingResolved = true;
        } else {
          if (sbResult.rateLimited) {
            await setProviderCooldown(
              'safe_browsing',
              SAFE_BROWSING_COOLDOWN_SECONDS,
              'http_429_quota',
              redisOptions,
            );
          }
          finalResult = { ...sbResult, fromCache: false };
        }
      } else {
        logServerEvent('info', 'safe_browsing_skipped_cooldown', { reason: sbCooldown.reason });
      }
    }

    // 4. Optional Secondary Fallback: VirusTotal v3 ONLY if Safe Browsing did not resolve
    if (!safeBrowsingResolved && virusTotalKey) {
      const vtCooldown = await isProviderInCooldown('virustotal', redisOptions);
      if (!vtCooldown.active) {
        const vtResult = await queryVirusTotal(sanitizedForProvider, virusTotalKey, fetchFn);
        if (vtResult.status === 'malicious' || vtResult.status === 'clean') {
          if (hasLocalProviderCooldown('virustotal')) {
            await clearProviderCooldown('virustotal', redisOptions);
          }
          finalResult = { ...vtResult, fromCache: false };
        } else {
          if (vtResult.rateLimited) {
            await setProviderCooldown(
              'virustotal',
              VIRUSTOTAL_COOLDOWN_SECONDS,
              'http_429_quota',
              redisOptions,
            );
          }
          finalResult = { ...vtResult, fromCache: false };
        }
      } else {
        logServerEvent('info', 'virustotal_skipped_cooldown', { reason: vtCooldown.reason });
      }
    }

    // 5. Cache ONLY verified reputation results (6h malicious, 1h clean).
    // Temporary API errors, timeouts, HTTP 429/5xx, and unverified results are NEVER cached
    // in csa:urlrep:* (and can never be served as safe). Quota spikes use csa:cooldown:<provider>.
    if (
      !options.disableCache &&
      (finalResult.status === 'malicious' || finalResult.status === 'clean')
    ) {
      const ttl =
        finalResult.status === 'malicious'
          ? URL_CACHE_TTL_MALICIOUS_SECONDS
          : URL_CACHE_TTL_CLEAN_SECONDS;

      await setCachedJson(
        cacheKey,
        {
          status: finalResult.status,
          provider: finalResult.provider,
          detail: finalResult.detail,
        },
        ttl,
        redisOptions,
      );
    }

    return finalResult;
  });
}

export interface InspectUrlOptions {
  dnsLookup?: DnsLookupFn;
  reputationLookup?: ReputationLookupFn;
  fetchFn?: typeof fetch;
  redisOptions?: RedisStoreOptions;
  enableRedirectResolution?: boolean;
  skipLiveLookups?: boolean;
  bypassUnavailableCache?: boolean;
  disableCache?: boolean;
}

export async function inspectSingleUrl(
  rawUrl: string,
  options: InspectUrlOptions = {},
): Promise<UrlIntelligenceItem> {
  const id = `url-${crypto.createHash('sha256').update(rawUrl).digest('hex').slice(0, 10)}`;
  const displayUrl = sanitizeUrlForDisplay(rawUrl);

  let parsed: URL | null = null;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return {
      id,
      originalUrl: displayUrl,
      displayUrl,
      domain: 'invalid-url',
      protocol: 'unknown',
      structureSummary: 'Malformed URL structure',
      isShortened: false,
      shortenerProvider: null,
      httpsAvailable: false,
      reputationResult: 'URL could not be parsed safely.',
      reputationProvider: null,
      brandImpersonationSignal: null,
      redirectDestination: null,
      redirectStatus: 'blocked_ssrf',
      threatClassification: 'Suspicious',
      verificationState: 'blocked_ssrf',
      statusMessage: 'URL verification currently unavailable. This link has not been verified.',
      retryable: false,
      fromCache: false,
      localSignals: ['Malformed URL syntax.'],
    };
  }

  // Local URL intelligence runs first with zero external APIs
  const local = analyzeUrlLocally(parsed, rawUrl);

  // SSRF validation runs BEFORE any outbound network request
  const ssrfCheck = await validatePublicHttpUrl(rawUrl, {
    resolveDns: !options.skipLiveLookups,
    dnsLookup: options.dnsLookup,
  });

  if (!ssrfCheck.allowed) {
    return {
      id,
      originalUrl: displayUrl,
      displayUrl,
      domain: local.domain,
      protocol: local.protocol,
      structureSummary: local.structureSummary,
      isShortened: local.isShortened,
      shortenerProvider: local.shortenerProvider,
      httpsAvailable: local.httpsAvailable,
      reputationResult: `Blocked by SSRF safety policy: ${ssrfCheck.reason ?? 'Non-public destination.'}`,
      reputationProvider: null,
      brandImpersonationSignal: local.brandImpersonationSignal,
      redirectDestination: null,
      redirectStatus: 'blocked_ssrf',
      threatClassification: 'Suspicious',
      verificationState: 'blocked_ssrf',
      statusMessage: 'Destination blocked by server SSRF protection. This link has not been verified.',
      retryable: false,
      fromCache: false,
      localSignals: [
        ...local.localSignals,
        ssrfCheck.reason ?? 'Non-public or restricted network destination blocked.',
      ],
    };
  }

  let redirectStatus: RedirectStatus = local.isShortened ? 'unverified' : 'not_applicable';
  let redirectDestination: string | null = null;

  if (local.isShortened && !options.skipLiveLookups) {
    const redirectRes = await safeResolveRedirect(ssrfCheck.normalizedUrl ?? rawUrl, {
      enabled: options.enableRedirectResolution,
      dnsLookup: options.dnsLookup,
      fetchFn: options.fetchFn,
    });
    redirectStatus = redirectRes.status;
    redirectDestination = redirectRes.destination;
  }

  const lookupFn =
    options.reputationLookup ??
    ((u) =>
      defaultReputationLookup(u, {
        fetchFn: options.fetchFn,
        redisOptions: options.redisOptions,
        bypassUnavailableCache: options.bypassUnavailableCache,
        disableCache: options.disableCache,
      }));

  const repResult: ReputationProviderResult = options.skipLiveLookups
    ? {
        status: 'unavailable',
        provider: null,
        detail: 'URL verification currently unavailable. This link has not been verified.',
        fromCache: false,
      }
    : await lookupFn(ssrfCheck.normalizedUrl ?? rawUrl);

  let verificationState: UrlVerificationState = 'unavailable';
  let threatClassification: UrlThreatClassification = 'Unverified';
  let statusMessage = 'URL verification currently unavailable. This link has not been verified.';
  let retryable = true;

  const hasLocalSuspicion = local.hasLocalSuspicion || redirectStatus === 'blocked_ssrf';

  if (repResult.status === 'malicious') {
    verificationState = 'verified';
    threatClassification = 'Malicious';
    statusMessage = repResult.detail;
    retryable = false;
  } else if (repResult.status === 'clean') {
    verificationState = 'verified';
    threatClassification = hasLocalSuspicion ? 'Suspicious' : 'No Known Threat Detected';
    statusMessage = hasLocalSuspicion
      ? `${repResult.detail} Local structural or impersonation signals still warrant caution.`
      : repResult.detail;
    retryable = false;
  } else if (repResult.status === 'not_configured') {
    verificationState = 'not_configured';
    threatClassification = hasLocalSuspicion ? 'Suspicious' : 'Unverified';
    statusMessage = 'URL verification currently unavailable. This link has not been verified.';
    retryable = true;
  } else {
    // Unavailable, timed out, rate-limited, or unindexed -> NEVER safe
    verificationState = 'unavailable';
    threatClassification = hasLocalSuspicion ? 'Suspicious' : 'Unverified';
    statusMessage = 'URL verification currently unavailable. This link has not been verified.';
    retryable = true;
  }

  return {
    id,
    originalUrl: displayUrl,
    displayUrl,
    domain: local.domain,
    protocol: local.protocol,
    structureSummary: local.structureSummary,
    isShortened: local.isShortened,
    shortenerProvider: local.shortenerProvider,
    httpsAvailable: local.httpsAvailable,
    reputationResult: repResult.detail,
    reputationProvider: repResult.provider,
    brandImpersonationSignal: local.brandImpersonationSignal,
    redirectDestination,
    redirectStatus,
    threatClassification,
    verificationState,
    statusMessage,
    retryable,
    fromCache: Boolean(repResult.fromCache),
    localSignals: local.localSignals,
  };
}

export async function inspectUrls(
  urls: string[],
  options: InspectUrlOptions = {},
): Promise<UrlIntelligenceItem[]> {
  const unique = Array.from(new Set(urls)).slice(0, 10);
  // Inspect each URL independently so one failure cannot hide others
  return Promise.all(unique.map((url) => inspectSingleUrl(url, options)));
}
