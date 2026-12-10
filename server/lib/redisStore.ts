import { logServerEvent } from './security.ts';

export type ProviderId = 'gemini' | 'safe_browsing' | 'virustotal';

export interface RedisStoreOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

interface MemoryCacheEntry {
  value: string;
  expiresAtMs: number;
  origin: 'upstash_redis' | 'memory_fallback';
}

interface MemoryCounterEntry {
  count: number;
  resetAtMs: number;
}

const memoryCache = new Map<string, MemoryCacheEntry>();
const memoryCounters = new Map<string, MemoryCounterEntry>();
const inFlightRequests = new Map<string, Promise<unknown>>();

const MAX_MEMORY_ENTRIES = 5000;
const MAX_UPSTASH_RESPONSE_BYTES = 64 * 1024;
const MAX_L1_REDIS_WARM_MS = 60_000;
const PLACEHOLDER_PATTERN = /^(your[_-]|my[_-]|replace[_-]|placeholder|changeme)/i;

let warnedInvalidUpstashConfig = false;
let cachedPingState: { status: 'connected' | 'degraded_fallback'; checkedAtMs: number } | null =
  null;

export function resetInMemoryStore(): void {
  memoryCache.clear();
  memoryCounters.clear();
  inFlightRequests.clear();
  warnedInvalidUpstashConfig = false;
  cachedPingState = null;
}

function getUpstashConfig(): { url: string; token: string } | null {
  const rawUrl = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const token = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();
  if (!rawUrl || !token) return null;

  if (PLACEHOLDER_PATTERN.test(token)) {
    if (!warnedInvalidUpstashConfig) {
      warnedInvalidUpstashConfig = true;
      logServerEvent('warn', 'upstash_config_invalid', {
        reason: 'placeholder_token',
        fallback: 'memory',
      });
    }
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    if (!warnedInvalidUpstashConfig) {
      warnedInvalidUpstashConfig = true;
      logServerEvent('warn', 'upstash_config_invalid', {
        reason: 'malformed_url',
        fallback: 'memory',
      });
    }
    return null;
  }

  if (parsed.protocol !== 'https:' || !parsed.hostname) {
    if (!warnedInvalidUpstashConfig) {
      warnedInvalidUpstashConfig = true;
      logServerEvent('warn', 'upstash_config_invalid', {
        reason: 'non_https_url',
        fallback: 'memory',
      });
    }
    return null;
  }

  // Strip trailing slashes and ignore any accidental query/hash segments
  const normalizedUrl = `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
  return { url: normalizedUrl, token };
}

export function isUpstashConfigured(): boolean {
  return getUpstashConfig() !== null;
}

function pruneExpiredMemoryEntries(): void {
  const now = Date.now();
  if (memoryCache.size > MAX_MEMORY_ENTRIES) {
    for (const [k, entry] of memoryCache.entries()) {
      if (entry.expiresAtMs <= now) memoryCache.delete(k);
    }
  }
  if (memoryCounters.size > MAX_MEMORY_ENTRIES) {
    for (const [k, entry] of memoryCounters.entries()) {
      if (entry.resetAtMs <= now) memoryCounters.delete(k);
    }
  }
}

async function runUpstashPipeline(
  commands: Array<Array<string | number>>,
  options: RedisStoreOptions = {},
): Promise<Array<{ result?: unknown; error?: string }> | null> {
  const cfg = getUpstashConfig();
  if (!cfg) return null;

  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 2500;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchFn(`${cfg.url}/pipeline`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(commands),
      signal: controller.signal,
    });

    if (!response.ok) {
      logServerEvent('warn', 'upstash_pipeline_http_error', {
        status: response.status,
        fallback: 'memory',
      });
      return null;
    }

    const bodyText = await response.text();
    if (Buffer.byteLength(bodyText, 'utf8') > MAX_UPSTASH_RESPONSE_BYTES) {
      logServerEvent('warn', 'upstash_pipeline_response_too_large', { fallback: 'memory' });
      return null;
    }

    let data: unknown;
    try {
      data = JSON.parse(bodyText);
    } catch {
      logServerEvent('warn', 'upstash_pipeline_invalid_json', { fallback: 'memory' });
      return null;
    }

    if (!Array.isArray(data) || data.length < commands.length) {
      logServerEvent('warn', 'upstash_pipeline_unexpected_shape', { fallback: 'memory' });
      return null;
    }

    return data as Array<{ result?: unknown; error?: string }>;
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    logServerEvent('warn', 'upstash_pipeline_unavailable', {
      reason: isTimeout ? 'timeout' : 'network_error',
      fallback: 'memory',
    });
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function incrementSlidingCounter(
  key: string,
  limit: number,
  windowSeconds: number,
  options: RedisStoreOptions = {},
): Promise<{
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAtEpochSeconds: number;
  retryAfterSeconds: number;
  backend: 'upstash_redis' | 'memory_fallback';
}> {
  const safeLimit = Math.max(1, Math.floor(limit));
  const safeWindow = Math.max(1, Math.floor(windowSeconds));

  const pipeline = await runUpstashPipeline(
    [
      ['INCR', key],
      ['EXPIRE', key, safeWindow, 'NX'],
      ['TTL', key],
    ],
    options,
  );

  if (
    pipeline &&
    pipeline.length >= 3 &&
    !pipeline[0]?.error &&
    !pipeline[2]?.error
  ) {
    const count = Number(pipeline[0]?.result);
    const rawTtl = Number(pipeline[2]?.result);
    if (Number.isFinite(count) && count >= 1) {
      let ttl: number;
      if (rawTtl === -1) {
        // Key exists without an expiry (e.g., EXPIRE NX failed or pre-existing persistent key).
        // Issue an explicit EXPIRE recovery so counters never remain stuck indefinitely.
        const recovery = await runUpstashPipeline([['EXPIRE', key, safeWindow]], options);
        const recovered = Boolean(
          recovery && !recovery[0]?.error && Number(recovery[0]?.result) >= 1,
        );
        logServerEvent(
          'warn',
          recovered ? 'upstash_counter_ttl_recovered' : 'upstash_counter_ttl_recovery_failed',
          { windowSeconds: safeWindow },
        );
        ttl = safeWindow;
      } else if (Number.isFinite(rawTtl) && rawTtl > 0) {
        if (pipeline[1]?.error) {
          logServerEvent('warn', 'upstash_counter_expire_nx_error', {
            action: 'preserved_active_ttl',
          });
        }
        ttl = Math.min(rawTtl, safeWindow);
      } else {
        ttl = safeWindow;
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const allowed = count <= safeLimit;

      return {
        allowed,
        limit: safeLimit,
        remaining: Math.max(0, safeLimit - count),
        resetAtEpochSeconds: nowSec + ttl,
        retryAfterSeconds: allowed ? 0 : Math.max(1, ttl),
        backend: 'upstash_redis',
      };
    }
    logServerEvent('warn', 'upstash_counter_invalid_value', { fallback: 'memory' });
  } else if (pipeline && (pipeline[0]?.error || pipeline[1]?.error || pipeline[2]?.error)) {
    logServerEvent('warn', 'upstash_counter_command_error', { fallback: 'memory' });
  }

  // Local in-memory fallback (per-instance only; distributed consistency is not guaranteed during Redis outages)
  pruneExpiredMemoryEntries();
  const nowMs = Date.now();
  const windowMs = safeWindow * 1000;
  const existing = memoryCounters.get(key);

  if (!existing || existing.resetAtMs <= nowMs) {
    const resetAtMs = nowMs + windowMs;
    memoryCounters.set(key, { count: 1, resetAtMs });
    return {
      allowed: true,
      limit: safeLimit,
      remaining: Math.max(0, safeLimit - 1),
      resetAtEpochSeconds: Math.ceil(resetAtMs / 1000),
      retryAfterSeconds: 0,
      backend: 'memory_fallback',
    };
  }

  existing.count += 1;
  const allowed = existing.count <= safeLimit;
  const retryAfterSeconds = allowed
    ? 0
    : Math.max(1, Math.ceil((existing.resetAtMs - nowMs) / 1000));

  return {
    allowed,
    limit: safeLimit,
    remaining: Math.max(0, safeLimit - existing.count),
    resetAtEpochSeconds: Math.ceil(existing.resetAtMs / 1000),
    retryAfterSeconds,
    backend: 'memory_fallback',
  };
}

export async function getCachedJson<T>(
  key: string,
  options: RedisStoreOptions = {},
): Promise<{ hit: true; value: T; backend: 'upstash_redis' | 'memory_fallback' } | { hit: false }> {
  // Check local L1 memory cache first for zero-latency repeat hits within the same warm instance
  const nowMs = Date.now();
  const local = memoryCache.get(key);
  if (local) {
    if (local.expiresAtMs > nowMs) {
      try {
        return { hit: true, value: JSON.parse(local.value) as T, backend: local.origin };
      } catch {
        memoryCache.delete(key);
      }
    } else {
      memoryCache.delete(key);
    }
  }

  const pipeline = await runUpstashPipeline(
    [
      ['GET', key],
      ['PTTL', key],
    ],
    options,
  );
  if (!pipeline || pipeline[0]?.error) {
    if (pipeline?.[0]?.error) {
      logServerEvent('warn', 'upstash_cache_get_error', { fallback: 'miss' });
    }
    return { hit: false };
  }

  const raw = pipeline[0]?.result;
  if (typeof raw === 'string' && raw.length > 0) {
    try {
      const parsed = JSON.parse(raw) as T;
      // Bound L1 warm copy strictly by remaining Redis PTTL (never outliving Redis TTL)
      const pttlMs = Number(pipeline[1]?.result);
      const l1TtlMs =
        Number.isFinite(pttlMs) && pttlMs > 0
          ? Math.min(MAX_L1_REDIS_WARM_MS, pttlMs)
          : pttlMs === -1
            ? MAX_L1_REDIS_WARM_MS
            : 0;
      if (l1TtlMs > 250) {
        pruneExpiredMemoryEntries();
        memoryCache.set(key, {
          value: raw,
          expiresAtMs: nowMs + l1TtlMs,
          origin: 'upstash_redis',
        });
      }
      return { hit: true, value: parsed, backend: 'upstash_redis' };
    } catch {
      logServerEvent('warn', 'upstash_cache_corrupt_json', { fallback: 'miss' });
      return { hit: false };
    }
  }

  return { hit: false };
}

export async function setCachedJson(
  key: string,
  value: unknown,
  ttlSeconds: number,
  options: RedisStoreOptions = {},
): Promise<'upstash_redis' | 'memory_fallback'> {
  const safeTtl = Math.max(5, Math.floor(ttlSeconds));
  let serialized: string;
  try {
    serialized = JSON.stringify(value);
  } catch {
    logServerEvent('warn', 'cache_serialization_failed', {});
    return 'memory_fallback';
  }

  const pipeline = await runUpstashPipeline([['SET', key, serialized, 'EX', safeTtl]], options);
  const backend: 'upstash_redis' | 'memory_fallback' =
    pipeline && !pipeline[0]?.error ? 'upstash_redis' : 'memory_fallback';

  if (pipeline?.[0]?.error) {
    logServerEvent('warn', 'upstash_cache_set_error', { fallback: 'memory' });
  }

  pruneExpiredMemoryEntries();
  memoryCache.set(key, {
    value: serialized,
    expiresAtMs: Date.now() + safeTtl * 1000,
    origin: backend,
  });

  return backend;
}

function providerCooldownKey(provider: ProviderId): string {
  return `csa:cooldown:${provider}`;
}

export function hasLocalProviderCooldown(provider: ProviderId): boolean {
  return memoryCache.has(providerCooldownKey(provider));
}

export async function clearProviderCooldown(
  provider: ProviderId,
  options: RedisStoreOptions = {},
): Promise<void> {
  const key = providerCooldownKey(provider);
  memoryCache.delete(key);
  await runUpstashPipeline([['DEL', key]], options);
}

export async function isProviderInCooldown(
  provider: ProviderId,
  options: RedisStoreOptions = {},
): Promise<{ active: boolean; reason?: string; remainingSeconds?: number }> {
  const key = providerCooldownKey(provider);
  const nowMs = Date.now();

  const local = memoryCache.get(key);
  if (local) {
    if (local.expiresAtMs > nowMs) {
      try {
        const parsed = JSON.parse(local.value) as { reason?: string };
        return {
          active: true,
          reason: parsed.reason,
          remainingSeconds: Math.max(1, Math.ceil((local.expiresAtMs - nowMs) / 1000)),
        };
      } catch {
        memoryCache.delete(key);
      }
    } else {
      memoryCache.delete(key);
    }
  }

  const pipeline = await runUpstashPipeline(
    [
      ['GET', key],
      ['PTTL', key],
    ],
    options,
  );
  if (!pipeline || pipeline[0]?.error) {
    return { active: false };
  }

  const raw = pipeline[0]?.result;
  if (typeof raw !== 'string' || raw.length === 0) {
    return { active: false };
  }

  const pttlMs = Number(pipeline[1]?.result);
  if (pttlMs === -1) {
    // A cooldown key without an expiry must never permanently block future requests.
    await clearProviderCooldown(provider, options);
    logServerEvent('warn', 'provider_cooldown_persistent_key_cleared', { provider });
    return { active: false };
  }

  if (!Number.isFinite(pttlMs) || pttlMs <= 0) {
    memoryCache.delete(key);
    return { active: false };
  }

  try {
    const parsed = JSON.parse(raw) as { reason?: string };
    const l1TtlMs = Math.min(MAX_L1_REDIS_WARM_MS, pttlMs);
    if (l1TtlMs > 250) {
      pruneExpiredMemoryEntries();
      memoryCache.set(key, {
        value: raw,
        expiresAtMs: nowMs + l1TtlMs,
        origin: 'upstash_redis',
      });
    }
    return {
      active: true,
      reason: parsed.reason,
      remainingSeconds: Math.max(1, Math.ceil(pttlMs / 1000)),
    };
  } catch {
    await clearProviderCooldown(provider, options);
    return { active: false };
  }
}

export async function setProviderCooldown(
  provider: ProviderId,
  ttlSeconds: number,
  reason: string,
  options: RedisStoreOptions = {},
): Promise<void> {
  const safeTtl = Math.max(1, Math.floor(ttlSeconds));
  const key = providerCooldownKey(provider);
  const serialized = JSON.stringify({ reason, setAt: new Date().toISOString() });

  const pipeline = await runUpstashPipeline([['SET', key, serialized, 'EX', safeTtl]], options);
  const backend: 'upstash_redis' | 'memory_fallback' =
    pipeline && !pipeline[0]?.error ? 'upstash_redis' : 'memory_fallback';

  pruneExpiredMemoryEntries();
  memoryCache.set(key, {
    value: serialized,
    expiresAtMs: Date.now() + safeTtl * 1000,
    origin: backend,
  });

  logServerEvent('warn', 'provider_cooldown_activated', {
    provider,
    ttlSeconds: safeTtl,
    reason,
    backend,
  });
}

/**
 * Singleflight in-flight request coalescing: ensures concurrent requests for the same key
 * execute only one upstream provider call and share its result.
 */
export async function coalesceInFlight<T>(
  key: string,
  factory: () => Promise<T>,
): Promise<T> {
  const existing = inFlightRequests.get(key) as Promise<T> | undefined;
  if (existing) {
    return existing;
  }

  const promise = (async () => {
    try {
      return await factory();
    } finally {
      inFlightRequests.delete(key);
    }
  })();

  inFlightRequests.set(key, promise);
  return promise;
}

/**
 * Non-secret live connectivity check for Upstash Redis via REST PING.
 * Cached for 15s (unless bypassCache is set) to avoid unnecessary Redis command usage on health checks.
 */
export async function pingUpstashRedis(
  options: RedisStoreOptions & { bypassCache?: boolean } = {},
): Promise<'connected' | 'degraded_fallback' | 'not_configured'> {
  if (!getUpstashConfig()) {
    return 'not_configured';
  }

  const nowMs = Date.now();
  if (!options.bypassCache && cachedPingState && nowMs - cachedPingState.checkedAtMs < 15_000) {
    return cachedPingState.status;
  }

  const pipeline = await runUpstashPipeline([['PING']], {
    fetchFn: options.fetchFn,
    timeoutMs: options.timeoutMs ?? 2000,
  });

  const ok =
    Boolean(pipeline) &&
    !pipeline?.[0]?.error &&
    typeof pipeline?.[0]?.result === 'string' &&
    pipeline[0].result.toUpperCase() === 'PONG';

  const status: 'connected' | 'degraded_fallback' = ok ? 'connected' : 'degraded_fallback';
  cachedPingState = { status, checkedAtMs: nowMs };
  return status;
}
