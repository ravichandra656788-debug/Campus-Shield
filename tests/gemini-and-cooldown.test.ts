import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import {
  analyzeWithGemini,
  classifyGeminiProviderError,
  extractGeminiErrorDetails,
  GeminiProviderError,
} from '../server/lib/gemini.ts';
import { runHybridAnalysisPipeline } from '../server/lib/analyzePipeline.ts';
import {
  clearProviderCooldown,
  isProviderInCooldown,
  resetInMemoryStore,
  setProviderCooldown,
} from '../server/lib/redisStore.ts';
import { inspectSingleUrl } from '../server/lib/urlIntel.ts';

const PUBLIC_DNS_MOCK = async () => [{ address: '93.184.216.34', family: 4 }];

function createValidGeminiJson(supportingText: string): string {
  return JSON.stringify({
    riskLevel: 'High Risk',
    riskScore: 91,
    highlightedPhrases: [supportingText],
    redFlags: ['Urgent account threat with suspicious external link'],
    explanation:
      'This message uses false urgency and directs the recipient to an unverified external link.',
    safeNextStep: 'Do not click the link and verify via the official website or app.',
    scamDna: [
      {
        technique: 'False Urgency',
        status: 'Detected',
        supportingText,
        whySuspicious: 'Pressures the student into acting immediately without checking.',
        potentialImpact: 'Credential theft or unauthorized payment.',
      },
    ],
  });
}

describe('Gemini error classification, safe diagnostics, and retry policy', () => {
  afterEach(() => {
    resetInMemoryStore();
  });

  it('classifies auth, model, bad request, quota, overload, timeout, network, and provider errors distinctly', () => {
    // 401/403 auth error
    const authRes = classifyGeminiProviderError(
      Object.assign(new Error('API key not valid. Please pass a valid API key.'), { status: 403 }),
      false,
    );
    assert.equal(authRes.error.code, 'GEMINI_AUTH_ERROR');
    assert.equal(authRes.error.retryable, false);
    assert.equal(authRes.error.upstreamStatus, 403);

    // 404 invalid / deprecated model
    const modelRes = classifyGeminiProviderError(
      Object.assign(
        new Error(
          JSON.stringify({
            error: {
              code: 404,
              message: 'models/gemini-2.5-flash-lite is no longer available to new users.',
              status: 'NOT_FOUND',
            },
          }),
        ),
        { name: 'ApiError', status: 404 },
      ),
      false,
    );
    assert.equal(modelRes.error.code, 'GEMINI_INVALID_MODEL');
    assert.equal(modelRes.error.retryable, false);
    assert.equal(modelRes.details.providerStatus, 'NOT_FOUND');

    // 400 bad request
    const badReqRes = classifyGeminiProviderError(
      Object.assign(new Error('INVALID_ARGUMENT: schema mismatch'), { status: 400 }),
      false,
    );
    assert.equal(badReqRes.error.code, 'GEMINI_BAD_REQUEST');
    assert.equal(badReqRes.error.retryable, false);

    // 429 quota / rate limit
    const quotaRes = classifyGeminiProviderError(
      Object.assign(
        new Error(
          JSON.stringify({
            error: {
              code: 429,
              message: 'Resource has been exhausted (e.g. check quota).',
              status: 'RESOURCE_EXHAUSTED',
            },
          }),
        ),
        { name: 'ApiError', status: 429 },
      ),
      false,
    );
    assert.equal(quotaRes.error.code, 'GEMINI_RATE_LIMITED');
    assert.equal(quotaRes.error.retryable, true);
    assert.equal(quotaRes.error.upstreamStatus, 429);

    // 503 high demand / overloaded (exact shape returned by Gemini API)
    const overloadRes = classifyGeminiProviderError(
      Object.assign(
        new Error(
          JSON.stringify({
            error: {
              code: 503,
              message: 'This model is currently experiencing high demand. Please try again later.',
              status: 'UNAVAILABLE',
            },
          }),
        ),
        { name: 'ApiError', status: 503 },
      ),
      false,
    );
    assert.equal(overloadRes.error.code, 'GEMINI_OVERLOADED');
    assert.equal(overloadRes.error.retryable, true);
    assert.equal(overloadRes.error.upstreamStatus, 503);
    assert.equal(overloadRes.error.providerStatus, 'UNAVAILABLE');

    // Timeout
    const timeoutRes = classifyGeminiProviderError(
      Object.assign(new Error('The operation was aborted'), { name: 'AbortError' }),
      true,
    );
    assert.equal(timeoutRes.error.code, 'GEMINI_TIMEOUT');
    assert.equal(timeoutRes.error.retryable, true);

    // Network failure
    const netRes = classifyGeminiProviderError(
      Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } }),
      false,
    );
    assert.equal(netRes.error.code, 'GEMINI_NETWORK_ERROR');
    assert.equal(netRes.error.retryable, true);

    // Generic 500 provider error
    const serverRes = classifyGeminiProviderError(
      Object.assign(new Error('Internal backend error'), { status: 500 }),
      false,
    );
    assert.equal(serverRes.error.code, 'GEMINI_PROVIDER_ERROR');
    assert.equal(serverRes.error.retryable, true);
  });

  it('redacts API keys, bearer tokens, and query tokens from extracted provider error messages', () => {
    const details = extractGeminiErrorDetails(
      new Error(
        'Request to https://generativelanguage.googleapis.com?key=AIzaSyDummySecretValue1234567890 failed with Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig',
      ),
    );
    assert.ok(!details.sanitizedMessage.includes('AIzaSyDummySecretValue1234567890'));
    assert.ok(!details.sanitizedMessage.includes('eyJhbGciOiJIUzI1NiJ9'));
    assert.ok(details.sanitizedMessage.includes('[REDACTED'));
  });

  it('prevents retry storms on 429 rate limits while retrying transient 503 overloads', async () => {
    let quotaAttempts = 0;
    await assert.rejects(
      analyzeWithGemini('VK-TEST-S', 'Urgent verify account immediately', {
        maxRetries: 2,
        baseBackoffMs: 1,
        caller: async () => {
          quotaAttempts += 1;
          throw new GeminiProviderError('GEMINI_RATE_LIMITED', 'Quota exceeded', 429, true);
        },
      }),
      (err: unknown) => err instanceof GeminiProviderError && err.code === 'GEMINI_RATE_LIMITED',
    );
    assert.equal(quotaAttempts, 1);

    let overloadAttempts = 0;
    const recovered = await analyzeWithGemini('VK-TEST-S', 'Urgent verify account immediately', {
      maxRetries: 1,
      baseBackoffMs: 1,
      caller: async () => {
        overloadAttempts += 1;
        if (overloadAttempts === 1) {
          throw new GeminiProviderError('GEMINI_OVERLOADED', 'High demand', 503, true);
        }
        return createValidGeminiJson('Urgent verify account');
      },
    });
    assert.equal(overloadAttempts, 2);
    assert.equal(recovered.riskLevel, 'High Risk');
  });
});

describe('Gemini cooldown lifecycle, expiration, and fallback boundaries', () => {
  const prevRedisUrl = process.env.UPSTASH_REDIS_REST_URL;
  const prevRedisToken = process.env.UPSTASH_REDIS_REST_TOKEN;

  afterEach(() => {
    resetInMemoryStore();
    if (prevRedisUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
    else process.env.UPSTASH_REDIS_REST_URL = prevRedisUrl;
    if (prevRedisToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = prevRedisToken;
  });

  it('expires Gemini cooldown after TTL and resumes live Gemini calls automatically', async () => {
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;

    await setProviderCooldown('gemini', 1, 'GEMINI_OVERLOADED');
    const activeState = await isProviderInCooldown('gemini');
    assert.equal(activeState.active, true);
    assert.equal(activeState.reason, 'GEMINI_OVERLOADED');

    // During active cooldown, pipeline returns transparent local fallback without invoking Gemini
    let geminiCalledDuringCooldown = false;
    const fallbackResult = await runHybridAnalysisPipeline(
      {
        sender: 'AD-ALERT-S',
        message: 'Urgent verify account now to avoid suspension.',
        verifyUrls: false,
      },
      {
        geminiCaller: async () => {
          geminiCalledDuringCooldown = true;
          return createValidGeminiJson('Urgent verify account');
        },
        urlOptions: { dnsLookup: PUBLIC_DNS_MOCK },
      },
    );
    assert.equal(geminiCalledDuringCooldown, false);
    assert.equal(fallbackResult.source, 'local_fallback');
    assert.ok(fallbackResult.fallbackNotice?.includes('cooling down'));

    // Wait for 1-second cooldown TTL to expire
    await new Promise((resolve) => setTimeout(resolve, 1150));

    const expiredState = await isProviderInCooldown('gemini');
    assert.equal(expiredState.active, false);

    // After expiration, Gemini is called again and succeeds
    let geminiCalledAfterExpiry = false;
    const liveResult = await runHybridAnalysisPipeline(
      {
        sender: 'AD-ALERT-S',
        message: 'Urgent verify account now to avoid suspension.',
        verifyUrls: false,
      },
      {
        geminiCaller: async () => {
          geminiCalledAfterExpiry = true;
          return createValidGeminiJson('Urgent verify account');
        },
        urlOptions: { dnsLookup: PUBLIC_DNS_MOCK },
      },
    );
    assert.equal(geminiCalledAfterExpiry, true);
    assert.equal(liveResult.source, 'live_hybrid');
    assert.equal(liveResult.fallbackNotice, undefined);
  });

  it('does NOT activate a global cooldown for per-request GEMINI_INVALID_OUTPUT', async () => {
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;

    const first = await runHybridAnalysisPipeline(
      {
        sender: 'AD-TEST-S',
        message: 'Urgent KYC update required immediately.',
        verifyUrls: false,
      },
      {
        geminiMaxRetries: 0,
        geminiCaller: async () => 'not valid json {',
        urlOptions: { dnsLookup: PUBLIC_DNS_MOCK },
      },
    );
    assert.equal(first.source, 'local_fallback');

    // Cooldown must remain inactive so the next request still attempts Gemini
    const cooldown = await isProviderInCooldown('gemini');
    assert.equal(cooldown.active, false);
  });

  it('surfaces GEMINI_AUTH_ERROR and GEMINI_INVALID_MODEL without masking or setting cooldown', async () => {
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;

    for (const code of ['GEMINI_AUTH_ERROR', 'GEMINI_INVALID_MODEL', 'GEMINI_BAD_REQUEST'] as const) {
      await assert.rejects(
        runHybridAnalysisPipeline(
          {
            sender: 'AD-TEST-S',
            message: 'Test message for non-fallback error handling.',
            verifyUrls: false,
          },
          {
            geminiMaxRetries: 0,
            geminiCaller: async () => {
              throw new GeminiProviderError(code, `Simulated ${code}`, 503, false);
            },
            urlOptions: { dnsLookup: PUBLIC_DNS_MOCK },
          },
        ),
        (err: unknown) => err instanceof GeminiProviderError && err.code === code,
      );

      const cooldown = await isProviderInCooldown('gemini');
      assert.equal(cooldown.active, false, `${code} must not activate a cooldown`);
    }
  });

  it('auto-clears a persistent Redis cooldown key (PTTL === -1) so cooldown never sticks permanently', async () => {
    process.env.UPSTASH_REDIS_REST_URL = 'https://mock-upstash.example.com';
    process.env.UPSTASH_REDIS_REST_TOKEN = 'valid_test_token_12345';

    const commandsSeen: Array<Array<string | number>> = [];
    const mockRedisFetch = (async (_input: string | URL, init?: RequestInit) => {
      const cmds = JSON.parse(String(init?.body ?? '[]')) as Array<Array<string | number>>;
      commandsSeen.push(...cmds);
      if (cmds[0]?.[0] === 'GET') {
        return new Response(
          JSON.stringify([
            { result: JSON.stringify({ reason: 'GEMINI_OVERLOADED' }) },
            { result: -1 },
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify([{ result: 1 }]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const state = await isProviderInCooldown('gemini', { fetchFn: mockRedisFetch });
    assert.equal(state.active, false);
    assert.ok(
      commandsSeen.some((c) => c[0] === 'DEL' && c[1] === 'csa:cooldown:gemini'),
      'Expected persistent cooldown key to be deleted in Redis',
    );
  });
});

describe('URL verification behavior and independence from Gemini cooldown', () => {
  const prevSbKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  const prevVtKey = process.env.VIRUSTOTAL_API_KEY;
  const prevRedisUrl = process.env.UPSTASH_REDIS_REST_URL;
  const prevRedisToken = process.env.UPSTASH_REDIS_REST_TOKEN;

  afterEach(() => {
    resetInMemoryStore();
    if (prevSbKey === undefined) delete process.env.GOOGLE_SAFE_BROWSING_API_KEY;
    else process.env.GOOGLE_SAFE_BROWSING_API_KEY = prevSbKey;
    if (prevVtKey === undefined) delete process.env.VIRUSTOTAL_API_KEY;
    else process.env.VIRUSTOTAL_API_KEY = prevVtKey;
    if (prevRedisUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
    else process.env.UPSTASH_REDIS_REST_URL = prevRedisUrl;
    if (prevRedisToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = prevRedisToken;
  });

  it('distinguishes verified clean HTTPS, verified Suspicious shorteners, and SSRF-blocked private URLs', async () => {
    process.env.GOOGLE_SAFE_BROWSING_API_KEY = 'test-sb-key-mock';
    delete process.env.VIRUSTOTAL_API_KEY;
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;

    const cleanSbFetch = (async () =>
      new Response(JSON.stringify({}), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })) as typeof fetch;

    // 1. Clean HTTPS university portal -> verified + No Known Threat Detected
    const cleanPortal = await inspectSingleUrl('https://university.edu.in/notices', {
      dnsLookup: PUBLIC_DNS_MOCK,
      fetchFn: cleanSbFetch,
      disableCache: true,
    });
    assert.equal(cleanPortal.verificationState, 'verified');
    assert.equal(cleanPortal.threatClassification, 'No Known Threat Detected');
    assert.equal(cleanPortal.reputationProvider, 'Google Safe Browsing');

    // 2. Shortened URL with clean Safe Browsing -> verified + Suspicious (local structural signal)
    const shortener = await inspectSingleUrl('https://bit.ly/campus-kyc-check', {
      dnsLookup: PUBLIC_DNS_MOCK,
      fetchFn: cleanSbFetch,
      disableCache: true,
    });
    assert.equal(shortener.verificationState, 'verified');
    assert.equal(shortener.threatClassification, 'Suspicious');
    assert.equal(shortener.isShortened, true);

    // 3. Private/loopback IP -> blocked_ssrf (no external fetch)
    let ssrfFetched = false;
    const blocked = await inspectSingleUrl('http://127.0.0.1/admin', {
      fetchFn: (async () => {
        ssrfFetched = true;
        return new Response('{}', { status: 200 });
      }) as typeof fetch,
      disableCache: true,
    });
    assert.equal(blocked.verificationState, 'blocked_ssrf');
    assert.equal(ssrfFetched, false);
  });

  it('runs live URL verification completely independently while Gemini cooldown is active', async () => {
    process.env.GOOGLE_SAFE_BROWSING_API_KEY = 'test-sb-key-mock';
    delete process.env.VIRUSTOTAL_API_KEY;
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;

    // Put Gemini into cooldown
    await setProviderCooldown('gemini', 60, 'GEMINI_OVERLOADED');
    assert.equal((await isProviderInCooldown('gemini')).active, true);
    assert.equal((await isProviderInCooldown('safe_browsing')).active, false);

    let safeBrowsingCalls = 0;
    const sbFetch = (async (input: string | URL) => {
      if (String(input).includes('safebrowsing.googleapis.com')) {
        safeBrowsingCalls += 1;
        return new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      throw new Error(`Unexpected outbound fetch: ${String(input)}`);
    }) as typeof fetch;

    const result = await runHybridAnalysisPipeline(
      {
        sender: 'AD-CAMPUS-S',
        message: 'Urgent fee notice: update details at https://bit.ly/fee-portal-verify',
        verifyUrls: true,
      },
      {
        geminiCaller: async () => {
          throw new Error('Gemini must not be called while in cooldown');
        },
        urlOptions: {
          dnsLookup: PUBLIC_DNS_MOCK,
          fetchFn: sbFetch,
          disableCache: true,
        },
      },
    );

    // Gemini fell back locally due to its cooldown, yet Safe Browsing still ran live!
    assert.equal(result.source, 'local_fallback');
    assert.equal(safeBrowsingCalls, 1);
    assert.equal(result.urlIntelligence.length, 1);
    assert.equal(result.urlIntelligence[0].verificationState, 'verified');
    assert.equal(result.urlIntelligence[0].reputationProvider, 'Google Safe Browsing');
    assert.equal(result.urlIntelligence[0].threatClassification, 'Suspicious');

    await clearProviderCooldown('gemini');
    assert.equal((await isProviderInCooldown('gemini')).active, false);
  });
});
