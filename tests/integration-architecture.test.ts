import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { resetInMemoryStore } from '../server/lib/redisStore.ts';
import {
  analyzeUrlLocally,
  defaultReputationLookup,
  inspectSingleUrl,
  URL_CACHE_TTL_CLEAN_SECONDS,
  URL_CACHE_TTL_MALICIOUS_SECONDS,
} from '../server/lib/urlIntel.ts';
import { runDeterministicAnalysis } from '../server/lib/deterministic.ts';
import { runHybridAnalysisPipeline } from '../server/lib/analyzePipeline.ts';
import { GeminiProviderError, resolveConfiguredGeminiModel } from '../server/lib/gemini.ts';
import { SCAM_DNA_TECHNIQUES } from '../shared/types.ts';
import {
  analyzeSmsMessage,
  ClientApiError,
  reconcileAnalysisAfterUrlRetry,
} from '../src/lib/apiClient.ts';
import { LOCAL_PRESETS } from '../src/data/presets.ts';

const PUBLIC_DNS_MOCK = async () => [{ address: '93.184.216.34', family: 4 }];
const ALLOWED_TECHNIQUES = new Set<string>(SCAM_DNA_TECHNIQUES);

const SAVED_ENV = {
  GOOGLE_SAFE_BROWSING_API_KEY: process.env.GOOGLE_SAFE_BROWSING_API_KEY,
  VIRUSTOTAL_API_KEY: process.env.VIRUSTOTAL_API_KEY,
  UPSTASH_REDIS_REST_URL: process.env.UPSTASH_REDIS_REST_URL,
  UPSTASH_REDIS_REST_TOKEN: process.env.UPSTASH_REDIS_REST_TOKEN,
};

function restoreEnv() {
  for (const [k, v] of Object.entries(SAVED_ENV)) {
    if (v === undefined) {
      delete process.env[k];
    } else {
      process.env[k] = v;
    }
  }
}

describe('Integration Architecture: Caching, Coalescing, Local Engines & Graceful Fallbacks', () => {
  beforeEach(() => {
    resetInMemoryStore();
    delete process.env.GOOGLE_SAFE_BROWSING_API_KEY;
    delete process.env.VIRUSTOTAL_API_KEY;
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;
  });

  afterEach(() => {
    restoreEnv();
    resetInMemoryStore();
  });

  it('runs standalone Local URL Intelligence Engine with zero external APIs', async () => {
    const cases = [
      {
        url: 'https://xn--sbi-kyc.example/login',
        expectMatch: 'Punycode',
      },
      {
        url: 'http://93.184.216.34/kyc-update',
        expectMatch: 'raw IP address',
      },
      {
        url: 'https://sbi.kyc.update.verify.example.com/form',
        expectMatch: 'Deeply nested subdomain',
      },
      {
        url: 'https://campus-fee-clear.xyz/pay?otp=123456',
        expectMatch: 'high-abuse top-level domain',
      },
      {
        url: 'https://files.example.org/yono-kyc.apk',
        expectMatch: 'APK',
      },
    ];

    for (const tc of cases) {
      const local = analyzeUrlLocally(new URL(tc.url), tc.url);
      assert.equal(local.hasLocalSuspicion, true, `Expected local suspicion for ${tc.url}`);
      assert.ok(
        local.localSignals.some((s) => s.includes(tc.expectMatch)),
        `Expected signal matching "${tc.expectMatch}" for ${tc.url}, got: ${local.localSignals.join(' | ')}`,
      );

      // Full inspectSingleUrl without any API keys must honestly mark not_configured / Suspicious
      const inspected = await inspectSingleUrl(tc.url, { dnsLookup: PUBLIC_DNS_MOCK });
      assert.equal(inspected.verificationState, 'not_configured');
      assert.equal(inspected.threatClassification, 'Suspicious');
      assert.equal(
        inspected.statusMessage,
        'URL verification currently unavailable. This link has not been verified.',
      );
    }
  });

  it('uses Google Safe Browsing as primary and NEVER calls VirusTotal when Safe Browsing resolves', async () => {
    process.env.GOOGLE_SAFE_BROWSING_API_KEY = 'fake_sb_key';
    process.env.VIRUSTOTAL_API_KEY = 'fake_vt_key';

    let sbCalls = 0;
    let vtCalls = 0;

    const mockFetch = (async (input: string | URL) => {
      const url = String(input);
      if (url.includes('safebrowsing.googleapis.com')) {
        sbCalls += 1;
        return new Response(JSON.stringify({}), { status: 200 });
      }
      if (url.includes('virustotal.com')) {
        vtCalls += 1;
        return new Response(JSON.stringify({}), { status: 200 });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    }) as typeof fetch;

    const first = await defaultReputationLookup('https://example.org/student-notice', {
      fetchFn: mockFetch,
    });
    assert.equal(first.status, 'clean');
    assert.equal(first.provider, 'Google Safe Browsing');
    assert.equal(first.fromCache, false);
    assert.equal(sbCalls, 1);
    assert.equal(vtCalls, 0);

    // Repeat lookup must hit cache and avoid calling Safe Browsing again
    const second = await defaultReputationLookup('https://example.org/student-notice', {
      fetchFn: mockFetch,
    });
    assert.equal(second.status, 'clean');
    assert.equal(second.fromCache, true);
    assert.equal(sbCalls, 1);
    assert.equal(vtCalls, 0);
  });

  it('coalesces simultaneous concurrent lookups for the same URL into one upstream request', async () => {
    process.env.GOOGLE_SAFE_BROWSING_API_KEY = 'fake_sb_key';

    let sbCalls = 0;
    const mockFetch = (async () => {
      sbCalls += 1;
      await new Promise((r) => setTimeout(r, 25));
      return new Response(
        JSON.stringify({ matches: [{ threatType: 'SOCIAL_ENGINEERING' }] }),
        { status: 200 },
      );
    }) as typeof fetch;

    const results = await Promise.all([
      defaultReputationLookup('https://phish-test.example/login', { fetchFn: mockFetch }),
      defaultReputationLookup('https://phish-test.example/login', { fetchFn: mockFetch }),
      defaultReputationLookup('https://phish-test.example/login', { fetchFn: mockFetch }),
      defaultReputationLookup('https://phish-test.example/login', { fetchFn: mockFetch }),
    ]);

    assert.equal(sbCalls, 1);
    for (const r of results) {
      assert.equal(r.status, 'malicious');
      assert.equal(r.provider, 'Google Safe Browsing');
    }
  });

  it('falls back to optional VirusTotal when Safe Browsing hits 429 quota, and marks Unverified if VirusTotal also throttles', async () => {
    process.env.GOOGLE_SAFE_BROWSING_API_KEY = 'fake_sb_key';
    process.env.VIRUSTOTAL_API_KEY = 'fake_vt_key';

    let sbCalls = 0;
    let vtCalls = 0;

    // Case A: Safe Browsing returns 429 -> VirusTotal fallback succeeds
    const fallbackFetch = (async (input: string | URL) => {
      const url = String(input);
      if (url.includes('safebrowsing.googleapis.com')) {
        sbCalls += 1;
        return new Response('rate limited', { status: 429 });
      }
      if (url.includes('virustotal.com')) {
        vtCalls += 1;
        return new Response(
          JSON.stringify({
            data: { attributes: { last_analysis_stats: { malicious: 3, suspicious: 1 } } },
          }),
          { status: 200 },
        );
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    }) as typeof fetch;

    const resA = await defaultReputationLookup('https://bad-site.example/claim', {
      fetchFn: fallbackFetch,
    });
    assert.equal(sbCalls, 1);
    assert.equal(vtCalls, 1);
    assert.equal(resA.status, 'malicious');
    assert.equal(resA.provider, 'VirusTotal');

    // Case B: Safe Browsing is in cooldown, VirusTotal hits 429 -> must return unavailable / Unverified (NEVER safe)
    const throttledFetch = (async (input: string | URL) => {
      const url = String(input);
      if (url.includes('safebrowsing.googleapis.com')) {
        sbCalls += 1;
        return new Response('rate limited', { status: 429 });
      }
      if (url.includes('virustotal.com')) {
        vtCalls += 1;
        return new Response('quota exceeded', { status: 429 });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    }) as typeof fetch;

    const inspectedB = await inspectSingleUrl('https://unknown-clean-looking.org/page', {
      dnsLookup: PUBLIC_DNS_MOCK,
      fetchFn: throttledFetch,
    });
    // Safe Browsing was skipped due to cooldown (still 1 call), VirusTotal hit 429
    assert.equal(sbCalls, 1);
    assert.equal(vtCalls, 2);
    assert.equal(inspectedB.verificationState, 'unavailable');
    assert.equal(inspectedB.threatClassification, 'Unverified');
    assert.equal(
      inspectedB.statusMessage,
      'URL verification currently unavailable. This link has not been verified.',
    );
  });

  it('writes verified Upstash Redis TTLs (6h malicious, 1h clean) and does NOT cache transient 503 errors', async () => {
    process.env.UPSTASH_REDIS_REST_URL = 'https://mock-upstash.upstash.io';
    process.env.UPSTASH_REDIS_REST_TOKEN = 'fake_upstash_token_valid_123';
    process.env.GOOGLE_SAFE_BROWSING_API_KEY = 'fake_sb_key';

    const recordedSets: Array<{ key: string; ttl: number }> = [];
    const redisFetch = (async (_input: string | URL, init?: RequestInit) => {
      const commands = JSON.parse(String(init?.body ?? '[]')) as Array<Array<string | number>>;
      const responses = commands.map((cmd) => {
        if (cmd[0] === 'SET' && cmd[3] === 'EX') {
          recordedSets.push({ key: String(cmd[1]), ttl: Number(cmd[4]) });
          return { result: 'OK' };
        }
        return { result: null };
      });
      return new Response(JSON.stringify(responses), { status: 200 });
    }) as typeof fetch;

    // 1. Malicious -> 21600s (6 hours)
    await defaultReputationLookup('https://malicious-tier.example/a', {
      redisOptions: { fetchFn: redisFetch },
      fetchFn: (async () =>
        new Response(JSON.stringify({ matches: [{ threatType: 'MALWARE' }] }), {
          status: 200,
        })) as typeof fetch,
    });

    // 2. Clean -> 3600s (1 hour)
    await defaultReputationLookup('https://clean-tier.example/b', {
      redisOptions: { fetchFn: redisFetch },
      fetchFn: (async () => new Response(JSON.stringify({}), { status: 200 })) as typeof fetch,
    });

    // 3. Transient 503 outage -> must NOT be cached in csa:urlrep:*
    const outageRes = await defaultReputationLookup('https://outage-tier.example/c', {
      redisOptions: { fetchFn: redisFetch },
      fetchFn: (async () => new Response('error', { status: 503 })) as typeof fetch,
    });

    assert.equal(outageRes.status, 'unavailable');
    const urlRepSets = recordedSets.filter((s) => s.key.startsWith('csa:urlrep:'));
    assert.equal(urlRepSets.length, 2);
    assert.ok(urlRepSets.some((s) => s.ttl === URL_CACHE_TTL_MALICIOUS_SECONDS));
    assert.ok(urlRepSets.some((s) => s.ttl === URL_CACHE_TTL_CLEAN_SECONDS));
  });

  it('produces evidence-backed local Scam DNA and degrades transparently when Gemini hits quota', async () => {
    const msg =
      'URGENT: Your SBI YONO account will be suspended today due to incomplete PAN KYC. Update immediately at http://bit.ly/sbi-kyc99';
    const det = runDeterministicAnalysis('+44 7700900123', msg);
    assert.equal(det.senderAnalysis.headerType, 'International / Non-Indian Number');
    assert.ok(det.localScamDna.length >= 2);
    for (const dna of det.localScamDna) {
      assert.ok(ALLOWED_TECHNIQUES.has(dna.technique));
      assert.ok(msg.includes(dna.supportingText));
    }

    const result = await runHybridAnalysisPipeline(
      {
        sender: '+44 7700900123',
        message: msg,
        verifyUrls: false,
      },
      {
        geminiMaxRetries: 0,
        geminiCaller: async () => {
          throw new GeminiProviderError('GEMINI_RATE_LIMITED', 'Quota exceeded', 429, true);
        },
        urlOptions: { dnsLookup: PUBLIC_DNS_MOCK },
      },
    );

    assert.equal(result.source, 'local_fallback');
    assert.ok(result.fallbackNotice?.includes('quota'));
    assert.equal(result.riskLevel, 'High Risk');
    assert.ok(result.scamDna.length >= 2);
    assert.ok(
      result.combinedVerdict.verificationLimitations.some((l) =>
        l.includes('Primary Gemini AI contextual analysis was temporarily unavailable'),
      ),
    );
  });

  it('defaults Gemini model to fast gemini-3.5-flash-lite and distinguishes external cancellation from CLIENT_TIMEOUT', async () => {
    const prevModel = process.env.GEMINI_MODEL;
    delete process.env.GEMINI_MODEL;
    try {
      assert.equal(resolveConfiguredGeminiModel(), 'gemini-3.5-flash-lite');
    } finally {
      if (prevModel === undefined) delete process.env.GEMINI_MODEL;
      else process.env.GEMINI_MODEL = prevModel;
    }

    // External user abort (e.g. preset click or edit) -> CLIENT_ABORTED (not CLIENT_TIMEOUT)
    const externalController = new AbortController();
    const slowFetch = ((_input: string | URL, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const err = new Error('Aborted');
          err.name = 'AbortError';
          reject(err);
        });
      })) as typeof fetch;

    const abortPromise = analyzeSmsMessage(
      { sender: '', message: 'Test message for cancellation' },
      { fetchFn: slowFetch, timeoutMs: 5000, signal: externalController.signal },
    );
    externalController.abort();
    await assert.rejects(abortPromise, (err: unknown) => {
      assert.ok(err instanceof ClientApiError);
      assert.equal(err.code, 'CLIENT_ABORTED');
      return true;
    });

    // Internal timeout -> CLIENT_TIMEOUT even when fetch throws a plain Error('AbortError')
    await assert.rejects(
      analyzeSmsMessage(
        { sender: '', message: 'Test message for timeout' },
        { fetchFn: slowFetch, timeoutMs: 25 },
      ),
      (err: unknown) => {
        assert.ok(err instanceof ClientApiError);
        assert.equal(err.code, 'CLIENT_TIMEOUT');
        return true;
      },
    );
  });

  it('reconciles Section 1, Section 3, and Section 4 when URL retry resolves an Unverified link', () => {
    const base = structuredClone(LOCAL_PRESETS[0].analysis);
    base.riskScore = 40;
    base.riskLevel = 'Medium Risk';
    base.combinedVerdict.riskScore = 40;
    base.combinedVerdict.classification = 'Medium Risk';
    base.combinedVerdict.verificationLimitations.push(
      'One or more URLs could not be verified against external threat-intelligence databases and remain Unverified.',
    );

    const updated = reconcileAnalysisAfterUrlRetry(base, {
      ...base.urlIntelligence[0],
      verificationState: 'verified',
      threatClassification: 'Malicious',
      reputationProvider: 'Google Safe Browsing',
      reputationResult: 'Flagged by Google Safe Browsing (SOCIAL_ENGINEERING).',
      fromCache: true,
      retryable: false,
    });

    assert.equal(updated.riskLevel, 'High Risk');
    assert.ok(updated.riskScore >= 75);
    assert.equal(updated.combinedVerdict.classification, 'High Risk');
    assert.equal(updated.combinedVerdict.riskScore, updated.riskScore);
    assert.equal(
      updated.combinedVerdict.verificationLimitations.some((l) => l.includes('remain Unverified')),
      false,
    );
    assert.ok(
      updated.combinedVerdict.verificationLimitations.some((l) => l.includes('shared server cache')),
    );
    assert.ok(
      updated.combinedVerdict.keyReasons[0].includes('flagged as Malicious'),
    );
  });
});
