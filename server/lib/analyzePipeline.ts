import { API_VERSION, type AnalysisResponse, type ScamDnaItem } from '../../shared/types.ts';
import { STANDARD_DISCLAIMER, type AnalyzeRequestInput } from '../../shared/schemas.ts';
import { runDeterministicAnalysis } from './deterministic.ts';
import {
  analyzeWithGemini,
  GeminiProviderError,
  type GeminiCallerFn,
  type SanitizedModelAnalysis,
} from './gemini.ts';
import { inspectUrls, type InspectUrlOptions } from './urlIntel.ts';
import { buildCombinedVerdict } from './verdict.ts';
import {
  clearProviderCooldown,
  hasLocalProviderCooldown,
  isProviderInCooldown,
  setProviderCooldown,
  type RedisStoreOptions,
} from './redisStore.ts';
import { logServerEvent } from './security.ts';

const GEMINI_RATE_LIMIT_COOLDOWN_SECONDS = 60;
const GEMINI_OVERLOAD_COOLDOWN_SECONDS = 20;
const GEMINI_TRANSIENT_COOLDOWN_SECONDS = 15;

export interface PipelineDependencies {
  geminiCaller?: GeminiCallerFn;
  urlOptions?: InspectUrlOptions;
  redisOptions?: RedisStoreOptions;
  geminiTimeoutMs?: number;
  geminiMaxRetries?: number;
  geminiBaseBackoffMs?: number;
  disableGeminiFallback?: boolean;
}

function mergeScamDna(modelDna: ScamDnaItem[], localDna: ScamDnaItem[]): ScamDnaItem[] {
  const merged = [...modelDna];
  const seen = new Set<string>(modelDna.map((d) => d.technique));
  for (const item of localDna) {
    if (!seen.has(item.technique)) {
      seen.add(item.technique);
      merged.push(item);
    }
  }
  return merged;
}

function isFallbackEligibleGeminiError(err: unknown): err is GeminiProviderError {
  if (!(err instanceof GeminiProviderError)) return false;
  // Configuration, authentication, invalid-model, and bad-request errors must surface cleanly
  // (HTTP 503/502) and must never be silently masked or trigger global cooldowns.
  return (
    err.code === 'GEMINI_RATE_LIMITED' ||
    err.code === 'GEMINI_OVERLOADED' ||
    err.code === 'GEMINI_TIMEOUT' ||
    err.code === 'GEMINI_NETWORK_ERROR' ||
    err.code === 'GEMINI_PROVIDER_ERROR' ||
    err.code === 'GEMINI_INVALID_OUTPUT'
  );
}

function getCooldownSecondsForGeminiError(code: GeminiProviderError['code']): number {
  switch (code) {
    case 'GEMINI_RATE_LIMITED':
      return GEMINI_RATE_LIMIT_COOLDOWN_SECONDS;
    case 'GEMINI_OVERLOADED':
      return GEMINI_OVERLOAD_COOLDOWN_SECONDS;
    case 'GEMINI_TIMEOUT':
    case 'GEMINI_NETWORK_ERROR':
    case 'GEMINI_PROVIDER_ERROR':
      return GEMINI_TRANSIENT_COOLDOWN_SECONDS;
    // Per-request malformed/schema output should fall back for this message only,
    // without blocking unrelated users behind a global provider cooldown.
    case 'GEMINI_INVALID_OUTPUT':
    default:
      return 0;
  }
}

export async function runHybridAnalysisPipeline(
  input: AnalyzeRequestInput,
  deps: PipelineDependencies = {},
): Promise<AnalysisResponse> {
  // Stage 1: Deterministic text, local Scam DNA, and TRAI sender/header checks
  const deterministic = runDeterministicAnalysis(input.sender, input.message);

  // Stage 3 starts immediately in parallel with Stage 2 (Gemini primary AI)
  // and is completely independent of Gemini cooldown state.
  const urlPromise = input.verifyUrls
    ? inspectUrls(deterministic.extractedUrls, {
        ...deps.urlOptions,
        redisOptions: deps.urlOptions?.redisOptions ?? deps.redisOptions,
      })
    : inspectUrls(deterministic.extractedUrls, {
        ...deps.urlOptions,
        redisOptions: deps.urlOptions?.redisOptions ?? deps.redisOptions,
        skipLiveLookups: true,
      });

  // Stage 2: Gemini primary AI analysis with transparent local-only graceful fallback on quota/overload/timeout
  let modelResult: SanitizedModelAnalysis | null = null;
  let fallbackNotice: string | undefined;

  const geminiCooldown = !deps.disableGeminiFallback
    ? await isProviderInCooldown('gemini', deps.redisOptions)
    : { active: false };

  if (geminiCooldown.active) {
    fallbackNotice =
      'AI analysis is temporarily cooling down after a recent provider quota or availability event. Showing deterministic local Scam DNA, TRAI sender, and URL intelligence checks only.';
    logServerEvent('info', 'gemini_fallback_cooldown_active', {
      reason: geminiCooldown.reason,
      remainingSeconds: geminiCooldown.remainingSeconds ?? null,
    });
  } else {
    try {
      modelResult = await analyzeWithGemini(input.sender, input.message, {
        caller: deps.geminiCaller,
        timeoutMs: deps.geminiTimeoutMs,
        maxRetries: deps.geminiMaxRetries,
        baseBackoffMs: deps.geminiBaseBackoffMs,
      });
      if (hasLocalProviderCooldown('gemini')) {
        await clearProviderCooldown('gemini', deps.redisOptions);
      }
    } catch (err) {
      if (!deps.disableGeminiFallback && isFallbackEligibleGeminiError(err)) {
        const cooldownSec = getCooldownSecondsForGeminiError(err.code);
        if (cooldownSec > 0) {
          await setProviderCooldown('gemini', cooldownSec, err.code, deps.redisOptions);
        }

        fallbackNotice =
          err.code === 'GEMINI_RATE_LIMITED'
            ? 'Gemini AI temporarily reached its rate or quota limit. Showing transparent local Scam DNA, TRAI sender, and URL intelligence results instead.'
            : err.code === 'GEMINI_OVERLOADED'
              ? 'Gemini AI is temporarily experiencing high demand. Showing transparent local Scam DNA, TRAI sender, and URL intelligence results instead.'
              : 'Gemini AI timed out or was temporarily unavailable. Showing transparent local Scam DNA, TRAI sender, and URL intelligence results instead.';

        logServerEvent('warn', 'gemini_transparent_local_fallback', {
          code: err.code,
          upstreamStatus: err.upstreamStatus ?? null,
          providerStatus: err.providerStatus ?? null,
          cooldownSeconds: cooldownSec,
        });
      } else {
        throw err;
      }
    }
  }

  const urlIntelligence = await urlPromise;
  const isLocalFallback = modelResult === null;
  const effectiveScamDna =
    modelResult === null
      ? deterministic.localScamDna
      : mergeScamDna(modelResult.scamDna, deterministic.localScamDna);

  // Stage 4: Combined Investigation Verdict without double-counting
  const reconciled = buildCombinedVerdict(deterministic, modelResult, urlIntelligence, {
    isLocalFallback,
    mergedScamDna: effectiveScamDna,
  });

  return {
    apiVersion: API_VERSION,
    source: isLocalFallback ? 'local_fallback' : 'live_hybrid',
    ...(fallbackNotice ? { fallbackNotice } : {}),
    analyzedAt: new Date().toISOString(),
    sender: input.sender,
    message: input.message,
    riskLevel: reconciled.riskLevel,
    riskScore: reconciled.riskScore,
    highlightedPhrases: reconciled.mergedHighlightedPhrases,
    redFlags: reconciled.mergedRedFlags,
    explanation: modelResult ? modelResult.explanation : deterministic.localExplanation,
    safeNextStep: modelResult ? modelResult.safeNextStep : deterministic.localSafeNextStep,
    senderAnalysis: deterministic.senderAnalysis,
    scamDna: effectiveScamDna,
    urlIntelligence,
    combinedVerdict: reconciled.combinedVerdict,
    safetyActions: reconciled.safetyActions,
    disclaimer: STANDARD_DISCLAIMER,
  };
}
