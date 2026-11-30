import type { ConditionKey } from '@actsecurity/iam-data'
import type { AllowedContextKeysMatcher } from './simulation_engine/contextKeys.js'

/** Key identifying an allowed-context-key matcher lookup for a request shape. */
export interface AllowedContextKeysCacheKey {
  readonly service: string
  readonly action: string
  readonly resourceTypeKey: string
  readonly bucketAbacEnabled: boolean
}

/**
 * Optional cache provider consulted by context-key lookups when caching is enabled.
 * Callers may supply a custom implementation (e.g. LRU, TTL, or externally bounded store)
 * and are responsible for returning correct results and bounding memory.
 */
export interface ContextKeyCacheProvider {
  getOrComputeAllowedContextKeys?(
    key: AllowedContextKeysCacheKey,
    compute: () => Promise<AllowedContextKeysMatcher>
  ): Promise<AllowedContextKeysMatcher>
  getOrComputeConditionKeyDetails?(
    normalizedKey: string,
    compute: () => Promise<ConditionKey | undefined>
  ): Promise<ConditionKey | undefined>
}

/**
 * Bounded FIFO cache implementation for {@link ContextKeyCacheProvider}.
 * Evicts the oldest inserted entry when capacity is reached and removes rejected
 * promises so transient failures are not pinned.
 */
export class ContextKeyCache implements ContextKeyCacheProvider {
  private readonly allowedMatchers = new Map<string, Promise<AllowedContextKeysMatcher>>()
  private readonly conditionKeyDetails = new Map<string, Promise<ConditionKey | undefined>>()

  /**
   * @param maxEntries - Maximum entries retained per cache map (must be a positive safe integer)
   */
  constructor(private readonly maxEntries: number = 10_000) {
    if (!Number.isSafeInteger(maxEntries) || maxEntries <= 0) {
      throw new RangeError('maxEntries must be a positive safe integer')
    }
  }

  getOrComputeAllowedContextKeys(
    key: AllowedContextKeysCacheKey,
    compute: () => Promise<AllowedContextKeysMatcher>
  ): Promise<AllowedContextKeysMatcher> {
    const cacheKey = `${key.service}:${key.action}|${key.resourceTypeKey}|${key.bucketAbacEnabled ? '1' : '0'}`
    return this.getOrComputeAsync(this.allowedMatchers, cacheKey, compute)
  }

  getOrComputeConditionKeyDetails(
    normalizedKey: string,
    compute: () => Promise<ConditionKey | undefined>
  ): Promise<ConditionKey | undefined> {
    return this.getOrComputeAsync(this.conditionKeyDetails, normalizedKey, compute)
  }

  private getOrComputeAsync<V>(
    store: Map<string, Promise<V>>,
    key: string,
    compute: () => Promise<V>
  ): Promise<V> {
    const cached = store.get(key)
    if (cached !== undefined) {
      return cached
    }
    const pending = compute()
    if (store.size >= this.maxEntries) {
      const oldest = store.keys().next().value
      if (oldest !== undefined) {
        store.delete(oldest)
      }
    }
    store.set(key, pending)
    pending.catch(() => {
      if (store.get(key) === pending) {
        store.delete(key)
      }
    })
    return pending
  }
}

let activeContextKeyCache: ContextKeyCacheProvider | undefined

/**
 * Enable the optional shared context-key cache for this loaded copy of the module.
 * Off by default. With no argument, creates a fresh built-in {@link ContextKeyCache}
 * holding up to 10,000 entries per map. Re-enabling replaces the active cache.
 *
 * @param cache - Optional caller-provided cache implementation
 */
export function enableContextKeyCache(
  cache: ContextKeyCacheProvider = new ContextKeyCache(10_000)
): void {
  activeContextKeyCache = cache
}

/** Disable the shared context-key cache and discard its reference. */
export function disableContextKeyCache(): void {
  activeContextKeyCache = undefined
}

/** Returns the active context-key cache provider, or `undefined` when disabled. */
export function getActiveContextKeyCache(): ContextKeyCacheProvider | undefined {
  return activeContextKeyCache
}
