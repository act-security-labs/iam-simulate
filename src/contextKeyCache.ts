/**
 * Cache consulted by context key lookups when caching is enabled.
 *
 * Keys are opaque strings chosen by iam-simulate and are unique across all lookups, so a single
 * key-value store is enough. Implementations own correctness and memory bounds.
 */
export interface ContextKeyCacheProvider {
  /**
   * Return the cached value for a key, or compute and retain it when absent.
   *
   * @param key - Opaque cache key
   * @param compute - Computes the value when absent
   * @returns The cached or computed value
   */
  getOrCompute<T>(key: string, compute: () => Promise<T>): Promise<T>
}

/**
 * A bounded FIFO {@link ContextKeyCacheProvider}. Evicts the oldest inserted entry at capacity and
 * removes rejected lookups so a transient failure is not retained.
 */
export class ContextKeyCache implements ContextKeyCacheProvider {
  private readonly entries = new Map<string, Promise<unknown>>()

  /**
   * @param maxEntries - Maximum number of entries to retain
   */
  constructor(private readonly maxEntries: number = 10_000) {
    if (!Number.isSafeInteger(maxEntries) || maxEntries <= 0) {
      throw new RangeError('maxEntries must be a positive safe integer')
    }
  }

  getOrCompute<T>(key: string, compute: () => Promise<T>): Promise<T> {
    const cached = this.entries.get(key)
    if (cached !== undefined) {
      return cached as Promise<T>
    }

    const pending = compute()
    if (this.entries.size >= this.maxEntries) {
      const oldest = this.entries.keys().next().value!
      this.entries.delete(oldest)
    }
    this.entries.set(key, pending)
    pending.catch(() => {
      if (this.entries.get(key) === pending) {
        this.entries.delete(key)
      }
    })
    return pending
  }
}

let activeContextKeyCache: ContextKeyCacheProvider | undefined

/**
 * Enable the shared context key cache for this loaded copy of the module. Off by default.
 * With no argument, uses a built-in {@link ContextKeyCache} of 10,000 entries. Enabling again
 * replaces the active cache.
 *
 * @param cache - Optional caller-provided cache
 */
export function enableContextKeyCache(
  cache: ContextKeyCacheProvider = new ContextKeyCache()
): void {
  activeContextKeyCache = cache
}

/** Disable the shared context key cache and drop its reference. */
export function disableContextKeyCache(): void {
  activeContextKeyCache = undefined
}

/** Whether a context key cache is currently enabled. */
export function isContextKeyCacheEnabled(): boolean {
  return activeContextKeyCache !== undefined
}

/**
 * Run a lookup through the active cache, or compute it directly when caching is disabled.
 *
 * @param key - Opaque cache key, unique across all lookups
 * @param compute - Computes the value
 * @returns The cached or computed value
 */
export function withContextKeyCache<T>(key: string, compute: () => Promise<T>): Promise<T> {
  return activeContextKeyCache ? activeContextKeyCache.getOrCompute(key, compute) : compute()
}
