import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  ContextKeyCache,
  disableContextKeyCache,
  enableContextKeyCache,
  type ContextKeyCacheProvider
} from './contextKeyCache.js'
import { typeForContextKey } from './context_keys/contextKeys.js'
import { allowedContextKeysMatcherForRequest } from './simulation_engine/contextKeys.js'

describe('ContextKeyCache', () => {
  it('retains resolved values, evicts oldest entry at capacity (FIFO), and drops rejections', async () => {
    const cache = new ContextKeyCache(2)
    let calls = 0

    const first = await cache.getOrComputeConditionKeyDetails('aws:sourceaccount', async () => {
      calls++
      return undefined
    })
    const firstAgain = await cache.getOrComputeConditionKeyDetails('aws:sourceaccount', async () => {
      calls++
      return undefined
    })
    expect(first).toBeUndefined()
    expect(firstAgain).toBeUndefined()
    expect(calls).toBe(1)

    await cache.getOrComputeConditionKeyDetails('aws:principalorgid', async () => {
      calls++
      return undefined
    })
    // Third entry evicts aws:sourceaccount
    await cache.getOrComputeConditionKeyDetails('aws:requestedregion', async () => {
      calls++
      return undefined
    })
    expect(calls).toBe(3)

    await cache.getOrComputeConditionKeyDetails('aws:sourceaccount', async () => {
      calls++
      return undefined
    })
    expect(calls).toBe(4)

    // Rejected promises are removed so subsequent calls retry
    await expect(
      cache.getOrComputeConditionKeyDetails('aws:failingkey', async () => {
        throw new Error('transient')
      })
    ).rejects.toThrow('transient')

    await cache.getOrComputeConditionKeyDetails('aws:failingkey', async () => {
      calls++
      return undefined
    })
    expect(calls).toBe(5)
  })

  it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
    'rejects invalid capacity %s',
    (maxEntries) => {
      expect(() => new ContextKeyCache(maxEntries)).toThrow(
        'maxEntries must be a positive safe integer'
      )
    }
  )
})

describe('optional shared context key cache', () => {
  afterEach(() => {
    disableContextKeyCache()
    vi.restoreAllMocks()
  })

  it('is disabled by default and only consults the cache while enabled', async () => {
    const spy = vi.spyOn(ContextKeyCache.prototype, 'getOrComputeConditionKeyDetails')
    const allowedSpy = vi.spyOn(ContextKeyCache.prototype, 'getOrComputeAllowedContextKeys')

    disableContextKeyCache()
    expect(await typeForContextKey('s3:prefix')).toBe('String')
    await allowedContextKeysMatcherForRequest('s3', 'GetObject', 'arn:aws:s3:::bucket/key', false, {
      key: 'object',
      arn: 'arn:${Partition}:s3:::${BucketName}/${ObjectName}',
      conditionKeys: []
    })
    expect(spy).not.toHaveBeenCalled()
    expect(allowedSpy).not.toHaveBeenCalled()

    enableContextKeyCache(new ContextKeyCache(10))
    expect(await typeForContextKey('s3:prefix')).toBe('String')
    expect(await typeForContextKey('s3:PREFIX')).toBe('String')
    await allowedContextKeysMatcherForRequest('s3', 'GetObject', 'arn:aws:s3:::bucket/key', false, {
      key: 'object',
      arn: 'arn:${Partition}:s3:::${BucketName}/${ObjectName}',
      conditionKeys: []
    })
    expect(spy).toHaveBeenCalledTimes(2)
    expect(allowedSpy).toHaveBeenCalledTimes(1)

    disableContextKeyCache()
    expect(await typeForContextKey('s3:prefix')).toBe('String')
    expect(spy).toHaveBeenCalledTimes(2)
  })

  it('delegates to a caller-provided custom cache provider', async () => {
    let allowedComputes = 0
    let detailComputes = 0
    const allowedStore = new Map<string, ReturnType<typeof allowedContextKeysMatcherForRequest>>()
    const detailStore = new Map<string, Promise<unknown>>()

    const custom: ContextKeyCacheProvider = {
      getOrComputeAllowedContextKeys(key, compute) {
        const k = JSON.stringify(key)
        const existing = allowedStore.get(k)
        if (existing) return existing
        allowedComputes++
        const p = compute()
        allowedStore.set(k, p)
        return p
      },
      getOrComputeConditionKeyDetails(normalizedKey, compute) {
        const existing = detailStore.get(normalizedKey)
        if (existing) return existing as ReturnType<typeof compute>
        detailComputes++
        const p = compute()
        detailStore.set(normalizedKey, p)
        return p
      }
    }

    enableContextKeyCache(custom)
    const rt = {
      key: 'object',
      arn: 'arn:${Partition}:s3:::${BucketName}/${ObjectName}',
      conditionKeys: []
    }
    await allowedContextKeysMatcherForRequest('s3', 'GetObject', 'arn:aws:s3:::b/k', false, rt)
    await allowedContextKeysMatcherForRequest('s3', 'GetObject', 'arn:aws:s3:::b/k2', false, rt)
    await typeForContextKey('s3:prefix')
    await typeForContextKey('s3:PREFIX')

    expect(allowedComputes).toBe(1)
    expect(detailComputes).toBe(1)
  })
})
