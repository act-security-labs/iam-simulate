import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  ContextKeyCache,
  disableContextKeyCache,
  enableContextKeyCache,
  type ContextKeyCacheProvider
} from './contextKeyCache.js'
import { typeForContextKey } from './context_keys/contextKeys.js'
import { allowedContextKeysMatcherForRequest } from './simulation_engine/contextKeys.js'

const s3ObjectResourceType = {
  key: 'object',
  arn: 'arn:${Partition}:s3:::${BucketName}/${ObjectName}',
  conditionKeys: []
}

describe('ContextKeyCache', () => {
  it('retains resolved values, evicts the oldest entry at capacity (FIFO), and drops rejections', async () => {
    //Given a two-entry cache
    const cache = new ContextKeyCache(2)
    let calls = 0
    const compute = async () => {
      calls++
      return calls
    }

    //When a key is read twice
    expect(await cache.getOrCompute('a', compute)).toBe(1)
    expect(await cache.getOrCompute('a', compute)).toBe(1)

    //Then a third key evicts the first inserted one
    await cache.getOrCompute('b', compute)
    await cache.getOrCompute('c', compute)
    expect(calls).toBe(3)
    await cache.getOrCompute('a', compute)
    expect(calls).toBe(4)

    //And a rejected lookup is retried
    await expect(
      cache.getOrCompute('failing', async () => {
        throw new Error('transient')
      })
    ).rejects.toThrow('transient')
    expect(await cache.getOrCompute('failing', compute)).toBe(5)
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
    //Given a spy on the built-in cache
    const spy = vi.spyOn(ContextKeyCache.prototype, 'getOrCompute')

    //When lookups run with the cache disabled
    expect(await typeForContextKey('s3:prefix')).toBe('String')
    await allowedContextKeysMatcherForRequest(
      's3',
      'GetObject',
      'arn:aws:s3:::bucket/key',
      false,
      s3ObjectResourceType
    )

    //Then the cache is never touched
    expect(spy).not.toHaveBeenCalled()

    //When the cache is enabled
    enableContextKeyCache(new ContextKeyCache(10))
    expect(await typeForContextKey('s3:prefix')).toBe('String')
    expect(await typeForContextKey('s3:PREFIX')).toBe('String')
    await allowedContextKeysMatcherForRequest(
      's3',
      'GetObject',
      'arn:aws:s3:::bucket/key',
      false,
      s3ObjectResourceType
    )

    //Then every lookup goes through it
    expect(spy).toHaveBeenCalledTimes(3)

    //When it is disabled again
    disableContextKeyCache()
    expect(await typeForContextKey('s3:prefix')).toBe('String')

    //Then it is no longer consulted
    expect(spy).toHaveBeenCalledTimes(3)
  })

  it('delegates to a caller-provided cache provider', async () => {
    //Given a custom provider backed by a plain map
    const store = new Map<string, Promise<unknown>>()
    let computes = 0
    const custom: ContextKeyCacheProvider = {
      getOrCompute<T>(key: string, compute: () => Promise<T>): Promise<T> {
        const existing = store.get(key)
        if (existing) {
          return existing as Promise<T>
        }
        computes++
        const pending = compute()
        store.set(key, pending)
        return pending
      }
    }
    enableContextKeyCache(custom)

    //When the same request shape and context key are looked up repeatedly
    await allowedContextKeysMatcherForRequest(
      's3',
      'GetObject',
      'arn:aws:s3:::b/k',
      false,
      s3ObjectResourceType
    )
    await allowedContextKeysMatcherForRequest(
      's3',
      'GetObject',
      'arn:aws:s3:::b/k2',
      false,
      s3ObjectResourceType
    )
    await typeForContextKey('s3:prefix')
    await typeForContextKey('s3:PREFIX')

    //Then each distinct lookup is computed once
    expect(computes).toBe(2)
    expect(store.size).toBe(2)
  })
})
