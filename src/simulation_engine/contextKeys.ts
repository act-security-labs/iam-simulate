import {
  getAllGlobalConditionKeys,
  iamActionDetails,
  type ResourceType
} from '@actsecurity/iam-data'
import { isContextKeyCacheEnabled, withContextKeyCache } from '../contextKeyCache.js'
import { variableIndexInContextKey } from '../context_keys/contextKeys.js'
import { isS3BucketOrObjectArn, isWildcardOnlyAction, lowerCaseAll } from '../util.js'
import { getResourceTypesForAction } from './resourceTypes.js'

/** Checks whether a lower case context key is allowed for a request. */
export interface AllowedContextKeysMatcher {
  has(lowerCaseKey: string): boolean
}

/**
 * Matcher for a single simulation: an exact lookup, then a scan for a variable key such as
 * `aws:PrincipalTag/tag-key` only on a miss, stopping at the first match.
 */
function scanningContextKeysMatcher(keys: string[]): AllowedContextKeysMatcher {
  const keySet = new Set(keys)
  return {
    has: (lowerCaseKey) => {
      if (keySet.has(lowerCaseKey)) {
        return true
      }
      for (const key of keySet) {
        const variableIndex = variableIndexInContextKey(key)
        if (variableIndex !== -1 && lowerCaseKey.startsWith(key.slice(0, variableIndex))) {
          return true
        }
      }
      return false
    }
  }
}

/**
 * Matcher reused across simulations from the cache: variable key prefixes are computed once so
 * each check is an exact lookup plus a short prefix scan.
 */
function prefixContextKeysMatcher(keys: string[]): AllowedContextKeysMatcher {
  const keySet = new Set(keys)
  const prefixes = new Set<string>()
  for (const key of keySet) {
    const variableIndex = variableIndexInContextKey(key)
    if (variableIndex !== -1) {
      prefixes.add(key.slice(0, variableIndex))
    }
  }
  const variablePrefixes = [...prefixes]
  return {
    has: (lowerCaseKey) =>
      keySet.has(lowerCaseKey) || variablePrefixes.some((prefix) => lowerCaseKey.startsWith(prefix))
  }
}

/**
 * Matcher for the context keys allowed in a request. When the context key cache is enabled,
 * matchers for cacheable request shapes are shared across simulations by
 * `(service, action, resourceType, effective S3 bucket ABAC)`.
 */
export async function allowedContextKeysMatcherForRequest(
  service: string,
  action: string,
  resource: string,
  bucketAbacEnabled: boolean,
  suggestedResourceType: ResourceType | undefined
): Promise<AllowedContextKeysMatcher> {
  const allowedKeys = () =>
    allowedContextKeysForRequest(
      service,
      action,
      resource,
      bucketAbacEnabled,
      suggestedResourceType
    )

  if (!(await isCacheableRequestShape(service, action, suggestedResourceType))) {
    return scanningContextKeysMatcher(await allowedKeys())
  }

  const effectiveBucketAbac = bucketAbacEnabled || !isS3BucketOrObjectArn(resource)
  const resourceTypeKey = suggestedResourceType?.key ?? ''
  return withContextKeyCache(
    `allowedContextKeys:${service.toLowerCase()}:${action.toLowerCase()}|${resourceTypeKey}|${effectiveBucketAbac}`,
    async () => prefixContextKeysMatcher(await allowedKeys())
  )
}

/**
 * Without a suggested resource type, the allowed keys also depend on the resource ARN unless the
 * action is wildcard-only, so only those two shapes are cached. Checks nothing when caching is off.
 */
async function isCacheableRequestShape(
  service: string,
  action: string,
  suggestedResourceType: ResourceType | undefined
): Promise<boolean> {
  if (!isContextKeyCacheEnabled()) {
    return false
  }
  return suggestedResourceType !== undefined || isWildcardOnlyAction(service, action)
}

/**
 * Get the allowed context keys for a request.
 *
 * @param service The service the action belongs to
 * @param action The action to get the allowed context keys for
 * @param resource The resource the action is being performed on
 * @param bucketAbacEnabled Whether ABAC is enabled on the S3 bucket (only applies to S3)
 * @returns The allowed context keys for the request as lower case strings
 * @throws error if the service or action does not exist
 */
export async function allowedContextKeysForRequest(
  service: string,
  action: string,
  resource: string,
  bucketAbacEnabled: boolean,
  suggestedResourceType: ResourceType | undefined
): Promise<string[]> {
  const actionDetails = await iamActionDetails(service, action)
  const actionConditionKeys = lowerCaseAll(actionDetails.conditionKeys)

  const isWildCardOnly = await isWildcardOnlyAction(service, action)
  if (isWildCardOnly) {
    return [...actionConditionKeys, ...lowerCaseGlobalConditionKeys()]
  }

  let resourceType = suggestedResourceType
  if (!resourceType) {
    const resourceTypes = await getResourceTypesForAction(service, action, resource)
    if (resourceTypes.length === 0) {
      throw new Error(`No resource types found for action ${action} on service ${service}`)
    } else if (resourceTypes.length > 1) {
      throw new Error(`Multiple resource types found for action ${action} on service ${service}`)
    }
    resourceType = resourceTypes[0]
  }

  const resourceTypeConditions = [
    ...(resourceType.conditionKeys ?? []),
    ...(actionDetails.resourceTypes.find((rt) => rt.name === resourceType!.key)?.conditionKeys ??
      [])
  ]

  const allKeys = [
    ...lowerCaseAll(resourceTypeConditions),
    ...actionConditionKeys,
    ...lowerCaseGlobalConditionKeys()
  ]

  if (!isS3BucketOrObjectArn(resource) || bucketAbacEnabled) {
    return allKeys
  }

  // Filter out S3 ABAC keys if bucket ABAC is not enabled
  return allKeys.filter(
    (key) => !key.startsWith('aws:resourcetag/') && !key.startsWith('s3:buckettag/')
  )
}

let lowerCaseConditionKeys: string[] | undefined
function lowerCaseGlobalConditionKeys(): string[] {
  if (!lowerCaseConditionKeys) {
    lowerCaseConditionKeys = getAllGlobalConditionKeys().map((k) => k.toLowerCase())
  }
  return lowerCaseConditionKeys
}
