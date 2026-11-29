import {
  type ConditionKey,
  findConditionKey,
  iamConditionKeyDetails,
  iamConditionKeysForService,
  iamServiceExists
} from '@actsecurity/iam-data'
import { getGlobalConditionKeyWithOrWithoutPrefix } from '../global_conditions/globalConditionKeys.js'
import { type ConditionKeyType } from './contextKeyTypes.js'

const oidcKeys = new Set([
  'amr',
  'aud',
  'email',
  'oaud',
  'sub',
  'actor',
  'actor_id',
  'job_workflow_ref',
  'repository',
  'repository_id',
  'workflow',
  'ref',
  'environment',
  'enterprise_id',
  'app_id',
  'user_id',
  'id',
  'project_id',
  'rpst_id',
  'google/organization_number'
])
const oidcProviderPattern = /^[0-9a-zA-Z._\-/]+$/

/**
 * Check if a context key actually exists
 *
 * @param key The context key to check
 * @returns true if the context key is valid, false otherwise
 */
export async function isActualContextKey(key: string): Promise<boolean> {
  if (isOidcConditionKey(key)) {
    return true
  }

  const dataKey = await serviceContextKeyDetails(key)
  return !!dataKey
}

const MAX_CONTEXT_KEY_CACHE_SIZE = 10_000
const serviceContextKeyDetailsCache = new Map<string, ConditionKey | undefined>()

/**
 * Takes context key and returns the details for it, accounting for any variables in the key
 *
 * @param contextKey The context key to get the details for
 * @returns The details for the context key if it exists. if the key has variables in it it will return the details for the variable key
 */
async function serviceContextKeyDetails(contextKey: string): Promise<ConditionKey | undefined> {
  const normalized = contextKey.toLowerCase()
  if (serviceContextKeyDetailsCache.has(normalized)) {
    return serviceContextKeyDetailsCache.get(normalized)
  }
  const details =
    (await findConditionKey(contextKey)) ?? (await placeholderVariableContextKeyDetails(contextKey))
  if (serviceContextKeyDetailsCache.size >= MAX_CONTEXT_KEY_CACHE_SIZE) {
    const oldest = serviceContextKeyDetailsCache.keys().next().value
    if (oldest !== undefined) {
      serviceContextKeyDetailsCache.delete(oldest)
    }
  }
  serviceContextKeyDetailsCache.set(normalized, details)
  return details
}

/**
 * Finds the service condition key that shares a context key's text through its first `/`, for
 * iam-data entries that spell the variable as a literal placeholder, such as
 * `secretsmanager:ResourceTag/tag-key`.
 *
 * @param contextKey the context key to get the details for
 * @returns the details for the service condition key with the same prefix, if one exists
 */
async function placeholderVariableContextKeyDetails(
  contextKey: string
): Promise<ConditionKey | undefined> {
  const colonIndex = contextKey.indexOf(':')
  const slashIndex = contextKey.indexOf('/')
  if (colonIndex === -1 || slashIndex < colonIndex || slashIndex === contextKey.length - 1) {
    return undefined
  }

  const service = contextKey.slice(0, colonIndex)
  if (!(await iamServiceExists(service))) {
    return undefined
  }

  const prefix = contextKey.slice(0, slashIndex + 1).toLowerCase()
  const serviceKey = (await iamConditionKeysForService(service)).find((key) =>
    key.toLowerCase().startsWith(prefix)
  )
  return serviceKey ? iamConditionKeyDetails(service, serviceKey) : undefined
}

/**
 * Check the capitalization of a context key and return the correct capitalization
 *
 * @param contextKey the condition key to check
 * @returns if the condition key is an array type
 */
export async function normalizeContextKeyCase(contextKey: string): Promise<string> {
  const serviceKey = await serviceContextKeyDetails(contextKey)
  if (serviceKey) {
    return replaceVariableInContextKey(serviceKey.key, contextKey)
  }

  const globalConditionKey = getGlobalConditionKeyWithOrWithoutPrefix(contextKey)
  if (globalConditionKey) {
    return replaceVariableInContextKey(globalConditionKey.key, contextKey)
  }

  if (isOidcConditionKey(contextKey)) {
    return contextKey
  }

  throw new Error(`Context key ${contextKey} not found`)
}

/**
 * Replaces a variable in a context key with the actual value from a policy
 *
 * @param specKey the string value of the condition key spec
 * @param actualKey the string value of the condition key in the policy
 * @returns the spec condition key with the variable portion replaced with the actual value
 */
function replaceVariableInContextKey(specKey: string, actualKey: string): string {
  const variableIndex = variableIndexInContextKey(specKey)
  if (variableIndex === -1) {
    return specKey
  }
  return specKey.slice(0, variableIndex) + actualKey.slice(variableIndex)
}

/**
 * Finds where the variable starts in a condition key spec: at the `${` of a template such as
 * `kms:EncryptionContext:${EncryptionContextKey}`, otherwise after the first `/`, as in
 * `aws:PrincipalTag/tag-key`. A `${` before the first `:` names a provider, as in
 * `token.actions.${Domain}.ghe.com:actor`, not a variable in the key.
 *
 * @param specKey the string value of the condition key spec
 * @returns the index the variable starts at, or -1 if the key has no variable
 */
export function variableIndexInContextKey(specKey: string): number {
  const placeholderIndex = specKey.indexOf('${', specKey.indexOf(':') + 1)
  if (placeholderIndex !== -1) {
    return placeholderIndex
  }
  const slashIndex = specKey.indexOf('/')
  return slashIndex === -1 ? -1 : slashIndex + 1
}

/**
 * Get the type of a context key
 *
 * @param contextKey - The string condition key to get the type for
 * @returns The type of the condition key
 * @throws an error if the condition key is not found
 */
export async function typeForContextKey(contextKey: string): Promise<ConditionKeyType> {
  const globalConditionKey = getGlobalConditionKeyWithOrWithoutPrefix(contextKey)
  if (globalConditionKey) {
    return globalConditionKey.type as ConditionKeyType
  }

  const keyDetails = await serviceContextKeyDetails(contextKey)
  if (keyDetails) {
    return keyDetails.type as ConditionKeyType
  }

  if (isOidcConditionKey(contextKey)) {
    return contextKey.split(':')[1].toLowerCase() === 'amr' ? 'ArrayOfString' : 'String'
  }

  throw new Error(`Condition key ${contextKey} not found`)
}

/**
 * Checks if a string is a valid OIDC condition key
 *
 * @param key the key to check
 * @returns true if the key is a valid OIDC condition key
 */
export function isOidcConditionKey(key: string): boolean {
  const parts = key.split(':')
  if (parts.length !== 2) {
    return false
  }
  const [service, action] = parts
  return oidcKeys.has(action.toLowerCase()) && oidcProviderPattern.test(service)
}
