import {
  getAllGlobalConditionKeys,
  iamActionDetails,
  type ResourceType
} from '@actsecurity/iam-data'
import { equalsIgnoreCase } from '@actsecurity/iam-utils'
import { isS3BucketOrObjectArn, isWildcardOnlyAction, lowerCaseAll } from '../util.js'
import { getResourceTypesForAction } from './resourceTypes.js'

/**
 * Keys S3 adds to a request made through an access point. The service authorization reference
 * lists them only for access point management actions, but bucket policies use them to delegate
 * access control to access points.
 * https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-policies.html
 */
const s3AccessPointRequestKeys = [
  's3:dataaccesspointaccount',
  's3:dataaccesspointarn',
  's3:accesspointnetworkorigin'
]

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
    ...(canUseS3AccessPoint(service, actionDetails) ? s3AccessPointRequestKeys : []),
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

/**
 * Check whether an action can be requested through an S3 access point.
 *
 * @param service The service the action belongs to
 * @param actionDetails The details of the action
 * @returns true if the action supports an access point or an object behind one
 */
function canUseS3AccessPoint(
  service: string,
  actionDetails: Awaited<ReturnType<typeof iamActionDetails>>
): boolean {
  return (
    equalsIgnoreCase(service, 's3') &&
    actionDetails.resourceTypes.some(({ name }) =>
      ['accesspoint', 'accesspointobject'].includes(name)
    )
  )
}

let lowerCaseConditionKeys: string[] | undefined
function lowerCaseGlobalConditionKeys(): string[] {
  if (!lowerCaseConditionKeys) {
    // Resource tags are global keys, but are available only where action or resource metadata says so.
    const resourceTagPrefix = 'aws:ResourceTag/'
    lowerCaseConditionKeys = getAllGlobalConditionKeys()
      .filter((key) => !equalsIgnoreCase(key.slice(0, resourceTagPrefix.length), resourceTagPrefix))
      .map((key) => key.toLowerCase())
  }
  return lowerCaseConditionKeys
}
