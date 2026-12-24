import { ssmAuthorizedResources } from './ssmAuthorizedResources.js'

/**
 * A resource AWS can authorize a request on, with the context that belongs to that choice.
 */
export interface AuthorizedResource {
  /**
   * The ARN AWS evaluates policies against.
   */
  resourceArn: string

  /**
   * Context keys whose values follow from requesting this resource.
   */
  contextVariables: Record<string, string>
}

/**
 * Services with actions that AWS authorizes on another resource than the one being accessed.
 */
const serviceAuthorizedResources = new Map([['ssm', ssmAuthorizedResources]])

/**
 * Get the resources AWS can authorize an action on when that is not the resource being accessed.
 * Being allowed on any one of them is enough to access the resource.
 *
 * @param action the action in the request, such as `ssm:GetParametersByPath`
 * @param resourceArn the ARN of the resource being accessed
 * @returns the resources in order of preference, or an empty array when AWS authorizes the action
 *   on the accessed resource itself
 */
export function authorizedResourcesForRequest(
  action: string,
  resourceArn: string
): AuthorizedResource[] {
  const [service] = action.toLowerCase().split(':')
  return serviceAuthorizedResources.get(service)?.(action, resourceArn) ?? []
}
