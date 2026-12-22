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

const authorizedResourcesByAction: Record<string, (resourceArn: string) => AuthorizedResource[]> = {
  'ssm:getparametersbypath': pathsAboveSsmParameter
}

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
  return authorizedResourcesByAction[action.toLowerCase()]?.(resourceArn) ?? []
}

const accountParameterArnPattern = /^(arn:[^:]+:ssm:[^:]+:\d{12}:parameter)\/([^*]*[^*/])$/

/**
 * Get the paths whose listing returns a parameter, shortest first.
 *
 * AWS authorizes `ssm:GetParametersByPath` on the requested path, never on the parameters it
 * returns. A path with and without its trailing slash gives the same listing but is two ARNs.
 * Only the path directly above the parameter returns it when the call is not recursive.
 *
 * @param parameterArn the ARN of the parameter being read
 * @returns the paths, or an empty array for a path, a wildcard, or a public parameter with no account
 */
function pathsAboveSsmParameter(parameterArn: string): AuthorizedResource[] {
  const match = accountParameterArnPattern.exec(parameterArn)
  if (!match) {
    return []
  }
  const [, root, name] = match
  const folders = name.split('/').slice(0, -1)
  const paths = [
    [`${root}/`],
    ...folders.map((_, index) => {
      const path = `${root}/${folders.slice(0, index + 1).join('/')}`
      return [path, `${path}/`]
    })
  ]

  return paths.flatMap((spellings, depth) => {
    const recursiveValues = depth === folders.length ? ['true', 'false'] : ['true']
    return spellings.flatMap((resourceArn) =>
      recursiveValues.map((recursive) => ({
        resourceArn,
        contextVariables: { 'ssm:Recursive': recursive }
      }))
    )
  })
}
