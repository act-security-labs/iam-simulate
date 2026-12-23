import { DefaultServiceAuthorizer } from './DefaultServiceAuthorizer.js'
import { type AuthorizedResource } from './ServiceAuthorizer.js'

const accountParameterArnPattern = /^(arn:[^:*]+:ssm:[^:*]+:\d{12}:parameter)\/([^*]*[^*/])$/

/**
 * Service authorizer for AWS Systems Manager requests.
 */
export class SsmServiceAuthorizer extends DefaultServiceAuthorizer {
  /**
   * Get the paths whose listing returns a parameter, shortest first.
   *
   * AWS authorizes `ssm:GetParametersByPath` on the requested path, never on the parameters it
   * returns. A path with and without its trailing slash gives the same listing but is two ARNs.
   * Only the path directly above the parameter returns it when the call is not recursive.
   *
   * @param action the action in the request, such as `ssm:GetParametersByPath`
   * @param resourceArn the ARN of the parameter being read
   * @returns the paths, or an empty array for another action, a path, a wildcard, or a public
   *   parameter with no account
   */
  public authorizedResources(action: string, resourceArn: string): AuthorizedResource[] {
    const match = accountParameterArnPattern.exec(resourceArn)
    if (action.toLowerCase() !== 'ssm:getparametersbypath' || !match) {
      return []
    }
    const [, root, name] = match
    const folders = name.split('/').slice(0, -1)
    const parents = folders.map((_, index) => [root, ...folders.slice(0, index + 1)].join('/'))
    const directParent = parents.at(-1) ?? root

    return [`${root}/`, ...parents.flatMap((path) => [path, `${path}/`])].flatMap((path) => {
      const isDirectParent = path === directParent || path === `${directParent}/`
      return (isDirectParent ? ['true', 'false'] : ['true']).map((recursive) => ({
        resourceArn: path,
        contextVariables: { 'ssm:Recursive': recursive }
      }))
    })
  }
}
