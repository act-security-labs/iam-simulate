import { type AuthorizedResource } from './authorizedResources.js'

const accountParameterArnPattern = /^(arn:[^:*]+:ssm:[^:*]+:\d{12}:parameter)\/([^*]*[^*/])$/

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
export function ssmAuthorizedResources(action: string, resourceArn: string): AuthorizedResource[] {
  const match = accountParameterArnPattern.exec(resourceArn)
  if (action.toLowerCase() !== 'ssm:getparametersbypath' || !match) {
    return []
  }
  const [, root, name] = match
  const folders = name.split('/').slice(0, -1)
  const paths = [
    [`${root}/`],
    ...folders.map((_, index) => {
      const path = [root, ...folders.slice(0, index + 1)].join('/')
      return [path, `${path}/`]
    })
  ]

  return paths.flatMap((spellings, depth) =>
    spellings.flatMap((path) =>
      (depth === folders.length ? ['true', 'false'] : ['true']).map((recursive) => ({
        resourceArn: path,
        contextVariables: { 'ssm:Recursive': recursive }
      }))
    )
  )
}
