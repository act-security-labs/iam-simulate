import {
  type PolicyWithName,
  type SimulationParameters
} from '../core_engine/CoreSimulatorEngine.js'
import {
  type IdentityAnalysis,
  type RcpAnalysis,
  type RequestAnalysis,
  type ResourceAnalysis,
  type ScpAnalysis
} from '../evaluate.js'
import { type AwsRequest } from '../request/request.js'
import { type S3ServiceSettings } from './s3/s3BlockPublicAccess.js'

export interface ServiceSettings {
  /**
   * S3-specific service settings.
   */
  s3?: S3ServiceSettings
}

export interface ServiceAuthorizationRequest {
  request: AwsRequest
  sessionAnalysis: IdentityAnalysis | undefined
  identityAnalysis: IdentityAnalysis
  scpAnalysis: ScpAnalysis
  resourceAnalysis: ResourceAnalysis
  resourcePolicy: PolicyWithName | undefined
  rcpAnalysis: RcpAnalysis
  permissionBoundaryAnalysis: IdentityAnalysis | undefined
  endpointAnalysis: IdentityAnalysis | undefined
  simulationParameters: SimulationParameters
  serviceSettings?: ServiceSettings
}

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

export interface ServiceAuthorizer {
  authorize(request: ServiceAuthorizationRequest): RequestAnalysis

  /**
   * Get the resources AWS can authorize an action on when that is not the resource being accessed.
   * Being allowed on any one of them is enough to access the resource. Leave it out when AWS always
   * authorizes the service's actions on the accessed resource itself.
   *
   * @param action the action in the request, such as `ssm:GetParametersByPath`
   * @param resourceArn the ARN of the resource being accessed
   * @returns the resources in order of preference, or an empty array when AWS authorizes the action
   *   on the accessed resource itself
   */
  authorizedResources?(action: string, resourceArn: string): AuthorizedResource[]
}
