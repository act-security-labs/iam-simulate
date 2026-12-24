import { type SimulationMode } from '../core_engine/CoreSimulatorEngine.js'
import { type DiscoveryContextKeyConstraint } from '../context_keys/discoveryContextKeyConstraints.js'

/**
 * Options that control how a simulation is evaluated.
 */
export interface SimulationOptions {
  /**
   * The simulation mode to run. Strict mode evaluates the request exactly as
   * supplied; Discovery mode can report conditional access for unknown or
   * intentionally non-authoritative context keys.
   */
  simulationMode?: SimulationMode

  /**
   * Discovery-only knowledge constraints for context keys.
   *
   * These constraints tell Discovery mode whether a key's presence and concrete
   * value are authoritative. They are ignored in Strict mode.
   */
  discoveryContextKeyConstraints?: DiscoveryContextKeyConstraint[]

  /**
   * Whether to ask if the resource can be accessed through any resource AWS authorizes the action
   * on, instead of evaluating the requested ARN. For example, `ssm:GetParametersByPath` on a
   * parameter is evaluated on every path above the parameter.
   *
   * Actions that AWS authorizes on the accessed resource itself are not affected. Leave this off
   * to evaluate the exact ARN of a real request.
   */
  expandAuthorizedResources?: boolean

  /**
   * Resource-specific context, such as resource tags, by the ARN from
   * `authorizedResourcesForRequest`. Only used with `expandAuthorizedResources`. The resource tags
   * in the request describe the accessed resource, so a resource without an entry has no tags.
   */
  authorizedResourceContext?: Record<string, Record<string, string | string[]>>
}
