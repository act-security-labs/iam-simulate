import { describe, expect, it } from 'vitest'
import { authorizedResourcesForRequest } from '../core_engine/CoreSimulatorEngine.js'
import type { Simulation } from './simulation.js'
import { runSimulation } from './simulationEngine.js'
import type { SimulationOptions } from './simulationOptions.js'

const account = '100000000001'
const byPath = 'ssm:GetParametersByPath'
const parameterArn = (name: string) => `arn:aws:ssm:us-east-1:${account}:parameter${name}`

const password = '/db/rds/password'
const everyPath = ['/', '/db', '/db/', '/db/rds', '/db/rds/']

type Condition = Record<string, Record<string, string>>

const statement = (Effect: 'Allow' | 'Deny', names: string[], Condition?: Condition) => ({
  Effect,
  Action: byPath,
  Resource: names.map((name) => (name === '*' ? name : parameterArn(name))),
  ...(Condition && { Condition })
})
const allow = (names: string[], condition?: Condition) => statement('Allow', names, condition)
const deny = (names: string[], condition?: Condition) => statement('Deny', names, condition)
const policy = (name: string, statements: object[]) => ({
  name,
  policy: { Version: '2012-10-17', Statement: statements }
})

const recursive = { Bool: { 'ssm:Recursive': 'true' } }
const notRecursive = { Bool: { 'ssm:Recursive': 'false' } }
const prodTag = { StringEquals: { 'aws:ResourceTag/env': 'prod' } }
const prodSsmTag = { StringEquals: { 'ssm:resourceTag/env': 'prod' } }
const officeIp = { IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } }
const officeVpc = { StringEquals: { 'aws:SourceVpc': 'vpc-1' } }
const prodTags = { 'aws:ResourceTag/env': 'prod', 'ssm:resourceTag/env': 'prod' }
const openResourcePolicy = {
  Version: '2012-10-17',
  Statement: [{ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' }]
}

interface TestCase {
  name: string
  identity: object[]
  parameter?: string
  boundary?: object[]
  scp?: object[]
  session?: object[]
  vpcEndpoint?: object[]
  principalAccount?: string
  resourcePolicy?: Simulation['resourcePolicy']
}

/**
 * Create a simulation of reading a parameter by path. The parameter itself is tagged env=prod.
 *
 * @param testCase the policies and the parameter to read
 * @returns the simulation
 */
function simulationFor(testCase: Omit<TestCase, 'name'>): Simulation {
  const {
    identity,
    parameter = password,
    boundary,
    scp,
    session,
    vpcEndpoint,
    resourcePolicy
  } = testCase
  return {
    request: {
      principal: `arn:aws:iam::${testCase.principalAccount ?? account}:role/reader`,
      action: byPath,
      resource: { resource: parameterArn(parameter), accountId: account },
      contextVariables: prodTags
    },
    sessionPolicy: session && policy('session', session).policy,
    identityPolicies: [policy('identity', identity)],
    permissionBoundaryPolicies: boundary && [policy('boundary', boundary)],
    serviceControlPolicies: scp
      ? [{ orgIdentifier: 'r-root', policies: [policy('scp', scp)] }]
      : [],
    resourceControlPolicies: [],
    vpcEndpointPolicies: vpcEndpoint && [policy('endpoint', vpcEndpoint)],
    resourcePolicy
  }
}

/**
 * Run a simulation on the paths above the parameter.
 *
 * @param simulation the simulation to run
 * @param options additional simulation options
 * @returns the overall result and the reported paths with the context keys of their conditions
 */
async function simulatePaths(simulation: Simulation, options: SimulationOptions) {
  const response = await runSimulation(simulation, { expandAuthorizedResources: true, ...options })
  if (response.resultType !== 'wildcard') {
    throw new Error(`Expected a wildcard result, got ${JSON.stringify(response)}`)
  }
  return {
    overallResult: response.overallResult,
    paths: response.results.map(({ resourcePattern }) =>
      resourcePattern.replace(parameterArn(''), '')
    ),
    conditions: response.results.map(({ analysis }) =>
      analysis.conditions?.conditionType === 'condition' ? analysis.conditions.key : undefined
    )
  }
}

const granted: (TestCase & { via: string })[] = [
  {
    name: "a deny on the parameter's prefix",
    identity: [allow(['*']), deny(['/db/rds*'])],
    via: '/'
  },
  { name: 'an allow on one path', identity: [allow(['/db'])], via: '/db' },
  { name: 'an allow on one path with a trailing slash', identity: [allow(['/db/'])], via: '/db/' },
  {
    name: 'denies on the shorter paths',
    identity: [allow(['*']), deny(['/', '/db', '/db/'])],
    via: '/db/rds'
  },
  {
    name: 'denies without a trailing slash',
    identity: [allow(['*']), deny(['/', '/db', '/db/rds'])],
    via: '/db/'
  },
  {
    name: 'a parameter directly under the root',
    identity: [allow(['/'])],
    parameter: '/top',
    via: '/'
  },
  {
    name: 'a permission boundary that leaves one path',
    identity: [allow(['*'])],
    boundary: [allow(['*']), deny(['/', '/db', '/db/', '/db/rds/'])],
    via: '/db/rds'
  },
  {
    name: 'an SCP that denies the shorter path',
    identity: [allow(['/db', '/db/rds'])],
    scp: [allow(['*']), deny(['/db'])],
    via: '/db/rds'
  },
  { name: 'an allow for recursive calls', identity: [allow(['/db'], recursive)], via: '/db' },
  {
    name: 'an allow for calls that are not recursive',
    identity: [allow(['*'], notRecursive)],
    via: '/db/rds'
  },
  {
    name: 'a deny on recursive calls',
    identity: [allow(['*']), deny(['*'], recursive)],
    via: '/db/rds'
  }
]

const denied: (TestCase & { overallResult?: string })[] = [
  {
    name: 'a deny on every path',
    identity: [allow(['*']), deny(everyPath)],
    overallResult: 'ExplicitlyDenied'
  },
  {
    name: 'denies on every path across two statements',
    identity: [allow(['*']), deny(['/', '/db', '/db/']), deny(['/db/rds', '/db/rds/'])],
    overallResult: 'ExplicitlyDenied'
  },
  { name: 'an allow and a deny on the same path', identity: [allow(['/db']), deny(['/db'])] },
  { name: "an allow on the parameter's own ARN", identity: [allow([password])] },
  {
    name: 'a boundary that allows another path',
    identity: [allow(['/db'])],
    boundary: [allow(['/db/rds'])]
  },
  {
    name: 'an SCP that allows another path',
    identity: [allow(['/db'])],
    scp: [allow(['/db/rds'])]
  },
  {
    name: 'a session policy that allows another path',
    identity: [allow(['/db'])],
    session: [allow(['/db/rds'])]
  },
  {
    name: 'a VPC endpoint policy that allows another path',
    identity: [allow(['/db'])],
    vpcEndpoint: [{ ...allow(['/db/rds']), Principal: '*' }]
  },
  { name: "the parameter's own tag", identity: [allow(['*'], prodTag)] },
  { name: "the parameter's own SSM tag", identity: [allow(['*'], prodSsmTag)] },
  {
    name: "the parameter's resource policy",
    identity: [allow(['/other'])],
    resourcePolicy: openResourcePolicy
  },
  {
    name: 'a principal of another account',
    identity: [allow(['*'])],
    principalAccount: '200000000002',
    resourcePolicy: openResourcePolicy
  }
]

describe.each(['Strict', 'Discovery'] as const)(
  'expandAuthorizedResources in %s mode',
  (simulationMode) => {
    it.each(granted)('grants a parameter with $name through $via', async ({ via, ...testCase }) => {
      //Given policies that allow at least one path above the parameter
      const simulation = simulationFor(testCase)

      //When reading the parameter by path
      const result = await simulatePaths(simulation, { simulationMode })

      //Then the shortest allowed path is the only one reported
      expect(result).toEqual({ overallResult: 'Allowed', paths: [via], conditions: [undefined] })
    })

    it.each(denied)('denies a parameter with $name', async ({ overallResult, ...testCase }) => {
      //Given policies that allow no single path above the parameter
      const simulation = simulationFor(testCase)

      //When reading the parameter by path
      const result = await simulatePaths(simulation, { simulationMode })

      //Then every path is reported once
      expect(result.overallResult).toBe(overallResult ?? 'ImplicitlyDenied')
      expect(result.paths).toEqual(everyPath)
    })

    it.each([prodTag, prodSsmTag])(
      'uses the tags of a parameter at the path: %j',
      async (condition) => {
        //Given access by tag, and a tagged parameter with the name of a path
        const simulation = simulationFor({ identity: [allow(['*'], condition)] })

        //When its tags are provided for that path
        const result = await simulatePaths(simulation, {
          simulationMode,
          authorizedResourceContext: { [parameterArn('/db')]: prodTags }
        })

        //Then that path grants access
        expect(result.paths).toEqual(['/db'])
      }
    )
  }
)

describe('expandAuthorizedResources with open conditions', () => {
  it.each([
    {
      name: 'one condition on every path',
      identity: [allow(['*'], officeIp)],
      paths: ['/'],
      conditions: ['aws:SourceIp']
    },
    {
      name: 'one condition from two statements',
      identity: [allow(['/db'], officeIp), allow(['/db/rds'], officeIp)],
      paths: ['/db'],
      conditions: ['aws:SourceIp']
    },
    {
      name: 'a condition for each path',
      identity: [allow(['/db'], officeIp), allow(['/db/rds'], officeVpc)],
      paths: ['/db', '/db/rds'],
      conditions: ['aws:SourceIp', 'aws:SourceVpc']
    },
    {
      name: 'an unconditional path after a conditional one',
      identity: [allow(['/'], officeIp), allow(['/db/rds'])],
      paths: ['/db/rds'],
      conditions: [undefined]
    }
  ])('reports $name', async ({ identity, paths, conditions }) => {
    //Given conditions whose values are not known
    const simulation = simulationFor({ identity })

    //When reading the parameter by path in Discovery mode
    const result = await simulatePaths(simulation, { simulationMode: 'Discovery' })

    //Then each distinct way in is reported once, or only the unconditional one
    expect(result).toEqual({ overallResult: 'Allowed', paths, conditions })
  })
})

it('evaluates the exact ARN when the option is off', async () => {
  //Given an allow on a path only
  const simulation = simulationFor({ identity: [allow(['/db'])] })

  //When simulating without the option
  const response = await runSimulation(simulation, {})

  //Then the parameter's own ARN is evaluated
  expect(response).toMatchObject({ resultType: 'single', overallResult: 'ImplicitlyDenied' })
})

it('evaluates a real request for the root path', async () => {
  //Given an allow on the root path, and a request for exactly that path
  const simulation = simulationFor({ identity: [allow(['/'])], parameter: '/' })

  //When simulating without the option
  const response = await runSimulation(simulation, {})

  //Then the root path is a valid resource
  expect(response).toMatchObject({ resultType: 'single', overallResult: 'Allowed' })
})

describe('authorizedResourcesForRequest', () => {
  it('returns the paths above a parameter, and both recursive values for its parent', () => {
    //When getting the resources for a nested parameter
    const resources = authorizedResourcesForRequest(byPath, parameterArn('/db/password'))

    //Then only the direct parent can return it without recursion
    expect(resources).toEqual([
      { resourceArn: parameterArn('/'), contextVariables: { 'ssm:Recursive': 'true' } },
      { resourceArn: parameterArn('/db'), contextVariables: { 'ssm:Recursive': 'true' } },
      { resourceArn: parameterArn('/db'), contextVariables: { 'ssm:Recursive': 'false' } },
      { resourceArn: parameterArn('/db/'), contextVariables: { 'ssm:Recursive': 'true' } },
      { resourceArn: parameterArn('/db/'), contextVariables: { 'ssm:Recursive': 'false' } }
    ])
  })

  it.each([
    ['another action', 'ssm:GetParameter', parameterArn(password)],
    ['a path', byPath, parameterArn('/db/')],
    ['the root path', byPath, parameterArn('/')],
    ['a wildcard', byPath, parameterArn('/db/*')],
    ['a wildcard region', byPath, `arn:aws:ssm:*:${account}:parameter${password}`],
    ['a public parameter', byPath, 'arn:aws:ssm:us-east-1::parameter/aws/service/name']
  ])('returns nothing for %s', (_, action, resourceArn) => {
    expect(authorizedResourcesForRequest(action, resourceArn)).toEqual([])
  })
})
