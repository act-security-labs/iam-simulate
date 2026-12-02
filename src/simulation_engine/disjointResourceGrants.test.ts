import { describe, expect, it } from 'vitest'
import type { Simulation } from './simulation.js'
import { runSimulation } from './simulationEngine.js'

describe('cross-account resource grant intersection', () => {
  it('does not allow a wildcard when identity and resource allows are disjoint', async () => {
    //Given a logging-only identity grant and a bucket policy granting a different object
    const simulation: Simulation = {
      identityPolicies: [
        {
          name: 'identity',
          policy: {
            Version: '2012-10-17',
            Statement: [
              { Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::*/AWSLogs/*' }
            ]
          }
        }
      ],
      serviceControlPolicies: [],
      resourceControlPolicies: [],
      resourcePolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Principal: '*',
            Action: 's3:GetObject',
            Resource: 'arn:aws:s3:::example-bucket/logo.png'
          }
        ]
      },
      request: {
        action: 's3:GetObject',
        resource: { resource: 'arn:aws:s3:::example-bucket/*', accountId: '222222222222' },
        principal: 'arn:aws:iam::111111111111:role/Reader',
        contextVariables: {}
      }
    }
    //When the requested wildcard is evaluated
    const result = await runSimulation(simulation, { simulationMode: 'Discovery' })
    //Then it cannot grant an object without overlapping authorization
    expect(result.overallResult).toEqual('ImplicitlyDenied')
  })

  it('does not use an inapplicable global deny as a cross-account grant witness', async () => {
    //Given disjoint grants and a conditional global deny that does not apply
    const simulation: Simulation = {
      identityPolicies: [
        {
          name: 'identity',
          policy: {
            Version: '2012-10-17',
            Statement: [
              { Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::*/AWSLogs/*' }
            ]
          }
        }
      ],
      serviceControlPolicies: [],
      resourceControlPolicies: [],
      resourcePolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Principal: '*',
            Action: 's3:GetObject',
            Resource: 'arn:aws:s3:::example-bucket/logo.png'
          },
          {
            Effect: 'Deny',
            Principal: '*',
            Action: 's3:GetObject',
            Resource: '*',
            Condition: { StringEquals: { 'aws:PrincipalAccount': '333333333333' } }
          }
        ]
      },
      request: {
        action: 's3:GetObject',
        resource: { resource: 'arn:aws:s3:::example-bucket/*', accountId: '222222222222' },
        principal: 'arn:aws:iam::111111111111:role/Reader',
        contextVariables: { 'aws:PrincipalAccount': '111111111111' }
      }
    }
    //When the wildcard is evaluated
    const result = await runSimulation(simulation, { simulationMode: 'Discovery' })
    //Then no common object is granted
    expect(result.overallResult).not.toEqual('Allowed')
  })

  it('retains a global identity grant when a conditional global deny does not apply', async () => {
    //Given an unconditional same-account grant and an inapplicable deny
    const simulation: Simulation = {
      identityPolicies: [
        {
          name: 'identity',
          policy: {
            Version: '2012-10-17',
            Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: '*' }]
          }
        }
      ],
      serviceControlPolicies: [],
      resourceControlPolicies: [],
      resourcePolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Deny',
            Principal: '*',
            Action: 's3:GetObject',
            Resource: '*',
            Condition: { StringEquals: { 'aws:PrincipalAccount': '333333333333' } }
          }
        ]
      },
      request: {
        action: 's3:GetObject',
        resource: { resource: 'arn:aws:s3:::example-bucket/*', accountId: '111111111111' },
        principal: 'arn:aws:iam::111111111111:role/Reader',
        contextVariables: { 'aws:PrincipalAccount': '111111111111' }
      }
    }
    //When the bucket wildcard is queried
    const result = await runSimulation(simulation, { simulationMode: 'Discovery' })
    //Then the grant-derived wildcard remains usable
    expect(result.overallResult).toEqual('Allowed')
  })

  it('retains a broad identity grant when a deny leaves a reachable prefix', async () => {
    //Given a broad same-account grant and a deny outside an exception
    const simulation: Simulation = {
      identityPolicies: [
        {
          name: 'identity',
          policy: {
            Version: '2012-10-17',
            Statement: [
              { Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::example-bucket/*' }
            ]
          }
        }
      ],
      serviceControlPolicies: [],
      resourceControlPolicies: [],
      resourcePolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Deny',
            Principal: '*',
            Action: 's3:GetObject',
            NotResource: 'arn:aws:s3:::example-bucket/prod/*'
          }
        ]
      },
      request: {
        action: 's3:GetObject',
        resource: { resource: 'arn:aws:s3:::example-bucket/*', accountId: '111111111111' },
        principal: 'arn:aws:iam::111111111111:role/Reader',
        contextVariables: {}
      }
    }
    //When a wildcard is queried
    const result = await runSimulation(simulation, { simulationMode: 'Discovery' })
    //Then the non-denied prod prefix still gives access
    expect(result.overallResult).toEqual('Allowed')
  })

  it('retains a narrow exception within an identity grant', async () => {
    //Given a grant containing a smaller deny exception
    const simulation: Simulation = {
      identityPolicies: [
        {
          name: 'identity',
          policy: {
            Version: '2012-10-17',
            Statement: [
              {
                Effect: 'Allow',
                Action: 's3:GetObject',
                Resource: 'arn:aws:s3:::example-bucket/prod/*'
              }
            ]
          }
        }
      ],
      serviceControlPolicies: [],
      resourceControlPolicies: [],
      resourcePolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Deny',
            Principal: '*',
            Action: 's3:GetObject',
            NotResource: 'arn:aws:s3:::example-bucket/prod/allowed/*'
          }
        ]
      },
      request: {
        action: 's3:GetObject',
        resource: { resource: 'arn:aws:s3:::example-bucket/*', accountId: '111111111111' },
        principal: 'arn:aws:iam::111111111111:role/Reader',
        contextVariables: {}
      }
    }
    //When the bucket is queried
    const result = await runSimulation(simulation, { simulationMode: 'Discovery' })
    //Then the exception remains accessible
    expect(result.overallResult).toEqual('Allowed')
  })

  it('does not authorize disjoint identity and deny-exception prefixes', async () => {
    //Given a same-account grant entirely outside a bucket policy deny exception
    const simulation: Simulation = {
      identityPolicies: [
        {
          name: 'identity',
          policy: {
            Version: '2012-10-17',
            Statement: [
              {
                Effect: 'Allow',
                Action: 's3:GetObject',
                Resource: 'arn:aws:s3:::example-bucket/dev/*'
              }
            ]
          }
        }
      ],
      serviceControlPolicies: [],
      resourceControlPolicies: [],
      resourcePolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Deny',
            Principal: '*',
            Action: 's3:GetObject',
            NotResource: 'arn:aws:s3:::example-bucket/prod/*'
          }
        ]
      },
      request: {
        action: 's3:GetObject',
        resource: { resource: 'arn:aws:s3:::example-bucket/*', accountId: '111111111111' },
        principal: 'arn:aws:iam::111111111111:role/Reader',
        contextVariables: {}
      }
    }
    //When the wildcard query is evaluated
    const result = await runSimulation(simulation, { simulationMode: 'Discovery' })
    //Then no object can pass both the grant and the deny
    expect(result.overallResult).not.toEqual('Allowed')
  })
})
