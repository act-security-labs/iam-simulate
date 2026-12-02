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
})
