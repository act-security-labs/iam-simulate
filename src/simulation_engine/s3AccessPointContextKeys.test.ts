import { describe, expect, it } from 'vitest'
import { type Simulation } from './simulation.js'
import { runSimulation } from './simulationEngine.js'

const accessPointAccount = '111111111111'
const accessPointArn = `arn:aws:s3:us-east-1:${accessPointAccount}:accesspoint/reports`

function crossAccountBucketRequest(
  action: string,
  resource: string,
  condition: Record<string, string>
): Simulation {
  return {
    request: {
      action,
      principal: 'arn:aws:iam::222222222222:role/reader',
      resource: { resource, accountId: accessPointAccount },
      contextVariables: {
        's3:DataAccessPointAccount': accessPointAccount,
        's3:DataAccessPointArn': accessPointArn,
        's3:AccessPointNetworkOrigin': 'Internet'
      }
    },
    identityPolicies: [
      {
        name: 'read',
        policy: {
          Version: '2012-10-17',
          Statement: [{ Effect: 'Allow', Action: 's3:*', Resource: '*' }]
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
          Action: 's3:*',
          Resource: ['arn:aws:s3:::reports-bucket', 'arn:aws:s3:::reports-bucket/*'],
          Condition: { StringEquals: condition }
        }
      ]
    }
  }
}

describe('S3 access point context keys', () => {
  describe.each([
    ['s3:GetObject', 'arn:aws:s3:::reports-bucket/2026/report.csv'],
    ['s3:ListBucket', 'arn:aws:s3:::reports-bucket']
  ])('%s', (action, resource) => {
    it.each([
      ['s3:DataAccessPointAccount', accessPointAccount, 'Allowed'],
      ['s3:DataAccessPointAccount', '999999999999', 'ImplicitlyDenied'],
      ['s3:DataAccessPointArn', accessPointArn, 'Allowed'],
      ['s3:AccessPointNetworkOrigin', 'Internet', 'Allowed'],
      ['s3:AccessPointNetworkOrigin', 'VPC', 'ImplicitlyDenied']
    ])('should evaluate a bucket policy that requires %s = %s', async (key, value, expected) => {
      // Given a bucket policy that delegates to an access point
      const simulation = crossAccountBucketRequest(action, resource, { [key]: value })

      // When the request is made through the access point
      const result = await runSimulation(simulation, { simulationMode: 'Strict' })

      // Then the condition is evaluated against the access point
      expect(result).toMatchObject({ overallResult: expected })
    })
  })
})
