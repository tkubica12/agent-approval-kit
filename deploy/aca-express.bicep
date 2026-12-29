// Stateless Azure Container Apps Express deployment (no VNet, no Front Door).
// Storage disables public access and shared keys, and is governed by an Enforced
// Network Security Perimeter admitting managed identities of this subscription.

@description('Container App name and prefix for the environment, identity and perimeter.')
@minLength(2)
@maxLength(32)
param name string

param location string = resourceGroup().location

@description('GHCR container image reference. Pin an immutable version tag in production, e.g. ghcr.io/tkubica12/agent-approval-kit:v1.0.0.')
param image string = 'ghcr.io/tkubica12/agent-approval-kit:latest'

@description('Public HTTPS origin registered with Google (no trailing slash). Defaults to the Container App FQDN when empty.')
param origin string = ''

param googleClientId string

@secure()
param googleClientSecret string

@secure()
param registry object

@secure()
@description('Optional base64url P-256 VAPID private key (32 raw bytes, 43 chars). Leave empty to disable Web Push.')
param vapidPrivateKey string = ''

param vapidSubject string = ''
param pushOrigins string = ''

var blobDataContributorRole = subscriptionResourceId(
  'Microsoft.Authorization/roleDefinitions',
  'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
)
var hasVapidKey = !empty(vapidPrivateKey)

resource storage 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: 'ak${uniqueString(resourceGroup().id, name)}'
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    publicNetworkAccess: 'Disabled'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    allowCrossTenantReplication: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
    }
  }
}

resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' = {
  parent: storage
  name: 'default'
  properties: {
    deleteRetentionPolicy: { enabled: false }
    isVersioningEnabled: false
  }
}

resource approvalsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: blobs
  name: 'approvals'
  properties: { publicAccess: 'None' }
}

resource perimeter 'Microsoft.Network/networkSecurityPerimeters@2024-07-01' = {
  name: '${name}-nsp'
  location: location
  properties: {}
}

resource perimeterProfile 'Microsoft.Network/networkSecurityPerimeters/profiles@2024-07-01' = {
  parent: perimeter
  name: 'storage'
  properties: {}
}

resource subscriptionAccessRule 'Microsoft.Network/networkSecurityPerimeters/profiles/accessRules@2024-07-01' = {
  parent: perimeterProfile
  name: 'subscription-identities'
  properties: {
    direction: 'Inbound'
    subscriptions: [
      {
        id: subscription().id
      }
    ]
  }
}

resource storageAssociation 'Microsoft.Network/networkSecurityPerimeters/resourceAssociations@2024-07-01' = {
  parent: perimeter
  name: 'storage'
  properties: {
    privateLinkResource: {
      id: storage.id
    }
    profile: {
      id: perimeterProfile.id
    }
    accessMode: 'Enforced'
  }
  dependsOn: [
    subscriptionAccessRule
  ]
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-id'
  location: location
}

resource blobAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: approvalsContainer
  name: guid(approvalsContainer.id, identity.id, blobDataContributorRole)
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: blobDataContributorRole
  }
}

resource environment 'Microsoft.App/managedEnvironments@2026-03-02-preview' = {
  name: '${name}-env'
  location: location
  properties: {
    environmentMode: 'Express'
    publicNetworkAccess: 'Enabled'
  }
}

resource app 'Microsoft.App/containerApps@2026-03-02-preview' = {
  name: name
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    environmentId: environment.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        transport: 'http'
        allowInsecure: false
      }
      secrets: concat(
        [
          {
            name: 'google-client-secret'
            value: googleClientSecret
          }
          {
            name: 'kit-config'
            value: string(registry)
          }
        ],
        hasVapidKey ? [
          {
            name: 'vapid-private-key'
            value: vapidPrivateKey
          }
        ] : []
      )
    }
    template: {
      containers: [
        {
          name: 'approval-kit'
          image: image
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: concat(
            [
              { name: 'KIT_ORIGIN', value: empty(origin) ? 'https://${name}.${environment.properties.defaultDomain}' : origin }
              { name: 'KIT_GOOGLE_CLIENT_ID', value: googleClientId }
              { name: 'KIT_GOOGLE_CLIENT_SECRET', secretRef: 'google-client-secret' }
              { name: 'KIT_BLOB_URL', value: '${storage.properties.primaryEndpoints.blob}${approvalsContainer.name}' }
              { name: 'KIT_CONFIG', secretRef: 'kit-config' }
              { name: 'AZURE_CLIENT_ID', value: identity.properties.clientId }
              { name: 'KIT_CLEANUP_INTERVAL_SECONDS', value: '0' }
            ],
            hasVapidKey ? [
              { name: 'KIT_VAPID_PRIVATE_KEY', secretRef: 'vapid-private-key' }
              { name: 'KIT_VAPID_SUBJECT', value: vapidSubject }
              { name: 'KIT_PUSH_ORIGINS', value: pushOrigins }
            ] : []
          )
          probes: [
            {
              type: 'Readiness'
              httpGet: {
                path: '/healthz'
                port: 8080
              }
              initialDelaySeconds: 2
              periodSeconds: 10
              timeoutSeconds: 2
              failureThreshold: 3
            }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 4
        rules: [
          {
            name: 'http'
            http: {
              metadata: {
                concurrentRequests: '30'
              }
            }
          }
        ]
      }
    }
  }
  dependsOn: [
    blobAccess
    storageAssociation
  ]
}

output url string = 'https://${app.properties.configuration.ingress.fqdn}'
output enrollmentPrincipalId string = identity.properties.principalId
output identityClientId string = identity.properties.clientId
output storageAccountName string = storage.name
output perimeterId string = perimeter.id
