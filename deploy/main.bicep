@description('Globally unique Function App name.')
@minLength(2)
@maxLength(40)
param name string
param location string = resourceGroup().location
@description('Public HTTPS origin registered with Google. No trailing slash.')
param origin string = 'https://${name}.azurewebsites.net'
param googleClientId string
@secure()
param googleClientSecret string
@secure()
param registry object
@description('Optional Key Vault reference for the VAPID secret, never a raw private key.')
param vapidKeyReference string = ''
param vapidSubject string = ''
param pushOrigins string = ''

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'ak${uniqueString(resourceGroup().id, name)}'
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}
resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    deleteRetentionPolicy: { enabled: false }
    isVersioningEnabled: false
  }
}
resource containers 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = [for container in ['releases', 'approvals']: {
  parent: blobs
  name: container
  properties: { publicAccess: 'None' }
}]
resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${name}-plan'
  location: location
  kind: 'functionapp'
  sku: { name: 'FC1', tier: 'FlexConsumption' }
  properties: { reserved: true }
}
resource site 'Microsoft.Web/sites@2024-04-01' = {
  name: name
  location: location
  kind: 'functionapp,linux'
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    functionAppConfig: {
      runtime: { name: 'python', version: '3.12' }
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}${containers[0].name}'
          authentication: { type: 'SystemAssignedIdentity' }
        }
      }
      scaleAndConcurrency: { maximumInstanceCount: 40, instanceMemoryMB: 2048 }
    }
    siteConfig: {
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      appSettings: [
        { name: 'AzureWebJobsStorage__accountName', value: storage.name }
        { name: 'AzureWebJobsStorage__credential', value: 'managedidentity' }
        { name: 'AzureWebJobsDisableHomepage', value: 'true' }
        { name: 'KIT_ORIGIN', value: origin }
        { name: 'KIT_GOOGLE_CLIENT_ID', value: googleClientId }
        { name: 'KIT_GOOGLE_CLIENT_SECRET', value: googleClientSecret }
        { name: 'KIT_BLOB_URL', value: '${storage.properties.primaryEndpoints.blob}${containers[1].name}' }
        { name: 'KIT_CONFIG', value: string(registry) }
        { name: 'KIT_VAPID_PRIVATE_KEY', value: vapidKeyReference }
        { name: 'KIT_VAPID_SUBJECT', value: vapidSubject }
        { name: 'KIT_PUSH_ORIGINS', value: pushOrigins }
      ]
    }
  }
}
resource hostAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, site.id, 'blob-owner')
  properties: {
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b')
  }
}

output url string = 'https://${site.properties.defaultHostName}'
output enrollmentPrincipalId string = site.identity.principalId
