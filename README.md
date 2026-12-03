# HelloID-Conn-Prov-Target-Oracle-ERP-Cloud

> [!IMPORTANT]
> This repository contains the connector and configuration code only. The implementer is responsible for acquiring the connection details, such as the username, password, and certificate. You might need to sign a contract or agreement with the supplier before implementing this connector. Please contact the client's application manager to coordinate the connector requirements.

<p align="center">
  <img src="https://github.com/Tools4everBV/HelloID-Conn-Prov-Target-Oracle-ERP-Cloud/blob/main/Logo.png?raw=true">
</p>

## Table of contents

- [HelloID-Conn-Prov-Target-Oracle-ERP-Cloud](#helloid-conn-prov-target-oracle-erp-cloud)
  - [Table of contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Supported features](#supported-features)
  - [Getting started](#getting-started)
    - [HelloID Icon URL](#helloid-icon-url)
    - [Requirements](#requirements)
    - [Oracle OAuth configuration](#oracle-oauth-configuration)
    - [Connection settings](#connection-settings)
    - [Correlation configuration](#correlation-configuration)
    - [Field mapping](#field-mapping)
    - [Account Reference](#account-reference)
  - [Remarks](#remarks)
    - [OAuth Authentication](#oauth-authentication)
    - [SCIM User Response Conversion](#scim-user-response-conversion)
    - [User Update Payload](#user-update-payload)
    - [Employee Linkage and Management](#employee-linkage-and-management)
  - [Development resources](#development-resources)
    - [API endpoints](#api-endpoints)
    - [API documentation](#api-documentation)
  - [Getting help](#getting-help)
  - [HelloID docs](#helloid-docs)

## Introduction

_HelloID-Conn-Prov-Target-Oracle-ERP-Cloud_ is a _target_ connector. _Oracle-ERP-Cloud_ provides a set of REST APIs that allow you to programmatically interact with its data.

## Supported features

The following features are available:

| Feature                                   | Supported | Actions                                 | Remarks |
| ----------------------------------------- | --------- | --------------------------------------- | ------- |
| **Account Lifecycle**                     | ✅         | Create, Update, Enable, Disable, Delete |         |
| **Permissions**                           | ✅         | Retrieve, Grant, Revoke                 |         |
| **Resources**                             | ❌         | -                                       |         |
| **Entitlement Import: Accounts**          | ✅         | -                                       |         |
| **Entitlement Import: Permissions**       | ✅         | -                                       |         |
| **Governance Reconciliation Resolutions** | ✅         | -                                       |         |


## Getting started

### HelloID Icon URL
URL of the icon used for the HelloID Provisioning target system.
```
https://raw.githubusercontent.com/Tools4everBV/HelloID-Conn-Prov-Target-Oracle-ERP-Cloud/refs/heads/main/Icon.png
```

### Requirements

- **Fusion user**: An Oracle Fusion user with the roles to manage users, roles and workers through the API. The connector performs all API calls as this user.
- **Confidential application**: A confidential application in the Fusion Applications identity domain, configured for the JWT assertion grant. See [Oracle OAuth configuration](#oracle-oauth-configuration).
- **Certificate**: A certificate with private key (.pfx) to sign the JWT assertions. Its public certificate is imported in the confidential application.
- **API URL**: Confirm the base URL for the tenant, for example `https://<tenant>.oraclecloud.com`.

### Oracle OAuth configuration

The connector uses the OAuth 2.0 JWT user assertion grant. Oracle supports the client credentials grant only for Spectra (`/api/...`) endpoints, not for the Fusion Applications endpoints this connector uses (`/hcmRestApi/...`). The authorization code grants need an interactive sign-in, which a provisioning connector cannot do. See [Configure OAuth to Access Oracle Fusion Cloud Applications REST APIs](https://docs.oracle.com/en/cloud/saas/applications-common/26d/oaext/configure-oauth.html).  > **"Configure OAuth Using User Assertion Grant Type (Supported for Fusion Applications and Spectra)"**

1. Create a certificate with private key, for example a self-signed certificate. Use a separate certificate for each environment. This produces two parts:
   - The public certificate (`.cer`), which is imported in the confidential application. It is not secret.
   - The private key (`.pfx` with password). Whoever creates the certificate enters the Base64 string of the `.pfx` file and its password directly in the connector settings _Certificate Base64 string_ and _Certificate password_, so the private key does not have to be sent to anyone. Store the `.pfx` and its password securely and delete any local copies.

   With PowerShell on Windows:

   ```powershell
   $name = 'HelloID-Oracle-ERP-Cloud'
   $path = Join-Path -Path (Get-Location).Path -ChildPath $name
   $certificate = New-SelfSignedCertificate -Subject "CN=$name" -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 2048 -KeyExportPolicy Exportable -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(2)
   "-----BEGIN CERTIFICATE-----`n$([System.Convert]::ToBase64String($certificate.RawData, 'InsertLineBreaks'))`n-----END CERTIFICATE-----" | Set-Content -Path "$path.cer"
   Export-PfxCertificate -Cert $certificate -FilePath "$path.pfx" -Password (Read-Host -AsSecureString -Prompt 'PFX password')
   [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes("$path.pfx")) | Set-Clipboard
   Remove-Item -Path "Cert:\CurrentUser\My\$($certificate.Thumbprint)" -DeleteKey
   ```

   The Base64 string of the `.pfx` file is copied to the clipboard; the last line removes the certificate from the local certificate store.

   With OpenSSL:

   ```bash
   openssl req -x509 -newkey rsa:2048 -sha256 -days 730 -nodes -keyout HelloID-Oracle-ERP-Cloud.key -out HelloID-Oracle-ERP-Cloud.cer -subj "/CN=HelloID-Oracle-ERP-Cloud"
   openssl pkcs12 -export -inkey HelloID-Oracle-ERP-Cloud.key -in HelloID-Oracle-ERP-Cloud.cer -out HelloID-Oracle-ERP-Cloud.pfx
   openssl base64 -A -in HelloID-Oracle-ERP-Cloud.pfx
   ```

   The last command prints the Base64 string of the `.pfx` file. Delete the unencrypted `.key` file afterwards.

   **Convert an existing .pfx to a Base64 string**

   HelloID requires the certificate as a Base64 string. If you already have a `.pfx` file, for example one supplied by the customer, convert it with the example below and paste the contents of the text file in the connector setting _Certificate Base64 string_:

   ```powershell
   $filePath = 'C:\Cert'
   $pfxCertName = 'Cert.pfx'
   $pfxPath = "$filePath\$pfxCertName"

   $fileContentBytes = [System.IO.File]::ReadAllBytes($pfxPath)
   [System.Convert]::ToBase64String($fileContentBytes) | Set-Content "$filePath\HelloID_Cert_Base64.txt"
   ```

   The text file contains the private key; delete it after you have entered the string in HelloID.
2. Configure a confidential application in the Fusion Applications identity domain as described in [Configure OAuth Using User Assertion Grant Type](https://docs.oracle.com/en/cloud/saas/applications-common/26c/farca/configure_oauth.html), and import the public certificate from step 1. Enter its values in the [connection settings](#connection-settings).

### Connection settings

The following settings are required to connect to the API.

| Setting                   | Description                                                                                                                  | Where to find                                                                                                                                                                                                                       | Mandatory |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| BaseUrl                   | The URL to the API                                                                                                           | The URL used to sign in to Oracle Fusion, without a path                                                                                                                                                                            | Yes       |
| Identity domain URL       | The URL of the Fusion Applications identity domain, for example `https://idcs-<id>.identity.oraclecloud.com`                 | OCI Console > _Identity & Security_ > _Domains_ > the Fusion Applications domain > _Overview_ > _Domain URL_. Omit a trailing `:443`.                                                                                                 | Yes       |
| Client ID                 | The client ID of the confidential application                                                                                | Confidential application > _OAuth configuration_ > _General information_ > _Client ID_                                                                                                                                             | Yes       |
| Scope                     | The Fusion Applications scope, for example `urn:opc:resource:fa:instanceid=<fa-instance-id>urn:opc:resource:consumer::all` | Confidential application > _OAuth configuration_ > _Token issuance policy_. The scope shown after adding the Fusion Applications resource: its primary audience followed by `urn:opc:resource:consumer::all`, without a space. | Yes       |
| UserName                  | The Oracle Fusion user the connector acts as                                                                                 | Not part of the confidential application. The user name of an existing Fusion user, as shown in the Fusion _Security Console_, with the roles to manage users, roles and workers. Often a dedicated integration user.               | Yes       |
| Certificate Base64 string | The certificate with private key (.pfx) as a Base64 string                                                                   | Created in step 1 of [Oracle OAuth configuration](#oracle-oauth-configuration)                                                                                                                                                      | Yes       |
| Certificate password      | The password of the .pfx certificate                                                                                         | Chosen when exporting the `.pfx` in step 1 of [Oracle OAuth configuration](#oracle-oauth-configuration)                                                                                                                             | Yes       |
| Certificate alias         | The alias of the certificate in the confidential application                                                                 | Chosen when importing the public certificate in step 2 of [Oracle OAuth configuration](#oracle-oauth-configuration). Must match exactly (case-sensitive); it is sent as the key ID (`kid`) in the JWT header.                    | Yes       |

### Correlation configuration

The correlation configuration is used to specify which properties will be used to match an existing account within _Oracle-ERP-Cloud_ to a person in _HelloID_.

| Setting                   | Value                             |
| ------------------------- | --------------------------------- |
| Enable correlation        | `True`                            |
| Person correlation field  | `PersonContext.Person.ExternalId` |
| Account correlation field | `ExternalId`                      |

> [!TIP]
> _For more information on correlation, please refer to our correlation [documentation](https://docs.helloid.com/en/provisioning/target-systems/powershell-v2-target-systems/correlation.html) pages_.

### Field mapping

The field mapping can be imported using the _fieldMapping.json_ file.

### Account Reference

The account reference is populated with the property `id` property from _Oracle-ERP-Cloud_

## Remarks

### OAuth Authentication
- **JWT User Assertion**: Each script requests a new access token from the identity domain before its API calls; the token is not cached between actions. For the token request the connector signs two JWTs with the configured certificate: a user assertion with the configured `UserName` as subject, and a client assertion that authenticates the confidential application. Both assertions are valid for 5 minutes.
- **Single Access Token**: The access token is used for both the SCIM endpoints and the REST endpoints. No separate credential set is required for either API.
- **Certificate Expiry**: When the certificate expires, the token request fails. Replace the certificate in the confidential application and in the connector settings before it expires.

### SCIM User Response Conversion
- **Account Object Conversion**: The user endpoints use the SCIM standard for their response bodies. The connector uses `ConvertTo-HelloIDAccountObject` to convert each SCIM response into the account object format expected by HelloID, ensuring that imported account data matches the configured HelloID account fields.

### User Update Payload
- Unlike the generic SCIM connector on GitHub, user updates do not use the SCIM PatchOp request body (`Operations`). The Oracle API does not accept that payload for user updates; it expects a partial User resource in the PATCH request instead.

### Employee Linkage and Management
- **Employee Relationship**: Each user must be linked to an existing employee record before the user can be used successfully in Oracle ERP Cloud. Employee records, including their creation and maintenance, are managed directly in AFAS and are not created or updated by this connector. If the required employee link is missing, user provisioning will not complete successfully.

- **Person Number Matching**: During account creation, the connector matches the HelloID person’s `ExternalId` with the Oracle employee `PersonNumber`. The connector makes an additional API request to a different non-SCIM endpoint to resolve the employee before creating the user. Exactly one matching employee with a valid `PersonId` is required.

- **API Version Segment**: The `11.13.18.05` part in the REST endpoints appears to be a version or release identifier for the Oracle ERP Cloud API. In practice, The latest alias is also supported and can be used as a shorthand when specifying an exact API version is unnecessary. However, API updates or changes introduced by the supplier may affect connector compatibility and behavior, potentially requiring adjustments to the connector.


## Development resources

### API endpoints

The following endpoints are used by the connector:

| Endpoint                                                                                              | HTTP Method        | Description                                                  |
| ----------------------------------------------------------------------------------------------------- | ------------------ | ------------------------------------------------------------ |
| `{identityDomainUrl}/oauth2/v1/token`                                                                 | POST               | Request an access token with the JWT user assertion grant.   |
| `/hcmRestApi/scim/Users?filter={correlationField} eq {correlationValue}`                              | GET                | Find an existing user during account correlation.            |
| `/hcmRestApi/scim/Users`                                                                              | POST               | Create a user account.                                       |
| `/hcmRestApi/scim/Users/{accountReference}`                                                           | GET, PATCH, DELETE | Retrieve, update, enable, disable, or delete a user account. |
| `/hcmRestApi/scim/Users?startIndex={startIndex}&count={pageSize}`                                     | GET                | Import users with pagination.                                |
| `/hcmRestApi/scim/Roles?startIndex={startIndex}&count={pageSize}`                                     | GET                | Retrieve and import permissions with pagination.             |
| `/hcmRestApi/scim/Roles/{permissionReference}`                                                        | PATCH              | Grant or revoke a permission for a user.                     |
| `/hcmRestApi/resources/11.13.18.05/workers?q=PersonNumber={externalId}&fields=PersonId&onlyData=true` | GET                | Extra non-SCIM request to find the Oracle employee associated with a HelloID person. |
| `/hcmRestApi/resources/11.13.18.05/userAccounts/{userId}`                                             | PATCH              | Extra non-SCIM request to link the user account to the Oracle employee.                |

### API documentation

For more information on the Oracle ERP Cloud API, please refer to the [Oracle ERP Cloud API documentation](https://docs.oracle.com/en/cloud/saas/applications-common/26a/farca/api-users.html).

For the OAuth configuration, please refer to [Configure OAuth to Access Oracle Fusion Cloud Applications REST APIs](https://docs.oracle.com/en/cloud/saas/applications-common/26d/oaext/configure-oauth.html).

## Getting help

> [!TIP]
> _For more information on how to configure a HelloID PowerShell connector, please refer to our [documentation](https://docs.helloid.com/en/provisioning/target-systems/powershell-v2-target-systems.html) pages_.

## HelloID docs

The official HelloID documentation can be found at: https://docs.helloid.com/
