#################################################################
# HelloID-Conn-Prov-Target-Oracle-ERP-Cloud-RevokePermission-Group
# PowerShell V2
#################################################################

# Enable TLS1.2
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12

#region functions
function Resolve-Oracle-ERP-CloudError {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]
        $ErrorObject
    )
    process {
        $httpErrorObj = [PSCustomObject]@{
            ScriptLineNumber = $ErrorObject.InvocationInfo.ScriptLineNumber
            Line             = $ErrorObject.InvocationInfo.Line
            ErrorDetails     = $ErrorObject.Exception.Message
            FriendlyMessage  = $ErrorObject.Exception.Message
        }
        if (-not [string]::IsNullOrEmpty($ErrorObject.ErrorDetails.Message)) {
            $httpErrorObj.ErrorDetails = $ErrorObject.ErrorDetails.Message
        }
        elseif ($ErrorObject.Exception.GetType().FullName -eq 'System.Net.WebException') {
            if ($null -ne $ErrorObject.Exception.Response) {
                $streamReaderResponse = [System.IO.StreamReader]::new($ErrorObject.Exception.Response.GetResponseStream()).ReadToEnd()
                if (-not [string]::IsNullOrEmpty($streamReaderResponse)) {
                    $httpErrorObj.ErrorDetails = $streamReaderResponse
                }
            }
        }
        try {
            $errorDetailsObject = ($httpErrorObj.ErrorDetails | ConvertFrom-Json)
            if ($null -ne $errorDetailsObject.errors.description) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.errors.description
            }
            else {
                $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails
            }
        }
        catch {
            $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails
            Write-Warning $_.Exception.Message
        }
        Write-Output $httpErrorObj
    }
}

function ConvertTo-Base64Url {
    [CmdletBinding()]
    param (
        [byte[]]
        $Bytes
    )
    Write-Output ([System.Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_'))
}

function New-Oracle-ERP-CloudJwtAssertion {
    [CmdletBinding()]
    param (
        [string]
        $Subject,

        [System.Security.Cryptography.X509Certificates.X509Certificate2]
        $Certificate
    )
    if (-not $Certificate.HasPrivateKey) {
        throw 'The certificate does not have a private key.'
    }
    $currentUnixTime = [System.DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $header = [ordered]@{
        alg = 'RS256'
        typ = 'JWT'
        kid = $actionContext.Configuration.CertificateAlias
        x5t = ConvertTo-Base64Url -Bytes $Certificate.GetCertHash()
    } | ConvertTo-Json -Compress
    $payload = [ordered]@{
        sub = $Subject
        iss = $actionContext.Configuration.ClientId
        aud = 'https://identity.oraclecloud.com/'
        iat = $currentUnixTime - 60 # Allow for clock skew between agent and Oracle
        exp = $currentUnixTime + 300
        jti = [guid]::NewGuid().ToString()
    } | ConvertTo-Json -Compress
    $encodedHeader = ConvertTo-Base64Url -Bytes ([System.Text.Encoding]::UTF8.GetBytes($header))
    $encodedPayload = ConvertTo-Base64Url -Bytes ([System.Text.Encoding]::UTF8.GetBytes($payload))
    $unsignedToken = "$encodedHeader.$encodedPayload"
    $rsaPrivateKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    $signature = $rsaPrivateKey.SignData(
        [System.Text.Encoding]::UTF8.GetBytes($unsignedToken),
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
    Write-Output "$unsignedToken.$(ConvertTo-Base64Url -Bytes $signature)"
}

function Get-Oracle-ERP-CloudAccessToken {
    # Oracle Fusion endpoints (hcmRestApi) do not support the client credentials grant.
    # The JWT user assertion grant runs the API calls as the configured Fusion user.
    [CmdletBinding()]
    param ()
    $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
        [System.Convert]::FromBase64String($actionContext.Configuration.CertificateBase64String),
        $actionContext.Configuration.CertificatePassword,
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
    )
    try {
        $splatGetTokenParams = @{
            Uri         = "$($actionContext.Configuration.IdentityDomainUrl.TrimEnd('/'))/oauth2/v1/token"
            Method      = 'POST'
            ContentType = 'application/x-www-form-urlencoded;charset=UTF-8'
            Body        = @{
                grant_type            = 'urn:ietf:params:oauth:grant-type:jwt-bearer'
                assertion             = New-Oracle-ERP-CloudJwtAssertion -Subject $actionContext.Configuration.UserName -Certificate $certificate
                scope                 = $actionContext.Configuration.Scope
                client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
                client_assertion      = New-Oracle-ERP-CloudJwtAssertion -Subject $actionContext.Configuration.ClientId -Certificate $certificate
            }
        }
    }
    finally {
        # Removes the temporary private key from the key store
        $certificate.Dispose()
    }
    Write-Output (Invoke-RestMethod @splatGetTokenParams).access_token
}
#endregion

# Begin
try {
    # Verify if [accountReference] has a value
    if ([string]::IsNullOrEmpty($($actionContext.References.Account))) {
        throw 'The account reference could not be found'
    }

    $accessToken = Get-Oracle-ERP-CloudAccessToken
    $headers = @{
        Authorization  = "Bearer $accessToken"
        Accept         = 'application/json'
        'Content-Type' = 'application/json'
    }

    Write-Information 'Verifying if a Oracle-ERP-Cloud account exists'
    $splatGetUserParams = @{
        Uri     = "$($actionContext.Configuration.BaseUrl)/hcmRestApi/scim/Users/$($actionContext.References.Account)"
        Method  = 'GET'
        Headers = $headers
    }
    try {
        $correlatedAccount = Invoke-RestMethod @splatGetUserParams
    }
    catch {
        $errorObj = Resolve-Oracle-ERP-CloudError -ErrorObject $_
        if ($errorObj.FriendlyMessage -match 'was not found') {
            $correlatedAccount = $null
        }
        else {
            throw
        }
    }

    if ($null -ne $correlatedAccount) {
        $lifecycleProcess = 'RevokePermission'
    }
    else {
        $lifecycleProcess = 'NotFound'
    }

    # Process
    switch ($lifecycleProcess) {
        'RevokePermission' {
            $splatRevokePermissionParams = @{
                Uri     = "$($actionContext.Configuration.BaseUrl)/hcmRestApi/scim/Roles/$($actionContext.References.Permission.Reference)"
                Method  = 'PATCH'
                Headers = $headers
                Body    = (@{
                        schemas = @('urn:oracle:apps:scim:schemas:fa:1.0:Role')
                        members = @(
                            @{
                                value     = $actionContext.References.Account
                                operation = 'REMOVE'
                            }
                        )
                    } | ConvertTo-Json -Depth 5)
            }

            if (-not($actionContext.DryRun -eq $true)) {
                Write-Information "Revoking Oracle-ERP-Cloud permission: [$($actionContext.PermissionDisplayName)] - [$($actionContext.References.Permission.Reference)]"

                $null = Invoke-RestMethod @splatRevokePermissionParams
            }
            else {
                Write-Information "[DryRun] Revoke Oracle-ERP-Cloud permission: [$($actionContext.PermissionDisplayName)] - [$($actionContext.References.Permission.Reference)], will be executed during enforcement"
            }

            $outputContext.Success = $true
            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    Message = "Revoke permission: [$($actionContext.PermissionDisplayName)] from [$($actionContext.References.Account)] was successful. Action initiated by: [$($actionContext.Origin)]"
                    IsError = $false
                })
            break
        }

        'NotFound' {
            Write-Information "Oracle-ERP-Cloud account: [$($actionContext.References.Account)] could not be found, indicating that it may have been deleted"
            $outputContext.Success = $true
            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    Message = "Oracle-ERP-Cloud account: [$($actionContext.References.Account)] could not be found, indicating that it may have been deleted. Action initiated by: [$($actionContext.Origin)]"
                    IsError = $false
                })
            break
        }
    }
}
catch {
    $outputContext.Success = $false
    $ex = $PSItem
    if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
        $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
        $errorObj = Resolve-Oracle-ERP-CloudError -ErrorObject $ex
        $auditLogMessage = "Could not revoke Oracle-ERP-Cloud permission for account: [$($actionContext.References.Account)]. Error: $($errorObj.FriendlyMessage). Action initiated by: [$($actionContext.Origin)]"
        Write-Warning "Error at Line '$($errorObj.ScriptLineNumber)': $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
    }
    else {
        $auditLogMessage = "Could not revoke Oracle-ERP-Cloud permission for account: [$($actionContext.References.Account)]. Error: $($_.Exception.Message). Action initiated by: [$($actionContext.Origin)]"
        Write-Warning "Error at Line '$($ex.InvocationInfo.ScriptLineNumber)': $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
    }
    $outputContext.AuditLogs.Add([PSCustomObject]@{
            Message = $auditLogMessage
            IsError = $true
        })
}