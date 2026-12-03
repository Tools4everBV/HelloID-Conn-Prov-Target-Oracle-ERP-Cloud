#################################################
# HelloID-Conn-Prov-Target-Oracle-ERP-Cloud-Import
# PowerShell V2
#################################################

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

function ConvertTo-HelloIDAccountObject {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]
        $AccountObject
    )
    $emailAddresses = @($AccountObject.emails)
    if ($emailAddresses.Count -gt 1) {
        $emailAddresses = $emailAddresses | Where-Object { $_.primary }
    }
    $primaryEmail = $emailAddresses | Select-Object -First 1

    $helloidAccountObject = [PSCustomObject]@{}
    foreach ($property in $actionContext.ImportFields) {
        switch ($property) {
            'email' { $helloidAccountObject | Add-Member -NotePropertyName $property -NotePropertyValue $primaryEmail.value }
            'userName' { $helloidAccountObject | Add-Member -NotePropertyName $property -NotePropertyValue $AccountObject.userName }
            'externalId' { $helloidAccountObject | Add-Member -NotePropertyName $property -NotePropertyValue $AccountObject.externalId }
            'givenName' { $helloidAccountObject | Add-Member -NotePropertyName $property -NotePropertyValue $AccountObject.name.givenName }
            'familyName' { $helloidAccountObject | Add-Member -NotePropertyName $property -NotePropertyValue $AccountObject.name.familyName }
            'active' { $helloidAccountObject | Add-Member -NotePropertyName $property -NotePropertyValue $AccountObject.active }
            default { $helloidAccountObject | Add-Member -NotePropertyName $property -NotePropertyValue $AccountObject.$($property) }
        }
    }
    Write-Output $helloidAccountObject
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

try {
    Write-Information 'Starting Oracle-ERP-Cloud account entitlement import'

    $accessToken = Get-Oracle-ERP-CloudAccessToken
    $headers = @{
        Authorization  = "Bearer $accessToken"
        Accept         = 'application/json'
        'Content-Type' = 'application/json'
    }

    $pageStartIndex = 1
    $pageSize = 100
    do {
        $splatImportAccountParams = @{
            Uri     = "$($actionContext.Configuration.BaseUrl)/hcmRestApi/scim/Users?startIndex=$pageStartIndex&count=$pageSize"
            Method  = 'GET'
            Headers = $headers
        }

        $response = Invoke-RestMethod @splatImportAccountParams

        if ($response.Resources) {
            foreach ($importedAccount in $response.Resources) {
                $data = ConvertTo-HelloIDAccountObject -AccountObject $importedAccount

                # Make sure the displayName has a value
                $displayName = "$($importedAccount.displayName)"
                if ([string]::IsNullOrEmpty($displayName)) {
                    $displayName = $importedAccount.Id
                }

                # Make sure the userName has a value
                if ([string]::IsNullOrWhiteSpace($importedAccount.userName)) {
                    $importedAccount.userName = $importedAccount.Id
                }

                # Return the result
                Write-Output @{
                    AccountReference = $importedAccount.Id
                    DisplayName      = $displayName
                    UserName         = "$($importedAccount.userName)".Substring(0, [math]::Min($importedAccount.userName.Length, 100))
                    Enabled          = $importedAccount.active
                    Data             = $data
                }
            }
        }

        $responseStartIndex = if ($response.startIndex) { [int]$response.startIndex } else { $pageStartIndex }
        $pageStartIndex = $responseStartIndex + $response.Resources.Count
            
    } while ($response.Resources.Count -ge $pageSize -and ($false -eq $actionContext.DryRun))   
    Write-Information 'Oracle-ERP-Cloud account entitlement import completed'
}
catch {
    $ex = $PSItem
    if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
        $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
        $errorObj = Resolve-Oracle-ERP-CloudError -ErrorObject $ex
        Write-Warning "Error at Line '$($errorObj.ScriptLineNumber)': $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
        Write-Error "Could not import Oracle-ERP-Cloud account entitlements. Error: $($errorObj.FriendlyMessage)"
    }
    else {
        Write-Warning "Error at Line '$($ex.InvocationInfo.ScriptLineNumber)': $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
        Write-Error "Could not import Oracle-ERP-Cloud account entitlements. Error: $($ex.Exception.Message)"
    }
}
