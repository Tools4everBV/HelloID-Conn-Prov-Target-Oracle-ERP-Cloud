# Change Log

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com), and this project adheres to [Semantic Versioning](https://semver.org).

## [2.0.0] - 27-11-2026

### Added

- OAuth 2.0 authentication with the JWT user assertion grant. New settings: `IdentityDomainUrl`, `ClientId`, `Scope`, `CertificateBase64String`, `CertificatePassword` and `CertificateAlias`.

### Changed

- Every script requests an access token and calls the API with a Bearer token instead of basic authentication.
- `UserName` is now the Oracle Fusion user in the JWT user assertion.
- The `externalId` field mapping is only used in the Create action.

### Removed

- Basic authentication and the `Password` setting. This is a breaking change: an existing configuration needs the new settings and a confidential application in the Fusion Applications identity domain.

## [1.0.0] - 23-09-2026

This is the first official release of _HelloID-Conn-Prov-Target-Oracle-ERP-Cloud_. This release is based on template version _v4.1.2_.

### Added

### Changed

### Deprecated

### Removed