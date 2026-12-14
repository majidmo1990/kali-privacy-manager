# Changelog

All notable changes to this project are documented here.

## [0.1.1] - 2026-12-14

### Added
- More detailed local Tor readiness checks, distinguishing service state,
  process detection, SOCKS listener availability, and bootstrap completion.
- Validation for Tor Project API response structure and exit IP addresses.

### Fixed
- Invalid, incomplete, or unexpected Tor API responses are no longer treated
  as verified results.
- Local Tor service activity is not confused with verified traffic routing.

## [0.1.0]
- Initial public release.
