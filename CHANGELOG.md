# Changelog

All notable changes to this package. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [semver](https://semver.org/) (see STABILITY.md).

## [0.5.0] - 2026-12-22

### Added

- First release: the loader snippet with its Subresource Integrity hash (`mode: "snippet"`), the
  Content-Security-Policy as `bivrotha-csp.json` and as a `<meta>` (`csp.emit`), tracked events checked
  against the tracking plan at build time (`schemas`, `checkSrc`), a build failure when a `bvk_` or
  `bvpat_` secret reaches the output (`failOnSecret`), and a dev-server reminder when the edge does not
  allow your dev origin.
