# Changelog

All notable changes to Vulnatrix are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/). A finding ID is never
reused; a withdrawn finding keeps its ID.

## [Unreleased]

## [0.1.0] - 2026-12-22

First release.

- 56 findings for web application pentests, each bound to a primary CWE
  (CWE 5.0) and reviewed.
- Schema 1.0.0 and the canonical dataset `vulnatrix.json`.
- Ready-made exports for SARIF 2.1.0, SysReptor, and PwnDoc and PwnDoc-NG.
- The `vulnatrix` command for Linux, macOS and Windows (amd64 and arm64). It
  also exports to DefectDojo and Ghostwriter, which need a severity from you.
