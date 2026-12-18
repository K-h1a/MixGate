# Contributing to MixGate

Thank you for your interest in contributing to MixGate. Please review the engineering standards below before opening a pull request.

## Engineering Rules

1. **Zero-Comments Policy:** Source files (`.go`, `.ts`, `.tsx`, `.css`, `.sql`, `.sh`) must remain self-documenting without comments. Only compiler directives (`//go:embed`, `//go:build`) and line-1 shebangs (`#!/usr/bin/env bash`) are permitted.
2. **Zero-Shell Agent Guarantee:** Never introduce shell execution (`sh -c`, `bash -c`, or user-controlled arguments passed to `os/exec`) in `node_mix`, `mixel`, or Master control-plane RPC handlers.
3. **Custom UI Controls:** Do not use native `<select>` elements in the React frontend; use the custom accessible `Select` component in `web/src/components/ui/Select.tsx`.
4. **Bilingual Parity:** Every user-facing string in `web/src/` must have both English (`en`) and Persian (`fa`) translations in `web/src/i18n/translations.ts`.

## Local Development Workflow

```bash
cd web && npm install && npm run build && cd ..
make audit
make test
make build-all
```

## Pull Request Checklist

- `bash scripts/audit.sh` passes with zero violations.
- `npm run build` in `web/` succeeds with zero TypeScript or bundler errors.
- `go test -race ./...` passes completely.
- Cross-compilation for `linux/amd64` and `linux/arm64` succeeds cleanly.
