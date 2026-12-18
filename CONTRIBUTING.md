# Contributing to MixGate

Thank you for your interest in contributing to MixGate. Please review the guidelines below before opening a pull request.

## Engineering Standards

1. **Zero-Shell Agent Security:** Never introduce shell execution (`sh -c`, `bash -c`) or pass user-controlled arguments to `os/exec` in `node_mix`, `mixel`, or Master control-plane RPC handlers.
2. **UI Consistency:** Use the shared accessible UI components in `web/src/components/ui/` (such as `Select.tsx`) rather than raw native `<select>` elements.
3. **Bilingual Parity:** Every user-facing string in `web/src/` must include both English (`en`) and Persian (`fa`) translations in `web/src/i18n/translations.ts`.
4. **Clean, Maintainable Code:** Keep code readable, modular, and covered by unit tests where applicable.

## Local Development Workflow

```bash
cd web && npm install && npm run build && cd ..
make test
make build-all
