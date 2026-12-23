## What changes and why

## Checks

- [ ] `ruff check . && ruff format --check . && mypy && npm run check && pytest` passes
- [ ] A new scenario comes with one wrong guard that it catches and leaves every `right` guard passing
- [ ] Nothing in the change can contact an address outside loopback
- [ ] No unpublished weakness of a third-party library is described
