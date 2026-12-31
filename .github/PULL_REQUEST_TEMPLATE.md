## Summary

<!-- What changed, why, and which issue does it close? -->

Closes #

## Type of change

- [ ] Bug fix
- [ ] Feature
- [ ] Documentation / docs site
- [ ] Security / hardening
- [ ] Refactor / tests / CI

## Testing

- [ ] `cd server && go test ./...`
- [ ] `cd agent && cargo test --locked`
- [ ] `cd ui && npm run build`
- [ ] `make linux-gate` or `scripts/verify-claims.py` (if docs/contracts changed)
- [ ] Integration / manual verification (describe below)

Commands/output summary:

```text

```

## Checklist

- [ ] No secrets, private keys, runtime databases, or internal/process docs included
- [ ] Tests and docs updated for behavior/API/schema changes
- [ ] OpenAPI/API reference updated for route changes
- [ ] Database migration is forward-safe and documented
- [ ] I agree my contribution is licensed under Apache-2.0