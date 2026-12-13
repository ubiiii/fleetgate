# Security policy

fleetgate is a portfolio/learning project. It is **not production software**
and is not deployed anywhere. It is not affiliated with any device vendor.

## Reporting a vulnerability

If you find a security issue in the code (for example a way around tenant
isolation, break-glass scoping, certificate revocation, TUF verification or
audit-log verification), please open a GitHub security advisory on this
repository ("Report a vulnerability" under the Security tab) rather than a
public issue. Please include a minimal reproduction; a failing Go test is
ideal.

There is no bug bounty. I will acknowledge reports and fix confirmed issues
on a best-effort basis.

## Scope and known limitations

The documented limitations in [docs/threat-model.md](docs/threat-model.md)
and the design notes in [docs/design/](docs/design/) are known and are not
considered vulnerabilities (for example: keys stored as files in the local
demo, no rate limiting, no external witnesses for the audit log).

## Handling secrets in this repo

No real keys are committed. `scripts/demo.sh` and `fleetd serve -dev` generate
throwaway key material under `demo-data/` and `data/`, which are ignored by
git along with `*.pem`, `*.key` and Terraform state.
