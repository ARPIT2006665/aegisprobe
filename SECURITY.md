# Security Policy

## Authorized Use Policy

AegisProbe is built strictly for **defensive security auditing, authorized penetration testing, DevSecOps CI checks, and local educational lab testing**.
Do not scan systems, networks, or repositories unless you own them or hold explicit authorization from the owner.

## Reporting a Vulnerability

If you discover a security issue in AegisProbe itself (such as report HTML escaping issues, path traversal in the dashboard server, or false negatives in secret rules):

1. Open a private security advisory or contact the maintainer directly before public disclosure.
2. Include clear reproduction steps and affected file/module paths.
3. Avoid testing against third-party systems when reproducing issues—use the local Practice Lab (`npm run demo`).
