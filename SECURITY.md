# Security policy

## Reporting a vulnerability

Please don't report security problems in public issues. Use GitHub's private vulnerability reporting (the "Report a vulnerability" button on the Security tab), or email alpha@safecac.com with "SECURITY" in the subject.

Tell us what is affected, how to reproduce it, and what an attacker could do with it. We'll acknowledge your report within three working days, keep you informed while we fix it, and credit you when the fix is released, unless you prefer not to be named.

## Scope

This repository's code: the card application, simulator, PKI tools, TLS layer, bridge, PKCS #11 module and platform drivers. Problems in the hosted test service at try.safecac.com are welcome too, through the same channels. Please don't run denial-of-service tests against it or try to reach other people's data.

## Known limitations

These are known and not vulnerabilities: the software backend (`pqpiv-soft`) has no side-channel or fault protection; the simulator keeps keys in its state file in the clear; the demo PIN and management keys are defaults; the bridge listens on plain HTTP on the loopback address. The README's Status section lists the rest.
