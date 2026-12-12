---
name: Card compatibility
about: How SafeCAC worked with your PIV card or reader
labels: compatibility
---

**Card**: maker, model, applet and version (for example NXP J3R180 with OpenFIPS201 1.10.2).

**Reader**: maker and model.

**Platform**: OS and version.

**What you tried** (see docs/test-cards.md), and for each, whether it worked:
- [ ] `pqbridge --list-readers` sees the reader and card
- [ ] `pqpki certify` gave the card a certificate (which algorithm and management key cipher)
- [ ] The PKCS #11 module lists and signs with the key
- [ ] Sign-in on try.safecac.com through the bridge

**Output** of anything that failed. Never include a PIN, management key or private key.
