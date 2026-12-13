# Test cards

Two kinds of off-the-shelf PIV cards test SafeCAC's sign-in on a real reader, beside the YubiKey: NXP JCOP 4 J3R180 Java Cards with the open-source OpenFIPS201 PIV applet, and Taglio PIVKey C915 cards. Both work in the Identiv SCR3310. The cards arrived in December 2026. Of what follows, only `pqpki certify` on the PIVKey without a certificate has been tried on a real card.

## Trying a test card

Everything here runs on your own machine with this repository; nothing needs the SafeCAC identity provider.

List the readers and the card's certificates, and check each against its root:

```
cargo run -p pqbridge -- --list-readers
cargo run -p pqpki -- init --dir mypki
```

`pqpki certify` (next section) gives the card a key and certificate from that PKI. The PKCS #11 module then signs with the card through any PKCS #11 tool, such as OpenSC's `pkcs11-tool --module target/release/libpqpkcs11.so --login --sign` ([PKCS #11 module](pkcs11.md)), and on Windows the key storage provider does through CNG ([Windows](windows.md)).

## Signing in with a test card

Sign-in needs the SafeCAC identity provider, which is not in this repository: try.safecac.com runs it for testing. Start the bridge on your reader and connect it to the sign-in screen:

```
cargo run -p pqbridge -- --hosted https://try.safecac.com --reader auto
```

Open https://try.safecac.com/login and choose "connect your card reader". The card's certificates show in the chooser beside the service's virtual card, and the bridge asks for the PIN on your machine. A card without post-quantum keys signs the TLS handshake with its classical 9A key ([Architecture](architecture.md#any-makers-card)). The test service signs in only cards whose certificates come from its own test CA; a card certified by your own PKI shows in the chooser and is refused with the reason `untrusted_chain`. To have a test card certified for try.safecac.com, write to alpha@safecac.com.

## Giving a card a certificate

`pqpki enroll` and the bridge's `--hosted` mode personalise the simulator only. For a card in a reader, `pqpki certify` has the card generate a key in 9A and gives it a certificate from the PKI's classical ID CA:

```
cargo run -p pqpki -- certify --dir mypki --reader auto --management-key <hex>
```

It needs the card's management key (9B) and tries it once, because cards count wrong management keys and some lock for good. It leaves the PIN and every other slot alone, and it refuses a card whose 9A already holds a certificate unless you add `--replace`, which destroys the old key. `--algorithm` picks the key (`rsa2048` by default, or `p256`, `p384`, `rsa3072`), `--management-key-algorithm` the 9B key's cipher (`3des` by default, or `aes128`, `aes192`, `aes256`), and `--surname`, `--given-name` and `--edipi` the holder. The key can also come from the `PQPKI_MANAGEMENT_KEY` environment variable.

## Taglio PIVKey C915

Taglio's support pages give the defaults: user PIN `000000` and an Admin Key of 48 zeros, a Triple DES key ([PIVKey Tool Commands](https://pivkey.zendesk.com/hc/en-us/articles/203862175-PIVKey-Tool-Commands)). Wrong Admin Keys block the card, so keep the default on test cards, as Taglio advises. The C915 does RSA 2048 only, with no ECC.

- **With the device certificate.** Taglio's [admin kit](https://pivkey.zendesk.com/hc/en-us/articles/203863995-PIVKey-Admin-Installer) includes the CA root certificates for the certificate that comes on the card. Its PIN is `000000`. Taglio lists a newer admin kit for the C915 on its [support site](https://pivkey.zendesk.com/hc/en-us/categories/200284639-PIVKey-Technical-Support).
- **Without one.** `pqpki certify` cannot give it one. The card will not start management key authentication on 9B under any PIV algorithm (03, 00, 08, 0A and 0C all get 6A86), so its Admin Key is out of reach of standard PIV commands; Taglio's own Windows tools load its certificates. `pqpki certify` finds this out without sending a key, so no try is spent. For a blank card that SafeCAC can certify, use a J3R180.

  Taglio's driver still makes a key on the card for Windows, so the card gets the same 9A certificate another way, with the PIVKey Admin Tools installed. Make a request for a key on the card; Windows asks for the PIN. Save this as `pivkey.inf`:

  ```
  [Version]
  Signature="$Windows NT$"

  [NewRequest]
  Subject = "CN=PIVKey"
  KeyAlgorithm = RSA
  KeyLength = 2048
  HashAlgorithm = sha256
  ProviderName = "Microsoft Smart Card Key Storage Provider"
  KeySpec = 0
  KeyUsage = 0x80
  RequestType = PKCS10
  Exportable = FALSE
  ```

  Then, from the repository's folder:

  ```
  certreq -new pivkey.inf pivkey.csr
  cargo run -p pqpki -- sign-request --dir deploy/hosted-pki --request pivkey.csr --surname RISSO --given-name JUAN
  certreq -accept -user pivkey.cer
  ```

  `pqpki sign-request` checks the request's signature, takes the holder from its options, not the request, and prints the grade the card check gives that key. Last, put the certificate in 9A, where PIV software and the bridge look for it ([PIV Certificate Mapping](https://pivkey.zendesk.com/hc/en-us/articles/203862405-PIV-Certificate-Mapping)): `pivkeytool --listmd` lists the card's certificates (`kxc00`, `kxc01` and so on), `pivkeytool --mappiv9a kxc00 --userpin "000000"` maps one to 9A, and `pivkeytool --listpiv` shows the mapping. `--mapdefault` would put the first certificate in 9E. `pqpki inspect` then lists the card's keys and grades it.

## NXP J3R180 with OpenFIPS201

Generic J3R180 cards sold on eBay usually come unfused and ready to load, with the GlobalPlatform test key `404142434445464748494A4B4C4D4E4F` ([a seller's manual](https://manuals.plus/asin/B0CFFCJ9W1)). GlobalPlatformPro uses that key when it is given none. Never try other keys: cards count failed authentications and can lock for good.

1. Get [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro) from its releases. It runs on Java.
2. With the card in the reader, list its contents: `java -jar gp.jar -l`. If that fails with a cryptogram error, stop and ask the seller for the card's keys.
3. Download OpenFIPS201 v1.10.2 (`OpenFIPS201_v1_10_2.zip`, [release notes](https://openfips201.atlassian.net/wiki/spaces/OD/pages/10879002)) and check it against its `.sha256`.
4. Install it with the Card Reset privilege, which PIV requires: `java -jar gp.jar -install OpenFIPS201.cap -privs CardReset`. The CAP file's name in the zip may differ.
5. Set the 9B administrative key. OpenFIPS201 takes keys through its key injection command, and only inside a GlobalPlatform secure channel with encryption and MAC ([Applet Security Personalisation](https://openfips201.atlassian.net/wiki/spaces/OD/pages/852065)). This is that page's example with the PIV default key, `010203040506070801020304050607080102030405060708`, which most PIV tools assume:

   ```
   0024039B1C301A8018010203040506070801020304050607080102030405060708
   ```

   Inside the secure channel, the same command sets the PIN and PUK without their old values. OpenFIPS201's other defaults follow NIST's PIV interoperability requirements ([Applet Pre-Personalisation](https://openfips201.atlassian.net/wiki/spaces/OD/pages/622661)).
6. Give 9A a key and a certificate with the 9B key from step 5. RSA 2048 is the default; add `--algorithm p256` for ECC if the applet's key configuration allows it.

   ```
   cargo run -p pqpki -- certify --reader auto --management-key 010203040506070801020304050607080102030405060708
   ```

   A PIV tool works too (OpenFIPS201's documentation names the Yubikey PIV Tool, OpenSC and pivy), as long as the certificate comes from a CA in `classical_trust_anchors`.
