# SafeCAC PIV applet for Java Cards

A PIV card application with post-quantum keys beside the classical ones, for Java Cards that implement the Java Card 3.2 post-quantum Preview Features (ML-DSA and ML-KEM). It is the same card application as a SafeCAC card and the simulator (`crates/pqpiv-core/src/app.rs`), so `pqpki`, the bridge, the PKCS #11 module and the Windows key storage provider use it unchanged.

| Slot | Keys | Certificate |
|---|---|---|
| 9A, 9C, 9D, 9E | RSA 2048 or 3072, ECC P-256 or P-384 | 5FC105, 5FC10A, 5FC10B, 5FC101 |
| BA, BC | ML-DSA-87 | 5FC1A5, 5FC1AA |
| BD | ML-KEM-1024 | 5FC1AB |
| BE | ML-DSA-87 or ML-KEM-1024 | 5FC1A1 |

The post-quantum key references, containers and algorithm identifiers (D5 for ML-DSA-87, E5 for ML-KEM-1024) are SafeCAC's provisional choices while NIST's drafts of SP 800-73-6 and SP 800-78-6 leave them open ([Architecture](../docs/architecture.md)). The card management key (9B) is AES-256, `0102030405060708` four times, and the PIN is `123456`, with 3 tries. Post-quantum private keys are kept as their FIPS 203 and FIPS 204 seeds and expanded when used. Commands may be chained or extended; a long answer comes whole to an extended command, otherwise 256 bytes at a time with GET RESPONSE.

In Oracle's Java Card Simulator 26.1 it holds and uses every key: it signs with ML-DSA-87, decapsulates ML-KEM-1024, does ECDH, ECDSA and RSA, and signs in through the bridge with its ML-DSA-87 key (`crates/e2e/tests/javacard.rs` in SafeCAC's own repository). It has not yet run on a card.

It does not run on cards without the post-quantum API, such as the NXP J3R180 (JCOP 4, Java Card 3.0.5): the CAP file needs the Preview Features' packages, and such a card refuses to load it. Those cards keep OpenFIPS201 ([Test cards](../docs/test-cards.md)).

## Building

Oracle's Java Card Development Kit, 26.1 or later, builds it. Its license does not let this repository include it: download the Tools from [Oracle](https://www.oracle.com/java/technologies/javacard-downloads.html), unzip them, and with a JDK 17 or later:

```
JCDK=/path/to/java_card_devkit_tools applet/build.sh
```

The CAP file is `applet/build/safecac-piv.cap`. Its package and applet AIDs are in the proprietary range, `F0534146454341430101` for the applet; install it under the PIV AID, `A000000308000010000100`, with the Card Reset privilege, as PIV requires. With GlobalPlatformPro:

```
java -jar gp.jar --install applet/build/safecac-piv.cap --create A000000308000010000100 --privs CardReset
```

## Trying it in Oracle's simulator

Oracle's Java Card Simulator runs the Preview Features. Download it with the Tools (the Linux simulator is a 32-bit program: on 64-bit Ubuntu, `dpkg --add-architecture i386` and `apt install libc6:i386`). Two small programs here connect it to SafeCAC's tools; they use the simulator's own client libraries, so they build and run with its `client` folder. From this repository, with `JC_HOME_SIMULATOR` and `JCDK` set:

1. Give the simulator's card manager a key, once, then start it with the Preview Features on:

   ```
   K=404142434445464748494A4B4C4D4E4F
   java -jar $JC_HOME_SIMULATOR/tools/Configurator.jar -binary $JC_HOME_SIMULATOR/runtime/bin/jcsl -SCP-keyset 30 $K $K $K
   (cd $JC_HOME_SIMULATOR/runtime/bin && LD_LIBRARY_PATH=. ./jcsl -p=9025 -enable-preview)
   ```

2. Install the applet under the PIV AID, through the card manager with that key:

   ```
   M=$JC_HOME_SIMULATOR/client/AMService/amservice.jar:$JC_HOME_SIMULATOR/client/COMService/socketprovider.jar
   javac -proc:none -p $M --add-modules ALL-MODULE-PATH -d applet/build applet/tools/*.java
   java -p $M --add-modules ALL-MODULE-PATH -cp applet/build JcsimInstall applet/build/safecac-piv.cap
   ```

3. Put the card where `pqpiv-sim` would be, then use it as the simulator:

   ```
   java -p $M --add-modules ALL-MODULE-PATH -cp applet/build JcsimVicc
   cargo run -p pqpki -- enroll --dir demo/pki --card 127.0.0.1:35963
   ```

`JcsimVicc` listens on `127.0.0.1:35963` and passes each command to the simulator on port 9025 (`--listen`, `--simulator`, and `--trace` to print them). `pqpki enroll` generates and certifies a key in every slot, and the bridge signs in with the card as with the simulator, `--card 127.0.0.1:35963`. On Windows, the simulator's folder has `jcsl.exe` instead, and Java's class path separator is `;`.
