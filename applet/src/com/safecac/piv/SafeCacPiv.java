/*
 * SafeCAC PIV applet: a PIV card application with post-quantum keys beside
 * the classical ones, for any Java Card that implements the Java Card 3.2
 * post-quantum Preview Features (ML-DSA and ML-KEM).
 *
 * Copyright 2026 Juan Pablo Risso and the SafeCAC contributors.
 * Licensed under the Apache License, Version 2.0.
 */
package com.safecac.piv;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.NamedParameterSpec;
import javacard.security.PrivateKey;
import javacard.security.RSAPublicKey;
import javacard.security.RandomData;
import javacard.security.Signature;
import javacardx.apdu.ExtendedLength;
import javacardx.crypto.Cipher;
import javacardx.crypto.kem.KEM;
import javacardx.security.pqc.EncodableKey;
import javacardx.security.pqc.MLDSAPrivateKey;
import javacardx.security.pqc.MLDSAPublicKey;
import javacardx.security.pqc.MLKEMPrivateKey;
import javacardx.security.pqc.MLKEMPublicKey;
import javacardx.security.pqc.PQCKeyFactory;

/**
 * The same card application as SafeCAC's own card and its simulator
 * (pqpiv-core's app.rs), so pqpki, the bridge, the PKCS #11 module and the
 * Windows key storage provider work with it unchanged:
 *
 * <ul>
 * <li>Classical slots 9A, 9C, 9D and 9E hold RSA 2048 or 3072, or ECC P-256 or
 * P-384 keys, as on any PIV card.</li>
 * <li>Post-quantum slots BA and BC hold ML-DSA-87 keys, BD an ML-KEM-1024 key,
 * and BE either. Their key references, certificate containers (5FC1A5,
 * 5FC1AA, 5FC1AB, 5FC1A1) and algorithm identifiers (D5 for ML-DSA-87, E5
 * for ML-KEM-1024) are SafeCAC's provisional choices while NIST's drafts
 * leave them open.</li>
 * <li>The card management key (9B) is AES-256. The PIN is 6 to 8 digits,
 * padded with FF, with 3 tries.</li>
 * </ul>
 *
 * Post-quantum private keys are stored as their FIPS 203 and 204 seeds (64 and
 * 32 bytes) and expanded when used. Commands may be chained or extended;
 * long answers come whole to an extended command, else 256 bytes at a time
 * with 61 xx and GET RESPONSE.
 */
public final class SafeCacPiv extends Applet implements ExtendedLength {

    // Instructions.
    private static final byte INS_VERIFY = (byte) 0x20;
    private static final byte INS_CHANGE_REFERENCE = (byte) 0x24;
    private static final byte INS_GENERATE = (byte) 0x47;
    private static final byte INS_GENERAL_AUTHENTICATE = (byte) 0x87;
    private static final byte INS_GET_RESPONSE = (byte) 0xC0;
    private static final byte INS_GET_DATA = (byte) 0xCB;
    private static final byte INS_PUT_DATA = (byte) 0xDB;

    // Algorithm identifiers (SP 800-78; D5 and E5 are SafeCAC's provisional ones).
    private static final byte ALG_RSA_3072 = (byte) 0x05;
    private static final byte ALG_RSA_2048 = (byte) 0x07;
    private static final byte ALG_AES_256 = (byte) 0x0C;
    private static final byte ALG_ECC_P256 = (byte) 0x11;
    private static final byte ALG_ECC_P384 = (byte) 0x14;
    private static final byte ALG_ML_DSA_87 = (byte) 0xD5;
    private static final byte ALG_ML_KEM_1024 = (byte) 0xE5;

    private static final byte KEY_MANAGEMENT = (byte) 0x9B;
    private static final byte KEY_PIN = (byte) 0x80;

    /** The key references, in slot order: the classical four, then the post-quantum four. */
    private static final byte[] SLOTS = {
        (byte) 0x9A, (byte) 0x9C, (byte) 0x9D, (byte) 0x9E,
        (byte) 0xBA, (byte) 0xBC, (byte) 0xBD, (byte) 0xBE,
    };
    /** Each slot's certificate container: 5FC1 and this byte. */
    private static final byte[] CERTIFICATES = {
        (byte) 0x05, (byte) 0x0A, (byte) 0x0B, (byte) 0x01,
        (byte) 0xA5, (byte) 0xAA, (byte) 0xAB, (byte) 0xA1,
    };
    // A slot's role is its index modulo 4.
    private static final byte ROLE_SIGNATURE = 1;
    private static final byte ROLE_KEY_MANAGEMENT = 2;
    private static final byte ROLE_CARD_AUTHENTICATION = 3;

    /** The algorithms SELECT lists, AES-256 for 9B first. */
    private static final byte[] ALGORITHMS = {
        ALG_AES_256, ALG_RSA_2048, ALG_RSA_3072, ALG_ECC_P256, ALG_ECC_P384, ALG_ML_DSA_87, ALG_ML_KEM_1024,
    };
    private static final byte[] PIV_AID = {
        (byte) 0xA0, (byte) 0x00, (byte) 0x00, (byte) 0x03, (byte) 0x08,
        (byte) 0x00, (byte) 0x00, (byte) 0x10, (byte) 0x00, (byte) 0x01, (byte) 0x00,
    };
    private static final byte[] LABEL = { 'S', 'a', 'f', 'e', 'C', 'A', 'C' };
    private static final byte[] DEFAULT_PIN = { '1', '2', '3', '4', '5', '6', (byte) 0xFF, (byte) 0xFF };
    private static final byte[] DEFAULT_MANAGEMENT_KEY = {
        1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
        1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
    };

    private static final byte PIN_TRIES = 3;
    private static final byte PIN_LENGTH = 8;
    private static final byte PIN_MIN_DIGITS = 6;
    /** Largest command data field, after chaining. */
    private static final short MAX_COMMAND = 16384;
    /** Largest data object. */
    private static final short MAX_OBJECT = 12288;
    /** Largest message an ML-DSA key signs. */
    private static final short MAX_SIGN_MESSAGE = 4096;
    /** The answer buffer: an ML-DSA-87 signature (4627 bytes) and its tags fit. */
    private static final short OUT_SIZE = 4864;
    /** Where a result goes in the answer buffer, leaving room for two TLV headers before it. */
    private static final short RESULT = 8;
    private static final short ML_DSA_87_PUBLIC = 2592;
    private static final short ML_KEM_1024_PUBLIC = 1568;
    private static final short ML_KEM_1024_CIPHERTEXT = 1568;

    // Status words not in ISO7816.
    private static final short SW_REFERENCE_NOT_FOUND = 0x6A88;
    private static final short SW_NOT_ENOUGH_MEMORY = 0x6A84;
    private static final short SW_AUTH_BLOCKED = 0x6983;

    // Volatile state, cleared on card reset only: selecting PIV again keeps it
    // (SP 800-73-4 part 2, 3.1.1).
    private static final short S_ADMIN = 0;
    private static final short S_CHALLENGE = 1;
    private static final short S_CHAINING = 2;
    private static final short S_CHAIN_INS = 3;
    private static final short S_CHAIN_P1 = 4;
    private static final short S_CHAIN_P2 = 5;
    private static final short STATE_SIZE = 6;
    private static final short N_CHAIN_LENGTH = 0;
    private static final short N_OUT_OFFSET = 1;
    private static final short N_OUT_LENGTH = 2;
    private static final short N_VALUE_OFFSET = 3;
    private static final short N_VALUE_LENGTH = 4;
    private static final short NUMBERS_SIZE = 5;

    private final OwnerPIN pin;
    private final AESKey managementKey;
    private final byte[] state;
    private final short[] numbers;
    private final byte[] challenge;
    /** The array a long answer is sent from, a GET RESPONSE at a time. */
    private final Object[] pending;

    /** Each slot's algorithm, 0 when it has no key. */
    private final byte[] slotAlgorithm;
    /** Each slot's key: a KeyPair for RSA and ECC, the seed-form private key for ML-DSA and ML-KEM. */
    private final Object[] slotKey;
    /** Data objects 5FC1xx, by their last byte. */
    private final Object[] objects;

    /** Command data, chained commands put together. */
    private final byte[] command;
    /** Answers that are made, not stored: signatures, public keys, shared secrets. */
    private final byte[] out;

    private final Cipher aes;
    private final Cipher rsa;
    private final Signature ecdsa256;
    private final Signature ecdsa384;
    private final KeyAgreement ecdh;
    private final RandomData random;
    private final Signature mlDsa;
    private final KEM mlKem;
    private final MLDSAPublicKey mlDsaPublic;
    private final MLKEMPublicKey mlKemPublic;

    private SafeCacPiv() {
        pin = new OwnerPIN(PIN_TRIES, PIN_LENGTH);
        pin.update(DEFAULT_PIN, (short) 0, PIN_LENGTH);
        managementKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_256, false);
        managementKey.setKey(DEFAULT_MANAGEMENT_KEY, (short) 0);

        state = JCSystem.makeTransientByteArray(STATE_SIZE, JCSystem.CLEAR_ON_RESET);
        numbers = JCSystem.makeTransientShortArray(NUMBERS_SIZE, JCSystem.CLEAR_ON_RESET);
        challenge = JCSystem.makeTransientByteArray((short) 16, JCSystem.CLEAR_ON_RESET);
        pending = JCSystem.makeTransientObjectArray((short) 1, JCSystem.CLEAR_ON_RESET);

        slotAlgorithm = new byte[SLOTS.length];
        slotKey = new Object[SLOTS.length];
        objects = new Object[256];
        command = new byte[MAX_COMMAND];
        out = new byte[OUT_SIZE];

        aes = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
        rsa = Cipher.getInstance(Cipher.ALG_RSA_NOPAD, false);
        ecdsa256 = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
        ecdsa384 = Signature.getInstance(Signature.ALG_ECDSA_SHA_384, false);
        ecdh = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false);
        random = RandomData.getInstance(RandomData.ALG_KEYGENERATION, false);
        mlDsa = Signature.getInstance(MessageDigest.ALG_NULL, Signature.SIG_CIPHER_ML_DSA_EXPAND_SEED,
                Cipher.PAD_NULL, false);
        mlKem = KEM.getInstance(KEM.ALG_ML_KEM, NamedParameterSpec.getInstance(NamedParameterSpec.ML_KEM_1024),
                (short) (KEM.MODE_DECAPSULATION | KEM.MODE_EXPAND));
        // Public keys only pass through here, at generation.
        mlDsaPublic = (MLDSAPublicKey) PQCKeyFactory.buildKey(NamedParameterSpec.ML_DSA_87,
                (short) (KeyBuilder.ATTR_PUBLIC | JCSystem.MEMORY_TYPE_PERSISTENT));
        mlKemPublic = (MLKEMPublicKey) PQCKeyFactory.buildKey(NamedParameterSpec.ML_KEM_1024,
                (short) (KeyBuilder.ATTR_PUBLIC | JCSystem.MEMORY_TYPE_PERSISTENT));
    }

    public static void install(byte[] parameters, short offset, byte length) {
        new SafeCacPiv().register(parameters, (short) (offset + 1), parameters[offset]);
    }

    public void process(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        if (selectingApplet()) {
            endChain();
            pending[0] = null;
            // An unfinished management key challenge is dropped.
            state[S_CHALLENGE] = 0;
            select(apdu);
            return;
        }
        byte cla = buffer[ISO7816.OFFSET_CLA];
        byte ins = buffer[ISO7816.OFFSET_INS];
        byte p1 = buffer[ISO7816.OFFSET_P1];
        byte p2 = buffer[ISO7816.OFFSET_P2];
        if ((cla & (byte) 0xEF) != 0) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        if (ins == INS_GET_RESPONSE) {
            sendPending(apdu);
            return;
        }
        pending[0] = null;

        // Command chaining: gather the data until the last block.
        if (state[S_CHAINING] != 0
                && (state[S_CHAIN_INS] != ins || state[S_CHAIN_P1] != p1 || state[S_CHAIN_P2] != p2)) {
            endChain();
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        short length = receive(apdu);
        if ((cla & (byte) 0x10) != 0) {
            state[S_CHAINING] = 1;
            state[S_CHAIN_INS] = ins;
            state[S_CHAIN_P1] = p1;
            state[S_CHAIN_P2] = p2;
            return;
        }
        endChain();

        switch (ins) {
        case INS_VERIFY:
            verify(p1, p2, length);
            break;
        case INS_CHANGE_REFERENCE:
            changePin(p1, p2, length);
            break;
        case INS_GET_DATA:
            getData(apdu, p1, p2, length);
            break;
        case INS_PUT_DATA:
            putData(p1, p2, length);
            break;
        case INS_GENERATE:
            generate(apdu, p1, p2, length);
            break;
        case INS_GENERAL_AUTHENTICATE:
            generalAuthenticate(apdu, p1, p2, length);
            break;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    /** Read this APDU's data after what earlier blocks of a chain left; the total so far. */
    private short receive(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short read = apdu.setIncomingAndReceive();
        short left = apdu.getIncomingLength();
        short offset = apdu.getOffsetCdata();
        short have = numbers[N_CHAIN_LENGTH];
        if (left < 0 || left > (short) (MAX_COMMAND - have)) {
            endChain();
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        while (left > 0) {
            Util.arrayCopyNonAtomic(buffer, offset, command, have, read);
            have += read;
            left -= read;
            if (left > 0) {
                read = apdu.receiveBytes(offset);
            }
        }
        numbers[N_CHAIN_LENGTH] = have;
        return have;
    }

    private void endChain() {
        state[S_CHAINING] = 0;
        numbers[N_CHAIN_LENGTH] = 0;
    }

    /** The application property template (SP 800-73-4 part 2, table 3). */
    private void select(APDU apdu) {
        short at = RESULT;
        // 4F: the PIX, 79: the RID as the coexistent tag allocation authority.
        at = header(out, at, (short) 0x4F, (short) 6);
        at = Util.arrayCopyNonAtomic(PIV_AID, (short) 5, out, at, (short) 6);
        at = header(out, at, (short) 0x79, (short) 7);
        at = header(out, at, (short) 0x4F, (short) 5);
        at = Util.arrayCopyNonAtomic(PIV_AID, (short) 0, out, at, (short) 5);
        at = header(out, at, (short) 0x50, (short) LABEL.length);
        at = Util.arrayCopyNonAtomic(LABEL, (short) 0, out, at, (short) LABEL.length);
        at = header(out, at, (short) 0xAC, (short) (ALGORITHMS.length * 3 + 3));
        for (short i = 0; i < ALGORITHMS.length; i++) {
            out[at++] = (byte) 0x80;
            out[at++] = 1;
            out[at++] = ALGORITHMS[i];
        }
        out[at++] = 0x06;
        out[at++] = 1;
        out[at++] = 0x00;
        short start = wrap(out, RESULT, (short) (at - RESULT), (short) 0x61);
        send(apdu, out, start, (short) (at - start));
    }

    private void verify(byte p1, byte p2, short length) {
        if (p2 != KEY_PIN) {
            ISOException.throwIt(SW_REFERENCE_NOT_FOUND);
        }
        if (p1 == (byte) 0xFF && length == 0) {
            // Reset the PIN's security status.
            pin.reset();
            return;
        }
        if (p1 != 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        if (length == 0) {
            if (!pin.isValidated()) {
                triesLeft();
            }
            return;
        }
        if (length != PIN_LENGTH || !wellFormed(command, (short) 0)) {
            // A malformed PIN spends no try (SP 800-73-4 part 2, 3.2.1).
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (pin.getTriesRemaining() == 0) {
            ISOException.throwIt(SW_AUTH_BLOCKED);
        }
        if (!pin.check(command, (short) 0, PIN_LENGTH)) {
            triesLeft();
        }
    }

    /** CHANGE REFERENCE DATA for the PIN: the current PIN, then the new one. */
    private void changePin(byte p1, byte p2, short length) {
        if (p2 != KEY_PIN) {
            ISOException.throwIt(SW_REFERENCE_NOT_FOUND);
        }
        if (p1 != 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        if (length != (short) (2 * PIN_LENGTH) || !wellFormed(command, (short) 0)
                || !wellFormed(command, PIN_LENGTH)) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (pin.getTriesRemaining() == 0) {
            ISOException.throwIt(SW_AUTH_BLOCKED);
        }
        if (!pin.check(command, (short) 0, PIN_LENGTH)) {
            triesLeft();
        }
        pin.update(command, PIN_LENGTH, PIN_LENGTH);
    }

    /** 63 Cx, or 69 83 once no tries are left. */
    private void triesLeft() {
        byte left = pin.getTriesRemaining();
        ISOException.throwIt(left == 0 ? SW_AUTH_BLOCKED : (short) (0x63C0 | left));
    }

    /** Six to eight digits, padded to eight bytes with FF. */
    private static boolean wellFormed(byte[] data, short offset) {
        short digits = 0;
        while (digits < PIN_LENGTH && data[(short) (offset + digits)] >= '0'
                && data[(short) (offset + digits)] <= '9') {
            digits++;
        }
        if (digits < PIN_MIN_DIGITS) {
            return false;
        }
        for (short i = digits; i < PIN_LENGTH; i++) {
            if (data[(short) (offset + i)] != (byte) 0xFF) {
                return false;
            }
        }
        return true;
    }

    private void getData(APDU apdu, byte p1, byte p2, short length) {
        if (p1 != 0x3F || p2 != (byte) 0xFF) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        // 5C, the tag list: one tag, 7E or 5FC1xx.
        if (length < 3 || command[0] != 0x5C || command[1] != (byte) (length - 2)) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (length == 3 && command[2] == 0x7E) {
            // Discovery: the PIV AID, then the PIN usage policy: application PIN only.
            short at = RESULT;
            at = header(out, at, (short) 0x4F, (short) PIV_AID.length);
            at = Util.arrayCopyNonAtomic(PIV_AID, (short) 0, out, at, (short) PIV_AID.length);
            at = header(out, at, (short) 0x5F2F, (short) 2);
            out[at++] = 0x40;
            out[at++] = 0x00;
            short start = wrap(out, RESULT, (short) (at - RESULT), (short) 0x7E);
            send(apdu, out, start, (short) (at - start));
            return;
        }
        if (length != 5 || command[2] != 0x5F || command[3] != (byte) 0xC1) {
            ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
        }
        byte[] stored = (byte[]) objects[command[4] & 0xFF];
        if (stored == null) {
            ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
        }
        // Stored with its 53 tag, as PUT DATA sent it.
        send(apdu, stored, (short) 0, (short) stored.length);
    }

    private void putData(byte p1, byte p2, short length) {
        if (p1 != 0x3F || p2 != (byte) 0xFF) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        if (state[S_ADMIN] == 0) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        // 5C 03 5F C1 xx, then 53 and the value, and nothing after.
        if (length < 7 || command[0] != 0x5C || command[1] != 3 || command[5] != 0x53) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (command[2] != 0x5F || command[3] != (byte) 0xC1) {
            ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
        }
        short valueStart = value((short) 5, length);
        short valueLength = numbers[N_VALUE_LENGTH];
        if ((short) (valueStart + valueLength) != length) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (valueLength > MAX_OBJECT) {
            ISOException.throwIt(SW_NOT_ENOUGH_MEMORY);
        }
        store((short) (command[4] & 0xFF), (short) 5, (short) (length - 5));
    }

    /** Keep a data object as its 53 TLV, or drop it when the value is empty. */
    private void store(short id, short offset, short length) {
        byte[] old = (byte[]) objects[id];
        if (length <= 2 && command[(short) (offset + 1)] == 0) {
            if (old != null) {
                objects[id] = null;
                requestDeletion();
            }
            return;
        }
        // A new array for a new size; then one reference write switches to it.
        byte[] kept = old;
        if (kept == null || kept.length != length) {
            try {
                kept = new byte[length];
            } catch (SystemException e) {
                ISOException.throwIt(SW_NOT_ENOUGH_MEMORY);
            }
        }
        Util.arrayCopyNonAtomic(command, offset, kept, (short) 0, length);
        objects[id] = kept;
        if (old != null && old != kept) {
            requestDeletion();
        }
    }

    private static void requestDeletion() {
        if (JCSystem.isObjectDeletionSupported()) {
            JCSystem.requestObjectDeletion();
        }
    }

    private void generate(APDU apdu, byte p1, byte p2, short length) {
        if (p1 != 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        if (state[S_ADMIN] == 0) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        short slot = slot(p2);
        if (slot < 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        // AC with 80, the algorithm.
        if (length < 5 || command[0] != (byte) 0xAC) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        short end = (short) (value((short) 0, length) + numbers[N_VALUE_LENGTH]);
        if (end > length || find((byte) 0x80, (short) 2, end) < 0 || numbers[N_VALUE_LENGTH] != 1) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        byte algorithm = command[numbers[N_VALUE_OFFSET]];
        if (!allows(slot, algorithm)) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }

        short at = RESULT;
        try {
            switch (algorithm) {
            case ALG_RSA_2048:
            case ALG_RSA_3072: {
                short bits = algorithm == ALG_RSA_2048 ? KeyBuilder.LENGTH_RSA_2048 : KeyBuilder.LENGTH_RSA_3072;
                KeyPair pair = keyPair(slot, algorithm, KeyPair.ALG_RSA_CRT, bits);
                pair.genKeyPair();
                RSAPublicKey key = (RSAPublicKey) pair.getPublic();
                short size = (short) (bits / 8);
                at = header(out, at, (short) 0x81, size);
                at += key.getModulus(out, at);
                short exponentAt = (short) (at + 2);
                short exponentLength = key.getExponent(out, exponentAt);
                out[at] = (byte) 0x82;
                out[(short) (at + 1)] = (byte) exponentLength;
                at = (short) (exponentAt + exponentLength);
                break;
            }
            case ALG_ECC_P256:
            case ALG_ECC_P384: {
                short bits = algorithm == ALG_ECC_P256 ? KeyBuilder.LENGTH_EC_FP_256 : KeyBuilder.LENGTH_EC_FP_384;
                KeyPair pair = keyPair(slot, algorithm, KeyPair.ALG_EC_FP, bits);
                Curves.set((ECPublicKey) pair.getPublic(), bits);
                Curves.set((ECPrivateKey) pair.getPrivate(), bits);
                pair.genKeyPair();
                // 86: the uncompressed point, 65 or 97 bytes.
                short pointAt = (short) (at + 2);
                short pointLength = ((ECPublicKey) pair.getPublic()).getW(out, pointAt);
                out[at] = (byte) 0x86;
                out[(short) (at + 1)] = (byte) pointLength;
                at = (short) (pointAt + pointLength);
                break;
            }
            case ALG_ML_DSA_87: {
                MLDSAPrivateKey key = (MLDSAPrivateKey) postQuantumKey(slot, algorithm);
                PQCKeyFactory.generateKeyPair(mlDsaPublic, key);
                at = encoded(at, mlDsaPublic, ML_DSA_87_PUBLIC);
                break;
            }
            case ALG_ML_KEM_1024: {
                MLKEMPrivateKey key = (MLKEMPrivateKey) postQuantumKey(slot, algorithm);
                PQCKeyFactory.generateKeyPair(mlKemPublic, key);
                at = encoded(at, mlKemPublic, ML_KEM_1024_PUBLIC);
                break;
            }
            default:
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
        } catch (CryptoException e) {
            slotAlgorithm[slot] = 0;
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        }
        slotAlgorithm[slot] = algorithm;
        // A new key outdates the certificate that named the old one.
        short certificate = (short) (CERTIFICATES[slot] & 0xFF);
        if (objects[certificate] != null) {
            objects[certificate] = null;
            requestDeletion();
        }
        short start = wrap(out, RESULT, (short) (at - RESULT), (short) 0x7F49);
        send(apdu, out, start, (short) (at - start));
    }

    /** 86 and a post-quantum public key's encoding, which must be `expected` bytes; the offset after. */
    private short encoded(short at, EncodableKey key, short expected) {
        short length = key.getEncodingLength();
        if (length != expected) {
            key.clearKey();
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        }
        at = header(out, at, (short) 0x86, length);
        key.getEncoded(out, at);
        key.clearKey();
        return (short) (at + length);
    }

    /** The slot's key pair for a classical algorithm, made once per algorithm and kept. */
    private KeyPair keyPair(short slot, byte algorithm, byte type, short bits) {
        Object kept = slotKey[slot];
        if (kept instanceof KeyPair && slotAlgorithm[slot] == algorithm) {
            return (KeyPair) kept;
        }
        slotAlgorithm[slot] = 0;
        KeyPair pair = new KeyPair(type, bits);
        replaceKey(slot, pair);
        return pair;
    }

    /** The slot's seed-form private key for ML-DSA-87 or ML-KEM-1024, made once and kept. */
    private Object postQuantumKey(short slot, byte algorithm) {
        Object kept = slotKey[slot];
        if (kept != null && !(kept instanceof KeyPair) && slotAlgorithm[slot] == algorithm) {
            return kept;
        }
        slotAlgorithm[slot] = 0;
        short attributes = (short) (KeyBuilder.ATTR_PRIVATE | JCSystem.MEMORY_TYPE_PERSISTENT | PQCKeyFactory.ATTR_SEED);
        Object key = PQCKeyFactory.buildKey(
                algorithm == ALG_ML_DSA_87 ? NamedParameterSpec.ML_DSA_87 : NamedParameterSpec.ML_KEM_1024,
                attributes);
        replaceKey(slot, key);
        return key;
    }

    private void replaceKey(short slot, Object key) {
        boolean had = slotKey[slot] != null;
        slotKey[slot] = key;
        if (had) {
            requestDeletion();
        }
    }

    private void generalAuthenticate(APDU apdu, byte p1, byte p2, short length) {
        // 7C and its template, and nothing after.
        if (length < 2 || command[0] != 0x7C) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        short start = value((short) 0, length);
        short end = (short) (start + numbers[N_VALUE_LENGTH]);
        if (end != length) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (p2 == KEY_MANAGEMENT) {
            if (p1 != ALG_AES_256) {
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
            authenticateAdmin(apdu, start, end);
            return;
        }
        short slot = slot(p2);
        if (slot < 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        byte algorithm = slotAlgorithm[slot];
        if (algorithm == 0) {
            ISOException.throwIt(SW_REFERENCE_NOT_FOUND);
        }
        if (algorithm != p1) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        byte role = (byte) (slot % 4);
        if (role != ROLE_CARD_AUTHENTICATION && !pin.isValidated()) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        // 82 with no value asks for the result.
        if (find((byte) 0x82, start, end) < 0 || numbers[N_VALUE_LENGTH] != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        boolean hasChallenge = find((byte) 0x81, start, end) >= 0;
        short challengeAt = numbers[N_VALUE_OFFSET];
        short challengeLength = numbers[N_VALUE_LENGTH];
        boolean hasExponentiation = find((byte) 0x85, start, end) >= 0;
        short peerAt = numbers[N_VALUE_OFFSET];
        short peerLength = numbers[N_VALUE_LENGTH];
        if (hasChallenge == hasExponentiation) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }

        short resultLength = 0;
        try {
            switch (algorithm) {
            case ALG_ML_DSA_87:
                if (!hasChallenge || challengeLength == 0 || challengeLength > MAX_SIGN_MESSAGE) {
                    ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                }
                mlDsa.init((PrivateKey) slotKey[slot], Signature.MODE_SIGN);
                resultLength = mlDsa.sign(command, challengeAt, challengeLength, out, RESULT);
                break;
            case ALG_ECC_P256:
            case ALG_ECC_P384: {
                KeyPair pair = (KeyPair) slotKey[slot];
                short size = algorithm == ALG_ECC_P256 ? (short) 32 : (short) 48;
                if (hasChallenge) {
                    // ECDSA: the challenge is the digest, sized to the curve.
                    if (challengeLength != size) {
                        ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                    }
                    Signature ecdsa = ecdsa384;
                    if (algorithm == ALG_ECC_P256) {
                        ecdsa = ecdsa256;
                    }
                    ecdsa.init(pair.getPrivate(), Signature.MODE_SIGN);
                    resultLength = ecdsa.signPreComputedHash(command, challengeAt, challengeLength, out, RESULT);
                } else {
                    // ECDH, for key management keys only (SP 800-73-4 part 2, 3.2.4).
                    if (role != ROLE_KEY_MANAGEMENT) {
                        ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                    }
                    ecdh.init(pair.getPrivate());
                    resultLength = ecdh.generateSecret(command, peerAt, peerLength, out, RESULT);
                }
                break;
            }
            case ALG_RSA_2048:
            case ALG_RSA_3072: {
                // The host pads; the card does the private-key operation.
                short size = algorithm == ALG_RSA_2048 ? (short) 256 : (short) 384;
                if (!hasChallenge || challengeLength != size) {
                    ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                }
                rsa.init(((KeyPair) slotKey[slot]).getPrivate(), Cipher.MODE_DECRYPT);
                resultLength = rsa.doFinal(command, challengeAt, challengeLength, out, RESULT);
                break;
            }
            case ALG_ML_KEM_1024:
                if (!hasExponentiation || peerLength != ML_KEM_1024_CIPHERTEXT) {
                    ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                }
                resultLength = ((KEM.Decapsulator) mlKem).decapsulate((PrivateKey) slotKey[slot], command, peerAt,
                        out, RESULT);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
        } catch (CryptoException e) {
            ISOException.throwIt(e.getReason() == CryptoException.ILLEGAL_VALUE ? ISO7816.SW_WRONG_DATA
                    : ISO7816.SW_UNKNOWN);
        } finally {
            // A signature key needs the PIN before every use.
            if (role == ROLE_SIGNATURE) {
                pin.reset();
            }
        }
        short at = wrap(out, RESULT, resultLength, (short) 0x82);
        at = wrap(out, at, (short) (RESULT + resultLength - at), (short) 0x7C);
        send(apdu, out, at, (short) (RESULT + resultLength - at));
    }

    /**
     * External authentication of the card administrator with the AES-256
     * management key: the card hands out a challenge (81) and the host
     * returns it encrypted (82).
     */
    private void authenticateAdmin(APDU apdu, short start, short end) {
        if (find((byte) 0x82, start, end) >= 0 && numbers[N_VALUE_LENGTH] != 0) {
            short responseAt = numbers[N_VALUE_OFFSET];
            short responseLength = numbers[N_VALUE_LENGTH];
            if (state[S_CHALLENGE] == 0) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }
            state[S_CHALLENGE] = 0;
            state[S_ADMIN] = 0;
            aes.init(managementKey, Cipher.MODE_ENCRYPT);
            aes.doFinal(challenge, (short) 0, (short) 16, out, (short) 0);
            if (responseLength != 16 || !same(out, (short) 0, command, responseAt, (short) 16)) {
                ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
            }
            state[S_ADMIN] = 1;
            return;
        }
        if (find((byte) 0x81, start, end) >= 0 && numbers[N_VALUE_LENGTH] == 0) {
            random.nextBytes(challenge, (short) 0, (short) 16);
            state[S_CHALLENGE] = 1;
            out[0] = 0x7C;
            out[1] = 18;
            out[2] = (byte) 0x81;
            out[3] = 16;
            Util.arrayCopyNonAtomic(challenge, (short) 0, out, (short) 4, (short) 16);
            send(apdu, out, (short) 0, (short) 20);
            return;
        }
        ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    /** Compare without stopping at the first difference. */
    private static boolean same(byte[] a, short aAt, byte[] b, short bAt, short length) {
        byte difference = 0;
        for (short i = 0; i < length; i++) {
            difference |= (byte) (a[(short) (aAt + i)] ^ b[(short) (bAt + i)]);
        }
        return difference == 0;
    }

    /** The index of the slot with key reference `reference`, or -1. */
    private static short slot(byte reference) {
        for (short i = 0; i < SLOTS.length; i++) {
            if (SLOTS[i] == reference) {
                return i;
            }
        }
        return -1;
    }

    /** RSA or ECC in the classical slots; ML-DSA-87 or ML-KEM-1024 in the post-quantum ones, by role. */
    private static boolean allows(short slot, byte algorithm) {
        if (slot < 4) {
            return algorithm == ALG_RSA_2048 || algorithm == ALG_RSA_3072 || algorithm == ALG_ECC_P256
                    || algorithm == ALG_ECC_P384;
        }
        switch ((byte) (slot % 4)) {
        case ROLE_KEY_MANAGEMENT:
            return algorithm == ALG_ML_KEM_1024;
        case ROLE_CARD_AUTHENTICATION:
            return algorithm == ALG_ML_DSA_87 || algorithm == ALG_ML_KEM_1024;
        default:
            return algorithm == ALG_ML_DSA_87;
        }
    }

    // TLV, BER with one-byte tags and lengths of up to two bytes.

    /**
     * The value of the TLV at `at` in the command data, which must end by
     * `end`: its offset, returned, and its length in numbers[N_VALUE_LENGTH].
     */
    private short value(short at, short end) {
        short lengthAt = (short) (at + 1);
        if (lengthAt >= end) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        short first = (short) (command[lengthAt] & 0xFF);
        short length;
        short valueAt;
        if (first < 0x80) {
            length = first;
            valueAt = (short) (lengthAt + 1);
        } else if (first == 0x81 && (short) (lengthAt + 1) < end) {
            length = (short) (command[(short) (lengthAt + 1)] & 0xFF);
            valueAt = (short) (lengthAt + 2);
        } else if (first == 0x82 && (short) (lengthAt + 2) < end) {
            length = Util.getShort(command, (short) (lengthAt + 1));
            valueAt = (short) (lengthAt + 3);
        } else {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            return 0;
        }
        if (length < 0 || length > (short) (end - valueAt)) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        numbers[N_VALUE_LENGTH] = length;
        numbers[N_VALUE_OFFSET] = valueAt;
        return valueAt;
    }

    /**
     * Find the TLV tagged `tag` among those from `at` to `end` in the command
     * data: its value's offset, also in numbers[N_VALUE_OFFSET], and length,
     * in numbers[N_VALUE_LENGTH]; -1 when it is not there.
     */
    private short find(byte tag, short at, short end) {
        while (at < end) {
            byte here = command[at];
            short valueAt = value(at, end);
            short length = numbers[N_VALUE_LENGTH];
            if (here == tag) {
                return valueAt;
            }
            at = (short) (valueAt + length);
        }
        return -1;
    }

    /** Write a tag (one or two bytes) and a length; the offset after them. */
    private static short header(byte[] buffer, short at, short tag, short length) {
        if ((tag & (short) 0xFF00) != 0) {
            buffer[at++] = (byte) (tag >> 8);
        }
        buffer[at++] = (byte) tag;
        if (length < 0x80) {
            buffer[at++] = (byte) length;
        } else if (length < 0x100) {
            buffer[at++] = (byte) 0x81;
            buffer[at++] = (byte) length;
        } else {
            buffer[at++] = (byte) 0x82;
            at = Util.setShort(buffer, at, length);
        }
        return at;
    }

    /** Put a tag and a length in front of the `length` bytes at `at`; where they start. */
    private static short wrap(byte[] buffer, short at, short length, short tag) {
        short size = (short) (((tag & (short) 0xFF00) != 0 ? 2 : 1) + (length < 0x80 ? 1 : length < 0x100 ? 2 : 3));
        short start = (short) (at - size);
        header(buffer, start, tag, length);
        return start;
    }

    // Sending.

    /**
     * Send `length` bytes of `data`: all of them when the command's Le
     * allows, as an extended command's does; otherwise as much as it allows,
     * with 61 xx and the rest for GET RESPONSE.
     */
    private void send(APDU apdu, byte[] data, short offset, short length) {
        short le = apdu.setOutgoing();
        if (le == 0) {
            le = 256;
        }
        if (le >= length) {
            apdu.setOutgoingLength(length);
            apdu.sendBytesLong(data, offset, length);
            return;
        }
        apdu.setOutgoingLength(le);
        apdu.sendBytesLong(data, offset, le);
        pending[0] = data;
        numbers[N_OUT_OFFSET] = (short) (offset + le);
        numbers[N_OUT_LENGTH] = (short) (length - le);
        more();
    }

    private void sendPending(APDU apdu) {
        byte[] data = (byte[]) pending[0];
        if (data == null) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        short le = apdu.setOutgoing();
        if (le == 0) {
            le = 256;
        }
        short length = numbers[N_OUT_LENGTH];
        short chunk = le < length ? le : length;
        apdu.setOutgoingLength(chunk);
        apdu.sendBytesLong(data, numbers[N_OUT_OFFSET], chunk);
        numbers[N_OUT_OFFSET] += chunk;
        numbers[N_OUT_LENGTH] -= chunk;
        if (numbers[N_OUT_LENGTH] == 0) {
            pending[0] = null;
            return;
        }
        more();
    }

    /** 61 xx: how many bytes are left, 00 for 256 or more. */
    private void more() {
        short left = numbers[N_OUT_LENGTH];
        ISOException.throwIt((short) (0x6100 | (left >= 256 ? 0 : left)));
    }
}
