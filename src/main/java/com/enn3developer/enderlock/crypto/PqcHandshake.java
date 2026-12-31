package com.enn3developer.enderlock.crypto;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.AsymmetricKey;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.crypto.KDF;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.HKDFParameterSpec;

/**
 * Cryptographic state machine for the EnderLock 1-RTT Post-Quantum hybrid handshake.
 *
 * <p>
 * Provides:
 * <ul>
 * <li>Post-quantum server authentication via persistent {@code ML-DSA-87} signatures.</li>
 * <li>Post-quantum + classical hybrid key agreement via ephemeral {@code ML-KEM-1024 + X448} (Perfect Forward Secrecy
 * and defense-in-depth against both quantum and classical breaks).</li>
 * <li>Full-transcript key derivation via {@code HKDF-SHA512} producing directional {@code AES-256-GCM} keys/IVs, a
 * constant-time verified client confirmation tag, and a transcript-bound Mojang session secret for online mode.</li>
 * </ul>
 */
public final class PqcHandshake {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private PqcHandshake() {}

    /**
     * Server-side ephemeral handshake state for one connecting client. Single-use; ephemeral private keys are released
     * immediately after {@link #complete(byte[], byte[])}.
     */
    public static final class ServerSession {

        private final String serverId;
        private final boolean onlineMode;
        private final byte[] serverNonce;
        private final byte[] identityPubEncoded;
        private final byte[] serverKemPubEncoded;
        private final byte[] serverX448PubEncoded;
        private final byte[] serverSignature;
        private final byte[] serverHelloBlob;
        private final AtomicBoolean completed = new AtomicBoolean(false);

        private PrivateKey ephemeralKemPrivateKey;
        private PrivateKey ephemeralX448PrivateKey;

        private ServerSession(String serverId, boolean onlineMode, byte[] serverNonce, byte[] identityPubEncoded,
            byte[] serverKemPubEncoded, byte[] serverX448PubEncoded, byte[] serverSignature, byte[] serverHelloBlob,
            PrivateKey ephemeralKemPrivateKey, PrivateKey ephemeralX448PrivateKey) {
            this.serverId = serverId;
            this.onlineMode = onlineMode;
            this.serverNonce = serverNonce;
            this.identityPubEncoded = identityPubEncoded;
            this.serverKemPubEncoded = serverKemPubEncoded;
            this.serverX448PubEncoded = serverX448PubEncoded;
            this.serverSignature = serverSignature;
            this.serverHelloBlob = serverHelloBlob;
            this.ephemeralKemPrivateKey = ephemeralKemPrivateKey;
            this.ephemeralX448PrivateKey = ephemeralX448PrivateKey;
        }

        public static ServerSession create(KeyPair identityKeyPair, boolean onlineMode)
            throws GeneralSecurityException, IOException {
            requireNamedKey(identityKeyPair.getPublic(), NamedParameterSpec.ML_DSA_87, "ML-DSA-87 server identity");

            String serverId = onlineMode ? PqcProtocol.SERVER_ID_ONLINE : PqcProtocol.SERVER_ID_OFFLINE;
            byte[] serverNonce = new byte[PqcProtocol.SERVER_NONCE_BYTES];
            SECURE_RANDOM.nextBytes(serverNonce);

            KeyPair kemPair = generateKeyPair("ML-KEM", NamedParameterSpec.ML_KEM_1024);
            KeyPair x448Pair = generateKeyPair("XDH", NamedParameterSpec.X448);

            byte[] identityPubEncoded = identityKeyPair.getPublic()
                .getEncoded();
            byte[] kemPubEncoded = kemPair.getPublic()
                .getEncoded();
            byte[] x448PubEncoded = x448Pair.getPublic()
                .getEncoded();

            byte[] signature = signServerKeyExchange(
                identityKeyPair.getPrivate(),
                serverId,
                serverNonce,
                identityPubEncoded,
                kemPubEncoded,
                x448PubEncoded);

            byte[] serverHelloBlob = PqcProtocol.encodeServerHello(
                new PqcProtocol.ServerHelloPayload(identityPubEncoded, kemPubEncoded, x448PubEncoded, signature));

            return new ServerSession(
                serverId,
                onlineMode,
                serverNonce,
                identityPubEncoded,
                kemPubEncoded,
                x448PubEncoded,
                signature,
                serverHelloBlob,
                kemPair.getPrivate(),
                x448Pair.getPrivate());
        }

        public String getServerId() {
            return serverId;
        }

        public boolean isOnlineMode() {
            return onlineMode;
        }

        public byte[] getServerNonce() {
            return serverNonce.clone();
        }

        public byte[] getServerHelloBlob() {
            return serverHelloBlob.clone();
        }

        public byte[] getIdentityPublicKeyEncoded() {
            return identityPubEncoded.clone();
        }

        /**
         * Completes the server side of the handshake, verifies the client confirmation tag in constant time, and
         * immediately discards ephemeral private keys for Perfect Forward Secrecy.
         */
        public PqcSessionKeys complete(byte[] clientPayloadBytes, byte[] receivedConfirmTag)
            throws GeneralSecurityException {
            if (!completed.compareAndSet(false, true)) {
                throw new GeneralSecurityException("Handshake session already completed");
            }

            PrivateKey kemPriv = this.ephemeralKemPrivateKey;
            PrivateKey x448Priv = this.ephemeralX448PrivateKey;
            this.ephemeralKemPrivateKey = null;
            this.ephemeralX448PrivateKey = null;

            byte[] kemSecretBytes = null;
            byte[] x448SecretBytes = null;
            try {
                if (receivedConfirmTag == null || receivedConfirmTag.length != PqcProtocol.CONFIRM_TAG_BYTES) {
                    throw new GeneralSecurityException("Invalid client confirmation tag length");
                }

                PqcProtocol.ClientKeyExchangePayload clientPayload = PqcProtocol
                    .decodeClientKeyExchange(clientPayloadBytes);

                KEM kem = KEM.getInstance("ML-KEM");
                KEM.Decapsulator decapsulator = kem.newDecapsulator(kemPriv);
                SecretKey kemSecretKey = decapsulator.decapsulate(clientPayload.kemCiphertext());
                kemSecretBytes = kemSecretKey.getEncoded();
                if (kemSecretBytes == null || kemSecretBytes.length != 32) {
                    throw new GeneralSecurityException("Unexpected ML-KEM-1024 shared secret length");
                }

                PublicKey clientX448Pub = decodeAndValidatePublicKey(
                    "XDH",
                    clientPayload.x448PublicKey(),
                    NamedParameterSpec.X448,
                    "client X448");
                x448SecretBytes = computeX448Secret(x448Priv, clientX448Pub);

                byte[] transcriptHash = computeTranscriptHash(
                    serverId,
                    serverNonce,
                    identityPubEncoded,
                    serverKemPubEncoded,
                    serverX448PubEncoded,
                    serverSignature,
                    clientPayload.kemCiphertext(),
                    clientPayload.x448PublicKey());

                PqcSessionKeys keys = deriveSessionKeys(kemSecretBytes, x448SecretBytes, transcriptHash);
                byte[] expectedConfirm = keys.clientConfirmTag();
                try {
                    if (!MessageDigest.isEqual(receivedConfirmTag, expectedConfirm)) {
                        keys.wipeHandshakeSecrets();
                        throw new GeneralSecurityException("Client handshake confirmation tag mismatch");
                    }
                } finally {
                    wipe(expectedConfirm);
                }
                return keys;
            } finally {
                wipe(kemSecretBytes);
                wipe(x448SecretBytes);
            }
        }
    }

    /**
     * Client-side handshake state after verifying the server's {@code ML-DSA-87} signature. Safe to park while the
     * player confirms the server's fingerprint on the trust GUI.
     */
    public static final class ClientSession {

        private final String serverId;
        private final boolean onlineMode;
        private final byte[] serverNonce;
        private final byte[] identityPubEncoded;
        private final byte[] serverKemPubEncoded;
        private final byte[] serverX448PubEncoded;
        private final byte[] serverSignature;
        private final PublicKey serverKemPublicKey;
        private final PublicKey serverX448PublicKey;
        private final String fingerprint;
        private final AtomicBoolean finished = new AtomicBoolean(false);

        private ClientSession(String serverId, boolean onlineMode, byte[] serverNonce, byte[] identityPubEncoded,
            byte[] serverKemPubEncoded, byte[] serverX448PubEncoded, byte[] serverSignature,
            PublicKey serverKemPublicKey, PublicKey serverX448PublicKey, String fingerprint) {
            this.serverId = serverId;
            this.onlineMode = onlineMode;
            this.serverNonce = serverNonce;
            this.identityPubEncoded = identityPubEncoded;
            this.serverKemPubEncoded = serverKemPubEncoded;
            this.serverX448PubEncoded = serverX448PubEncoded;
            this.serverSignature = serverSignature;
            this.serverKemPublicKey = serverKemPublicKey;
            this.serverX448PublicKey = serverX448PublicKey;
            this.fingerprint = fingerprint;
        }

        public static ClientSession verifyServerHello(String serverId, byte[] serverHelloBlob, byte[] serverNonce)
            throws GeneralSecurityException {
            boolean onlineMode = PqcProtocol.isOnlineServerId(serverId);
            if (serverNonce == null || serverNonce.length != PqcProtocol.SERVER_NONCE_BYTES) {
                throw new GeneralSecurityException(
                    "Invalid server nonce length: " + (serverNonce == null ? -1 : serverNonce.length));
            }

            PqcProtocol.ServerHelloPayload payload = PqcProtocol.decodeServerHello(serverHelloBlob);

            PublicKey identityPub = decodeAndValidatePublicKey(
                "ML-DSA",
                payload.identityPublicKey(),
                NamedParameterSpec.ML_DSA_87,
                "server ML-DSA-87 identity");
            PublicKey serverKemPub = decodeAndValidatePublicKey(
                "ML-KEM",
                payload.kemPublicKey(),
                NamedParameterSpec.ML_KEM_1024,
                "server ML-KEM-1024");
            PublicKey serverX448Pub = decodeAndValidatePublicKey(
                "XDH",
                payload.x448PublicKey(),
                NamedParameterSpec.X448,
                "server X448");

            verifyServerKeyExchangeSignature(
                identityPub,
                serverId,
                serverNonce,
                payload.identityPublicKey(),
                payload.kemPublicKey(),
                payload.x448PublicKey(),
                payload.signature());

            String fingerprint = FingerprintUtil.sha256Fingerprint(payload.identityPublicKey());

            return new ClientSession(
                serverId,
                onlineMode,
                serverNonce.clone(),
                payload.identityPublicKey(),
                payload.kemPublicKey(),
                payload.x448PublicKey(),
                payload.signature(),
                serverKemPub,
                serverX448Pub,
                fingerprint);
        }

        public String getServerId() {
            return serverId;
        }

        public boolean isOnlineMode() {
            return onlineMode;
        }

        public String getFingerprint() {
            return fingerprint;
        }

        public byte[] getIdentityPublicKeyEncoded() {
            return identityPubEncoded.clone();
        }

        /** Encapsulates to the server's ephemeral keys and derives the session keys. */
        public ClientResponse finish() throws GeneralSecurityException, IOException {
            if (!finished.compareAndSet(false, true)) {
                throw new GeneralSecurityException("Client handshake already finished");
            }

            byte[] kemSecretBytes = null;
            byte[] x448SecretBytes = null;
            try {
                KEM kem = KEM.getInstance("ML-KEM");
                KEM.Encapsulator encapsulator = kem.newEncapsulator(serverKemPublicKey, SECURE_RANDOM);
                KEM.Encapsulated encapsulated = encapsulator.encapsulate();
                kemSecretBytes = encapsulated.key()
                    .getEncoded();
                if (kemSecretBytes == null || kemSecretBytes.length != 32) {
                    throw new GeneralSecurityException("Unexpected ML-KEM-1024 shared secret length");
                }
                byte[] kemCiphertext = encapsulated.encapsulation();

                KeyPair clientX448Pair = generateKeyPair("XDH", NamedParameterSpec.X448);
                byte[] clientX448PubEncoded = clientX448Pair.getPublic()
                    .getEncoded();
                x448SecretBytes = computeX448Secret(clientX448Pair.getPrivate(), serverX448PublicKey);

                byte[] transcriptHash = computeTranscriptHash(
                    serverId,
                    serverNonce,
                    identityPubEncoded,
                    serverKemPubEncoded,
                    serverX448PubEncoded,
                    serverSignature,
                    kemCiphertext,
                    clientX448PubEncoded);

                PqcSessionKeys sessionKeys = deriveSessionKeys(kemSecretBytes, x448SecretBytes, transcriptHash);
                byte[] clientPayloadBytes = PqcProtocol.encodeClientKeyExchange(
                    new PqcProtocol.ClientKeyExchangePayload(kemCiphertext, clientX448PubEncoded));

                return new ClientResponse(clientPayloadBytes, sessionKeys.clientConfirmTag(), sessionKeys);
            } finally {
                wipe(kemSecretBytes);
                wipe(x448SecretBytes);
            }
        }
    }

    public record ClientResponse(byte[] clientPayloadBytes, byte[] clientConfirmTag, PqcSessionKeys sessionKeys) {}

    /**
     * Computes Minecraft's signed-hex SHA-1 server ID hash for Mojang {@code joinServer} / {@code hasJoinedServer}
     * authentication, binding the online-mode session to our post-quantum handshake secret and ML-DSA-87 server
     * identity key.
     */
    public static String computeMojangServerIdHash(String serverId, byte[] mojangSessionSecret,
        byte[] identityPubEncoded) throws GeneralSecurityException {
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update(serverId.getBytes(StandardCharsets.ISO_8859_1));
        sha1.update(mojangSessionSecret);
        sha1.update(identityPubEncoded);
        return new BigInteger(sha1.digest()).toString(16);
    }

    private static KeyPair generateKeyPair(String algorithm, NamedParameterSpec spec) throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(algorithm);
        kpg.initialize(spec, SECURE_RANDOM);
        return kpg.generateKeyPair();
    }

    private static PublicKey decodeAndValidatePublicKey(String keyFactoryAlg, byte[] encoded,
        NamedParameterSpec expectedSpec, String label) throws GeneralSecurityException {
        KeyFactory kf = KeyFactory.getInstance(keyFactoryAlg);
        PublicKey key = kf.generatePublic(new X509EncodedKeySpec(encoded));
        requireNamedKey(key, expectedSpec, label);
        return key;
    }

    private static void requireNamedKey(PublicKey key, NamedParameterSpec expectedSpec, String label)
        throws InvalidKeyException {
        if (!(key instanceof AsymmetricKey asymmetricKey)
            || !(asymmetricKey.getParams() instanceof NamedParameterSpec actualSpec)
            || !expectedSpec.getName()
                .equalsIgnoreCase(actualSpec.getName())) {
            throw new InvalidKeyException(
                "Key for " + label + " does not match required parameter set " + expectedSpec.getName());
        }
    }

    private static byte[] signServerKeyExchange(PrivateKey identityPrivateKey, String serverId, byte[] serverNonce,
        byte[] identityPub, byte[] kemPub, byte[] x448Pub) throws GeneralSecurityException {
        Signature sig = Signature.getInstance("ML-DSA");
        sig.initSign(identityPrivateKey, SECURE_RANDOM);
        updateSignatureInput(sig, serverId, serverNonce, identityPub, kemPub, x448Pub);
        return sig.sign();
    }

    private static void verifyServerKeyExchangeSignature(PublicKey identityPublicKey, String serverId,
        byte[] serverNonce, byte[] identityPub, byte[] kemPub, byte[] x448Pub, byte[] signatureBytes)
        throws GeneralSecurityException {
        Signature sig = Signature.getInstance("ML-DSA");
        sig.initVerify(identityPublicKey);
        updateSignatureInput(sig, serverId, serverNonce, identityPub, kemPub, x448Pub);
        if (!sig.verify(signatureBytes)) {
            throw new GeneralSecurityException("Server ML-DSA-87 handshake signature verification failed");
        }
    }

    private static void updateSignatureInput(Signature sig, String serverId, byte[] serverNonce, byte[] identityPub,
        byte[] kemPub, byte[] x448Pub) throws GeneralSecurityException {
        sig.update(PqcProtocol.SIG_DOMAIN_SEPARATOR);
        sig.update(PqcProtocol.PROTOCOL_VERSION);
        updateLengthPrefixed(sig, serverId.getBytes(StandardCharsets.UTF_8));
        updateLengthPrefixed(sig, serverNonce);
        updateLengthPrefixed(sig, identityPub);
        updateLengthPrefixed(sig, kemPub);
        updateLengthPrefixed(sig, x448Pub);
    }

    private static byte[] computeX448Secret(PrivateKey localPrivate, PublicKey peerPublic)
        throws GeneralSecurityException {
        KeyAgreement ka = KeyAgreement.getInstance("X448");
        ka.init(localPrivate);
        ka.doPhase(peerPublic, true);
        byte[] secret = ka.generateSecret();
        if (secret == null || secret.length != 56) {
            wipe(secret);
            throw new GeneralSecurityException("Unexpected X448 shared secret length");
        }
        // RFC 7748 Section 6.2: reject all-zero shared secret (low-order peer public key) in constant time.
        int acc = 0;
        for (byte b : secret) {
            acc |= (b & 0xFF);
        }
        if (acc == 0) {
            wipe(secret);
            throw new GeneralSecurityException("X448 shared secret is all zeros (invalid peer public key)");
        }
        return secret;
    }

    private static byte[] computeTranscriptHash(String serverId, byte[] serverNonce, byte[] identityPub,
        byte[] serverKemPub, byte[] serverX448Pub, byte[] serverSignature, byte[] kemCiphertext, byte[] clientX448Pub)
        throws GeneralSecurityException {
        MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
        sha512.update(PqcProtocol.TRANSCRIPT_DOMAIN_SEPARATOR);
        sha512.update(PqcProtocol.PROTOCOL_VERSION);
        updateLengthPrefixed(sha512, serverId.getBytes(StandardCharsets.UTF_8));
        updateLengthPrefixed(sha512, serverNonce);
        updateLengthPrefixed(sha512, identityPub);
        updateLengthPrefixed(sha512, serverKemPub);
        updateLengthPrefixed(sha512, serverX448Pub);
        updateLengthPrefixed(sha512, serverSignature);
        updateLengthPrefixed(sha512, kemCiphertext);
        updateLengthPrefixed(sha512, clientX448Pub);
        return sha512.digest();
    }

    private static PqcSessionKeys deriveSessionKeys(byte[] kemSecret, byte[] x448Secret, byte[] transcriptHash)
        throws GeneralSecurityException {
        KDF hkdf = KDF.getInstance(PqcProtocol.KDF_ALGORITHM);
        SecretKey prk = hkdf.deriveKey(
            "Generic",
            HKDFParameterSpec.ofExtract()
                .addIKM(kemSecret)
                .addIKM(x448Secret)
                .addSalt(transcriptHash)
                .extractOnly());

        SecretKey c2sKey = hkdf
            .deriveKey("AES", HKDFParameterSpec.expandOnly(prk, PqcProtocol.INFO_C2S_KEY, PqcProtocol.AES_KEY_BYTES));
        byte[] c2sIv = hkdf
            .deriveData(HKDFParameterSpec.expandOnly(prk, PqcProtocol.INFO_C2S_IV, PqcProtocol.GCM_IV_BYTES));
        SecretKey s2cKey = hkdf
            .deriveKey("AES", HKDFParameterSpec.expandOnly(prk, PqcProtocol.INFO_S2C_KEY, PqcProtocol.AES_KEY_BYTES));
        byte[] s2cIv = hkdf
            .deriveData(HKDFParameterSpec.expandOnly(prk, PqcProtocol.INFO_S2C_IV, PqcProtocol.GCM_IV_BYTES));
        byte[] clientConfirm = hkdf.deriveData(
            HKDFParameterSpec.expandOnly(prk, PqcProtocol.INFO_CLIENT_CONFIRM, PqcProtocol.CONFIRM_TAG_BYTES));
        byte[] mojangSecret = hkdf.deriveData(
            HKDFParameterSpec.expandOnly(prk, PqcProtocol.INFO_MOJANG_SECRET, PqcProtocol.MOJANG_SECRET_BYTES));

        return new PqcSessionKeys(c2sKey, c2sIv, s2cKey, s2cIv, clientConfirm, mojangSecret);
    }

    private static void updateLengthPrefixed(Signature sig, byte[] data) throws GeneralSecurityException {
        sig.update(intToBytes(data.length));
        sig.update(data);
    }

    private static void updateLengthPrefixed(MessageDigest digest, byte[] data) {
        digest.update(intToBytes(data.length));
        digest.update(data);
    }

    private static byte[] intToBytes(int value) {
        return ByteBuffer.allocate(4)
            .putInt(value)
            .array();
    }

    private static void wipe(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
        }
    }
}
