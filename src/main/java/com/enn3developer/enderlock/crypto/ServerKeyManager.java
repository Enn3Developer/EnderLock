package com.enn3developer.enderlock.crypto;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.AsymmetricKey;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.EnumSet;

import com.enn3developer.enderlock.Config;
import com.enn3developer.enderlock.EnderLock;

/**
 * Persistent post-quantum server identity ({@code ML-DSA-87}, FIPS 204 / NIST Level 5).
 *
 * <p>
 * Stored as {@code config/enderlock/server_key_mldsa87.der} (PKCS#8 DER, owner-only permissions) and
 * {@code config/enderlock/server_key_mldsa87.pub.der} (X.509 DER). On load, both keys are verified for exact parameter
 * set ({@code ML-DSA-87}) and checked with a live sign+verify self-test.
 *
 * <p>
 * Fail-closed: if the keypair cannot be loaded or created, {@link #getKeyPair()} returns null and the login mixin
 * refuses every login instead of falling back to plaintext or legacy RSA.
 */
public final class ServerKeyManager {

    private static final String PRIVATE_KEY_FILE = "server_key_mldsa87.der";
    private static final String PUBLIC_KEY_FILE = "server_key_mldsa87.pub.der";
    private static final String FINGERPRINT_FILE = "server_fingerprint.txt";
    private static final byte[] SELF_TEST_PROBE = "EnderLock-ML-DSA-87-KeyPair-SelfTest"
        .getBytes(StandardCharsets.US_ASCII);

    private static boolean initialized;
    private static KeyPair keyPair;
    private static String fingerprint;

    private ServerKeyManager() {}

    /** The persistent ML-DSA-87 keypair, or null if unavailable (logged loudly once). */
    public static synchronized KeyPair getKeyPair() {
        if (!initialized) {
            initialized = true;
            try {
                keyPair = loadOrCreate(Config.getEnderLockDir());
                fingerprint = FingerprintUtil.sha256Fingerprint(
                    keyPair.getPublic()
                        .getEncoded());
                EnderLock.LOG.info(
                    "EnderLock server identity ({}) fingerprint (SHA-256): {}",
                    PqcProtocol.IDENTITY_ALGORITHM,
                    fingerprint);
            } catch (Exception e) {
                keyPair = null;
                EnderLock.LOG.error(
                    "EnderLock could not load or create its {} server keypair. Logins will be REFUSED"
                        + " (no plaintext or legacy fallback). Fix or delete 'config/enderlock/{}' and"
                        + " 'config/enderlock/{}' and restart.",
                    PqcProtocol.IDENTITY_ALGORITHM,
                    PRIVATE_KEY_FILE,
                    PUBLIC_KEY_FILE,
                    e);
            }
        }
        return keyPair;
    }

    public static synchronized String getFingerprint() {
        getKeyPair();
        return fingerprint;
    }

    /** Eagerly loads the key so problems surface at boot instead of at the first login. */
    public static void warmUp() {
        getKeyPair();
    }

    /** Package-private for unit tests. */
    static KeyPair loadOrCreate(File dir) throws GeneralSecurityException, IOException {
        File privateFile = new File(dir, PRIVATE_KEY_FILE);
        File publicFile = new File(dir, PUBLIC_KEY_FILE);
        KeyPair pair;
        if (privateFile.isFile() || publicFile.isFile()) {
            if (!privateFile.isFile() || !publicFile.isFile()) {
                throw new IOException(
                    "Incomplete ML-DSA-87 keypair in " + dir
                        + ": both "
                        + PRIVATE_KEY_FILE
                        + " and "
                        + PUBLIC_KEY_FILE
                        + " must exist");
            }
            pair = load(privateFile, publicFile);
        } else {
            pair = generate(privateFile, publicFile);
        }
        exportFingerprint(dir, pair.getPublic());
        return pair;
    }

    private static KeyPair load(File privateFile, File publicFile) throws GeneralSecurityException, IOException {
        byte[] privDer = Files.readAllBytes(privateFile.toPath());
        byte[] pubDer = Files.readAllBytes(publicFile.toPath());

        KeyFactory kf = KeyFactory.getInstance("ML-DSA");
        PrivateKey privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(privDer));
        PublicKey publicKey = kf.generatePublic(new X509EncodedKeySpec(pubDer));

        requireMlDsa87(privateKey, privateFile.getName());
        requireMlDsa87(publicKey, publicFile.getName());

        verifyKeyPairConsistency(publicKey, privateKey);
        EnderLock.LOG.info("Loaded EnderLock {} server keypair from {}", PqcProtocol.IDENTITY_ALGORITHM, privateFile);
        return new KeyPair(publicKey, privateKey);
    }

    private static KeyPair generate(File privateFile, File publicFile) throws GeneralSecurityException, IOException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA");
        generator.initialize(NamedParameterSpec.ML_DSA_87, new SecureRandom());
        KeyPair pair = generator.generateKeyPair();

        writeAtomically(
            privateFile,
            pair.getPrivate()
                .getEncoded());
        restrictPermissions(privateFile);
        writeAtomically(
            publicFile,
            pair.getPublic()
                .getEncoded());

        EnderLock.LOG
            .info("Generated new {} EnderLock server keypair at {}", PqcProtocol.IDENTITY_ALGORITHM, privateFile);
        return pair;
    }

    private static void requireMlDsa87(AsymmetricKey key, String source) throws InvalidKeyException {
        if (!(key.getParams() instanceof NamedParameterSpec spec) || !NamedParameterSpec.ML_DSA_87.getName()
            .equalsIgnoreCase(spec.getName())) {
            throw new InvalidKeyException(source + " does not contain an ML-DSA-87 key");
        }
    }

    private static void verifyKeyPairConsistency(PublicKey publicKey, PrivateKey privateKey)
        throws GeneralSecurityException {
        Signature signer = Signature.getInstance("ML-DSA");
        signer.initSign(privateKey);
        signer.update(SELF_TEST_PROBE);
        byte[] sig = signer.sign();

        Signature verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(publicKey);
        verifier.update(SELF_TEST_PROBE);
        if (!verifier.verify(sig)) {
            throw new InvalidKeyException("Loaded ML-DSA-87 private and public keys do not match");
        }
    }

    /** Best-effort human-readable fingerprint export; failures don't affect operation. */
    private static void exportFingerprint(File dir, PublicKey publicKey) {
        try {
            String fp = FingerprintUtil.sha256Fingerprint(publicKey.getEncoded());
            String text = "SHA-256 fingerprint of this server's EnderLock " + PqcProtocol.IDENTITY_ALGORITHM
                + " identity key (publish this to your players):\n"
                + PqcProtocol.IDENTITY_ALGORITHM
                + " "
                + fp
                + "\n";
            writeAtomically(new File(dir, FINGERPRINT_FILE), text.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            EnderLock.LOG.warn("Could not export server fingerprint file (not fatal)", e);
        }
    }

    private static void writeAtomically(File target, byte[] content) throws IOException {
        File tmp = new File(target.getParentFile(), target.getName() + ".tmp");
        Files.write(tmp.toPath(), content);
        try {
            Files.move(
                tmp.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void restrictPermissions(File file) {
        try {
            Files.setPosixFilePermissions(
                file.toPath(),
                EnumSet.of(
                    java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                    java.nio.file.attribute.PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException | IOException e) {
            // non-POSIX filesystem (Windows) or permission issue; not fatal
        }
    }
}
